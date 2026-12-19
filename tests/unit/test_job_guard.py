# SPDX-License-Identifier: GPL-3.0-or-later
"""The workers run their own functions only, and never on an open Valkey."""

from __future__ import annotations

import socket
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from redis import Redis
from rq import Callback, Queue, Repeat, SimpleWorker
from rq.webhook import Webhook

from aineca.jobs import DEFAULT_QUEUE, SERIALIZER
from aineca.jobs import guard as guard_module
from aineca.jobs.guard import (
    ValkeyOpenError,
    ValkeyUnreachableError,
    allow_list,
    check_closed,
)
from aineca.jobs.names import signer_queue
from aineca.signer.main import SignerJob
from tests.conftest import gunicorn_arbiter
from tests.workers import QuickWorker

CALLED: list[str] = []


def record(*_args: Any, **_kwargs: Any) -> None:
    """A callback that only says it ran."""
    CALLED.append("callback")


@pytest.fixture
def called() -> Iterator[list[str]]:
    CALLED.clear()
    yield CALLED
    CALLED.clear()


def _default_worker(connection: Redis) -> SimpleWorker:
    from aineca.jobs.worker import build

    worker = build(connection, QuickWorker)
    assert isinstance(worker, SimpleWorker)
    return worker


@pytest.mark.services
def test_default_worker_refuses_functions_off_its_list(redis_url: str, tmp_path: Path) -> None:
    connection = Redis.from_url(redis_url)
    queue = Queue(DEFAULT_QUEUE, connection=connection, serializer=SERIALIZER)
    target = tmp_path / "made"
    job = queue.enqueue("os.mkdir", str(target))
    _default_worker(connection).work(burst=True)
    job.refresh()
    assert job.is_failed
    assert not target.exists()


@pytest.mark.services
def test_default_worker_runs_its_jobs(redis_url: str, monkeypatch: pytest.MonkeyPatch) -> None:
    from aineca.jobs import WorkerJob

    monkeypatch.setattr(WorkerJob, "allowed", allow_list({"builtins.len": (str,)}))
    connection = Redis.from_url(redis_url)
    queue = Queue(DEFAULT_QUEUE, connection=connection, serializer=SERIALIZER)
    job = queue.enqueue("builtins.len", "abc")
    _default_worker(connection).work(burst=True)
    job.refresh()
    assert job.return_value() == 3


def _signer(connection: Redis) -> tuple[Queue, SimpleWorker]:
    queue = Queue(
        signer_queue("test"), connection=connection, serializer=SERIALIZER, job_class=SignerJob
    )
    worker = QuickWorker([queue], connection=connection, serializer=SERIALIZER, job_class=SignerJob)
    return queue, worker


@pytest.mark.services
@pytest.mark.parametrize("function", ["os.getcwd", "aineca.signer.jobs.sign_audit_checkpoint"])
def test_no_callback_runs_for_a_signer_job(
    redis_url: str, called: list[str], monkeypatch: pytest.MonkeyPatch, function: str
) -> None:
    """Refused or not, a job's callbacks are never imported or called."""
    allowed = allow_list({"aineca.signer.jobs.sign_audit_checkpoint": ()})
    monkeypatch.setattr(SignerJob, "allowed", allowed)
    connection = Redis.from_url(redis_url)
    queue, worker = _signer(connection)
    callback = Callback(f"{__name__}.record")
    job = queue.enqueue(function, on_success=callback, on_failure=callback, on_stopped=callback)
    worker.work(burst=True)
    job.refresh()
    assert job.is_failed
    assert called == []


@pytest.mark.services
def test_no_callback_runs_for_a_default_job(redis_url: str, called: list[str]) -> None:
    connection = Redis.from_url(redis_url)
    queue = Queue(DEFAULT_QUEUE, connection=connection, serializer=SERIALIZER)
    callback = Callback(f"{__name__}.record")
    queue.enqueue("os.getcwd", on_failure=callback)
    _default_worker(connection).work(burst=True)
    assert called == []


@pytest.mark.services
def test_no_webhook_is_sent(redis_url: str, monkeypatch: pytest.MonkeyPatch) -> None:
    sent: list[str] = []
    monkeypatch.setattr(Webhook, "send", lambda self, *_a, **_k: sent.append(self.url))
    connection = Redis.from_url(redis_url)
    queue, worker = _signer(connection)
    hooks = [Webhook("http://192.0.2.1/", "failed"), Webhook("http://192.0.2.1/", "finished")]
    job = queue.enqueue("os.getcwd", webhooks=hooks)
    worker.work(burst=True)
    job.refresh()
    assert job.is_failed
    assert sent == []


@pytest.mark.services
def test_allowed_function_with_extras_is_refused(
    redis_url: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A dependency, a repetition or a webhook is reason enough to refuse."""
    monkeypatch.setattr(SignerJob, "allowed", allow_list({"builtins.len": (str,)}))
    monkeypatch.setattr(Webhook, "send", lambda *_a, **_k: None)
    connection = Redis.from_url(redis_url)
    queue, worker = _signer(connection)
    first = queue.enqueue("builtins.len", "a")
    worker.work(burst=True)
    jobs = [
        queue.enqueue("builtins.len", "ab", depends_on=first),
        queue.enqueue("builtins.len", "ab", repeat=Repeat(times=1, interval=0)),
        queue.enqueue("builtins.len", "ab", webhooks=[Webhook("http://192.0.2.1/", "failed")]),
    ]
    worker.work(burst=True)
    for job in jobs:
        job.refresh()
        assert job.is_failed, job.id
        assert "RefusedJobError" in (job.latest_result().exc_string or "")


@pytest.mark.services
@pytest.mark.parametrize(
    ("args", "kwargs"),
    [
        ((), {}),
        (("ab", "cd"), {}),
        ((12,), {}),
        ((True,), {}),
        (("a\nb",), {}),
        (("x" * 65,), {}),
        (("ab",), {"obj": "ab"}),
    ],
)
def test_arguments_must_be_those_of_the_function(
    redis_url: str, monkeypatch: pytest.MonkeyPatch, args: tuple[Any, ...], kwargs: dict[str, Any]
) -> None:
    """A job carries a record's number or a short identifier, nothing else."""
    monkeypatch.setattr(SignerJob, "allowed", allow_list({"builtins.len": (str,)}))
    connection = Redis.from_url(redis_url)
    queue, worker = _signer(connection)
    job = queue.enqueue_call("builtins.len", args=args, kwargs=kwargs)
    worker.work(burst=True)
    job.refresh()
    assert job.is_failed
    assert "its arguments are not" in (job.latest_result().exc_string or "")


def test_number_arguments_fit_a_record() -> None:
    from aineca.jobs.guard import _argument_fits

    assert _argument_fits(12, int)
    assert not _argument_fits(-1, int)
    assert not _argument_fits(2**63, int)
    assert not _argument_fits(1.0, int)
    assert _argument_fits(0.5, float)
    assert not _argument_fits(float("nan"), float)
    assert _argument_fits("3f2a", str)
    assert not _argument_fits(None, str)


def test_jobs_queued_by_the_web_tier_are_allowed() -> None:
    """A renamed function, or new arguments, would leave its jobs refused."""
    from aineca import signup
    from aineca.jobs import DEFAULT_FUNCTIONS, DEMO_FUNCTIONS
    from aineca.jobs.demo import demo_progress

    for name in (signup.DELIVER_JOB, signup.NOTICE_JOB):
        assert DEFAULT_FUNCTIONS[name] == (int,)
    assert DEFAULT_FUNCTIONS[signup.TRIAL_JOB] == (str,)
    assert DEFAULT_FUNCTIONS[signup.RESET_JOB] == (int, str)
    demo = f"{demo_progress.__module__}.{demo_progress.__name__}"
    assert demo not in DEFAULT_FUNCTIONS
    assert DEMO_FUNCTIONS[demo] == (int, float)


@pytest.mark.services
def test_demo_job_runs_in_demo_mode_only(redis_url: str) -> None:
    from aineca.jobs.worker import build

    connection = Redis.from_url(redis_url)
    queue = Queue(DEFAULT_QUEUE, connection=connection, serializer=SERIALIZER)
    refused = queue.enqueue("aineca.jobs.demo.demo_progress", 1, 0)
    build(connection, QuickWorker).work(burst=True)
    ran = queue.enqueue("aineca.jobs.demo.demo_progress", 1, 0)
    build(connection, QuickWorker, demo=True).work(burst=True)
    refused.refresh()
    ran.refresh()
    assert refused.is_failed
    assert ran.is_finished


# Valkey open or closed -------------------------------------------------------


@pytest.mark.services
def test_valkey_with_a_password_is_closed(redis_url: str) -> None:
    """The test Valkey has a password, as every real one must."""
    check_closed(redis_url)
    bare = redis_url.split("@", 1)[-1]
    check_closed(f"redis://{bare}")


def _writes(monkeypatch: pytest.MonkeyPatch) -> None:
    """Valkey takes a write from anyone."""
    monkeypatch.setattr(Redis, "set", lambda self, *_a, **_k: True)


def test_valkey_without_a_password_is_open(monkeypatch: pytest.MonkeyPatch) -> None:
    _writes(monkeypatch)
    with pytest.raises(ValkeyOpenError, match="network port"):
        check_closed("redis://127.0.0.1:6379/0")
    with pytest.raises(ValkeyOpenError):
        check_closed("redis://:secret@127.0.0.1:6379/0")


def _socket(path: Path, mode: int) -> None:
    server = socket.socket(socket.AF_UNIX)
    server.bind(str(path))
    server.close()
    path.chmod(mode)


def _no_password(monkeypatch: pytest.MonkeyPatch, port: str, tls_port: str = "0") -> None:
    _writes(monkeypatch)
    ports = {"port": port, "tls-port": tls_port}
    monkeypatch.setattr(Redis, "config_get", lambda self, name: {name: ports[name]})


def test_socket_reserved_to_a_group_is_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _no_password(monkeypatch, "0")
    path = tmp_path / "valkey.sock"
    _socket(path, 0o770)
    check_closed(f"unix://{path}?db=0")


def test_socket_with_a_port_open_too_is_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A reserved socket is no use while the port lets anyone in."""
    _no_password(monkeypatch, "6379")
    path = tmp_path / "valkey.sock"
    _socket(path, 0o770)
    with pytest.raises(ValkeyOpenError, match="network port"):
        check_closed(f"unix://{path}?db=0")


def test_socket_with_a_tls_port_open_is_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _no_password(monkeypatch, "0", tls_port="16380")
    path = tmp_path / "valkey.sock"
    _socket(path, 0o770)
    with pytest.raises(ValkeyOpenError, match="network port 16380"):
        check_closed(f"unix://{path}?db=0")


def test_socket_with_ports_hidden_is_refused_for_that(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CONFIG renamed away: AINECA cannot tell, and says so."""
    from redis.exceptions import ResponseError

    def refused(_self: Redis, _name: str) -> None:
        raise ResponseError("unknown command 'CONFIG'")

    _writes(monkeypatch)
    monkeypatch.setattr(Redis, "config_get", refused)
    path = tmp_path / "valkey.sock"
    _socket(path, 0o770)
    with pytest.raises(ValkeyOpenError, match="which it will not list"):
        check_closed(f"unix://{path}?db=0")


def test_socket_open_to_all_is_open(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _no_password(monkeypatch, "0")
    monkeypatch.setattr(guard_module, "_open_to_others", lambda path: True)
    path = tmp_path / "valkey.sock"
    _socket(path, 0o777)
    with pytest.raises(ValkeyOpenError, match="socket"):
        check_closed(f"unix://{path}?db=0")


def test_socket_open_to_all_along_its_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Writable by others, behind folders others may cross."""
    path = tmp_path / "valkey.sock"
    _socket(path, 0o777)
    real_stat = Path.stat

    def crossable(self: Path, **kwargs: Any) -> Any:
        found = real_stat(self, **kwargs)
        if self == path:
            return found
        return type("Stat", (), {"st_mode": found.st_mode | 0o001})()

    monkeypatch.setattr(Path, "stat", crossable)
    assert guard_module._open_to_others(str(path))


def test_write_refused_without_a_password_is_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    """NOPERM: the anonymous account may not write in RQ's keys."""
    from redis.exceptions import NoPermissionError

    def refused(_self: Redis, *_a: Any, **_k: Any) -> None:
        raise NoPermissionError("this user has no permissions to run the 'set' command")

    monkeypatch.setattr(Redis, "set", refused)
    check_closed("redis://127.0.0.1:6379/0")


def test_account_taking_any_password_is_open(monkeypatch: pytest.MonkeyPatch) -> None:
    """An ACL account with nopass lets in whoever names it."""
    from redis.exceptions import AuthenticationError

    monkeypatch.setattr(Redis, "auth", lambda self, password, username=None: True)
    monkeypatch.setattr(Redis, "set", lambda *_a, **_k: pytest.fail("not reached"))
    with pytest.raises(ValkeyOpenError, match="account aineca, whatever its password"):
        check_closed("redis://aineca:secret@127.0.0.1:6379/0")

    def wrong(_self: Redis, *_a: Any, **_k: Any) -> None:
        raise AuthenticationError("invalid username-password pair")

    monkeypatch.setattr(Redis, "auth", wrong)
    monkeypatch.setattr(Redis, "set", wrong)
    check_closed("redis://aineca:secret@127.0.0.1:6379/0")


def test_socket_gone_during_the_check_is_out_of_reach(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _no_password(monkeypatch, "0")
    with pytest.raises(ValkeyUnreachableError):
        check_closed(f"unix://{tmp_path / 'gone.sock'}?db=0")


def test_socket_behind_a_closed_folder(tmp_path: Path) -> None:
    folder = tmp_path / "run"
    folder.mkdir(mode=0o750)
    path = folder / "valkey.sock"
    _socket(path, 0o777)
    assert not guard_module._open_to_others(str(path))
    _socket(tmp_path / "other.sock", 0o770)
    assert not guard_module._open_to_others(str(tmp_path / "other.sock"))


def _json_service() -> str | None:
    """The service named by the JSON lines this process now writes, if any."""
    import logging

    from aineca.logjson import JsonFormatter

    found = [h.formatter for h in logging.getLogger().handlers]
    return next((f.service for f in found if isinstance(f, JsonFormatter)), None)


def test_worker_will_not_start_on_open_valkey(monkeypatch: pytest.MonkeyPatch) -> None:
    from rq import Worker

    from aineca.jobs import worker

    monkeypatch.setenv("AINECA_SECRET_KEY", "x" * 32)
    _writes(monkeypatch)
    monkeypatch.setattr(Worker, "work", lambda *_a, **_k: pytest.fail("the worker started"))
    with pytest.raises(SystemExit, match="aineca-worker: Valkey runs commands for anyone"):
        worker.main([])
    assert _json_service() == "aineca-worker"


def test_web_will_not_start_on_open_valkey(monkeypatch: pytest.MonkeyPatch) -> None:
    from aineca import gunicorn_conf

    _writes(monkeypatch)
    monkeypatch.delenv("PROMETHEUS_MULTIPROC_DIR", raising=False)
    with pytest.raises(SystemExit, match="aineca-web: Valkey runs commands for anyone"):
        gunicorn_conf.on_starting(gunicorn_arbiter())
    assert _json_service() == "aineca-web"


def test_web_will_not_start_on_an_unclear_answer(monkeypatch: pytest.MonkeyPatch) -> None:
    from redis.exceptions import ResponseError

    from aineca import gunicorn_conf

    def odd(_self: Redis, *_a: Any, **_k: Any) -> None:
        raise ResponseError("LOADING Valkey is loading the dataset in memory")

    monkeypatch.setattr(Redis, "set", odd)
    monkeypatch.delenv("PROMETHEUS_MULTIPROC_DIR", raising=False)
    with pytest.raises(SystemExit, match="does not tell whether it is open"):
        gunicorn_conf.on_starting(gunicorn_arbiter())


def test_web_starts_when_valkey_is_away(monkeypatch: pytest.MonkeyPatch) -> None:
    from redis.exceptions import ConnectionError as RedisConnectionError

    from aineca import gunicorn_conf

    def away(_self: Redis, *_a: Any, **_k: Any) -> bool:
        raise RedisConnectionError("refused")

    monkeypatch.setattr(Redis, "set", away)
    monkeypatch.delenv("PROMETHEUS_MULTIPROC_DIR", raising=False)
    gunicorn_conf.on_starting(gunicorn_arbiter())
