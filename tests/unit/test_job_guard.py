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
from aineca.jobs.guard import ValkeyOpenError, check_closed
from aineca.signer import queue_name
from aineca.signer.main import SignerJob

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

    worker = build(connection, SimpleWorker)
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

    monkeypatch.setattr(WorkerJob, "allowed", frozenset({"builtins.len"}))
    connection = Redis.from_url(redis_url)
    queue = Queue(DEFAULT_QUEUE, connection=connection, serializer=SERIALIZER)
    job = queue.enqueue("builtins.len", "abc")
    _default_worker(connection).work(burst=True)
    job.refresh()
    assert job.return_value() == 3


def _signer(connection: Redis) -> tuple[Queue, SimpleWorker]:
    queue = Queue(
        queue_name("test"), connection=connection, serializer=SERIALIZER, job_class=SignerJob
    )
    worker = SimpleWorker(
        [queue], connection=connection, serializer=SERIALIZER, job_class=SignerJob
    )
    return queue, worker


@pytest.mark.services
@pytest.mark.parametrize("function", ["os.getcwd", "aineca.signer.jobs.sign_audit_checkpoint"])
def test_no_callback_runs_for_a_signer_job(
    redis_url: str, called: list[str], monkeypatch: pytest.MonkeyPatch, function: str
) -> None:
    """Refused or not, a job's callbacks are never imported or called."""
    allowed = frozenset({"aineca.signer.jobs.sign_audit_checkpoint"})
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
    monkeypatch.setattr(SignerJob, "allowed", frozenset({"builtins.len"}))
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


# Valkey open or closed -------------------------------------------------------


@pytest.mark.services
def test_valkey_with_a_password_is_closed(redis_url: str) -> None:
    """The test Valkey has a password, as every real one must."""
    check_closed(redis_url)
    bare = redis_url.split("@", 1)[-1]
    check_closed(f"redis://{bare}")


def test_valkey_without_a_password_is_open(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(Redis, "ping", lambda self: True)
    with pytest.raises(ValkeyOpenError, match="network port"):
        check_closed("redis://127.0.0.1:6379/0")
    with pytest.raises(ValkeyOpenError):
        check_closed("redis://:secret@127.0.0.1:6379/0")


def _socket(path: Path, mode: int) -> None:
    server = socket.socket(socket.AF_UNIX)
    server.bind(str(path))
    server.close()
    path.chmod(mode)


def _no_password(monkeypatch: pytest.MonkeyPatch, port: str) -> None:
    monkeypatch.setattr(Redis, "ping", lambda self: True)
    monkeypatch.setattr(Redis, "config_get", lambda self, name: {name: port})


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


def test_socket_open_to_all_is_open(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _no_password(monkeypatch, "0")
    monkeypatch.setattr(guard_module, "_open_to_others", lambda path: True)
    path = tmp_path / "valkey.sock"
    _socket(path, 0o777)
    with pytest.raises(ValkeyOpenError, match="socket"):
        check_closed(f"unix://{path}?db=0")


def test_socket_behind_a_closed_folder(tmp_path: Path) -> None:
    folder = tmp_path / "run"
    folder.mkdir(mode=0o750)
    path = folder / "valkey.sock"
    _socket(path, 0o777)
    assert not guard_module._open_to_others(str(path))
    _socket(tmp_path / "other.sock", 0o770)
    assert not guard_module._open_to_others(str(tmp_path / "other.sock"))


def test_worker_will_not_start_on_open_valkey(monkeypatch: pytest.MonkeyPatch) -> None:
    from rq import Worker

    from aineca.jobs import worker

    monkeypatch.setenv("AINECA_SECRET_KEY", "x" * 32)
    monkeypatch.setattr(Redis, "ping", lambda self: True)
    monkeypatch.setattr(Worker, "work", lambda *_a, **_k: pytest.fail("the worker started"))
    with pytest.raises(SystemExit, match="aineca-worker: Valkey runs commands for anyone"):
        worker.main([])


def test_web_will_not_start_on_open_valkey(monkeypatch: pytest.MonkeyPatch) -> None:
    from aineca import gunicorn_conf

    monkeypatch.setattr(Redis, "ping", lambda self: True)
    monkeypatch.delenv("PROMETHEUS_MULTIPROC_DIR", raising=False)
    with pytest.raises(SystemExit, match="aineca-web: Valkey runs commands for anyone"):
        gunicorn_conf.on_starting(None)


def test_web_starts_when_valkey_is_away(monkeypatch: pytest.MonkeyPatch) -> None:
    from redis.exceptions import ConnectionError as RedisConnectionError

    from aineca import gunicorn_conf

    def away(_self: Redis) -> bool:
        raise RedisConnectionError("refused")

    monkeypatch.setattr(Redis, "ping", away)
    monkeypatch.delenv("PROMETHEUS_MULTIPROC_DIR", raising=False)
    gunicorn_conf.on_starting(None)
