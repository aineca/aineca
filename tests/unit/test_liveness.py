# SPDX-License-Identifier: GPL-3.0-or-later
"""Signs of life: signers that went quiet, requests the queue lost, workers Valkey forgot."""

from __future__ import annotations

import time
from collections.abc import Iterator

import pytest
from flask import Flask
from rq.job import JobStatus
from sqlalchemy import text

from aineca import authorities, registration, revocation
from aineca.db import get_engine, get_session
from aineca.jobs import SERIALIZER, get_queue, get_redis, worker_running
from aineca.jobs.names import signer_queue
from aineca.jobs.worker import build
from aineca.models.ra import CertificateRequest
from aineca.profiles import ProfileError
from aineca.signer import main as signer_main
from aineca.signer import publication, service
from tests.conftest import sign_in
from tests.registration import (
    STORE,
    SignerStore,
    add_profile,
    allow,
    approve,
    file_request,
    install,
    make_csr,
    rule,
    run_signer,
    signer_store,
)
from tests.workers import QuickWorker

pytestmark = pytest.mark.services
CSR = make_csr("www.example.org", ["www.example.org"])


@pytest.fixture(scope="module")
def keys(tmp_path_factory: pytest.TempPathFactory) -> Iterator[SignerStore]:
    with signer_store(tmp_path_factory.mktemp("signer") / "store") as made:
        yield made


@pytest.fixture
def app(db_app: Flask, keys: SignerStore) -> Iterator[Flask]:
    db_app.config["WTF_CSRF_ENABLED"] = False
    install(db_app, keys)
    add_profile(db_app)
    sign_in(db_app, db_app.test_client(), "sam", ("subscriber",))
    sign_in(db_app, db_app.test_client(), "rita", ("ra",))
    rule(db_app, "web", 1, ["rita"])
    allow(db_app, "sam", ["web"])
    yield db_app
    service.detach()


def test_the_signer_takes_up_an_approved_request_the_queue_lost(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    assert approve(app, number, "rita")
    with app.app_context():
        get_queue(signer_queue(STORE)).empty()
    with app.app_context(), get_engine().begin() as connection:
        connection.execute(
            text("UPDATE certificate_requests SET decided_at = now() - interval '10 minutes'")
        )
    with app.app_context():
        signer_main.SignerWorker(
            [signer_queue(STORE)],
            connection=get_redis(),
            serializer=SERIALIZER,
            job_class=signer_main.SignerJob,
        ).run_maintenance_tasks()
    run_signer(app)
    with app.app_context():
        found = get_session().get(CertificateRequest, number)
        assert found is not None
        assert found.status == "issued"


def test_a_signer_gone_quiet_no_longer_serves(app: Flask) -> None:
    with app.app_context(), get_engine().begin() as connection:
        connection.execute(text("UPDATE signer_keys SET registered = now() - interval '2 hours'"))
    with app.app_context():
        session = get_session()
        issuing = authorities.find(session, "issuing-classical")
        assert issuing is not None
        assert registration.served_by(session, issuing) == ""
        # What can wait for it still counts it.
        assert registration.served_by(session, issuing, within=registration.EXPECTED_BACK) == STORE
    # Requests are still filed and approved; the signer takes them up when back.
    number = file_request(app, "sam", CSR)
    assert not approve(app, number, "rita")
    with app.app_context():
        found = get_session().get(CertificateRequest, number)
        assert found is not None
        assert found.status == "approved"


def test_only_requests_waiting_for_a_while_are_taken_up(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    assert approve(app, number, "rita")
    with app.app_context():
        assert registration.stalled(get_session(), STORE) == []
    with app.app_context(), get_engine().begin() as connection:
        connection.execute(
            text("UPDATE certificate_requests SET decided_at = now() - interval '10 minutes'")
        )
    with app.app_context():
        assert [r.id for r in registration.stalled(get_session(), STORE)] == [number]
        assert registration.stalled(get_session(), "another-store") == []


def test_a_worker_forgotten_by_valkey_registers_again(app: Flask) -> None:
    with app.app_context():
        worker = build(get_redis())
        worker.register_birth()
        try:
            get_redis().delete("rq:workers", "rq:workers:default")
            assert not worker_running()
            worker.heartbeat()
            assert worker_running()
        finally:
            worker.register_death()


def test_the_signer_keeps_running_jobs_in_its_own_process() -> None:
    from rq import SimpleWorker, Worker

    assert Worker not in signer_main.SignerWorker.__mro__
    assert SimpleWorker in signer_main.SignerWorker.__mro__
    assert issubclass(build.__defaults__[0], Worker)  # type: ignore[index]


@pytest.mark.parametrize("kind", ["general", "signer", "tests"])
def test_a_worker_stops_listening_within_a_second(app: Flask, kind: str) -> None:
    """The thread that listens for commands does not hold a stopping worker."""
    with app.app_context():
        if kind == "general":
            worker = build(get_redis())
        else:
            worker_class = signer_main.SignerWorker if kind == "signer" else QuickWorker
            queues = [signer_queue(STORE)]
            worker = worker_class(queues, connection=get_redis(), serializer=SERIALIZER)
        worker.subscribe()
        thread = worker.pubsub_thread
        assert thread is not None
        try:
            time.sleep(0.2)  # the thread is now waiting for a message
            started = time.monotonic()
            thread.stop(timeout=5)
            assert not thread.is_alive()
            assert time.monotonic() - started < 2
        finally:
            worker.pubsub.close()


def _age_signer(app: Flask, interval: str) -> None:
    with app.app_context(), get_engine().begin() as connection:
        connection.execute(
            text("UPDATE signer_keys SET registered = now() - CAST(:age AS interval)"),
            {"age": interval},
        )


def test_a_ceremony_crl_is_taken_only_for_a_quiet_signer(app: Flask) -> None:
    def refusal() -> str:
        with app.app_context():
            session = get_session()
            issuing = authorities.find(session, "issuing-classical")
            assert issuing is not None
            with pytest.raises(revocation.RevocationError) as caught:
                revocation.import_crl(session, issuing, actor="carl", data=b"not a CRL")
            session.rollback()
            return caught.value.code

    assert refusal() == "served"
    _age_signer(app, "1 hour")
    assert refusal() == "unreadable"


def test_a_signer_silent_for_a_week_takes_no_request(app: Flask) -> None:
    _age_signer(app, "8 days")
    with pytest.raises(ProfileError) as refused:
        file_request(app, "sam", CSR)
    assert "no-signer" in [p.code for p in refused.value.problems]


def test_each_lost_request_is_queued_once(app: Flask) -> None:
    number = file_request(app, "sam", CSR)
    assert approve(app, number, "rita")
    with app.app_context():
        get_queue(signer_queue(STORE)).empty()
    with app.app_context(), get_engine().begin() as connection:
        connection.execute(
            text("UPDATE certificate_requests SET decided_at = now() - interval '10 minutes'")
        )
    store = service.current_store()
    with app.app_context():
        assert publication.resume(store) == 1
        assert publication.resume(store) == 0
        queue = get_queue(signer_queue(STORE))
        assert queue.job_ids == [f"{publication.RESUMED_PREFIX}{number}"]
        # Failed without a word to the request: left to an officer.
        queue.fetch_job(queue.job_ids[0]).set_status(JobStatus.FAILED)  # type: ignore[union-attr]
        assert publication.resume(store) == 0
    # Approved more than a week ago: left to an officer too.
    with app.app_context(), get_engine().begin() as connection:
        connection.execute(
            text("UPDATE certificate_requests SET decided_at = now() - interval '8 days'")
        )
    with app.app_context():
        assert registration.stalled(get_session(), STORE) == []


def test_the_sign_of_life_needs_no_key_store(app: Flask) -> None:
    assert not service.still_here("never-listed")
    _age_signer(app, "1 hour")
    with app.app_context():
        session = get_session()
        issuing = authorities.find(session, "issuing-classical")
        assert issuing is not None
        assert registration.served_by(session, issuing) == ""
        assert service.still_here(STORE)
        assert registration.served_by(session, issuing) == STORE


def test_the_signer_registers_again_too(app: Flask) -> None:
    with app.app_context():
        worker = signer_main.SignerWorker(
            [signer_queue(STORE)],
            connection=get_redis(),
            serializer=SERIALIZER,
            job_class=signer_main.SignerJob,
        )
        worker.register_birth()
        try:
            get_redis().delete("rq:workers")
            worker.heartbeat()
            assert get_redis().sismember("rq:workers", worker.key)
        finally:
            worker.register_death()
        assert not get_redis().sismember("rq:workers", worker.key)
