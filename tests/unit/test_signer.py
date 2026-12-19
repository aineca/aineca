# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import pytest
from redis import Redis
from rq import Queue

from aineca.jobs import SERIALIZER
from aineca.jobs.guard import allow_list
from aineca.signer import ALLOWED_FUNCTIONS, queue_name
from aineca.signer.main import SignerJob
from tests.workers import QuickWorker


def test_queue_name() -> None:
    assert queue_name("hsm1") == "signer:hsm1"


def test_allow_list_names_real_functions() -> None:
    """Every allowed job exists, and the web tier names them right."""
    import importlib

    from aineca.audit.checkpoint import CHECKPOINT_JOB as WEB_NAME
    from aineca.registration import ISSUE_JOB
    from aineca.revocation import CRL_JOB, OCSP_JOB, RESPONDER_JOB
    from aineca.signer import CHECKPOINT_JOB

    assert {CHECKPOINT_JOB, ISSUE_JOB, CRL_JOB, OCSP_JOB, RESPONDER_JOB} == set(ALLOWED_FUNCTIONS)
    assert WEB_NAME == CHECKPOINT_JOB
    for name in ALLOWED_FUNCTIONS:
        module, _, function = name.rpartition(".")
        assert callable(getattr(importlib.import_module(module), function))


@pytest.mark.services
def test_signer_refuses_functions_off_the_allow_list(redis_url: str) -> None:
    connection = Redis.from_url(redis_url)
    queue = Queue(
        queue_name("test"), connection=connection, serializer=SERIALIZER, job_class=SignerJob
    )
    job = queue.enqueue("aineca.jobs.demo.demo_progress", 1, 0)
    QuickWorker([queue], connection=connection, serializer=SERIALIZER, job_class=SignerJob).work(
        burst=True
    )
    job.refresh()
    assert job.is_failed
    assert "RefusedJobError" in (job.latest_result().exc_string or "")


@pytest.mark.services
def test_signer_runs_allowed_functions(redis_url: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(SignerJob, "allowed", allow_list({"builtins.len": (str,)}))
    connection = Redis.from_url(redis_url)
    queue = Queue(
        queue_name("test"), connection=connection, serializer=SERIALIZER, job_class=SignerJob
    )
    job = queue.enqueue("builtins.len", "abcd")
    QuickWorker([queue], connection=connection, serializer=SERIALIZER, job_class=SignerJob).work(
        burst=True
    )
    job.refresh()
    assert job.is_finished
    assert job.return_value() == 4
