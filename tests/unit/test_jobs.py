# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import re

import pytest
from flask import Flask
from flask.testing import FlaskClient
from redis import Redis
from rq import Queue
from rq.job import Job

from aineca.jobs import SERIALIZER
from aineca.jobs.demo import PROGRESS, demo_progress
from tests.conftest import sign_in
from tests.workers import QuickWorker

pytestmark = pytest.mark.services


def test_demo_progress_outside_a_worker() -> None:
    assert demo_progress(steps=2, delay=0) == "2 steps done"
    assert demo_progress(steps=0, delay=0) == "1 steps done"


def test_demo_pages_hidden_unless_enabled(admin_client: FlaskClient) -> None:
    assert admin_client.get("/admin/demo-job").status_code == 404
    assert (
        admin_client.get("/admin/demo-job/00000000-0000-0000-0000-000000000000").status_code == 404
    )


def _client(app: Flask) -> FlaskClient:
    app.config["WTF_CSRF_ENABLED"] = False
    client = app.test_client()
    sign_in(app, client, roles=("admin",))
    return client


def _run_queued_jobs(redis_url: str) -> None:
    connection = Redis.from_url(redis_url)
    queue = Queue("default", connection=connection, serializer=SERIALIZER)
    QuickWorker([queue], connection=connection, serializer=SERIALIZER).work(burst=True)


def test_htmx_start_returns_polling_fragment(service_app: Flask, redis_url: str) -> None:
    client = _client(service_app)
    response = client.post("/admin/demo-job", headers={"HX-Request": "true"})
    html = response.get_data(as_text=True)
    assert 'data-job-status="queued"' in html
    match = re.search(r'hx-get="/admin/demo-job/([0-9a-f-]{36})"', html)
    assert match
    assert 'hx-trigger="every 1s"' in html

    _run_queued_jobs(redis_url)
    done = client.get(f"/admin/demo-job/{match.group(1)}").get_data(as_text=True)
    assert 'data-job-status="finished"' in done
    assert 'value="100"' in done
    assert "hx-get" not in done  # polling stops


def test_plain_post_redirects_to_job_page(service_app: Flask) -> None:
    client = _client(service_app)
    response = client.post("/admin/demo-job")
    assert response.status_code == 303
    job_page = client.get(response.headers["Location"])
    assert job_page.status_code == 200
    assert "<progress" in job_page.get_data(as_text=True)
    assert "<noscript>" in job_page.get_data(as_text=True)


def test_progress_is_published_by_the_worker(service_app: Flask, redis_url: str) -> None:
    connection = Redis.from_url(redis_url)
    queue = Queue("default", connection=connection, serializer=SERIALIZER)
    job = queue.enqueue(demo_progress, 4, 0)
    _run_queued_jobs(redis_url)
    job = Job.fetch(job.id, connection=connection, serializer=SERIALIZER)
    assert job.get_meta()[PROGRESS] == 100
    assert job.return_value() == "4 steps done"


@pytest.mark.parametrize("job_id", ["not-a-job", "00000000-0000-0000-0000-000000000000"])
def test_unknown_jobs_are_not_found(service_app: Flask, job_id: str) -> None:
    assert _client(service_app).get(f"/admin/demo-job/{job_id}").status_code == 404
    assert _client(service_app).get(f"/admin/demo-job?job={job_id}").status_code == 404


def test_other_jobs_are_not_exposed(service_app: Flask, redis_url: str) -> None:
    connection = Redis.from_url(redis_url)
    queue = Queue("default", connection=connection, serializer=SERIALIZER)
    job = queue.enqueue("builtins.len", "abc")
    assert _client(service_app).get(f"/admin/demo-job/{job.id}").status_code == 404


def test_queue_health_failure_is_reported() -> None:
    from tests.conftest import make_app

    app = make_app(REDIS_URL="redis://127.0.0.1:1/0")
    with app.app_context():
        from aineca import jobs

        assert jobs.check() is False


def test_rq_listens_as_the_prompt_workers_expect() -> None:
    """``StopsPromptly`` copies RQ's way to listen, but for the length of a read."""
    import inspect

    from rq.worker import BaseWorker

    source = inspect.getsource(BaseWorker.subscribe)
    for part in (
        "self.connection.pubsub()",
        "self.pubsub.subscribe(**{self.pubsub_channel_name: self.handle_payload})",
        "sleep_time=60, daemon=True, exception_handler=self._pubsub_exception_handler",
    ):
        assert part in source, f"RQ changed how a worker listens: see aineca.jobs.alive ({part})"
