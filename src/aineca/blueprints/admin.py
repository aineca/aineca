# SPDX-License-Identifier: GPL-3.0-or-later
"""Administration: users, roles, settings, audit viewer, and the demo job page."""

from __future__ import annotations

import re

from flask import Blueprint, abort, current_app, redirect, render_template, request, url_for
from flask_babel import lazy_gettext as _l
from rq.exceptions import NoSuchJobError
from rq.job import Job
from werkzeug.wrappers import Response

from aineca.blueprints._placeholder import placeholder
from aineca.jobs import SERIALIZER, get_queue, get_redis
from aineca.jobs.demo import PROGRESS, demo_progress

bp = Blueprint("admin", __name__, url_prefix="/admin")

JOB_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


@bp.get("/")
def index() -> str:
    """Show the administration placeholder page.

    Returns:
        The page.
    """
    return placeholder(
        _l("Administration"),
        _l("Administrators manage user accounts, roles and settings, and review the audit log."),
        [
            _l("Users and roles, with multi-factor authentication"),
            _l("Settings, including the logo shown on every page"),
            _l("Audit log viewer and retention"),
        ],
    )


def _require_demo() -> None:
    """Hide the demo job pages unless ``DEMO_MODE`` is on."""
    if not current_app.config["DEMO_MODE"]:
        abort(404)


def _load_job(job_id: str) -> Job:
    """Fetch a demo job by identifier.

    Args:
        job_id: The job identifier from the URL.

    Returns:
        The job.
    """
    if not JOB_ID.fullmatch(job_id):
        abort(404)
    try:
        job: Job = Job.fetch(job_id, connection=get_redis(), serializer=SERIALIZER)
    except NoSuchJobError:
        abort(404)
    if job.func_name != f"{demo_progress.__module__}.{demo_progress.__name__}":
        abort(404)
    return job


def _status_context(job: Job) -> dict[str, object]:
    """Build the template context describing a job's state.

    Args:
        job: The job.

    Returns:
        The job, its progress in percent, its status and whether it is over.
    """
    status = job.get_status(refresh=True)
    progress = int(job.get_meta(refresh=True).get(PROGRESS, 0))
    finished = job.is_finished or job.is_failed or job.is_stopped or job.is_canceled
    if job.is_finished:
        progress = 100
    return {"job": job, "progress": progress, "status": status.value, "finished": finished}


@bp.get("/demo-job")
def demo_job() -> str:
    """Show the demo job page, with a job's state if one is named.

    Returns:
        The page.
    """
    _require_demo()
    job_id = request.args.get("job", "")
    context = _status_context(_load_job(job_id)) if job_id else {}
    return render_template("admin/demo_job.html", **context)


@bp.post("/demo-job")
def demo_job_start() -> Response | str:
    """Enqueue a demo job.

    htmx requests get the status fragment; plain form posts are redirected to
    the page showing the new job.

    Returns:
        The status fragment or a redirect.
    """
    _require_demo()
    job = get_queue().enqueue(demo_progress, 10, 0.5, result_ttl=600, ttl=600)
    if request.headers.get("HX-Request") == "true":
        return render_template("admin/_job_status.html", **_status_context(job))
    return redirect(url_for("admin.demo_job", job=job.id), code=303)


@bp.get("/demo-job/<job_id>")
def demo_job_status(job_id: str) -> str:
    """Return a job's status fragment, polled by htmx.

    Args:
        job_id: The job identifier.

    Returns:
        The fragment.
    """
    _require_demo()
    return render_template("admin/_job_status.html", **_status_context(_load_job(job_id)))
