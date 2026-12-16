# SPDX-License-Identifier: GPL-3.0-or-later
"""Administration: its home page, the settings, and the demo job page."""

from __future__ import annotations

import datetime
import re

from flask import Blueprint, abort, current_app, redirect, render_template, request, url_for
from flask_babel import get_locale
from flask_babel import gettext as _
from rq.exceptions import NoSuchJobError
from rq.job import Job
from werkzeug.wrappers import Response

from aineca import mail, settings, signup
from aineca.auth import can, current_actor, current_user, require
from aineca.db import get_session
from aineca.jobs import SERIALIZER, get_queue, get_redis
from aineca.jobs.demo import PROGRESS, demo_progress

bp = Blueprint("admin", __name__, url_prefix="/admin")

# The administration area opens to whoever holds one of these.
AREA_PERMISSIONS = ("users.read", "audit.read", "settings.manage", "demo.run")


@bp.before_request
def _area() -> None:
    """Refuse the area to accounts that can use nothing in it."""
    if not any(can(permission) for permission in AREA_PERMISSIONS):
        abort(403)


JOB_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


@bp.get("/")
def index() -> str:
    """Show the administration page.

    Returns:
        The page.
    """
    return render_template("admin/index.html")


def _settings(error: str = "") -> str:
    session = get_session()
    status = settings.get(session, settings.MAIL_STATUS)
    return render_template(
        "admin/settings.html",
        allowed=settings.get(session, settings.SELF_REGISTRATION),
        open_profiles=signup.open_profiles(session),
        mail_ready=mail.ready(),
        status=status,
        status_time=datetime.datetime.fromisoformat(status["at"]) if status else None,
        error=error,
    )


@bp.get("/settings")
@require("settings.manage")
def settings_page() -> str:
    """Show the settings that administrators change here.

    Returns:
        The page.
    """
    return _settings()


@bp.post("/settings/self-registration")
@require("settings.manage")
def settings_self_registration() -> Response | tuple[str, int]:
    """Allow or refuse self-registration.

    Returns:
        A redirect to the settings, or the page with an error.
    """
    session = get_session()
    try:
        signup.allow(session, actor=current_actor(), value=request.form.get("allowed") == "1")
    except signup.SignupError:
        session.rollback()
        return _settings(_("Self-registration needs outgoing e-mail: set it up first.")), 409
    session.commit()
    return redirect(url_for("admin.settings_page", done="saved"), code=303)


@bp.post("/settings/test-mail")
@require("settings.manage")
def settings_test_mail() -> Response | tuple[str, int]:
    """Send a test message to the administrator's own address.

    Returns:
        A redirect to the settings, or the page with an error.
    """
    user = current_user()
    if user is None:  # require() refused anonymous requests already
        abort(401)
    try:
        signup.send_trial(user, language=str(get_locale()))
    except signup.SignupError as exc:
        if exc.code == "no-address":
            return _settings(_("Your account has no e-mail address: add one first.")), 409
        return _settings(_("The message cannot be sent now. Try again later.")), 503
    return redirect(url_for("admin.settings_page", done="test"), code=303)


def _require_demo() -> None:
    """Hide the demo job pages unless ``DEMO_MODE`` is on."""
    if not current_app.config["DEMO_MODE"]:
        abort(404)
    if not can("demo.run"):
        abort(403)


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
