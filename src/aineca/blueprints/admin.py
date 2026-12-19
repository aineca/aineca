# SPDX-License-Identifier: GPL-3.0-or-later
"""Administration: its home page, the settings, and the demo job page."""

from __future__ import annotations

import datetime
import re
from collections.abc import Mapping

from flask import Blueprint, abort, current_app, redirect, render_template, request, url_for
from flask_babel import get_locale
from flask_babel import gettext as _
from flask_babel import lazy_gettext as _l
from rq.exceptions import NoSuchJobError
from rq.job import Job
from werkzeug.wrappers import Response

from aineca import mail, proxies, settings, signup
from aineca.audit import chain
from aineca.auth import can, current_actor, current_user, require
from aineca.blueprints import _inputs as inputs
from aineca.blueprints._done import redirect_done
from aineca.blueprints._mail_labels import explain
from aineca.db import get_session
from aineca.jobs import SERIALIZER, get_queue, get_redis, worker_state
from aineca.jobs.demo import PROGRESS, demo_progress

bp = Blueprint("admin", __name__, url_prefix="/admin")

# The administration area opens to whoever holds one of these.
AREA_PERMISSIONS = ("users.read", "audit.read", "settings.manage", "requests.messages", "demo.run")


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


MAIL_ERRORS = {
    "file": _l("The configuration file sets the mail server: change it there."),
    "host": _l("The server must be a host name or an IP address."),
    "port": _l("The port must be a number between 1 and 65535."),
    "security": _l("Choose how the connection is encrypted."),
    "relay": _l("Only a relay on this machine (localhost) can go without encryption."),
    "relay-login": _l("A user name and password are never sent without encryption."),
    "username": _l("The user name can only hold unaccented letters, digits and signs."),
    "password": _l(
        "The configuration file holds no password for this server. Set smtp_password_file and "
        "smtp_password_host there and restart AINECA, or leave the user name empty."
    ),
    "sender": _l("The sender must be an address, such as AINECA <pki@example.org>."),
}
MAIL_FIELDS = ("host", "port", "security", "username", "sender")


# A test message not answered for this long never will be.
TRIAL_PATIENCE = datetime.timedelta(minutes=3)


def _trial() -> dict[str, object] | None:
    """The last test message, and whether its answer is overdue."""
    found = settings.get(get_session(), settings.MAIL_TRIAL)
    if found is None:
        return None
    age = chain.now() - datetime.datetime.fromisoformat(found["at"])
    return {**found, "late": not found["outcome"] and age > TRIAL_PATIENCE}


def _settings(error: str = "", typed: Mapping[str, str] | None = None) -> str:
    session = get_session()
    status = settings.get(session, settings.MAIL_STATUS)
    server = mail.server(session)
    return render_template(
        "admin/settings.html",
        peer=request.environ.get(proxies.PEER_KEY, ""),
        forwarded_for=request.environ.get(proxies.CHAIN_KEY, ""),
        unlisted=request.environ.get(proxies.UNLISTED_KEY, ""),
        allowed=settings.get(session, settings.SELF_REGISTRATION),
        setup_by_mail=settings.get(session, settings.SETUP_BY_MAIL),
        self_approval=settings.self_approval(session),
        open_profiles=signup.open_profiles(session),
        mail_ready=mail.ready(session),
        server=server,
        typed=typed or server or {"port": 587, "security": "starttls"},
        from_file=mail.from_file() is not None,
        password_missing=bool(server and server.username and not mail.password_for(server.host)),
        status=status,
        status_time=datetime.datetime.fromisoformat(status["at"]) if status else None,
        error=error,
        worker=worker_state(),
        trial=_trial(),
        explain=explain,
        my_address=user.email if (user := current_user()) else "",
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
        signup.allow(session, actor=current_actor(), value=inputs.ticked("allowed"))
    except signup.SignupError:
        session.rollback()
        return _settings(_("Self-registration needs outgoing e-mail: set it up first.")), 409
    session.commit()
    return redirect_done("saved", "admin.settings_page")


@bp.post("/settings/setup-by-mail")
@require("settings.manage")
def settings_setup_by_mail() -> Response | tuple[str, int]:
    """Allow or refuse setup links sent to subscribers by e-mail.

    Returns:
        A redirect to the settings, or the page with an error.
    """
    session = get_session()
    try:
        signup.allow_setup_by_mail(
            session, actor=current_actor(), value=inputs.ticked("setup_by_mail")
        )
    except signup.SignupError:
        session.rollback()
        return _settings(_("Setup links by e-mail need outgoing e-mail: set it up first.")), 409
    session.commit()
    return redirect_done("saved", "admin.settings_page")


@bp.post("/settings/self-approval")
@require("settings.manage")
def settings_self_approval() -> Response:
    """Let profiles allow officers to approve their own requests, or not.

    Returns:
        A redirect to the settings.
    """
    session = get_session()
    settings.change(
        session,
        actor=current_actor(),
        key=settings.SELF_APPROVAL,
        value=inputs.ticked("self_approval"),
    )
    session.commit()
    return redirect_done("saved", "admin.settings_page")


@bp.post("/settings/mail")
@require("settings.manage")
def settings_mail() -> Response | tuple[str, int]:
    """Set the mail server, when the configuration file names none.

    Returns:
        A redirect to the settings, or the page with an error.
    """
    typed = {name: inputs.line(name) for name in MAIL_FIELDS}
    session = get_session()
    try:
        server = mail.check(
            host=typed["host"],
            port=inputs.whole("port"),
            security=typed["security"],
            username=typed["username"],
            sender=typed["sender"],
        )
        mail.configure(session, actor=current_actor(), value=server)
    except mail.MailSettingError as exc:
        session.rollback()
        return _settings(str(MAIL_ERRORS[exc.code]), typed), 409 if exc.code == "file" else 400
    session.commit()
    return redirect_done("saved", "admin.settings_page")


@bp.post("/settings/mail/remove")
@require("settings.manage")
def settings_mail_remove() -> Response | tuple[str, int]:
    """Forget the mail server set here: AINECA sends nothing any more.

    Returns:
        A redirect to the settings, or the page with an error.
    """
    session = get_session()
    try:
        mail.configure(session, actor=current_actor(), value=None)
    except mail.MailSettingError as exc:
        session.rollback()
        return _settings(str(MAIL_ERRORS[exc.code])), 409
    session.commit()
    return redirect_done("saved", "admin.settings_page")


@bp.post("/settings/test-mail")
@require("settings.manage")
def settings_test_mail() -> Response | tuple[str, int]:
    """Send a test message to the address that the administrator typed.

    Returns:
        A redirect to the settings, which show the outcome, or the page with
        an error.
    """
    session = get_session()
    try:
        signup.send_trial(session, email=inputs.line("to"), language=str(get_locale()))
    except signup.SignupError as exc:
        session.rollback()
        message = {
            "address": _("This is not an e-mail address AINECA can write to."),
            "worker": _("Nothing can be sent: the job worker is not running."),
            "mail": _("AINECA cannot send e-mail yet: save the server first."),
        }.get(exc.code, _("The message cannot be sent now. Try again later."))
        return _settings(message), 400 if exc.code == "address" else 503
    return redirect(url_for("admin.settings_page", _anchor="mail-trial"), code=303)


@bp.get("/settings/test-mail")
@require("settings.manage")
def settings_mail_trial() -> str:
    """Return the outcome of the last test message, polled by htmx.

    Returns:
        The fragment.
    """
    trial = _trial()
    if trial is None:
        return ""  # the server was changed: there is nothing to show any more
    return render_template("admin/_mail_trial.html", trial=trial, explain=explain)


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
    job_id = inputs.query("job")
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
    if inputs.is_htmx():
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
