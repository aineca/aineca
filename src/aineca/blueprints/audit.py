# SPDX-License-Identifier: GPL-3.0-or-later
"""The audit log pages: chain status, entries, checkpoints, verification, import.

Reading the chain and verifying it need no private key; checkpoints are
signed by the signer, which these pages only ask for.
"""

from __future__ import annotations

from typing import Any, Final

from flask import Blueprint, abort, current_app, redirect, render_template, request, url_for
from flask_babel import gettext as _
from redis.exceptions import RedisError
from sqlalchemy import func, select
from werkzeug.wrappers import Response

from aineca import audit
from aineca.audit import personal, verification
from aineca.audit.checkpoint import CheckpointNotConfiguredError, configured, request_checkpoint
from aineca.auth import current_actor, require
from aineca.blueprints import _inputs as inputs
from aineca.blueprints import _numbers as numbers
from aineca.db import get_session
from aineca.jobs import worker_state
from aineca.models.audit import AuditVerification

bp = Blueprint("audit", __name__, url_prefix="/admin/audit")

PAGE_SIZE: Final = 50
MAX_IMPORT: Final = 1024 * 1024  # the application's request limit


def _filter() -> audit.EntryFilter:
    """Read the list filter from the query string."""
    outcome = inputs.query("outcome")
    return audit.EntryFilter(
        action=inputs.query("action", 100),
        actor=inputs.query("actor", 100),
        target=inputs.query("target", 200),
        outcome=outcome if outcome in audit.OUTCOMES else "",
        before=numbers.before(numbers.BIGINT),
    )


@bp.get("/")
def index() -> str:
    """Show the chain's status and the latest entries, filtered.

    Returns:
        The page.
    """
    session = get_session()
    where = _filter()
    entries = audit.list_entries(session, where, PAGE_SIZE + 1)
    more = len(entries) > PAGE_SIZE
    entries = entries[:PAGE_SIZE]
    query: dict[str, Any] = {
        name: value
        for name, value in (
            ("action", where.action),
            ("actor", where.actor),
            ("target", where.target),
            ("outcome", where.outcome),
        )
        if value
    }
    next_url = url_for("audit.index", **query, before=entries[-1].seq) if more else None
    context: dict[str, Any] = {
        "status": audit.status(session),
        "entries": entries,
        "where": where,
        "outcomes": sorted(audit.OUTCOMES),
        "next_url": next_url,
        "checkpoints_configured": configured(),
    }
    if inputs.is_htmx("audit-entries"):
        return render_template("audit/_entries.html", **context)
    return render_template("audit/index.html", **context)


@bp.get("/entries/<bigint:seq>")
def entry(seq: int) -> str:
    """Show one entry, with its hashes and the checkpoint that covers it.

    Args:
        seq: The entry's number.

    Returns:
        The page.
    """
    session = get_session()
    found = session.get(audit.AuditEntry, seq)
    if found is None:
        abort(404)
    return render_template(
        "audit/entry.html",
        entry=found,
        last=session.scalar(select(func.max(audit.AuditEntry.seq))),
        checkpoint=audit.checkpoint_for(found),
        personal=personal.reveal(session, found.action, found.details),
    )


@bp.get("/checkpoints")
def checkpoints() -> str:
    """List the signed checkpoints, newest first.

    Returns:
        The page.
    """
    found = audit.list_checkpoints(get_session(), numbers.before(numbers.BIGINT), PAGE_SIZE + 1)
    more = len(found) > PAGE_SIZE
    found = found[:PAGE_SIZE]
    next_url = url_for("audit.checkpoints", before=found[-1].seq) if more else None
    return render_template("audit/checkpoints.html", checkpoints=found, next_url=next_url)


@bp.post("/verify")
@require("audit.verify")
def verify() -> Response | str | tuple[str, int]:
    """Ask the job worker to verify the whole chain.

    Returns:
        The verification's fragment for htmx, or a redirect to its page; a
        message if the queue is out of reach (503 without htmx, which shows
        only what succeeds).
    """
    try:
        found = verification.request(get_session(), actor=current_actor())
    except RedisError:
        current_app.logger.warning("the job queue is out of reach", exc_info=True)
        message = _("The job queue is out of reach: the verification cannot be asked for now.")
        if inputs.is_htmx():
            return render_template("audit/_message.html", message=message, ok=False)
        return render_template("audit/verification.html", row=None, message=message), 503
    if inputs.is_htmx():
        return Response(_verification(found))
    return redirect(url_for("audit.verification_page", number=found.id), code=303)


def _shown(row: AuditVerification) -> dict[str, Any]:
    """What the fragment of a verification shows, and how it is named while unfinished."""
    worker = worker_state() if row.finished_at is None else "running"
    if row.finished_at is not None:
        seen = "finished"
    else:
        seen = f"{'waiting' if row.started_at is None else 'running'}-{worker}"
    return {"row": row, "worker": worker, "seen": seen}


def _verification(row: AuditVerification) -> str:
    """The fragment that shows a verification, polled while it waits or runs."""
    return render_template("audit/_verification.html", **_shown(row))


@bp.get("/verifications/<int:number>")
@require("audit.verify")
def verification_page(number: int) -> Response | str:
    """Show a verification: waiting, running, or what it found.

    Args:
        number: The verification's id.

    Returns:
        The fragment for htmx, or nothing new (204) when the polling page
        shows it already; otherwise the page.
    """
    session = get_session()
    row = session.get(AuditVerification, number)
    if row is None:
        abort(404)
    shown = _shown(verification.check(session, row))
    if inputs.is_htmx():
        if inputs.query("seen", 32) == shown["seen"]:
            return Response(status=204)  # htmx keeps the page as it is
        return render_template("audit/_verification.html", **shown)
    return render_template("audit/verification.html", **shown)


@bp.post("/checkpoint")
@require("audit.checkpoint")
def checkpoint() -> Response | str:
    """Ask the audit key's signer for a checkpoint now.

    Returns:
        A message fragment for htmx, or a redirect to the status page.
    """
    try:
        request_checkpoint(get_session(), actor=current_actor())
    except CheckpointNotConfiguredError:
        message, ok = _("No audit key is configured: see the administration help page."), False
    else:
        message, ok = _("Checkpoint requested. The signer adds it in a few seconds."), True
    if inputs.is_htmx():
        return render_template("audit/_message.html", message=message, ok=ok)
    return redirect(url_for("audit.index"), code=303)


@bp.route("/import", methods=["GET", "POST"])
@require("audit.import")
def import_log() -> str | tuple[str, int]:
    """Import an offline machine's key event log into the chain.

    Returns:
        The form, with the result after a post.
    """
    if request.method != "POST":
        return render_template("audit/import.html")
    name = inputs.upload_name("log")
    if not name:
        return render_template("audit/import.html", error=_("Choose a key event log file.")), 400
    data = inputs.upload("log", MAX_IMPORT)
    if len(data) > MAX_IMPORT:
        return render_template("audit/import.html", error=_("The file is larger than 1 MiB.")), 400
    session = get_session()
    try:
        result = audit.import_key_event_log(session, data, actor=current_actor(), name=name)
    except audit.LogImportError as exc:
        session.rollback()
        audit.record(
            session,
            actor=current_actor(),
            action="audit.import",
            outcome="refused",
            target=f"file:{name}",
            details={"reason": str(exc)},
        )
        session.commit()
        return render_template("audit/import.html", refused=str(exc)), 422
    session.commit()
    return render_template("audit/import.html", result=result, name=name)
