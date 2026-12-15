# SPDX-License-Identifier: GPL-3.0-or-later
"""The audit log pages: chain status, entries, checkpoints, verification, import.

Reading the chain and verifying it need no private key; checkpoints are
signed by the signer, which these pages only ask for.
"""

from __future__ import annotations

from typing import Any, Final

from flask import Blueprint, abort, current_app, redirect, render_template, request, url_for
from flask_babel import gettext as _
from werkzeug.wrappers import Response

from aineca import audit
from aineca.audit.checkpoint import CheckpointNotConfiguredError, configured, request_checkpoint
from aineca.auth import current_actor, require
from aineca.db import get_session

bp = Blueprint("audit", __name__, url_prefix="/admin/audit")

PAGE_SIZE: Final = 50
MAX_IMPORT: Final = 1024 * 1024  # the application's request limit


def _filter() -> audit.EntryFilter:
    """Read the list filter from the query string."""
    before = request.args.get("before", "")
    outcome = request.args.get("outcome", "")
    return audit.EntryFilter(
        action=request.args.get("action", "").strip()[:100],
        actor=request.args.get("actor", "").strip()[:100],
        target=request.args.get("target", "").strip()[:200],
        outcome=outcome if outcome in audit.OUTCOMES else "",
        before=int(before) if before.isdigit() else None,
    )


def _is_htmx() -> bool:
    return request.headers.get("HX-Request") == "true"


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
    if _is_htmx() and request.headers.get("HX-Target") == "audit-entries":
        return render_template("audit/_entries.html", **context)
    return render_template("audit/index.html", **context)


@bp.get("/entries/<int:seq>")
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
    return render_template("audit/entry.html", entry=found, checkpoint=audit.checkpoint_for(found))


@bp.get("/checkpoints")
def checkpoints() -> str:
    """List the signed checkpoints, newest first.

    Returns:
        The page.
    """
    before = request.args.get("before", "")
    found = audit.list_checkpoints(
        get_session(), int(before) if before.isdigit() else None, PAGE_SIZE + 1
    )
    more = len(found) > PAGE_SIZE
    found = found[:PAGE_SIZE]
    next_url = url_for("audit.checkpoints", before=found[-1].seq) if more else None
    return render_template("audit/checkpoints.html", checkpoints=found, next_url=next_url)


@bp.post("/verify")
@require("audit.verify")
def verify() -> str:
    """Verify the whole chain and record that it was verified.

    Returns:
        The result fragment for htmx, or the page with the result.
    """
    session = get_session()
    report = audit.verify(session)
    audit.record(
        session,
        actor=current_actor(),
        action="audit.verify",
        outcome="done" if report.ok else "failed",
        target="audit:chain",
        details={
            "entries": report.entries,
            "checkpoints": report.checkpoints,
            "signed_up_to": report.signed_up_to,
            "problems": len(report.problems),
        },
    )
    session.commit()
    if not report.ok:
        current_app.logger.error("audit chain verification found %d problems", len(report.problems))
    if _is_htmx():
        return render_template("audit/_report.html", report=report)
    return render_template("audit/verify.html", report=report)


@bp.post("/checkpoint")
@require("audit.checkpoint")
def checkpoint() -> Response | str:
    """Ask the audit key's signer for a checkpoint now.

    Returns:
        A message fragment for htmx, or a redirect to the status page.
    """
    session = get_session()
    try:
        job = request_checkpoint()
    except CheckpointNotConfiguredError:
        message, ok = _("No audit key is configured: see the administration help page."), False
    else:
        audit.record(
            session,
            actor=current_actor(),
            action="audit.checkpoint",
            outcome="requested",
            target="audit:chain",
            details={"job": job},
        )
        session.commit()
        message, ok = _("Checkpoint requested. The signer adds it in a few seconds."), True
    if _is_htmx():
        return render_template("audit/_message.html", message=message, ok=ok)
    return redirect(url_for("audit.index"), code=303)


@bp.route("/import", methods=["GET", "POST"])
@require("audit.import")
def import_log() -> str | tuple[str, int]:
    """Import an offline machine's key event log into the chain.

    Returns:
        The form, with the result after a post.
    """
    if request.method == "GET":
        return render_template("audit/import.html")
    upload = request.files.get("log")
    if upload is None or not upload.filename:
        return render_template("audit/import.html", error=_("Choose a key event log file.")), 400
    data = upload.read(MAX_IMPORT + 1)
    if len(data) > MAX_IMPORT:
        return render_template("audit/import.html", error=_("The file is larger than 1 MiB.")), 400
    session = get_session()
    name = upload.filename.rsplit("/", 1)[-1][:200]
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
