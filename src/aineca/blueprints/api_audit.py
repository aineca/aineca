# SPDX-License-Identifier: GPL-3.0-or-later
"""REST API for the audit chain: the same actions as the audit log pages."""

from __future__ import annotations

import hashlib
from typing import Any, Final, cast

import marshmallow as ma
from flask import g, url_for
from flask.views import MethodView
from flask_smorest import Blueprint as ApiBlueprint
from flask_smorest import abort
from flask_smorest.fields import Upload
from redis.exceptions import RedisError

from aineca import audit
from aineca.audit import personal as personal_values
from aineca.audit import verification
from aineca.audit.checkpoint import CheckpointNotConfiguredError, request_checkpoint
from aineca.auth import current_actor, require
from aineca.blueprints import _inputs as inputs
from aineca.blueprints import _numbers as numbers
from aineca.blueprints._api_fields import Line, computed
from aineca.db import get_session
from aineca.models.audit import AuditVerification

blp = ApiBlueprint(
    "audit-log",
    __name__,
    url_prefix="/api/v1/audit",
    description="The audit chain: entries, signed checkpoints, verification and import.",
)

MAX_LIMIT: Final = 500
MAX_IMPORT: Final = 1024 * 1024


def _hex(value: bytes | None) -> str | None:
    return value.hex() if value is not None else None


class EntrySchema(ma.Schema):
    """One audit entry."""

    seq = ma.fields.Integer(required=True, metadata={"description": "Entry number, from 1"})
    time = ma.fields.AwareDateTime(required=True)
    actor = ma.fields.String(required=True)
    action = ma.fields.String(required=True, metadata={"description": "Such as key.generate"})
    outcome = ma.fields.String(
        required=True, metadata={"description": "done, requested, failed or refused"}
    )
    target = ma.fields.String(required=True)
    details = ma.fields.Dict(
        required=True,
        metadata={
            "description": "As in the chain. An e-mail address, a name (of an account, a "
            "token or a security key), the subject or issuer of a client certificate, and "
            "the mail server's login and sender are references: "
            '{"personal": ref, "hmac_sha256": hex}'
        },
    )
    personal = computed(
        "array",
        lambda entry: [
            {
                "field": item.field,
                "when": item.when,
                "ref": item.ref,
                "state": item.state,
                "value": item.value,
            }
            for item in personal_values.reveal(
                get_session(), entry.action, entry.details, g.get("audit_personal")
            )
        ],
        "The values the references stand for: field (display_name, email, subject, issuer, "
        "name, username or sender), "
        "when (before, after or empty), ref, state (present, erased or altered), and the "
        "value when present",
    )
    hash = computed("string", lambda entry: entry.hash.hex(), "SHA-256, hex")
    prev_hash = computed("string", lambda entry: entry.prev_hash.hex())


class EntryQuerySchema(ma.Schema):
    """Entry filters; all optional."""

    action = Line(100, load_default="", metadata={"description": "Actions starting with this"})
    actor = Line(100, load_default="", metadata={"description": "Actors containing this"})
    target = Line(200, load_default="", metadata={"description": "Targets containing this"})
    outcome = ma.fields.String(
        load_default="", validate=ma.validate.OneOf(["", *sorted(audit.OUTCOMES)])
    )
    before = ma.fields.Integer(
        load_default=None, validate=ma.validate.Range(min=1, max=numbers.BIGINT)
    )
    limit = ma.fields.Integer(load_default=50, validate=ma.validate.Range(min=1, max=MAX_LIMIT))


class CheckpointSchema(ma.Schema):
    """One signed checkpoint."""

    seq = ma.fields.Integer(required=True, metadata={"description": "Last entry covered"})
    entry_hash = computed("string", lambda c: c.entry_hash.hex())
    time = ma.fields.AwareDateTime(required=True)
    key_store = ma.fields.String(required=True)
    key_id = ma.fields.String(required=True)
    algorithm = ma.fields.String(required=True)
    mechanism = ma.fields.String(required=True)
    public_key_sha256 = computed("string", lambda c: hashlib.sha256(c.public_key).hexdigest())
    public_key = computed("string", lambda c: c.public_key.hex(), "DER SPKI, hex")
    statement = computed("string", lambda c: c.statement.hex(), "Signed bytes, hex")
    signature = computed("string", lambda c: c.signature.hex())


class CheckpointQuerySchema(ma.Schema):
    """Checkpoint paging."""

    before = ma.fields.Integer(
        load_default=None, validate=ma.validate.Range(min=1, max=numbers.BIGINT)
    )
    limit = ma.fields.Integer(load_default=50, validate=ma.validate.Range(min=1, max=MAX_LIMIT))


class StatusSchema(ma.Schema):
    """Where the chain stands."""

    entries = ma.fields.Integer(required=True)
    unsigned = ma.fields.Integer(
        required=True, metadata={"description": "Entries after the last checkpoint"}
    )
    last_checkpoint = ma.fields.Nested(CheckpointSchema, allow_none=True)


class ProblemSchema(ma.Schema):
    """Something wrong with the chain."""

    seq = ma.fields.Integer(required=True)
    kind = ma.fields.String(required=True, metadata={"description": "entry or checkpoint"})
    message = ma.fields.String(required=True)


def _state(row: AuditVerification) -> str:
    if row.finished_at is not None:
        return "stopped" if row.outcome == "stopped" else "done"
    return "waiting" if row.started_at is None else "running"


class VerificationSchema(ma.Schema):
    """A verification of the whole chain, run by the job worker."""

    id = ma.fields.Integer(required=True)
    state = ma.fields.Function(
        _state,
        required=True,
        metadata={
            "type": "string",
            "enum": ["waiting", "running", "done", "stopped"],
            "description": "stopped: the job worker stopped first; ask again",
        },
    )
    requested_by = ma.fields.String(required=True)
    requested_at = ma.fields.DateTime(required=True)
    started_at = ma.fields.DateTime(allow_none=True)
    finished_at = ma.fields.DateTime(allow_none=True)
    ok = computed(
        ["boolean", "null"],
        lambda row: row.ok if _state(row) == "done" else None,
        "Whether the chain verifies, once done",
    )
    entries = ma.fields.Integer(allow_none=True, metadata={"description": "Entries checked"})
    checkpoints = ma.fields.Integer(allow_none=True)
    signed_up_to = ma.fields.Integer(allow_none=True)
    key_fingerprints = ma.fields.List(ma.fields.String(), allow_none=True)
    problems = ma.fields.List(
        ma.fields.Nested(ProblemSchema),
        allow_none=True,
        metadata={"description": f"The first {verification.PROBLEMS_KEPT}"},
    )
    problems_total = ma.fields.Integer(allow_none=True)


class JobSchema(ma.Schema):
    """A queued job."""

    job = ma.fields.String(required=True)


class ImportFileSchema(ma.Schema):
    """An offline key event log."""

    log = Upload(
        required=True, metadata={"description": "key-events.jsonl, at most 1 MiB and 2,000 lines"}
    )


class ImportResultSchema(ma.Schema):
    """What an import added."""

    lines = ma.fields.Integer(required=True)
    added = ma.fields.Integer(required=True)
    already = ma.fields.Integer(required=True)
    unchained = ma.fields.Integer(required=True)
    sha256 = ma.fields.String(required=True)


@blp.route("/entries")
class Entries(MethodView):
    """Audit entries."""

    @blp.arguments(EntryQuerySchema, location="query")  # type: ignore[untyped-decorator]
    @blp.response(200, EntrySchema(many=True))  # type: ignore[untyped-decorator]
    def get(self, query: dict[str, Any]) -> list[audit.AuditEntry]:
        """List entries, newest first; page with ``before``."""
        limit = query.pop("limit")
        entries = audit.list_entries(get_session(), audit.EntryFilter(**query), limit)
        # The values they refer to, read at once rather than entry by entry.
        g.audit_personal = personal_values.load(get_session(), entries)
        return entries


@blp.route("/entries/<bigint:seq>")
class Entry(MethodView):
    """One audit entry."""

    @blp.response(200, EntrySchema)  # type: ignore[untyped-decorator]
    def get(self, seq: int) -> audit.AuditEntry:
        """Return one entry."""
        found = get_session().get(audit.AuditEntry, seq)
        if found is None:
            abort(404, message="no such entry")
        return cast("audit.AuditEntry", found)


@blp.route("/status")
class Status(MethodView):
    """The chain's status."""

    @blp.response(200, StatusSchema)  # type: ignore[untyped-decorator]
    def get(self) -> audit.Status:
        """Count the entries and return the latest checkpoint."""
        return audit.status(get_session())


@blp.route("/checkpoints")
class Checkpoints(MethodView):
    """Signed checkpoints."""

    @blp.arguments(CheckpointQuerySchema, location="query")  # type: ignore[untyped-decorator]
    @blp.response(200, CheckpointSchema(many=True))  # type: ignore[untyped-decorator]
    def get(self, query: dict[str, Any]) -> list[audit.AuditCheckpoint]:
        """List checkpoints, newest first."""
        return audit.list_checkpoints(get_session(), query["before"], query["limit"])

    @require("audit.checkpoint")
    @blp.response(202, JobSchema)  # type: ignore[untyped-decorator]
    @blp.alt_response(409, description="No audit key is configured")  # type: ignore[untyped-decorator]
    def post(self) -> dict[str, str]:
        """Ask the audit key's signer to sign a checkpoint now."""
        try:
            job = request_checkpoint(get_session(), actor=current_actor())
        except CheckpointNotConfiguredError:
            abort(409, message="no audit key is configured (audit_keystore, audit_key_id)")
        return {"job": job or ""}


@blp.route("/verifications")
class Verifications(MethodView):
    """Verifying the chain."""

    @require("audit.verify")
    @blp.response(202, VerificationSchema)  # type: ignore[untyped-decorator]
    @blp.alt_response(503, description="The job queue is out of reach")  # type: ignore[untyped-decorator]
    def post(self) -> tuple[AuditVerification, dict[str, str]]:
        """Ask the job worker to recompute every hash and check every checkpoint.

        One verification runs at a time: while one waits or runs, this answers
        with it. Its result is recorded in the chain; follow it at the address
        in Location.
        """
        try:
            found = verification.request(get_session(), actor=current_actor())
        except RedisError:
            abort(503, message="the job queue is out of reach")
        return found, {"Location": url_for("audit-log.OneVerification", number=found.id)}


@blp.route("/verifications/<int:number>")
class OneVerification(MethodView):
    """One verification of the chain."""

    @require("audit.verify")
    @blp.response(200, VerificationSchema)  # type: ignore[untyped-decorator]
    @blp.alt_response(404, description="No such verification")  # type: ignore[untyped-decorator]
    def get(self, number: int) -> AuditVerification:
        """Show a verification: waiting, running, or what it found."""
        session = get_session()
        found = session.get(AuditVerification, number)
        if found is None:
            abort(404, message="no such verification")
        return verification.check(session, found)  # type: ignore[arg-type]


@blp.route("/imports")
class Imports(MethodView):
    """Importing offline key event logs."""

    @require("audit.import")
    @blp.arguments(ImportFileSchema, location="files")  # type: ignore[untyped-decorator]
    @blp.response(201, ImportResultSchema)  # type: ignore[untyped-decorator]
    @blp.alt_response(
        422,
        description=(
            "The log does not verify, or is not a key event log of at most 2,000 lines; "
            "nothing was imported"
        ),
    )  # type: ignore[untyped-decorator]
    def post(self, files: dict[str, Any]) -> audit.ImportResult:
        """Add an offline machine's key event log to the chain."""
        upload = files["log"]
        data = upload.read(MAX_IMPORT + 1)
        if len(data) > MAX_IMPORT:
            abort(413, message="the log is larger than 1 MiB")
        name = inputs.filename(upload, "key-events.jsonl")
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
            abort(422, message=f"the log does not verify: {exc}")
        session.commit()
        return result
