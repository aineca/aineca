# SPDX-License-Identifier: GPL-3.0-or-later
"""Jobs the signer runs, each on :data:`aineca.signer.ALLOWED_FUNCTIONS`.

A job takes no key from its caller: it uses the store the signer serves, and
the key its configuration or the request's CA names.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
from pathlib import Path
from typing import Any, Final

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from flask import current_app
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from aineca import audit, dual, openings, revocation, settings
from aineca.audit.chain import (
    checkpoint_statement,
    entry_hash,
    format_time,
    now,
    verify_signature,
)
from aineca.cryptofloor import hierarchy
from aineca.db import get_engine
from aineca.jobs.names import OCSP_JOB
from aineca.keystore import KeyHandle, KeyStore, KeyStoreError, default_mechanism
from aineca.models.audit import AuditCheckpoint, AuditEntry, AuditHead
from aineca.models.auth import User, UserRole
from aineca.models.pki import CertificateAuthority, Profile, ProfileVersion
from aineca.models.ra import (
    Certificate,
    CertificateRequest,
    CompromisedKey,
    RequestApproval,
    RequestOfficer,
    key_lock,
)
from aineca.profiles import ProfileError, parse
from aineca.profiles.identity import check, load_csr
from aineca.signer import certificates, service

log = logging.getLogger("aineca.signer")


class CheckpointError(RuntimeError):
    """The chain cannot be signed: the message says why."""


def _check_chain_between(
    session: Session,
    last: AuditCheckpoint | None,
    end: int,
    since: tuple[int, bytes] | None = None,
) -> bytes:
    """Recompute the entries after a checkpoint (or the start), up to ``end``.

    Args:
        session: The database session.
        last: The checkpoint the entries follow, or None for the start.
        end: The last entry to check.
        since: An entry this signer checked already, and its hash: when it is
            after the checkpoint, the check starts there.

    Returns:
        The hash of entry ``end``.

    Raises:
        CheckpointError: If an entry is missing, changed or out of order.
    """
    start, prev = (last.seq, last.entry_hash) if last else (0, bytes(32))
    what = "its checkpoint"
    if since is not None and start < since[0] <= end:
        (start, prev), what = since, "what this signer checked"
    if start:
        anchor = session.get(AuditEntry, start)
        if anchor is None or anchor.hash != prev:
            raise CheckpointError(f"entry {start} no longer matches {what}")
    expected = start + 1
    for entry in session.execute(
        select(AuditEntry)
        .where(AuditEntry.seq > start, AuditEntry.seq <= end)
        .order_by(AuditEntry.seq)
        .execution_options(yield_per=1000)
    ).scalars():
        if entry.seq != expected:
            raise CheckpointError(f"entry {expected} is missing")
        if entry.prev_hash != prev or entry_hash(audit.entry_fields(entry)) != entry.hash:
            raise CheckpointError(f"entry {entry.seq} was changed")
        prev = entry.hash
        expected += 1
    if expected - 1 != end:
        raise CheckpointError(f"entry {expected} is missing")
    return prev


def _check_chain_since(session: Session, last: AuditCheckpoint | None, head: AuditHead) -> None:
    """Recompute the entries the new checkpoint will cover.

    The signer signs only a chain it has checked itself, from the previous
    checkpoint (or the start) to the head: whoever writes to the database or
    the queue cannot get it to sign a rewritten chain.

    Raises:
        CheckpointError: If an entry is missing, changed or out of order.
    """
    if _check_chain_between(session, last, head.seq) != head.hash:
        raise CheckpointError("the chain's head does not match its last entry")


CHECKPOINT_NOTE = audit.CHECKPOINT_NOTE


def _state_file(store_name: str) -> Path | None:
    found = service.state_dir()
    return found / f"audit-checkpoint-{store_name}.json" if found else None


def _read_state(path: Path | None) -> dict[str, Any] | None:
    """The last checkpoint this signer signed, as it wrote it down.

    Raises:
        CheckpointError: If the file is there but cannot be read.
    """
    if path is None or not path.exists():
        return None
    try:
        state = json.loads(path.read_text(encoding="ascii"))
        seq, digest = state["seq"], bytes.fromhex(state["statement_sha256"])
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise CheckpointError(f"{path} cannot be read: {exc}") from exc
    if type(seq) is not int or len(digest) != hashlib.sha256().digest_size:
        raise CheckpointError(f"{path} cannot be read")
    return {"seq": seq, "statement_sha256": digest}


def _write_state(path: Path | None, seq: int, statement: bytes) -> None:
    """Write down the checkpoint just signed, so that a power cut keeps it."""
    if path is None:
        return
    partial = path.with_suffix(".tmp")
    with partial.open("w", encoding="ascii") as handle:
        json.dump({"seq": seq, "statement_sha256": hashlib.sha256(statement).hexdigest()}, handle)
        handle.flush()
        os.fsync(handle.fileno())
    partial.replace(path)
    directory = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def _check_no_rollback(
    state: dict[str, Any] | None, last: AuditCheckpoint | None, public_key: bytes
) -> None:
    """Refuse a chain whose checkpoints went back behind this signer's last one.

    The signer writes down, outside the database, the last checkpoint it
    signed. The latest one in the database must be that one, or the next one
    it signed, if it stopped before writing it down.

    Raises:
        CheckpointError: If that checkpoint is gone or was replaced.
    """
    if state is None:
        return
    if last is not None:
        digest = hashlib.sha256(last.statement).digest()
        if last.seq == state["seq"] and digest == state["statement_sha256"]:
            return
        if (
            last.seq > state["seq"]
            and last.previous_statement_sha256 == state["statement_sha256"]
            and last.public_key == public_key
            and verify_signature(last.public_key, last.mechanism, last.statement, last.signature)
        ):
            return
    raise CheckpointError(
        f"the checkpoint this signer last signed, up to entry {state['seq']}, "
        "is no longer the latest one in the database"
    )


def _check_latest(last: AuditCheckpoint | None) -> None:
    """Check that the latest checkpoint's fields are those it signed.

    The next checkpoint starts from its entry's hash: a hash changed in its
    column, and not in its signed statement, must not be taken on trust.

    Raises:
        CheckpointError: If its fields, statement and signature disagree.
    """
    if last is None:
        return
    previous = last.previous_statement_sha256
    expected = checkpoint_statement(
        last.seq,
        last.entry_hash.hex(),
        format_time(last.time),
        previous.hex() if previous else None,
    )
    if last.statement != expected or not verify_signature(
        last.public_key, last.mechanism, last.statement, last.signature
    ):
        raise CheckpointError(f"checkpoint {last.seq} does not match what was signed")


def sign_audit_checkpoint() -> dict[str, Any] | None:
    """Sign a checkpoint over the entries added since the last one.

    Runs in the signer of the audit key's store (``audit_keystore``) with the
    key ``audit_key_id``. A chain that does not verify is not signed: the
    refusal is recorded in the chain and the job fails.

    Returns:
        The checkpoint's entry number and hash, or ``None`` when there is
        nothing new to sign.

    Raises:
        CheckpointError: If this signer does not hold the audit key, or the
            chain does not verify.
    """
    store = service.current_store()
    config = current_app.config
    if not config["AUDIT_KEY_ID"] or config["AUDIT_KEYSTORE"] != store.name:
        raise CheckpointError(
            f"key store {store.name} does not hold the audit key (audit_keystore)"
        )
    try:
        key = store.get_key(config["AUDIT_KEY_ID"])
    except KeyStoreError as exc:
        raise CheckpointError(f"the audit key is not usable: {exc}") from exc
    actor = f"aineca-signer@{store.name}"
    with Session(get_engine()) as session:
        # No lock: entries appended meanwhile wait for the next checkpoint, and
        # one signer runs one job at a time.
        head = session.execute(select(AuditHead).where(AuditHead.id == 1)).scalar_one()
        last = session.execute(
            select(AuditCheckpoint).order_by(AuditCheckpoint.seq.desc()).limit(1)
        ).scalar_one_or_none()
        if head.seq == (last.seq if last else 0):
            return None
        state_file = _state_file(store.name)
        try:
            _check_latest(last)
            _check_no_rollback(_read_state(state_file), last, store.public_key(key))
            if audit.unsigned_after(session, last, head.seq) == 0:
                return None  # only the note of the latest checkpoint
            _check_chain_since(session, last, head)
        except CheckpointError as exc:
            session.rollback()
            log.error("audit chain not signed: %s", exc)
            audit.record(
                session,
                actor=actor,
                action="audit.checkpoint",
                outcome="refused",
                target="audit:chain",
                details={"reason": str(exc)},
            )
            session.commit()
            raise
        moment = now()
        previous = hashlib.sha256(last.statement).digest() if last else None
        statement = checkpoint_statement(
            head.seq, head.hash.hex(), format_time(moment), previous.hex() if previous else None
        )
        mechanism = default_mechanism(key.algorithm)
        public_key = store.public_key(key)
        signature = store.sign(key, statement, mechanism)
        checkpoint = AuditCheckpoint(
            seq=head.seq,
            entry_hash=head.hash,
            time=moment,
            previous_statement_sha256=previous,
            key_store=store.name,
            key_id=key.key_id,
            algorithm=key.algorithm.value,
            mechanism=mechanism.value,
            public_key=public_key,
            statement=statement,
            signature=signature,
        )
        session.add(checkpoint)
        # Also in the chain, hence in syslog: a copy elsewhere keeps the
        # checkpoint even from whoever owns the database.
        seq = head.seq
        signed: dict[str, Any] = {"seq": seq, "hash": head.hash.hex()}
        audit.record(
            session,
            actor=actor,
            action=CHECKPOINT_NOTE,
            target="audit:chain",
            details={**signed, "statement_sha256": hashlib.sha256(statement).hexdigest()},
        )
        session.commit()
        _write_state(state_file, seq, statement)
        log.info("audit checkpoint signed up to entry %d", seq)
        return signed


class IssuanceError(RuntimeError):
    """The signer refuses to issue: the message says why."""


def key_of(store: KeyStore, authority: CertificateAuthority) -> KeyHandle:
    """Find a CA's key in the store this signer serves.

    Args:
        store: The store.
        authority: The CA.

    Returns:
        The key.

    Raises:
        IssuanceError: If the store does not hold it.
    """
    for key in store.list_keys():
        if hashlib.sha256(store.public_key(key)).digest() == authority.public_key_sha256:
            return key
    raise IssuanceError(f"key store {store.name} does not hold the key of CA {authority.name}")


# The registration officer's role, as aineca.auth.roles names it: the signer
# does not import the web application's sign-in code.
OFFICER_ROLE: Final = "ra"


def _approvers(session: Session, request: CertificateRequest) -> set[int]:
    return set(
        session.scalars(
            select(RequestApproval.officer_id).where(
                RequestApproval.request_id == request.id, RequestApproval.round == request.round
            )
        )
    )


def _check_approvals(
    session: Session, request: CertificateRequest, *, self_approval: bool, switched_off: bool
) -> None:
    """Count the approvals again, one per officer who could give one.

    Raises:
        IssuanceError: If there are not enough, or one does not count.
    """
    approvals = select(RequestApproval.officer_id, RequestApproval.created).where(
        RequestApproval.request_id == request.id, RequestApproval.round == request.round
    )
    allowed = select(RequestOfficer.user_id).where(RequestOfficer.request_id == request.id)
    when = dict(session.execute(approvals).all())
    given = set(when)
    owner = request.requester_id
    # Who opened the requester's account lately approves as the requester
    # alone, or beside an officer who did not under several approvals.
    opened = openings.opened_when(session, owner, when)
    why = openings.refusal(
        owner,
        given | ({request.decided_by_id} if request.decided_by_id is not None else set()),
        opened,
        required=request.approvals_required,
        alone=self_approval,
    )
    if why == "opened-only":
        raise IssuanceError(
            "only officers who opened the requester's account lately approved: "
            "an officer who did not must approve it"
        )
    if why:
        if switched_off:
            raise IssuanceError(
                "administrators no longer allow officers to approve their own requests: "
                "another officer must approve it"
            )
        raise IssuanceError("the requester approved their own request")
    active = set(session.scalars(select(User.id).where(User.id.in_({owner, *given}), User.active)))
    if owner not in active:
        raise IssuanceError("the requester's account is disabled")
    officers_now = set(
        session.scalars(
            select(UserRole.user_id).where(
                UserRole.user_id.in_(given), UserRole.role == OFFICER_ROLE
            )
        )
    )
    if not given <= active & officers_now:
        raise IssuanceError("an officer who approved is disabled or no longer an officer")
    if not given <= set(session.scalars(allowed)):
        raise IssuanceError("someone who could not decide on the request approved it")
    if len(given) < max(request.approvals_required, 1):
        raise IssuanceError(f"{len(given)} of {request.approvals_required} approvals")
    if request.decided_by_id not in given:
        raise IssuanceError("the decision names an officer who did not approve")


# The audit entry each approval must have (ADR 0041).
APPROVAL_ACTION = "request.approve"
# The last entry this process found the chain sound up to, and its hash: each
# issuance then checks only what was added since.
_checked: list[tuple[int, bytes]] = []


def _entries_of(session: Session, request: CertificateRequest, action: str) -> list[Any]:
    return list(
        session.execute(
            select(AuditEntry.seq, AuditEntry.outcome, AuditEntry.details)
            .where(AuditEntry.action == action, AuditEntry.target == f"request:{request.id}")
            .order_by(AuditEntry.seq)
        )
    )


def _check_approvals_recorded(
    session: Session, request: CertificateRequest, officers: set[int]
) -> None:
    """Count an approval only if the audit chain holds its entry.

    The entry is ``request.approve``, done, for this request and this round,
    naming the officer's account and the hash of what was approved, after the
    signer's last answer on the request; its own hash is recomputed. The
    entries up to it are checked from the last checkpoint, or from what this
    signer checked already. Entries before these are taken as the checkpoint
    rows say: only the tables' owner may write them (ADR 0042).

    Raises:
        IssuanceError: If an approval has no such entry, the number of
            approvals differs from the one the request was filed with, or the
            chain up to it does not verify.
    """
    created = _entries_of(session, request, "request.create")
    filed = created[0].details.get("approvals_required") if created else None
    if type(filed) is int and filed != request.approvals_required:
        raise IssuanceError("the number of approvals is not the one the request was filed with")
    answered = [seq for seq, _o, _d in _entries_of(session, request, "certificate.issue")]
    after = max(answered, default=0)
    decision = request.decision_sha256()
    recorded: dict[int, int] = {}
    for seq, outcome, details in _entries_of(session, request, APPROVAL_ACTION):
        if seq <= after or outcome != "done" or not isinstance(details, dict):
            continue
        officer, round_ = details.get("officer_id"), details.get("round")
        if (
            type(officer) is int
            and type(round_) is int
            and round_ == request.round
            and details.get("decision_sha256") == decision
        ):
            recorded.setdefault(officer, seq)
    missing = officers - recorded.keys()
    if missing:
        raise IssuanceError(f"{len(missing)} approval(s) without their entry in the audit chain")
    try:
        check_recorded(session, [recorded[officer] for officer in officers])
    except CheckpointError as exc:
        raise IssuanceError(f"the audit chain does not verify: {exc}") from exc


def check_recorded(session: Session, entries: list[int]) -> None:
    """Check that audit entries are in the chain, as written.

    Each one's own hash is recomputed. The entries up to the newest are
    checked from the last checkpoint, or from what this signer checked
    already; entries before these are taken as the checkpoint rows say: only
    the tables' owner may write them (ADR 0042).

    Args:
        session: The database session.
        entries: The entries' numbers.

    Raises:
        CheckpointError: If one is missing or changed, or the chain up to
            them does not verify.
    """
    if not entries:
        return
    for seq in entries:  # each one's own hash, wherever it is
        entry = session.get(AuditEntry, seq)
        if entry is None or entry_hash(audit.entry_fields(entry)) != entry.hash:
            raise CheckpointError(f"entry {seq} was changed")
    last = session.execute(
        select(AuditCheckpoint).order_by(AuditCheckpoint.seq.desc()).limit(1)
    ).scalar_one_or_none()
    newest = max(entries)
    if last is not None and newest <= last.seq:
        return
    since = _checked[-1] if _checked else None
    if since is not None:
        anchor = session.get(AuditEntry, since[0])
        if anchor is None or anchor.hash != since[1]:
            since = None  # another database, or a changed one: start again
        elif newest <= since[0]:
            return
    try:
        found = _check_chain_between(session, last, newest, since)
    except CheckpointError:
        _checked.clear()
        raise
    _checked[:] = [(newest, found)]


def _check_exception(
    session: Session, profile: Profile, version: ProfileVersion, key_type: str
) -> None:
    """Sign with a key below the floor only as two CA administrators allowed (ADR 0040).

    Raises:
        IssuanceError: If the audit chain does not show it.
    """
    try:
        approval = dual.exception_approval(session, profile, version)
        check_recorded(session, [approval.proposed, approval.approved])
    except dual.DualError as exc:
        raise IssuanceError(f"a {key_type} key is below the floor: {exc}") from exc
    except CheckpointError as exc:
        raise IssuanceError(f"the audit chain does not verify: {exc}") from exc


def _issue(
    session: Session, store: KeyStore, request: CertificateRequest
) -> tuple[x509.Certificate, dict[str, Any]]:
    """Check an approved request from scratch, and sign its certificate.

    Nothing the web application concluded is taken for granted: the request is
    read again from its PKCS#10, under the exact profile version approved.

    Args:
        session: The database session.
        store: The store this signer serves.
        request: The approved request.

    Returns:
        The certificate, and details for the audit log.

    Raises:
        IssuanceError: If the approval does not hold.
        ProfileError: If the profile does not allow the request.
        CertificateError: If the certificate cannot be made.
        KeyStoreError: If the key store fails.
    """
    version = session.get(ProfileVersion, request.profile_version_id)
    profile = session.get(Profile, request.profile_id)
    authority = session.get(CertificateAuthority, request.authority_id)
    if version is None or profile is None or authority is None:
        raise IssuanceError("the approval names no profile version or no CA")
    if version.profile_id != profile.id:
        raise IssuanceError("the approved version belongs to another profile")
    if not profile.active:
        raise IssuanceError("the profile is disabled")
    spec = parse(version.content)
    if request.decided_by_id is None:
        raise IssuanceError("nobody approved the request")
    allowed = settings.self_approval(session)
    _check_approvals(
        session,
        request,
        self_approval=profile.self_approval and allowed,
        switched_off=profile.self_approval and not allowed,
    )
    csr = load_csr(request.csr)
    identity, key_type = check(spec, csr, request.names)
    key_digest = hashlib.sha256(
        csr.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    ).digest()
    # Held until the certificate is committed: a listing of the key waits.
    session.execute(select(func.pg_advisory_xact_lock(key_lock(key_digest))))
    if session.get(CompromisedKey, key_digest) is not None:
        raise IssuanceError("the key is reported as compromised")
    if identity.content() != request.identity:
        raise IssuanceError("the identity approved is not the one requested")
    if spec.authorities.get(hierarchy(key_type)) != authority.name:
        raise IssuanceError("the profile does not issue from this CA")
    if authority.distrusted:
        raise IssuanceError("the CA is revoked")
    # Its key is what signs: revoked under any name, it signs no more.
    same_key = select(CertificateAuthority.id).where(
        CertificateAuthority.public_key_sha256 == authority.public_key_sha256,
        CertificateAuthority.revocation_reason.in_(revocation.KEY_REASONS),
    )
    if session.scalars(same_key.limit(1)).first() is not None:
        raise IssuanceError("the CA's key is revoked")
    if not 1 <= request.days <= spec.max_days:
        raise IssuanceError(f"the profile allows 1 to {spec.max_days} days")
    if key_type.value in spec.legacy_key_types:
        _check_exception(session, profile, version, key_type.value)
    # Last, so that the checks above say what is wrong with the request itself.
    _check_approvals_recorded(session, request, _approvers(session, request))
    certificate = certificates.issue(
        store,
        key_of(store, authority),
        x509.load_der_x509_certificate(authority.certificate),
        spec,
        csr.public_key(),
        identity=identity,
        days=request.days,
        addresses=revocation.addresses(
            authority, ocsp_ready=revocation.responder(session, authority) is not None
        ),
    )
    details = {
        "request": request.id,
        "profile": profile.name,
        "version": version.number,
        "authority": authority.name,
        "key_type": key_type.value,
    }
    return certificate, details


def issue_certificate(request_id: int) -> dict[str, Any] | None:
    """Issue the certificate of an approved request.

    The certificate, the request's new status and the audit entry are
    committed together. A refusal is recorded in the request and the audit
    chain, and the job fails.

    Args:
        request_id: The request's number.

    Returns:
        The certificate's serial number, or ``None`` if the request is not
        waiting for the signer, for example because it was issued already.

    Raises:
        IssuanceError: If the signer refuses to issue.
    """
    store = service.current_store()
    actor = f"aineca-signer@{store.name}"
    with Session(get_engine()) as session:
        # Locked: the same request queued twice is issued once.
        request = session.get(CertificateRequest, request_id, with_for_update=True)
        if request is None or request.status != "approved":
            log.warning("request %s is not waiting for a certificate", request_id)
            return None
        try:
            certificate, details = _issue(session, store, request)
        except (
            IssuanceError,
            ProfileError,
            certificates.CertificateError,
            KeyStoreError,
        ) as exc:
            log.error("request %d not issued: %s", request_id, exc)
            request.status, request.failure = "failed", str(exc)
            audit.record(
                session,
                actor=actor,
                action="certificate.issue",
                outcome="failed" if isinstance(exc, KeyStoreError) else "refused",
                target=f"request:{request_id}",
                details={"reason": str(exc)},
            )
            session.commit()
            raise IssuanceError(str(exc)) from exc
        der = certificate.public_bytes(serialization.Encoding.DER)
        fingerprint = hashlib.sha256(der).digest()
        serial = f"{certificate.serial_number:x}"
        session.add(
            Certificate(
                request_id=request.id,
                owner_id=request.requester_id,
                authority_id=request.authority_id,
                profile_version_id=request.profile_version_id,
                serial=serial,
                subject=certificate.subject.rfc4514_string(),
                fingerprint=fingerprint,
                certificate=der,
                not_before=certificate.not_valid_before_utc,
                not_after=certificate.not_valid_after_utc,
            )
        )
        request.status, request.failure = "issued", ""
        audit.record(
            session,
            actor=actor,
            action="certificate.issue",
            target=f"certificate:{serial}",
            details={**details, "sha256": fingerprint.hex()},
        )
        session.commit()
        log.info("request %d: certificate %s issued", request_id, serial)
        if current_app.config["OCSP_KEYSTORE"] and request.authority_id is not None:
            key_store = current_app.config["OCSP_KEYSTORE"]
            revocation.ask(key_store, OCSP_JOB, request.authority_id)
        return {"serial": serial}
