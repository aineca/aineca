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
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from flask import current_app
from sqlalchemy import select
from sqlalchemy.orm import Session

from aineca import audit, revocation
from aineca.audit.chain import (
    checkpoint_statement,
    entry_hash,
    format_time,
    now,
    verify_signature,
)
from aineca.cryptofloor import hierarchy
from aineca.db import get_engine
from aineca.keystore import KeyHandle, KeyStore, KeyStoreError, default_mechanism
from aineca.models.audit import AuditCheckpoint, AuditEntry, AuditHead
from aineca.models.pki import CertificateAuthority, Profile, ProfileVersion
from aineca.models.ra import Certificate, CertificateRequest, RequestApproval, RequestOfficer
from aineca.profiles import ProfileError, parse
from aineca.profiles.identity import check, load_csr
from aineca.signer import certificates, service

log = logging.getLogger("aineca.signer")


class CheckpointError(RuntimeError):
    """The chain cannot be signed: the message says why."""


def _check_chain_since(session: Session, last: AuditCheckpoint | None, head: AuditHead) -> None:
    """Recompute the entries the new checkpoint will cover.

    The signer signs only a chain it has checked itself, from the previous
    checkpoint (or the start) to the head: whoever writes to the database or
    the queue cannot get it to sign a rewritten chain.

    Raises:
        CheckpointError: If an entry is missing, changed or out of order.
    """
    start = last.seq if last else 0
    prev = last.entry_hash if last else bytes(32)
    if last is not None:
        anchor = session.get(AuditEntry, last.seq)
        if anchor is None or anchor.hash != last.entry_hash:
            raise CheckpointError(f"entry {last.seq} no longer matches its checkpoint")
    expected = start + 1
    for entry in session.execute(
        select(AuditEntry)
        .where(AuditEntry.seq > start, AuditEntry.seq <= head.seq)
        .order_by(AuditEntry.seq)
    ).scalars():
        if entry.seq != expected:
            raise CheckpointError(f"entry {expected} is missing")
        if entry.prev_hash != prev or entry_hash(audit.entry_fields(entry)) != entry.hash:
            raise CheckpointError(f"entry {entry.seq} was changed")
        prev = entry.hash
        expected += 1
    if expected - 1 != head.seq or prev != head.hash:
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


def _check_approvals(session: Session, request: CertificateRequest, *, self_approval: bool) -> None:
    """Count the approvals again, one per officer who could give one.

    Raises:
        IssuanceError: If there are not enough, or one does not count.
    """
    approvals = select(RequestApproval.officer_id).where(
        RequestApproval.request_id == request.id, RequestApproval.round == request.round
    )
    allowed = select(RequestOfficer.user_id).where(RequestOfficer.request_id == request.id)
    given = set(session.scalars(approvals))
    if request.requester_id in {*given, request.decided_by_id} and (
        request.approvals_required > 1 or not self_approval
    ):
        raise IssuanceError("the requester approved their own request")
    if not given <= set(session.scalars(allowed)):
        raise IssuanceError("someone who could not decide on the request approved it")
    if len(given) < max(request.approvals_required, 1):
        raise IssuanceError(f"{len(given)} of {request.approvals_required} approvals")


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
    _check_approvals(session, request, self_approval=spec.self_approval)
    csr = load_csr(request.csr)
    identity, key_type = check(spec, csr, request.names)
    if identity.content() != request.identity:
        raise IssuanceError("the identity approved is not the one requested")
    if spec.authorities.get(hierarchy(key_type)) != authority.name:
        raise IssuanceError("the profile does not issue from this CA")
    if authority.distrusted:
        raise IssuanceError("the CA is revoked")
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
            revocation.ask(key_store, revocation.OCSP_JOB, request.authority_id)
        return {"serial": serial}
