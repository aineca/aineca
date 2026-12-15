# SPDX-License-Identifier: GPL-3.0-or-later
"""Jobs the signer runs, each on :data:`aineca.signer.ALLOWED_FUNCTIONS`.

A job takes no key from its caller: it uses the store the signer serves and
the keys its configuration names.
"""

from __future__ import annotations

import hashlib
import logging
from typing import Any

from flask import current_app
from sqlalchemy import select
from sqlalchemy.orm import Session

from aineca import audit
from aineca.audit.chain import checkpoint_statement, entry_hash, format_time, now
from aineca.db import get_engine
from aineca.keystore import KeyStoreError, default_mechanism
from aineca.models.audit import AuditCheckpoint, AuditEntry, AuditHead
from aineca.signer import service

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
        try:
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
        session.add(
            AuditCheckpoint(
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
        )
        session.commit()
        log.info("audit checkpoint signed up to entry %d", head.seq)
        return {"seq": head.seq, "hash": head.hash.hex()}
