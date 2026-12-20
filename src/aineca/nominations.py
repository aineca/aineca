# SPDX-License-Identifier: GPL-3.0-or-later
"""Making a CA administrator, or resetting one, with a CA administrator's agreement.

From the web pages and the API, an administrator proposes; a CA
administrator other than the one who proposed, and other than the account,
agrees (A2-H3). On the server, ``aineca-manage user`` does it at once. Each
time, the CA administrators are told by e-mail, and the proposals page
shows the CA administrators named or reset lately.

A reset proposed gives its setup link to the administrator at once; the
link opens nothing until the reset is agreed to, and the account keeps its
password and factors until then.
"""

from __future__ import annotations

import datetime
import hashlib
import secrets
from collections.abc import Iterable
from typing import Final

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from aineca.audit.chain import now
from aineca.auth import accounts
from aineca.auth.roles import ADMIN, CA
from aineca.dual import (
    ACCOUNT_KINDS,
    APPROVE,
    GIVE_CA,
    PROPOSE,
    RESET_CA,
    DualError,
    check_second,
    decide,
    holder,
    lock_open,
    opened_entry,
    record,
)
from aineca.models.audit import AuditEntry
from aineca.models.auth import User
from aineca.models.ra import Proposal

NOTICE_JOB: Final = "aineca.jobs.mail.ca_admin_notice"
# How long the proposals page shows a CA administrator named or reset.
RECENT_DAYS: Final = 30


def _administrator(user: User) -> None:
    if not user.active or ADMIN not in user.role_names:
        raise DualError("not-admin", "only an active administrator may propose this")


def _open(session: Session, user: User, kind: str) -> Proposal | None:
    return session.scalars(
        select(Proposal)
        .where(Proposal.user_id == user.id, Proposal.kind == kind, Proposal.status == "open")
        .limit(1)
    ).first()


def open_about(session: Session, user: User) -> list[Proposal]:
    """The open proposals about an account, oldest first.

    Args:
        session: The database session.
        user: The account.

    Returns:
        The proposals.
    """
    return list(
        session.scalars(
            select(Proposal)
            .where(Proposal.user_id == user.id, Proposal.status == "open")
            .order_by(Proposal.id)
        )
    )


def _add(session: Session, proposal: Proposal) -> None:
    try:
        # The same proposed twice at once: the second is told it is open already.
        with session.begin_nested():
            session.add(proposal)
            session.flush()
    except IntegrityError:
        raise DualError("open", "this is proposed already") from None


def _proposed(session: Session, proposal: Proposal, *, actor: str, user: User) -> None:
    entry = record(session, proposal, actor=actor, action=PROPOSE, account=user.id)
    accounts.tell_ca_admins(session, entry)


def propose_role(session: Session, user: User, *, by: User, actor: str) -> Proposal:
    """Propose to make an account a CA administrator.

    Args:
        session: The database session; the caller commits.
        user: The account.
        by: The administrator who proposes.
        actor: Who proposes, for the audit chain.

    Returns:
        The proposal.

    Raises:
        DualError: If the administrator may not, the account is theirs or a
            CA administrator already, or it is proposed already.
    """
    _administrator(by)
    if by.id == user.id:
        raise DualError("self", "you cannot change your own roles")
    if CA in user.role_names:
        raise DualError("has-role", "this account is a CA administrator already")
    if _open(session, user, GIVE_CA) is not None:
        raise DualError("open", "this is proposed already")
    proposal = Proposal(kind=GIVE_CA, user=user, reason="", proposed_by_id=by.id, status="open")
    _add(session, proposal)
    _proposed(session, proposal, actor=actor, user=user)
    return proposal


def propose_reset(session: Session, user: User, *, by: User, actor: str) -> tuple[Proposal, str]:
    """Propose to reset a CA administrator; the setup link is given now.

    Args:
        session: The database session; the caller commits.
        user: The CA administrator.
        by: The administrator who proposes.
        actor: Who proposes, for the audit chain.

    Returns:
        The proposal, and the secret of the setup link it will give.

    Raises:
        DualError: If the administrator may not, the account is theirs or
            not a CA administrator, or its reset is proposed already.
    """
    _administrator(by)
    if by.id == user.id:
        raise DualError("self", "reset your own account on the server, with aineca-manage")
    if CA not in user.role_names:
        raise DualError("not-ca-admin", "this account is not a CA administrator")
    if _open(session, user, RESET_CA) is not None:
        raise DualError("open", "this is proposed already")
    secret = secrets.token_urlsafe(32)
    proposal = Proposal(
        kind=RESET_CA,
        user=user,
        reason="",
        content_sha256=hashlib.sha256(secret.encode()).digest(),
        proposed_by_id=by.id,
        status="open",
    )
    _add(session, proposal)
    _proposed(session, proposal, actor=actor, user=user)
    return proposal, secret


def carry_out(session: Session, proposal: Proposal, *, user: User, actor: str) -> None:
    """Agree to a proposal about an account, and carry it out.

    Args:
        session: The database session; the caller commits, then tells the
            owner of an account reset (:func:`aineca.signup.tell_reset`).
        proposal: A proposal of :data:`aineca.dual.ACCOUNT_KINDS`.
        user: The CA administrator who agrees.
        actor: Who agrees, for the audit chain.

    Raises:
        DualError: If it is not open, this CA administrator may not agree to
            it, or the account is a CA administrator already.
    """
    if proposal.kind not in ACCOUNT_KINDS or proposal.user is None:
        raise DualError("entry", "a proposal names a CA, a profile or an account")
    account = proposal.user
    lock_open(session, proposal)
    check_second(session, proposal, user)
    if proposal.kind == GIVE_CA and CA in account.role_names:
        raise DualError("has-role", "this account is a CA administrator already")
    decide(session, proposal, user)
    if proposal.kind == GIVE_CA:
        accounts.update(
            session,
            account,
            actor=actor,
            acting_user=user,
            roles=[*account.role_names, CA],
            agreement=proposal.id,
        )
    else:
        accounts.reset(
            session,
            account,
            actor=actor,
            opened_by=proposal.proposed_by,
            agreement=proposal.id,
            setup_hash=proposal.content_sha256,
        )
    record(session, proposal, actor=actor, action=APPROVE, approved_by=user.id, account=account.id)


def opened_by_proposer(session: Session, proposal: Proposal) -> list[str]:
    """The CA administrators whose account the one who proposed opened or last reset.

    Shown to whoever is asked to agree: the administrator holds those
    accounts' setup links, and would hold this one's too.

    Args:
        session: The database session.
        proposal: A proposal about an account.

    Returns:
        Their user names.
    """
    by = proposal.proposed_by.username
    found = []
    for user in ca_administrators(session):
        entry = opened_entry(session, user)
        if entry is not None and holder(session, entry) == by:
            found.append(user.username)
    return found


def recent(session: Session, days: int = RECENT_DAYS) -> list[AuditEntry]:
    """The entries that made or reset a CA administrator lately, newest first.

    Args:
        session: The database session.
        days: How far back.

    Returns:
        The entries.
    """
    return list(
        session.scalars(
            select(AuditEntry)
            .where(
                AuditEntry.action.in_(("user.create", "user.update", "user.reset")),
                AuditEntry.outcome == "done",
                AuditEntry.details.has_key("ca_admin"),
                AuditEntry.time >= now() - datetime.timedelta(days=days),
            )
            .order_by(AuditEntry.seq.desc())
        )
    )


def queue_notices(entries: Iterable[tuple[int, str]]) -> None:
    """Queue the e-mail that tells the CA administrators of each entry.

    Called once the entries are committed; a queue out of reach is logged,
    and the change stands.

    Args:
        entries: Each entry's number and hash, in hexadecimal.
    """
    from aineca import signup  # noqa: PLC0415  (it builds on accounts)

    for seq, digest in entries:
        try:
            signup.queue_job(NOTICE_JOB, seq, digest)
        except signup.SignupError:
            return  # the queue logged why nobody was told


def told(session: Session, seq: int, digest: str) -> AuditEntry | None:
    """The entry a notice is about, if it is still the one committed.

    Args:
        session: The database session.
        seq: The entry's number.
        digest: Its hash, in hexadecimal.

    Returns:
        The entry, or None.
    """
    entry = session.get(AuditEntry, seq)
    if entry is None or entry.hash.hex() != digest:
        return None
    details = entry.details if isinstance(entry.details, dict) else {}
    if entry.action == PROPOSE and details.get("kind") in ACCOUNT_KINDS:
        return entry
    return entry if "ca_admin" in details else None


def ca_administrators(session: Session) -> list[User]:
    """The active CA administrators, by user name.

    Args:
        session: The database session.

    Returns:
        The accounts.
    """
    return list(
        session.scalars(
            select(User)
            .where(User.active.is_(True), User.roles.any(role=CA))
            .order_by(User.username)
        )
    )
