# SPDX-License-Identifier: GPL-3.0-or-later
"""Actions that two CA administrators take (ADR 0040), usable by any process.

Revoking a CA, and opening or widening a profile's exception to the floor:
one CA administrator proposes, with the reason; a second, different one
approves, and only then is it done. Only the one who proposed may withdraw
it. Narrowing or closing an exception needs one CA administrator, as before.

The audit chain holds both steps, ``dual.propose`` then ``dual.approve``,
naming the two accounts: the signer finds them there before it publishes a
CA's revocation or signs under an exception.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final

from sqlalchemy import select
from sqlalchemy.orm import Session

from aineca import audit, authorities, revocation
from aineca.audit.chain import now
from aineca.auth import accounts
from aineca.auth.roles import CA
from aineca.models.audit import AuditEntry
from aineca.models.auth import User
from aineca.models.pki import CertificateAuthority, Profile, ProfileVersion
from aineca.models.ra import Proposal
from aineca.profiles import ProfileSpec, parse, store

PROPOSE: Final = "dual.propose"
APPROVE: Final = "dual.approve"
WITHDRAW: Final = "dual.withdraw"
REVOKE_CA: Final = "ca.revoke"
EXCEPTION: Final = "profile.exception"


class DualError(ValueError):
    """A proposal cannot be made, approved or withdrawn; ``code`` says why."""

    def __init__(self, code: str, message: str) -> None:
        """Keep the code beside the message.

        Args:
            code: A short machine-readable reason.
            message: What to tell the user.
        """
        super().__init__(message)
        self.code = code


def content_sha256(content: Mapping[str, Any]) -> bytes:
    """The SHA-256 that names a profile's content, whatever the order of its keys.

    Args:
        content: A profile's content, as :meth:`ProfileSpec.content` gives it.

    Returns:
        The digest.
    """
    text = json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode()).digest()


def widens(before: ProfileSpec | None, after: ProfileSpec) -> bool:
    """Whether a profile's new content opens or widens its exception to the floor.

    Args:
        before: The content in force, if any.
        after: The new content.

    Returns:
        True when the new content allows a key type below the floor that the
        content in force did not.
    """
    allowed = set(before.legacy_key_types) if before else set()
    return not set(after.legacy_key_types) <= allowed


def open_for(
    session: Session,
    *,
    authority: CertificateAuthority | None = None,
    profile: Profile | None = None,
) -> Proposal | None:
    """The open proposal about a CA or a profile, if any.

    Args:
        session: The database session.
        authority: The CA.
        profile: The profile.

    Returns:
        The proposal.
    """
    query = select(Proposal).where(Proposal.status == "open")
    if authority is not None:
        query = query.where(Proposal.authority_id == authority.id)
    if profile is not None:
        query = query.where(Proposal.profile_id == profile.id)
    return session.scalars(query.limit(1)).first()


def pending(session: Session) -> list[Proposal]:
    """The open proposals, oldest first.

    Args:
        session: The database session.

    Returns:
        The proposals.
    """
    return list(
        session.scalars(select(Proposal).where(Proposal.status == "open").order_by(Proposal.id))
    )


def _target(proposal: Proposal) -> str:
    if proposal.authority is not None:
        return authorities.target(proposal.authority)
    if proposal.profile is None:
        raise DualError("entry", "a proposal names a CA or a profile")
    return store.target(proposal.profile)


def _record(
    session: Session, proposal: Proposal, *, actor: str, action: str, **details: Any
) -> AuditEntry:
    return audit.record(
        session,
        actor=actor,
        action=action,
        target=_target(proposal),
        details={
            "proposal": proposal.id,
            "kind": proposal.kind,
            "proposed_by": proposal.proposed_by_id,
            **details,
        },
    )


def _proposer(user: User) -> None:
    if not user.active or CA not in user.role_names:
        raise DualError("not-ca", "only an active CA administrator may do this")


def propose_revocation(
    session: Session, ca: CertificateAuthority, *, user: User, actor: str, reason: str
) -> Proposal:
    """Propose to revoke a CA; a second CA administrator approves it.

    Args:
        session: The database session; the caller commits.
        ca: The CA.
        user: The CA administrator who proposes.
        actor: Who proposes, for the audit chain.
        reason: One of :data:`revocation.CA_REASONS`.

    Returns:
        The proposal.

    Raises:
        DualError: If a revocation of the CA is proposed already.
        revocation.RevocationError: If the CA cannot be revoked here.
    """
    _proposer(user)
    revocation.check_revocable(session, ca, reason)
    if open_for(session, authority=ca) is not None:
        raise DualError("open", "a revocation of this CA is proposed already")
    proposal = Proposal(
        kind=REVOKE_CA, authority=ca, reason=reason, proposed_by_id=user.id, status="open"
    )
    session.add(proposal)
    session.flush()
    _record(
        session,
        proposal,
        actor=actor,
        action=PROPOSE,
        authority=ca.id,
        name=ca.name,
        reason=reason,
    )
    return proposal


def propose_exception(
    session: Session,
    profile: Profile,
    *,
    user: User,
    actor: str,
    base: int,
    content: Mapping[str, Any],
    why: str = "",
) -> Proposal:
    """Propose a profile's content that opens or widens its exception to the floor.

    The content in force, given again, proposes to keep its exception, or to
    enable the profile with it.

    Args:
        session: The database session; the caller commits.
        profile: The profile.
        user: The CA administrator who proposes.
        actor: Who proposes, for the audit chain.
        base: The version the content starts from.
        content: The whole content proposed.
        why: ``enable`` when the profile is to be enabled.

    Returns:
        The proposal.

    Raises:
        DualError: If another proposal is open for the profile, or the
            content allows no key type below the floor.
        ProfileError: If the content is refused.
        StaleVersionError: If ``base`` is no longer the version in force.
    """
    _proposer(user)
    session.refresh(profile, with_for_update=True)
    if profile.version != base:
        raise store.StaleVersionError(f"the profile is now at version {profile.version}")
    spec = store.checked(session, content)
    if not spec.legacy_key_types:
        raise DualError("no-exception", "this content allows no key type below the floor")
    if open_for(session, profile=profile) is not None:
        raise DualError("open", "a change of this profile's exception is proposed already")
    proposed = spec.content()
    digest = content_sha256(proposed)
    proposal = Proposal(
        kind=EXCEPTION,
        profile=profile,
        base_version=base,
        content=proposed,
        content_sha256=digest,
        reason=why,
        proposed_by_id=user.id,
        status="open",
    )
    session.add(proposal)
    session.flush()
    _record(
        session,
        proposal,
        actor=actor,
        action=PROPOSE,
        base=base,
        content_sha256=digest.hex(),
        key_types=list(spec.legacy_key_types),
        reason=spec.legacy_reason,
        enable=not profile.active,
    )
    return proposal


def _proposed_entry(session: Session, proposal: Proposal) -> AuditEntry | None:
    return session.scalars(
        select(AuditEntry)
        .where(
            AuditEntry.action == PROPOSE,
            AuditEntry.outcome == "done",
            AuditEntry.details["proposal"].as_integer() == proposal.id,
        )
        .limit(1)
    ).first()


def _given_by(session: Session, user: User) -> AuditEntry | None:
    """The last entry that gave the account the CA administrator role."""
    for entry in session.scalars(
        select(AuditEntry)
        .where(
            AuditEntry.target == accounts.target(user),
            AuditEntry.action.in_(("user.create", "user.update")),
            AuditEntry.outcome == "done",
        )
        .order_by(AuditEntry.seq.desc())
    ):
        details = entry.details if isinstance(entry.details, dict) else {}
        if entry.action == "user.create" and CA in (details.get("roles") or ()):
            return entry
        roles = details.get("roles")
        if (
            entry.action == "user.update"
            and isinstance(roles, dict)
            and CA in (roles.get("after") or ())
            and CA not in (roles.get("before") or ())
        ):
            return entry
    return None


def _account_name(actor: str) -> str:
    """The user name an audit actor starts with, before any ``(API token …)``."""
    return actor.split(" ", 1)[0]


def _check_second(session: Session, proposal: Proposal, user: User) -> None:
    """The approver is a second person: another account, CA administrator before."""
    if user.id == proposal.proposed_by_id:
        raise DualError("own", "a second CA administrator approves it, not the one who proposed")
    _proposer(user)
    proposed = _proposed_entry(session, proposal)
    given = _given_by(session, user)
    if proposed is None or given is None or given.seq > proposed.seq:
        raise DualError(
            "too-new", "you became a CA administrator after it was proposed: another one approves"
        )
    if _account_name(given.actor) == proposal.proposed_by.username:
        raise DualError(
            "given-by-proposer",
            "the one who proposed it gave you your role: another CA administrator approves",
        )


def _lock(session: Session, proposal: Proposal) -> None:
    session.refresh(proposal, with_for_update=True)
    if proposal.status != "open":
        raise DualError("closed", "this proposal is no longer open")


def approve(session: Session, proposal: Proposal, *, user: User, actor: str) -> None:
    """Approve a proposal, and carry it out.

    Args:
        session: The database session; the caller commits, then announces a
            revoked CA to the signers of its issuers.
        proposal: The proposal.
        user: The second CA administrator.
        actor: Who approves, for the audit chain.

    Raises:
        DualError: If it is not open, or this account may not approve it.
        revocation.RevocationError: If the CA can no longer be revoked here.
        ProfileError: If the profile's content is now refused.
    """
    # The account first, as a change of the account takes it first.
    session.refresh(user, with_for_update={"read": True, "key_share": True})
    _lock(session, proposal)
    _check_second(session, proposal, user)
    proposal.status, proposal.decided_by_id, proposal.closed_at = "done", user.id, now()
    session.flush()
    if proposal.kind == REVOKE_CA:
        ca = proposal.authority
        if ca is None:
            raise DualError("entry", "a proposal names a CA or a profile")
        approval = {"proposal": proposal.id, "proposed_by": proposal.proposed_by_id}
        revocation.revoke_authority(
            session, ca, actor=actor, reason=proposal.reason, approval=approval
        )
        _record(
            session,
            proposal,
            actor=actor,
            action=APPROVE,
            approved_by=user.id,
            authority=ca.id,
            name=ca.name,
            reason=proposal.reason,
        )
        return
    profile, content = proposal.profile, proposal.content
    if profile is None or content is None:
        raise DualError("entry", "a proposal names a CA or a profile")
    session.refresh(profile, with_for_update=True)
    if profile.version != proposal.base_version:
        raise DualError("changed", "the profile changed since: propose it again")
    if content == profile.current.content:
        store.set_active(session, profile, actor=actor, active=True, approved=True)
    else:
        store.update(
            session,
            profile,
            actor=actor,
            base=profile.version,
            content=content,
            approved=True,
        )
    _record(
        session,
        proposal,
        actor=actor,
        action=APPROVE,
        approved_by=user.id,
        version=profile.version,
        content_sha256=content_sha256(profile.current.content).hex(),
        key_types=list(parse(profile.current.content).legacy_key_types),
    )


def withdraw(session: Session, proposal: Proposal, *, user: User, actor: str) -> None:
    """Withdraw a proposal: only the one who made it may.

    Args:
        session: The database session; the caller commits.
        proposal: The proposal.
        user: Who withdraws it.
        actor: The same, for the audit chain.

    Raises:
        DualError: If it is not open, or not this account's.
    """
    _lock(session, proposal)
    if user.id != proposal.proposed_by_id:
        raise DualError("not-own", "only the one who proposed it may withdraw it")
    proposal.status, proposal.closed_at = "withdrawn", now()
    _record(session, proposal, actor=actor, action=WITHDRAW)


# What the signer checks ---------------------------------------------------------------


@dataclass(frozen=True)
class Approval:
    """Both entries of an action two CA administrators took."""

    proposed: int
    approved: int


def _pair(session: Session, entry: AuditEntry, kind: str) -> Approval:
    """The proposal's entry for an approval entry, checked against it.

    Raises:
        DualError: If they do not match, or name the same account.
    """
    details = entry.details if isinstance(entry.details, dict) else {}
    number, by, second = (details.get(k) for k in ("proposal", "proposed_by", "approved_by"))
    if not (type(number) is int and type(by) is int and type(second) is int):
        raise DualError("entry", f"entry {entry.seq} does not name both accounts")
    if by == second:
        raise DualError("same", f"entry {entry.seq}: the same account proposed and approved")
    if details.get("kind") != kind:
        raise DualError("entry", f"entry {entry.seq} approves something else")
    proposed = session.scalars(
        select(AuditEntry)
        .where(
            AuditEntry.action == PROPOSE,
            AuditEntry.outcome == "done",
            AuditEntry.target == entry.target,
            AuditEntry.seq < entry.seq,
            AuditEntry.details["proposal"].as_integer() == number,
        )
        .limit(1)
    ).first()
    found = proposed.details if proposed is not None and isinstance(proposed.details, dict) else {}
    if proposed is None or found.get("proposed_by") != by or found.get("kind") != kind:
        raise DualError("entry", f"entry {entry.seq}: no proposal by another account before it")
    return Approval(proposed.seq, entry.seq)


def _approvals(session: Session, target: str) -> list[AuditEntry]:
    return list(
        session.scalars(
            select(AuditEntry)
            .where(
                AuditEntry.action == APPROVE,
                AuditEntry.outcome == "done",
                AuditEntry.target == target,
            )
            .order_by(AuditEntry.seq.desc())
        )
    )


def revocation_approval(session: Session, ca: CertificateAuthority) -> Approval:
    """The entries by which two CA administrators revoked a CA.

    Args:
        session: The database session.
        ca: The revoked CA.

    Returns:
        The two entries, whose hashes the signer then checks.

    Raises:
        DualError: If the audit chain has no such pair.
    """
    for entry in _approvals(session, authorities.target(ca)):
        details = entry.details if isinstance(entry.details, dict) else {}
        if details.get("kind") == REVOKE_CA and details.get("authority") == ca.id:
            return _pair(session, entry, REVOKE_CA)
    raise DualError("missing", f"no second CA administrator approved revoking CA {ca.name}")


def _versions(session: Session, profile: Profile, upto: int) -> dict[int, ProfileVersion]:
    return {
        v.number: v
        for v in session.scalars(
            select(ProfileVersion).where(
                ProfileVersion.profile_id == profile.id, ProfileVersion.number <= upto
            )
        )
    }


def exception_approval(session: Session, profile: Profile, version: ProfileVersion) -> Approval:
    """The entries by which two CA administrators allowed a version's exception.

    The approval names a version by its content's SHA-256: that one, or an
    earlier one that later versions only narrowed, without closing the
    exception in between. The profile was not enabled again after it.

    Args:
        session: The database session.
        profile: The profile.
        version: The version, whose exception is on.

    Returns:
        The two entries, whose hashes the signer then checks.

    Raises:
        DualError: If the audit chain has no such pair.
    """
    approved: dict[tuple[int, str], AuditEntry] = {}
    for entry in reversed(_approvals(session, store.target(profile))):
        details = entry.details if isinstance(entry.details, dict) else {}
        number, digest = details.get("version"), details.get("content_sha256")
        if details.get("kind") == EXCEPTION and type(number) is int and isinstance(digest, str):
            approved[number, digest] = entry
    versions = _versions(session, profile, version.number)
    current = version
    while True:
        found = approved.get((current.number, content_sha256(current.content).hex()))
        if found is not None:
            break
        earlier = versions.get(current.number - 1)
        now_allowed = set(parse(current.content).legacy_key_types)
        if earlier is None or not now_allowed <= set(parse(earlier.content).legacy_key_types):
            raise DualError(
                "missing",
                f"no second CA administrator approved the exception of profile {profile.name}",
            )
        current = earlier
    enabled = session.scalar(
        select(AuditEntry.seq)
        .where(
            AuditEntry.action == "profile.enable",
            AuditEntry.target == store.target(profile),
            AuditEntry.seq > found.seq,
        )
        .limit(1)
    )
    if enabled is not None:
        raise DualError(
            "enabled",
            f"profile {profile.name} was enabled again with its exception, without a second "
            "CA administrator",
        )
    return _pair(session, found, EXCEPTION)


def exception_approved(session: Session, profile: Profile) -> bool:
    """Whether the exception in force has the approval the signer looks for.

    Args:
        session: The database session.
        profile: The profile, whose exception is on.

    Returns:
        True if so.
    """
    try:
        exception_approval(session, profile, profile.current)
    except DualError:
        return False
    return True
