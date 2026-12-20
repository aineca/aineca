# SPDX-License-Identifier: GPL-3.0-or-later
"""Actions that two CA administrators take (ADR 0040), usable by any process.

Revoking a CA, and opening or widening a profile's exception to the floor:
one CA administrator proposes, with the reason; a second, different one
approves, and only then is it done. Only the one who proposed may withdraw
it. Narrowing or closing an exception needs one CA administrator, as before.
Making an account a CA administrator, or resetting one, from the web pages
or the API: an administrator proposes, a CA administrator approves
(:mod:`aineca.nominations`).

The audit chain holds both steps, ``dual.propose`` then ``dual.approve``,
naming the two accounts: the signer finds them there before it publishes a
CA's revocation or signs under an exception.
"""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final

from cryptography.hazmat.primitives import serialization
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from aineca import audit, authorities, revocation
from aineca.audit.chain import now
from aineca.auth import accounts
from aineca.auth.roles import CA
from aineca.models.audit import AuditEntry
from aineca.models.auth import User
from aineca.models.pki import CertificateAuthority, Profile, ProfileVersion
from aineca.models.ra import Proposal
from aineca.profiles import parse, store

PROPOSE: Final = "dual.propose"
APPROVE: Final = "dual.approve"
WITHDRAW: Final = "dual.withdraw"
END: Final = "dual.end"
REVOKE_CA: Final = "ca.revoke"
MOVE_CA: Final = "ca.update"
EXCEPTION: Final = "profile.exception"
GIVE_CA: Final = "user.ca"
RESET_CA: Final = "user.reset"
# What a CA administrator proposes, and what an administrator proposes.
CA_KINDS: Final = frozenset({REVOKE_CA, MOVE_CA, EXCEPTION})
ACCOUNT_KINDS: Final = frozenset({GIVE_CA, RESET_CA})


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


def open_for(
    session: Session,
    *,
    authority: CertificateAuthority | None = None,
    profile: Profile | None = None,
    kind: str = REVOKE_CA,
) -> Proposal | None:
    """The open proposal about a CA or a profile, if any.

    Args:
        session: The database session.
        authority: The CA.
        profile: The profile.
        kind: For a CA, what is proposed: revoking it, or another issuer.

    Returns:
        The proposal.
    """
    query = select(Proposal).where(Proposal.status == "open")
    if authority is not None:
        query = query.where(Proposal.authority_id == authority.id, Proposal.kind == kind)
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
    if proposal.user is not None:
        return accounts.target(proposal.user)
    if proposal.profile is None:
        raise DualError("entry", "a proposal names a CA, a profile or an account")
    return store.target(proposal.profile)


def record(
    session: Session, proposal: Proposal, *, actor: str, action: str, **details: Any
) -> AuditEntry:
    """Record a step of a proposal in the audit chain.

    Args:
        session: The database session; the caller commits.
        proposal: The proposal.
        actor: Who takes the step.
        action: :data:`PROPOSE`, :data:`APPROVE`, :data:`WITHDRAW` or :data:`END`.
        **details: More facts.

    Returns:
        The entry.
    """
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
    record(
        session,
        proposal,
        actor=actor,
        action=PROPOSE,
        authority=ca.id,
        name=ca.name,
        reason=reason,
    )
    return proposal


def propose_update(
    session: Session,
    ca: CertificateAuthority,
    *,
    user: User,
    actor: str,
    data: bytes,
    expected_sha256: str = "",
) -> Proposal:
    """Propose a CA's new certificate that gives it another issuer.

    Args:
        session: The database session; the caller commits.
        ca: The CA.
        user: The CA administrator who proposes.
        actor: Who proposes, for the audit chain.
        data: The new certificate, in PEM or DER.
        expected_sha256: The fingerprint in the ceremony record, if given.

    Returns:
        The proposal.

    Raises:
        DualError: If something is proposed for the CA already, or the
            certificate keeps its issuer.
        authorities.AuthorityError: If the certificate is refused.
    """
    _proposer(user)
    update = authorities.check_update(session, ca, data=data, expected_sha256=expected_sha256)
    if not update.moves(ca):
        raise DualError(
            "same-issuer", "this certificate keeps the CA's issuer: no second is needed"
        )
    if open_for(session, authority=ca, kind=MOVE_CA) is not None:
        raise DualError("open", "another issuer is proposed for this CA already")
    der = update.certificate.public_bytes(serialization.Encoding.DER)
    issuer = update.parent.name if update.parent else None
    proposal = Proposal(
        kind=MOVE_CA,
        authority=ca,
        content={
            "certificate": base64.b64encode(der).decode(),
            "issuer": issuer,
            "not_after": update.certificate.not_valid_after_utc.isoformat(),
        },
        content_sha256=update.fingerprint,
        reason="",
        proposed_by_id=user.id,
        status="open",
    )
    session.add(proposal)
    session.flush()
    record(
        session,
        proposal,
        actor=actor,
        action=PROPOSE,
        authority=ca.id,
        name=ca.name,
        issuer=issuer,
        sha256=update.fingerprint.hex(),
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
    record(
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


def changes(session: Session, proposal: Proposal) -> list[tuple[str, str, str]]:
    """What a proposal changes in its profile's content, for the one who approves.

    Args:
        session: The database session.
        proposal: A proposal about a profile.

    Returns:
        Each setting that changes, with its value before and after, as JSON.
    """
    if proposal.profile is None or proposal.content is None:
        return []
    base = session.scalars(
        select(ProfileVersion).where(
            ProfileVersion.profile_id == proposal.profile.id,
            ProfileVersion.number == proposal.base_version,
        )
    ).first()
    before = parse(base.content).content() if base is not None else {}
    after = proposal.content

    def shown(name: str, values: Mapping[str, Any]) -> str:
        if name not in values:
            return "—"
        return json.dumps(values[name], ensure_ascii=False, sort_keys=True)

    return [
        (name, shown(name, before), shown(name, after))
        for name in sorted(set(before) | set(after))
        if before.get(name) != after.get(name)
    ]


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


def holder(session: Session, entry: AuditEntry) -> str:
    """Who an entry that opened, reset or named an account stands for.

    Its actor; or, when a second CA administrator agreed to it, the
    administrator who proposed it, and so got the setup link or chose the
    account.

    Args:
        session: The database session.
        entry: A ``user.create``, ``user.reset`` or ``user.update`` entry.

    Returns:
        A user name, or the actor as it is for the server's.
    """
    details = entry.details if isinstance(entry.details, dict) else {}
    number = details.get("proposal")
    if type(number) is int:
        proposal = session.get(Proposal, number)
        if proposal is not None:
            return proposal.proposed_by.username
    return _account_name(entry.actor)


def opened_entry(session: Session, user: User) -> AuditEntry | None:
    """The entry that opened the account or last reset it: whoever had its setup link."""
    return session.scalars(
        select(AuditEntry)
        .where(
            AuditEntry.target == accounts.target(user),
            AuditEntry.action.in_(("user.create", "user.reset")),
            AuditEntry.outcome == "done",
        )
        .order_by(AuditEntry.seq.desc())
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


SERVER: Final = " via aineca-manage"


def _account_name(actor: str) -> str:
    """The user name an audit actor starts with, before any ``(API token …)``.

    The server's actor, ``<Unix user> via aineca-manage``, stays whole: it
    names no account.
    """
    return actor if actor.endswith(SERVER) else actor.split(" ", 1)[0]


def check_second(session: Session, proposal: Proposal, user: User) -> None:
    """Check that the approver is a second person: another account, CA administrator before.

    Args:
        session: The database session.
        proposal: The proposal, locked.
        user: Who approves.

    Raises:
        DualError: If this account may not approve it.
    """
    if user.id == proposal.proposed_by_id:
        raise DualError("own", "a second CA administrator approves it, not the one who proposed")
    _proposer(user)
    if proposal.user_id is not None and user.id == proposal.user_id:
        raise DualError("yours", "it is about your own account: another CA administrator approves")
    proposed = _proposed_entry(session, proposal)
    if proposed is None:
        raise DualError("entry", "the audit chain does not hold this proposal")
    given = _given_by(session, user)
    if given is None or given.seq > proposed.seq:
        raise DualError(
            "too-new", "you became a CA administrator after it was proposed: another one approves"
        )
    proposer = proposal.proposed_by.username
    if holder(session, given) == proposer:
        raise DualError(
            "given-by-proposer",
            "the one who proposed it gave you your role: another CA administrator approves",
        )
    # Whoever opened or last reset the account had its setup link.
    opened = opened_entry(session, user)
    if opened is not None and (opened.seq > proposed.seq or holder(session, opened) == proposer):
        raise DualError(
            "opened",
            "your account was opened or last reset by the one who proposed it, or reset since: "
            "another CA administrator approves",
        )
    # And the other way round: the one who proposed holds no account the approver opened.
    theirs = opened_entry(session, proposal.proposed_by)
    if theirs is not None and holder(session, theirs) == user.username:
        raise DualError(
            "opened-proposer",
            "you opened or last reset the account of the one who proposed it: "
            "another CA administrator approves",
        )


def lock_open(session: Session, proposal: Proposal) -> None:
    """Lock a proposal until the commit.

    Args:
        session: The database session.
        proposal: The proposal.

    Raises:
        DualError: If it is no longer open.
    """
    session.refresh(proposal, with_for_update=True)
    if proposal.status != "open":
        raise DualError("closed", "this proposal is no longer open")


def decide(session: Session, proposal: Proposal, user: User) -> None:
    """Mark a proposal approved, by this account.

    Args:
        session: The database session; the caller commits.
        proposal: The proposal, locked and checked.
        user: Who approves.
    """
    proposal.status, proposal.decided_by_id, proposal.closed_at = "done", user.id, now()
    session.flush()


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
    # The account first, as a change of the account takes it first; then
    # what the proposal is about, then the proposal, as their changes do.
    session.refresh(user, with_for_update={"read": True, "key_share": True})
    ca, profile, content = proposal.authority, proposal.profile, proposal.content
    if proposal.kind in ACCOUNT_KINDS:
        from aineca import nominations  # noqa: PLC0415  (it builds on dual)

        nominations.carry_out(session, proposal, user=user, actor=actor)
        return
    if ca is not None:
        session.refresh(ca, with_for_update=True)
    elif profile is not None and content is not None:
        session.refresh(profile, with_for_update=True)
    else:
        raise DualError("entry", "a proposal names a CA, a profile or an account")
    lock_open(session, proposal)
    check_second(session, proposal, user)
    decide(session, proposal, user)
    if ca is not None and proposal.kind == MOVE_CA:
        _move(session, proposal, ca, user=user, actor=actor)
    elif ca is not None:
        _revoke(session, proposal, ca, user=user, actor=actor)
    elif profile is not None and content is not None:
        _apply_exception(session, proposal, profile, content, user=user, actor=actor)


def _move(
    session: Session, proposal: Proposal, ca: CertificateAuthority, *, user: User, actor: str
) -> None:
    """Give a CA the new certificate proposed, from another issuer."""
    content = proposal.content or {}
    try:
        authorities.update_certificate(
            session,
            ca,
            actor=actor,
            data=base64.b64decode(str(content.get("certificate", ""))),
            expected_sha256=(proposal.content_sha256 or b"").hex(),
            approved=True,
        )
    except authorities.AuthorityError as exc:
        raise DualError("stale", f"the certificate is refused now: {exc}") from exc
    record(
        session,
        proposal,
        actor=actor,
        action=APPROVE,
        approved_by=user.id,
        authority=ca.id,
        name=ca.name,
        issuer=content.get("issuer"),
        sha256=(proposal.content_sha256 or b"").hex(),
    )


def _revoke(
    session: Session, proposal: Proposal, ca: CertificateAuthority, *, user: User, actor: str
) -> None:
    """Revoke a CA, and end any other issuer proposed for it."""
    approval = {"proposal": proposal.id, "proposed_by": proposal.proposed_by_id}
    twins = revocation.revoke_authority(
        session, ca, actor=actor, reason=proposal.reason, approval=approval
    )
    end_moves(session, [ca, *twins], actor=actor)
    record(
        session,
        proposal,
        actor=actor,
        action=APPROVE,
        approved_by=user.id,
        authority=ca.id,
        name=ca.name,
        reason=proposal.reason,
        same_key=[twin.id for twin in twins],
    )


def _apply_exception(
    session: Session,
    proposal: Proposal,
    profile: Profile,
    content: dict[str, Any],
    *,
    user: User,
    actor: str,
) -> None:
    """Keep, open or widen a profile's exception, as proposed."""
    if profile.version != proposal.base_version:
        raise DualError("changed", "the profile changed since: propose it again")
    if parse(content).content() == parse(profile.current.content).content():
        # Its exception as it is: kept, or the profile enabled with it.
        if not profile.active and proposal.reason != "enable":
            raise DualError("changed", "the profile changed since: propose it again")
        if not profile.active:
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
        if proposal.reason == "enable":
            store.set_active(session, profile, actor=actor, active=True, approved=True)
    record(
        session,
        proposal,
        actor=actor,
        action=APPROVE,
        approved_by=user.id,
        version=profile.version,
        content_sha256=content_sha256(profile.current.content).hex(),
        key_types=list(parse(profile.current.content).legacy_key_types),
    )


def end_moves(session: Session, cas: list[CertificateAuthority], *, actor: str) -> None:
    """End the other issuer proposed for CAs just revoked: a revoked CA gets none.

    Args:
        session: The database session; the caller commits.
        cas: The CAs, locked.
        actor: Who revoked them.
    """
    for ca in cas:
        moving = open_for(session, authority=ca, kind=MOVE_CA)
        if moving is None:
            continue
        session.refresh(moving, with_for_update=True)
        if moving.status == "open":
            moving.status, moving.closed_at = "ended", now()
            record(session, moving, actor=actor, action=END)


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
    lock_open(session, proposal)
    if user.id != proposal.proposed_by_id:
        raise DualError("not-own", "only the one who proposed it may withdraw it")
    proposal.status, proposal.closed_at = "withdrawn", now()
    record(session, proposal, actor=actor, action=WITHDRAW)


def _open_of(user: User, kinds: frozenset[str] | None = None) -> Any:
    query = select(Proposal).where(Proposal.proposed_by_id == user.id, Proposal.status == "open")
    if kinds is not None:
        query = query.where(Proposal.kind.in_(sorted(kinds)))
    return query.order_by(Proposal.id).with_for_update()


def hold_for(session: Session, user: User) -> None:
    """Lock an account's open proposals, before :func:`end_for` ends them.

    Args:
        session: The database session.
        user: The account.
    """
    session.scalars(_open_of(user)).all()


def end_for(
    session: Session, user: User, *, actor: str, kinds: frozenset[str] | None = None
) -> list[int]:
    """End the open proposals of an account that no longer stands for them.

    For an account disabled, reset, or no longer a CA administrator or an
    administrator.

    Args:
        session: The database session; the caller commits.
        user: The account, locked.
        actor: Who changed it.
        kinds: Only the proposals of these kinds; all when None.

    Returns:
        The numbers of the proposals ended.
    """
    ended = []
    for proposal in session.scalars(_open_of(user, kinds)):
        proposal.status, proposal.closed_at = "ended", now()
        record(session, proposal, actor=actor, action=END)
        ended.append(proposal.id)
    return ended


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


def revocation_record(session: Session, ca: CertificateAuthority) -> list[int]:
    """The audit entries on which two CA administrators revoked a CA.

    They revoked it, or another CA with its key. The imported CRL of a
    ceremony does not count: it revokes only its own issuer's certificates.
    A revocation recorded before two were needed, by one CA administrator
    or an imported CRL, counts for the CA it revoked then.

    Args:
        session: The database session.
        ca: The revoked CA.

    Returns:
        The entries' numbers, whose hashes the signer then checks.

    Raises:
        DualError: If the audit chain has no such entry.
    """
    approved = session.scalars(
        select(AuditEntry)
        .where(
            AuditEntry.action == APPROVE,
            AuditEntry.outcome == "done",
            AuditEntry.details["kind"].astext == REVOKE_CA,
            or_(
                AuditEntry.details["authority"] == func.to_jsonb(ca.id),
                AuditEntry.details["same_key"].contains([ca.id]),
            ),
        )
        .order_by(AuditEntry.seq.desc())
        .limit(1)
    ).first()
    if approved is not None:
        pair = _pair(session, approved, REVOKE_CA)
        return [pair.proposed, pair.approved]
    if ca.revoked_through_id is None:
        # Revoked before two CA administrators were needed, by one of them or
        # by an imported CRL: every issuer lists the CA, as it did then.
        earlier = session.scalar(
            select(AuditEntry.seq)
            .where(
                AuditEntry.outcome == "done",
                or_(
                    (AuditEntry.action == "crl.import")
                    & AuditEntry.details["revoked"].contains([ca.name])
                    & ~AuditEntry.details.has_key("scope"),
                    (AuditEntry.action == "ca.revoke")
                    & ~AuditEntry.details.has_key("proposal")
                    & or_(
                        AuditEntry.details["name"] == func.to_jsonb(ca.name),
                        AuditEntry.details["same_key"].contains([ca.name]),
                    ),
                ),
            )
            .order_by(AuditEntry.seq.desc())
            .limit(1)
        )
        if earlier is not None:
            return [earlier]
    raise DualError("missing", f"no second CA administrator approved revoking CA {ca.name}")


def has_revocation_record(session: Session, ca: CertificateAuthority) -> bool:
    """Whether the signers of a revoked CA's issuers find why to list it.

    Args:
        session: The database session.
        ca: The revoked CA.

    Returns:
        True if :func:`revocation_record` finds the entries.
    """
    try:
        revocation_record(session, ca)
    except DualError:
        return False
    return True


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
            f"profile {profile.name} was enabled again after its exception was approved: "
            "a second CA administrator approves enabling it",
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
