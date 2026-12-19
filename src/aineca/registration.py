# SPDX-License-Identifier: GPL-3.0-or-later
"""Certificate requests: filing, deciding, signing and revoking.

A request is decided by the officers attached to its profile when it was filed,
and needs the number of approvals the profile asked for at that time.

Every change is recorded in the audit chain in the caller's transaction; the
caller commits, then calls :func:`send` for an approved request. The audit
log names requests by number and leaves out free text, which may hold
personal data that the chain could never forget (ADR 0019).
"""

from __future__ import annotations

import datetime
import hashlib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Final

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from flask import current_app
from redis.exceptions import RedisError
from sqlalchemy import func, or_, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session, contains_eager, joinedload, selectinload
from sqlalchemy.sql.elements import ColumnElement

from aineca import audit, authorities, officers, openings, settings, subscribers
from aineca.audit.chain import now
from aineca.auth.roles import RA
from aineca.cryptofloor import hierarchy
from aineca.jobs import get_queue
from aineca.models.auth import User
from aineca.models.pki import CertificateAuthority, Profile, ProfileVersion
from aineca.models.ra import (
    Certificate,
    CertificateRequest,
    CompromisedKey,
    RequestApproval,
    RequestOfficer,
    RevocationRequest,
    SignerKey,
    key_lock,
)
from aineca.models.status import OCSPResponse
from aineca.profiles import Problem, ProfileError, ProfileSpec, store
from aineca.profiles.identity import Identity, check, load_csr

ISSUE_JOB: Final = "aineca.signer.jobs.issue_certificate"
SIGNER_QUEUE_PREFIX: Final = "signer:"
MAX_TEXT: Final = 2000
KEY_COMPROMISE: Final = "key_compromise"
# How long an OCSP answer may still be served once its reason changed.
RENEW_WITHIN: Final = datetime.timedelta(hours=1)
# RFC 5280, 5.3.1, without what only suits a CA or a certificate on hold.
REVOCATION_REASONS: Final = (
    "unspecified",
    "key_compromise",
    "affiliation_changed",
    "superseded",
    "cessation_of_operation",
    "privilege_withdrawn",
)
# Why a profile cannot issue, in the order they are told (:func:`unready`).
UNREADY: Final = (
    "disabled",
    "legacy-keys",
    "no-authority",
    "ca-revoked",
    "ca-expired",
    "no-signer",
    "no-officers",
)
# A request still to be decided. One the signer refused can be approved again.
DECIDABLE: Final = frozenset({"pending", "failed"})
# How long a signer counts as serving its keys after it last listed them: it
# does every five minutes, from a thread of its own.
SIGN_OF_LIFE: Final = datetime.timedelta(minutes=30)
# How long requests are still taken for a signer that went quiet: it may be
# down for maintenance; one silent longer was probably removed.
EXPECTED_BACK: Final = datetime.timedelta(days=7)
# An approved request the signer has not signed after this long is queued again,
# by the signer itself: the queue may have lost it. Older than RESUME_WITHIN, it
# is left to an officer.
RESUME_AFTER: Final = datetime.timedelta(minutes=5)
RESUME_WITHIN: Final = datetime.timedelta(days=7)
# The requests an officer is to decide on, in the lists.
OPEN: Final = "open"
# A request its subscriber may still withdraw: until the signer signs it.
CANCELLABLE: Final = DECIDABLE | {"approved"}
# A request whose approvals an account change can spoil.
WAITING: Final = frozenset({"pending", "approved"})
# The first bytes of the filing locks, apart from other advisory locks.
_FILING_LOCK_PREFIX: Final = b"RF"


class RegistrationError(ValueError):
    """Raised for an action that is refused; ``code`` names the reason."""

    def __init__(self, code: str, message: str) -> None:
        """Create the error.

        Args:
            code: A short reason, such as ``self-approval``.
            message: The explanation.
        """
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class Assessment:
    """What a request is worth under its profile.

    Attributes:
        spec: The profile's version that applies.
        identity: Who the certificate would name; None if it is refused.
        key_type: The key's type, if it is allowed.
        authority: The CA that would issue; None if there is none.
        problems: Why the profile refuses the request.
    """

    spec: ProfileSpec
    identity: Identity | None
    key_type: str
    authority: CertificateAuthority | None
    problems: tuple[Problem, ...]


def target(request: CertificateRequest) -> str:
    """The audit target naming a request.

    Args:
        request: The request.

    Returns:
        ``request:<number>``.
    """
    return f"request:{request.id}"


def _compromised(session: Session, public_key_sha256: bytes) -> bool:
    return session.get(CompromisedKey, public_key_sha256) is not None


def _report(session: Session, certificate: Certificate, actor: str) -> list[int]:
    """List a certificate's key as compromised, unless it is already.

    The key's lock, which the signer takes before it looks at the list, waits
    for a certificate of the key being signed: it is then among the key's
    other certificates. What subscribers asked for expired certificates of
    the key, because it leaked, is done then.

    Returns:
        The numbers of the revocation requests so settled.
    """
    digest = certificate.request.public_key_sha256
    session.execute(select(func.pg_advisory_xact_lock(key_lock(digest))))
    session.execute(
        pg_insert(CompromisedKey)
        .values(
            public_key_sha256=certificate.request.public_key_sha256,
            certificate_id=certificate.id,
            reported_by=actor,
        )
        .on_conflict_do_nothing(index_elements=["public_key_sha256"])
    )
    settled = session.scalars(
        select(RevocationRequest)
        .join(Certificate, RevocationRequest.certificate_id == Certificate.id)
        .join(CertificateRequest, Certificate.request_id == CertificateRequest.id)
        .where(
            CertificateRequest.public_key_sha256 == digest,
            RevocationRequest.status == "pending",
            RevocationRequest.reason == KEY_COMPROMISE,
            Certificate.not_after <= now(),
        )
        .order_by(RevocationRequest.id)
        .with_for_update(of=RevocationRequest)
    ).all()
    for request in settled:
        _settle(request, "accepted", actor)
    return [request.id for request in settled]


def _still_to_report() -> ColumnElement[bool]:
    """Revocation requests an officer still has to act on.

    Those of valid certificates, and those of expired ones whose subscriber
    said the key leaked, until the key is reported; other reasons end with
    the certificate.
    """
    reported = (
        select(CompromisedKey.public_key_sha256)
        .join(
            CertificateRequest,
            CertificateRequest.public_key_sha256 == CompromisedKey.public_key_sha256,
        )
        .where(CertificateRequest.id == Certificate.request_id)
        .exists()
    )
    return or_(
        Certificate.not_after > now(),
        (RevocationRequest.reason == KEY_COMPROMISE) & ~reported,
    )


def _key_digest(csr: x509.CertificateSigningRequest) -> bytes:
    try:
        spki = csr.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    except Exception:  # noqa: BLE001 (a key that cannot be read: check() refuses it)
        return b""
    return hashlib.sha256(spki).digest()


def _assess(
    session: Session,
    version: ProfileVersion,
    csr: x509.CertificateSigningRequest,
    names: Mapping[str, Iterable[str]],
    days: int,
) -> Assessment:
    spec = store.spec_of(version)
    problems: list[Problem] = []
    identity, key_type, authority = None, "", None
    try:
        identity, found = check(spec, csr, names)
    except ProfileError as exc:
        problems += exc.problems
    else:
        key_type = found.value
        name = spec.authorities.get(hierarchy(found), "")
        authority = authorities.find(session, name) if name else None
        if authority is None:
            problems.append(
                Problem("csr", "no-authority", "the profile has no CA for this kind of key")
            )
        # Not now + days: the API takes any number, more than a date can hold.
        elif days > (authority.not_after - now()) / datetime.timedelta(days=1):
            problems.append(Problem("days", "outlives", "the CA expires before that"))
    if _compromised(session, _key_digest(csr)):
        problems.append(Problem("csr", "compromised", "this key was reported as compromised"))
    if not 1 <= days <= spec.max_days:
        problems.append(Problem("days", "days", f"the profile allows 1 to {spec.max_days} days"))
    return Assessment(spec, identity, key_type, authority, tuple(problems))


def assess(session: Session, request: CertificateRequest) -> Assessment:
    """Check a request against its profile: the version already approved, or the last.

    Args:
        session: The database session.
        request: The request.

    Returns:
        What an approval would issue, or why it cannot.
    """
    csr = load_csr(request.csr)
    return _assess(session, request.version, csr, request.names, request.days)


def unready(session: Session, profile: Profile) -> list[str]:
    """Why a profile cannot issue now, if it cannot: the one answer to "is it ready?".

    Args:
        session: The database session.
        profile: The profile.

    Returns:
        The reasons, as codes, in a fixed order; none if it is ready:
        ``disabled``, ``legacy-keys``, ``no-authority``, ``ca-revoked``,
        ``ca-expired``, ``no-signer``, ``no-officers``. A CA code means one
        of its CAs at least: requests for the other hierarchy still go
        through. ``no-officers`` counts the officers attached; an officer
        filing a request cannot approve it alone unless the profile allows it.
    """
    spec = store.spec_of(profile.current)
    found = set()
    if not profile.active:
        found.add("disabled")
    if spec.legacy_key_types:
        found.add("legacy-keys")
    if spec.missing_authorities:
        found.add("no-authority")
    for name in sorted(set(spec.authorities.values())):
        authority = authorities.find(session, name)
        if authority is None:
            found.add("no-authority")
        elif authority.distrusted:
            found.add("ca-revoked")
        elif authority.expired:
            found.add("ca-expired")
        elif not served_by(session, authority):
            found.add("no-signer")
    if len(officers.attached(session, profile)) < profile.approvals:
        found.add("no-officers")
    return [code for code in UNREADY if code in found]


def file_request(
    session: Session,
    user: User,
    *,
    actor: str,
    profile: str,
    csr: bytes,
    names: Mapping[str, Iterable[str]] | None = None,
    days: int | None = None,
    comment: str = "",
) -> CertificateRequest:
    """File a certificate request.

    Args:
        session: The database session; the caller commits.
        user: The subscriber.
        actor: Who files it, for the audit log.
        profile: The profile's name.
        csr: The PKCS#10 request, in PEM or DER.
        names: Alternative names asked for besides those in the request.
        days: The validity wanted; the profile's usual one by default.
        comment: A word for the registration officer.

    Returns:
        The request, waiting for a decision: the one filed before when the
        same one still waits.

    Raises:
        ProfileError: If the profile does not allow the request.
    """
    allowed = {p.name: p for p in subscribers.profiles_of(session, user) if p.active}
    chosen = allowed.get(profile)
    if chosen is None:
        raise ProfileError([Problem("profile", "profile", "you cannot use this profile")])
    # Locked, so that its officers and the approvals it needs do not change meanwhile.
    session.refresh(chosen, with_for_update={"read": True})
    problems = []
    deciders = officers.attached(session, chosen)
    alone = chosen.approvals == 1 and chosen.self_approval and settings.self_approval(session)
    if sum(alone or officer.id != user.id for officer in deciders) < chosen.approvals:
        problems.append(
            Problem("profile", "no-officers", "too few registration officers can approve it")
        )
    if len(comment) > MAX_TEXT:
        problems.append(Problem("comment", "too-long", f"at most {MAX_TEXT} characters"))
    parsed = load_csr(csr)
    wanted = {k: [v.strip() for v in vs if v.strip()] for k, vs in (names or {}).items()}
    if days is None:
        days = store.spec_of(chosen.current).default_days
    found = _assess(session, chosen.current, parsed, wanted, days)
    problems += found.problems
    # The CA this key would be issued by, not the profile's other ones.
    if found.authority is not None:
        if found.authority.distrusted:
            problems.append(Problem("profile", "ca-revoked", "the CA is revoked"))
        elif found.authority.expired:
            problems.append(Problem("profile", "ca-expired", "the CA has expired"))
        elif not served_by(session, found.authority, within=EXPECTED_BACK):
            problems.append(Problem("profile", "no-signer", "no signer holds the CA's key"))
    if problems or found.identity is None:
        raise ProfileError(problems)
    csr_der = parsed.public_bytes(serialization.Encoding.DER)
    kept_names = {k: v for k, v in wanted.items() if v}
    # The same request sent twice, as by a double click, is filed once.
    session.execute(select(func.pg_advisory_xact_lock(_filing_lock(user.id))))
    same = session.scalars(
        select(CertificateRequest).where(
            CertificateRequest.requester_id == user.id,
            CertificateRequest.profile_id == chosen.id,
            CertificateRequest.csr == csr_der,
            CertificateRequest.status.in_(WAITING),
        )
    ).all()
    for earlier in same:
        if (earlier.names, earlier.days, earlier.comment) == (kept_names, days, comment.strip()):
            return earlier
    request = CertificateRequest(
        requester_id=user.id,
        profile_id=chosen.id,
        csr=csr_der,
        names=kept_names,
        identity=found.identity.content(),
        key_type=found.key_type,
        public_key_sha256=_key_digest(parsed),
        days=days,
        comment=comment.strip(),
        status="pending",
        approvals_required=chosen.approvals,
        decision_reason="",
        self_approved=False,
        failure="",
    )
    session.add(request)
    session.flush()
    session.add_all(RequestOfficer(request_id=request.id, user_id=o.id) for o in deciders)
    audit.record(
        session,
        actor=actor,
        action="request.create",
        target=target(request),
        details={
            "profile": chosen.name,
            "key_type": found.key_type,
            "public_key_sha256": request.public_key_sha256.hex(),
            "days": days,
            "approvals_required": request.approvals_required,
        },
    )
    return request


def _filing_lock(user_id: int) -> int:
    """The transaction lock under which one subscriber's requests are filed."""
    return int.from_bytes(_FILING_LOCK_PREFIX + user_id.to_bytes(6, "big"), "big", signed=True)


def _lock(session: Session, request: CertificateRequest, statuses: Iterable[str]) -> None:
    session.refresh(request, with_for_update=True)
    if request.status not in statuses:
        raise RegistrationError("status", f"the request is {request.status}")


def decides(session: Session, request: CertificateRequest, officer: User) -> bool:
    """Whether an officer may decide on a request.

    Args:
        session: The database session.
        request: The request.
        officer: The officer.

    Returns:
        True if they were attached to the profile when the request was filed.
    """
    return session.get(RequestOfficer, (request.id, officer.id)) is not None


@dataclass(frozen=True)
class Standing:
    """What an officer's approval of a request would be, now."""

    refusal: str
    """Why it would not count (:func:`aineca.openings.refusal`), or ``""``."""
    own: bool
    """Whether it counts as the requester's own."""
    opened: bool
    """Whether the officer opened the requester's account lately."""
    other: bool
    """Whether an officer who did not open it approved already."""


def standing(session: Session, request: CertificateRequest, officer: User) -> Standing:
    """Whether an officer's approval would count, under the rules on one's own requests.

    Who created or reset the account got its setup link: for
    :data:`aineca.openings.OPENED_FOR`, their approval counts as the
    requester's own under a profile that asks for one approval; under one that
    asks for several, it needs an officer who did not open the account beside it.

    Args:
        session: The database session.
        request: The request.
        officer: The officer.

    Returns:
        What it would be.
    """
    # The database's clock, as for the openings and the signer's check.
    # A request the signer refused starts a new round, with no approval yet.
    when = (
        {}
        if request.status == "failed"
        else dict(
            session.execute(
                select(RequestApproval.officer_id, RequestApproval.created).where(
                    RequestApproval.request_id == request.id, RequestApproval.round == request.round
                )
            ).all()
        )
    )
    earlier = set(when) - {officer.id}
    when[officer.id] = session.scalars(select(func.now())).one()
    opened = openings.opened_when(session, request.requester_id, when)
    single = request.approvals_required <= 1
    why = openings.refusal(
        request.requester_id,
        when,
        opened,
        required=request.approvals_required,
        alone=request.profile.self_approval and settings.self_approval(session),
        complete=len(when) >= request.approvals_required,
    )
    mine = officer.id in opened
    other = bool(earlier - opened - {request.requester_id})
    return Standing(why, officer.id == request.requester_id or (mine and single), mine, other)


def _require_decider(session: Session, request: CertificateRequest, officer: User) -> None:
    if not decides(session, request, officer):
        raise RegistrationError(
            "not-attached", "you were not attached to the profile when the request was filed"
        )


def _hold_officer(session: Session, officer: User) -> None:
    """Take the officer's row before the request's, as a change of the account does.

    A reset or a change under way finishes first, and is seen. A reset gives
    the account a new setup link: then this approval goes too, as the
    approvals it sent back did.
    """
    seen = officer.setup_hash
    session.refresh(officer, with_for_update={"read": True, "key_share": True})
    if officer.setup_hash not in {None, seen}:
        raise RegistrationError("not-officer", "your account was reset meanwhile")


def _require_active_decider(session: Session, request: CertificateRequest, officer: User) -> None:
    _require_decider(session, request, officer)
    session.refresh(officer)
    if not officer.active or RA not in officer.role_names:
        raise RegistrationError("not-officer", "your account may no longer approve")


def _check_text(text: str) -> str:
    text = text.strip()
    if len(text) > MAX_TEXT:
        raise RegistrationError("too-long", f"at most {MAX_TEXT} characters")
    return text


def served_by(
    session: Session, authority: CertificateAuthority, *, within: datetime.timedelta = SIGN_OF_LIFE
) -> str:
    """The key store whose signer holds a CA's key.

    A running signer lists its keys again every five minutes: one that
    stopped, or was removed, stops counting after :data:`SIGN_OF_LIFE`.

    Args:
        session: The database session.
        authority: The CA.
        within: How lately the signer must have said so: :data:`SIGN_OF_LIFE`
            for what it does now, :data:`EXPECTED_BACK` for what may wait
            for it, such as a request.

    Returns:
        The key store's name, or nothing if no signer said it holds the key.
    """
    query = (
        select(SignerKey.key_store)
        .where(SignerKey.public_key_sha256 == authority.public_key_sha256)
        .order_by(SignerKey.registered.desc())
    )
    query = query.where(SignerKey.registered > func.now() - within)
    return session.scalars(query.limit(1)).first() or ""


REFUSALS: Final = {
    "self-approval": "you cannot approve your own request",
    "opened-account": "you opened this account lately: another officer must approve",
    "opened-only": "the officers who approved opened this account lately: "
    "an officer who did not must approve it",
}


def approve(
    session: Session,
    request: CertificateRequest,
    officer: User,
    *,
    actor: str,
    version: int,
    reason: str = "",
) -> None:
    """Approve a request under the profile version the officer saw.

    It is approved once enough officers have: until then it stays pending,
    under the version the first of them approved.

    Args:
        session: The database session; the caller commits, then calls
            :func:`send`.
        request: The request.
        officer: Who approves it.
        actor: The same, for the audit log.
        version: The profile version shown to the officer.
        reason: A note kept with the request.

    Raises:
        RegistrationError: If it cannot be approved, or not by this officer.
        ProfileError: If the profile does not allow it any more.
    """
    reason = _check_text(reason)
    _hold_officer(session, officer)
    _lock(session, request, DECIDABLE)
    _require_active_decider(session, request, officer)
    if request.status == "failed":
        # The signer refused it: everyone approves again.
        request.round += 1
        request.profile_version_id = None
        request.status = "pending"
        session.flush()
        session.expire(request, ["approvals", "profile_version"])
    if officer.id in {a.officer_id for a in request.approvals}:
        raise RegistrationError("already-approved", "you approved this request already")
    # Locked too, so that the profile does not change or stop meanwhile.
    profile = request.profile
    session.refresh(profile, with_for_update={"read": True})
    if not profile.active:
        raise RegistrationError("profile-disabled", "the profile is disabled")
    if request.version.number != version:
        raise RegistrationError("stale", f"the version is now {request.version.number}")
    session.refresh(request.requester)
    granted = {p.id for p in subscribers.profiles_of(session, request.requester)}
    if not request.requester.active or profile.id not in granted:
        raise RegistrationError("not-allowed", "the subscriber may no longer use this profile")
    found = assess(session, request)
    stands = standing(session, request, officer)
    if stands.refusal:
        raise RegistrationError(stands.refusal, REFUSALS[stands.refusal])
    if found.problems or found.identity is None or found.authority is None:
        raise ProfileError(found.problems)
    if found.authority.distrusted:
        raise RegistrationError("ca-revoked", f"CA {found.authority.name} is revoked")
    # A signer stopped for now takes it up when back (it looks for approved requests).
    if not served_by(session, found.authority, within=EXPECTED_BACK):
        raise RegistrationError(
            "no-signer", f"no signer holds the key of CA {found.authority.name}"
        )
    request.identity = found.identity.content()
    request.key_type = found.key_type
    request.profile_version_id = request.version.id
    request.authority_id = found.authority.id
    request.failure = ""
    session.add(
        RequestApproval(
            request_id=request.id, round=request.round, officer_id=officer.id, note=reason
        )
    )
    given = len(request.approvals) + 1
    if given >= request.approvals_required:
        request.decided_by_id = officer.id
        request.decided_at = now()
        request.decision_reason = reason
        request.self_approved = stands.own
        request.status = "approved"
    session.flush()
    session.expire(request, ["approvals", "decided_by", "authority", "profile_version"])
    audit.record(
        session,
        actor=actor,
        action="request.approve",
        target=target(request),
        details={
            "profile": profile.name,
            "version": version,
            "authority": found.authority.name,
            "self_approved": stands.own,
            "opened_account": stands.opened,
            "approval": given,
            "approvals_required": request.approvals_required,
            # What the signer looks for before it counts this approval (ADR 0041).
            "round": request.round,
            "officer_id": officer.id,
            "decision_sha256": request.decision_sha256(),
        },
    )


def send(session: Session, request: CertificateRequest) -> bool:
    """Ask the signer to issue an approved request; safe to repeat.

    Args:
        session: The database session.
        request: The request, approved and committed.

    Returns:
        Whether the signer's queue took it.
    """
    if request.status != "approved" or request.authority is None:
        return False
    key_store = served_by(session, request.authority)
    if not key_store:
        return False
    try:
        get_queue(SIGNER_QUEUE_PREFIX + key_store).enqueue(
            ISSUE_JOB, request.id, job_timeout=300, result_ttl=86400, failure_ttl=86400
        )
    except RedisError:
        current_app.logger.exception("request %d: the signer's queue is out of reach", request.id)
        return False
    return True


def resend(session: Session, request: CertificateRequest, *, actor: str) -> bool:
    """Record that someone sends an approved request again, commit, then send it.

    Nothing is recorded when there is nothing to send: a request that is not
    approved, or no signer serving its CA. A queue out of reach is recorded
    as a failure.

    Args:
        session: The database session; committed here, before the job is queued.
        request: The request.
        actor: Who sends it.

    Returns:
        Whether the signer's queue took it.
    """
    if (
        request.status != "approved"
        or request.authority is None
        or not served_by(session, request.authority)
    ):
        return False
    audit.record(
        session, actor=actor, action="request.send", outcome="requested", target=target(request)
    )
    session.commit()
    if send(session, request):
        return True
    audit.record(
        session, actor=actor, action="request.send", outcome="failed", target=target(request)
    )
    session.commit()
    return False


def stalled(session: Session, key_store: str, limit: int = 100) -> list[CertificateRequest]:
    """The approved requests a signer has not signed yet, for a while.

    Args:
        session: The database session.
        key_store: The signer's key store.
        limit: How many at most, the oldest first.

    Returns:
        Those approved between :data:`RESUME_WITHIN` and :data:`RESUME_AFTER`
        ago, for its keys.
    """
    query = (
        select(CertificateRequest)
        .join(CertificateAuthority, CertificateRequest.authority_id == CertificateAuthority.id)
        .join(SignerKey, SignerKey.public_key_sha256 == CertificateAuthority.public_key_sha256)
        .where(
            CertificateRequest.status == "approved",
            SignerKey.key_store == key_store,
            func.coalesce(CertificateRequest.decided_at, CertificateRequest.created).between(
                func.now() - RESUME_WITHIN, func.now() - RESUME_AFTER
            ),
        )
        .order_by(CertificateRequest.id)
        .limit(limit)
    )
    return list(session.scalars(query))


def reject(
    session: Session, request: CertificateRequest, officer: User, *, actor: str, reason: str
) -> None:
    """Reject a request.

    Args:
        session: The database session; the caller commits.
        request: The request.
        officer: Who rejects it.
        actor: The same, for the audit log.
        reason: Why; the subscriber reads it.

    Raises:
        RegistrationError: If there is no reason, or nothing to decide.
    """
    reason = _check_text(reason)
    if not reason:
        raise RegistrationError("reason", "say why")
    _lock(session, request, DECIDABLE)
    _require_decider(session, request, officer)
    request.status = "rejected"
    request.decided_by_id = officer.id
    request.decided_at = now()
    request.decision_reason = reason
    session.flush()
    session.expire(request, ["decided_by"])
    audit.record(session, actor=actor, action="request.reject", target=target(request))


def cancel(session: Session, request: CertificateRequest, *, actor: str) -> None:
    """Withdraw a request before the signer signs it.

    Args:
        session: The database session; the caller commits.
        request: The request.
        actor: Who withdraws it.

    Raises:
        RegistrationError: If it was rejected, signed or withdrawn already.
    """
    _lock(session, request, CANCELLABLE)
    request.status = "cancelled"
    session.flush()
    audit.record(session, actor=actor, action="request.cancel", target=target(request))


def start_over(session: Session, user: User, *, actor: str, reset: bool = False) -> list[int]:
    """Send back for approval the requests an account can no longer stand for.

    An officer disabled, reset or no longer an officer: the requests waiting
    with their approval in the current round. A subscriber disabled: their
    requests waiting. Everyone approves these again, in a new round, as after
    a refusal of the signer, which checks again the accounts' state and roles
    before it signs, though not the resets.

    Args:
        session: The database session; the caller commits.
        user: The account, as changed.
        actor: Who changed it, for the audit log.
        reset: Whether its credentials were just removed.

    Returns:
        The numbers of the requests sent back, for whoever changed the account.
    """
    approved_by = (
        select(RequestApproval.request_id)
        .where(RequestApproval.officer_id == user.id)
        .where(RequestApproval.round == CertificateRequest.round)
        .where(RequestApproval.request_id == CertificateRequest.id)
        .exists()
    )
    concerned: list[ColumnElement[bool]] = []
    if reset or not user.active or RA not in user.role_names:
        concerned.append(approved_by)
    if not user.active:
        concerned.append(CertificateRequest.requester_id == user.id)
    if not concerned:
        return []
    # All locked at once, in one order, before the audit head is: the
    # signer and the officers lock a request first, then the head.
    found = session.scalars(
        select(CertificateRequest)
        .where(CertificateRequest.status.in_(WAITING), or_(*concerned))
        .order_by(CertificateRequest.id)
        .with_for_update()
        .execution_options(populate_existing=True)
    ).all()
    for request in found:
        request.round += 1
        request.status = "pending"
        request.profile_version_id = None
        request.decided_by_id = None
        request.decided_at = None
        request.decision_reason = ""
        request.self_approved = False
    session.flush()
    for request in found:
        session.expire(request, ["approvals", "decided_by", "profile_version"])
        audit.record(
            session,
            actor=actor,
            action="request.start-over",
            target=target(request),
            details={"account": user.username, "round": request.round},
        )
    return [request.id for request in found]


def revoke(session: Session, certificate: Certificate, *, actor: str, reason: str) -> None:
    """Revoke a certificate, for good.

    Args:
        session: The database session; the caller commits.
        certificate: The certificate.
        actor: Who revokes it.
        reason: One of :data:`REVOCATION_REASONS`.

    Raises:
        RegistrationError: If it is revoked or expired already.
    """
    if reason not in REVOCATION_REASONS:
        raise RegistrationError("revocation-reason", "choose a reason")
    session.refresh(certificate, with_for_update=True)
    if certificate.state != "valid":
        raise RegistrationError(certificate.state, f"the certificate is {certificate.state}")
    certificate.revoked_at = now()
    certificate.revocation_reason = reason
    certificate.revoked_by = actor
    settled = _report(session, certificate, actor) if reason == KEY_COMPROMISE else []
    waiting = session.scalars(
        select(RevocationRequest)
        .where(
            RevocationRequest.certificate_id == certificate.id,
            RevocationRequest.status == "pending",
        )
        .with_for_update()
    ).first()
    if waiting is not None:
        _settle(waiting, "accepted", actor)
    session.flush()
    session.expire(certificate, ["revocation_requests"])
    audit.record(
        session,
        actor=actor,
        action="certificate.revoke",
        target=f"certificate:{certificate.serial}",
        details={
            "reason": reason,
            "authority": certificate.authority.name,
            **({"revocation_request": waiting.id} if waiting is not None else {}),
            **({"revocation_requests": settled} if settled else {}),
        },
    )


def report_compromise(session: Session, certificate: Certificate, *, actor: str) -> None:
    """Report the key of a certificate revoked or expired already as compromised.

    A revoked certificate's reason becomes a key compromise (RFC 5280,
    5.3.1), with the date it had; its OCSP answers are made again. No other
    certificate is signed for the key from then on.

    Args:
        session: The database session; the caller commits, then announces
            the CA's publication.
        certificate: The certificate.
        actor: Who reports it.

    Raises:
        RegistrationError: If the certificate is still valid (revoke it for a
            key compromise instead), or says so already.
    """
    session.refresh(certificate, with_for_update=True)
    if certificate.state == "valid":
        raise RegistrationError("valid", "revoke the certificate for a key compromise")
    if certificate.revocation_reason == KEY_COMPROMISE or (
        certificate.revoked_at is None
        and _compromised(session, certificate.request.public_key_sha256)
    ):
        raise RegistrationError("reported", "the key is reported as compromised already")
    before = certificate.revocation_reason
    if certificate.revoked_at is not None:
        certificate.revocation_reason = KEY_COMPROMISE
        # Still true ("revoked"), served for an hour more at most, and due:
        # the signer answers again, with the new reason.
        session.execute(
            update(OCSPResponse)
            .where(OCSPResponse.certificate_id == certificate.id)
            .values(next_update=func.least(OCSPResponse.next_update, func.now() + RENEW_WITHIN))
        )
    settled = _report(session, certificate, actor)
    session.flush()
    audit.record(
        session,
        actor=actor,
        action="certificate.key-compromise",
        target=f"certificate:{certificate.serial}",
        details={
            "authority": certificate.authority.name,
            "reason_before": before,
            **({"revocation_requests": settled} if settled else {}),
        },
    )


def key_compromised(session: Session, certificate: Certificate) -> bool:
    """Whether a certificate's key is reported as compromised.

    Args:
        session: The database session.
        certificate: The certificate.

    Returns:
        True if it is.
    """
    return _compromised(session, certificate.request.public_key_sha256)


def same_key_valid(session: Session, certificate: Certificate, officer: User) -> list[Certificate]:
    """Other valid certificates of the same key, among those an officer may see.

    Args:
        session: The database session.
        certificate: The certificate.
        officer: Who looks.

    Returns:
        The certificates, the oldest first.
    """
    query = (
        select(Certificate)
        .join(CertificateRequest, Certificate.request_id == CertificateRequest.id)
        .where(
            CertificateRequest.public_key_sha256 == certificate.request.public_key_sha256,
            Certificate.id != certificate.id,
            Certificate.revoked_at.is_(None),
            Certificate.not_after > func.now(),
            officers.may_see(officer, in_progress=False),
        )
        .order_by(Certificate.id)
    )
    return list(session.scalars(query))


def _valid_of_listed_keys() -> Any:
    return (
        select(Certificate)
        .join(CertificateRequest, Certificate.request_id == CertificateRequest.id)
        .join(
            CompromisedKey,
            CompromisedKey.public_key_sha256 == CertificateRequest.public_key_sha256,
        )
        .where(Certificate.revoked_at.is_(None), Certificate.not_after > func.now())
    )


def compromised_valid(session: Session, officer: User, limit: int = 20) -> list[Certificate]:
    """Valid certificates of an officer's profiles whose key is reported as compromised.

    Args:
        session: The database session.
        officer: Who looks.
        limit: How many at most.

    Returns:
        The certificates, the oldest first: each is to be revoked.
    """
    query = _valid_of_listed_keys().where(officers.may_see(officer, in_progress=False))
    return list(session.scalars(query.order_by(Certificate.id).limit(limit)))


def same_key_elsewhere(session: Session, certificate: Certificate, officer: User) -> int:
    """How many valid certificates of the same key are under profiles not the officer's.

    Args:
        session: The database session.
        certificate: The certificate.
        officer: Who looks.

    Returns:
        Their number: the officers of their profiles, alerted, revoke them.
    """
    query = (
        select(func.count())
        .select_from(Certificate)
        .join(CertificateRequest, Certificate.request_id == CertificateRequest.id)
        .where(
            CertificateRequest.public_key_sha256 == certificate.request.public_key_sha256,
            Certificate.id != certificate.id,
            Certificate.revoked_at.is_(None),
            Certificate.not_after > func.now(),
            ~officers.may_see(officer, in_progress=False),
        )
    )
    return session.scalar(query) or 0


def revoke_same_key(
    session: Session, certificate: Certificate, officer: User, *, actor: str
) -> list[Certificate]:
    """Revoke, for a key compromise, the other valid certificates of a compromised key.

    Args:
        session: The database session; the caller commits, then announces
            the publication of their CAs.
        certificate: A certificate whose key is listed as compromised.
        officer: Who revokes them: only those they may see.
        actor: The same, for the audit log.

    Returns:
        The certificates revoked.

    Raises:
        RegistrationError: If the key is not reported as compromised.
    """
    if not _compromised(session, certificate.request.public_key_sha256):
        raise RegistrationError("not-reported", "the key is not reported as compromised")
    revoked = []
    for other in same_key_valid(session, certificate, officer):
        try:
            revoke(session, other, actor=actor, reason=KEY_COMPROMISE)
        except RegistrationError as exc:
            if exc.code not in {"revoked", "expired"}:
                raise
            continue  # revoked or expired meanwhile
        revoked.append(other)
    return revoked


def _settle(request: RevocationRequest, status: str, actor: str, reason: str = "") -> None:
    request.status = status
    request.decided_by = actor
    request.decided_at = now()
    request.decision_reason = reason


def decided_by_nobody(session: Session, certificate: Certificate) -> bool:
    """Whether no active officer is attached to a certificate's profile now.

    Args:
        session: The database session.
        certificate: The certificate.

    Returns:
        True if nobody can decide on its revocation requests.
    """
    return not officers.attached(session, certificate.request.profile)


def unattended_revocations(session: Session) -> list[RevocationRequest]:
    """The revocation requests waiting with no active officer to decide on them.

    Args:
        session: The database session.

    Returns:
        Those of valid certificates, or of expired ones whose key leaked and
        is not reported yet, the oldest first: the CA administrators attach an officer to their
        profiles.
    """
    query = (
        select(RevocationRequest)
        .join(Certificate, RevocationRequest.certificate_id == Certificate.id)
        .where(
            RevocationRequest.status == "pending",
            Certificate.revoked_at.is_(None),
            _still_to_report(),
        )
        .order_by(RevocationRequest.id)
    )
    query = query.options(
        joinedload(RevocationRequest.certificate)
        .joinedload(Certificate.request)
        .joinedload(CertificateRequest.profile)
    )
    nobody: dict[int, bool] = {}
    found = []
    for asked in session.scalars(query):
        profile = asked.certificate.request.profile
        if profile.id not in nobody:
            nobody[profile.id] = not officers.attached(session, profile)
        if nobody[profile.id]:
            found.append(asked)
    return found


def ask_revocation(
    session: Session, certificate: Certificate, *, actor: str, reason: str, comment: str = ""
) -> RevocationRequest:
    """Ask the registration officers to revoke a certificate.

    Args:
        session: The database session; the caller commits.
        certificate: The subscriber's certificate.
        actor: The subscriber, for the audit log.
        reason: One of :data:`REVOCATION_REASONS`.
        comment: A word for the officers.

    Returns:
        The request, waiting for an officer.

    Raises:
        RegistrationError: If there is nothing to revoke, or they asked
            already.
    """
    if reason not in REVOCATION_REASONS:
        raise RegistrationError("revocation-reason", "choose a reason")
    comment = _check_text(comment)
    session.refresh(certificate, with_for_update=True)
    if certificate.state != "valid":
        raise RegistrationError(certificate.state, f"the certificate is {certificate.state}")
    if any(r.status == "pending" for r in certificate.revocation_requests):
        raise RegistrationError("already-asked", "you asked already: an officer will decide")
    request = RevocationRequest(certificate_id=certificate.id, reason=reason, comment=comment)
    request.status = "pending"
    request.decision_reason = ""
    session.add(request)
    session.flush()
    session.expire(certificate, ["revocation_requests"])
    audit.record(
        session,
        actor=actor,
        action="revocation.request",
        target=f"certificate:{certificate.serial}",
        details={"revocation_request": request.id, "reason": reason},
    )
    return request


def refuse_revocation(
    session: Session, request: RevocationRequest, *, actor: str, reason: str
) -> None:
    """Leave a certificate valid although its owner asked to revoke it.

    Args:
        session: The database session; the caller commits.
        request: The request.
        actor: The officer, for the audit log.
        reason: Why; the subscriber reads it.

    Raises:
        RegistrationError: If there is no reason, or it was decided already.
    """
    reason = _check_text(reason)
    if not reason:
        raise RegistrationError("reason", "say why")
    session.refresh(request, with_for_update=True)
    if request.status != "pending":
        raise RegistrationError("status", f"the request is {request.status}")
    _settle(request, "refused", actor, reason)
    session.flush()
    audit.record(
        session,
        actor=actor,
        action="revocation.refuse",
        target=f"certificate:{request.certificate.serial}",
        details={"revocation_request": request.id},
    )


def revocation_requests(
    session: Session, officer: User, *, after: int = 0, limit: int | None = None
) -> list[RevocationRequest]:
    """The revocation requests an officer can decide on, the oldest first.

    Args:
        session: The database session.
        officer: The officer.
        after: Only the requests with a larger number.
        limit: The most requests; all of them when None.

    Returns:
        Those waiting, for certificates of their profiles that are still
        valid, or expired when the subscriber said the key leaked and it is
        not reported yet.
    """
    query = (
        select(RevocationRequest)
        .join(Certificate, RevocationRequest.certificate_id == Certificate.id)
        .join(CertificateRequest, Certificate.request_id == CertificateRequest.id)
        # Loaded with the list, not row by row.
        .options(
            contains_eager(RevocationRequest.certificate).contains_eager(Certificate.request),
            contains_eager(RevocationRequest.certificate).joinedload(Certificate.owner),
        )
        .where(
            RevocationRequest.status == "pending",
            _still_to_report(),
            officers.may_see(officer, in_progress=False),
            RevocationRequest.id > after,
        )
    )
    return list(session.scalars(query.order_by(RevocationRequest.id).limit(limit)))


def same_key(
    session: Session, request: CertificateRequest, officer: User
) -> list[CertificateRequest]:
    """Other requests made with the same key.

    Args:
        session: The database session.
        request: The request.
        officer: Who looks: only requests they may see are listed.

    Returns:
        The requests, the newest first: a renewal, or a copied key.
    """
    query = select(CertificateRequest).where(
        CertificateRequest.public_key_sha256 == request.public_key_sha256,
        CertificateRequest.id != request.id,
        officers.may_see(officer),
    )
    return list(session.scalars(query.order_by(CertificateRequest.id.desc()).limit(10)))


def requests(
    session: Session,
    *,
    requester: User | None = None,
    officer: User | None = None,
    status: str = "",
    before: int | None = None,
    limit: int = 50,
) -> list[CertificateRequest]:
    """List requests, the newest first.

    Args:
        session: The database session.
        requester: Only this subscriber's.
        officer: Only those this registration officer may see.
        status: Only those in this state; ``open`` for those an officer is
            to decide on, waiting or refused by the signer.
        before: Only those with a smaller number.
        limit: How many at most.

    Returns:
        The requests.
    """
    # Loaded with the list, not row by row.
    query: Any = select(CertificateRequest).options(
        selectinload(CertificateRequest.approvals), selectinload(CertificateRequest.certificate)
    )
    if requester is not None:
        query = query.where(CertificateRequest.requester_id == requester.id)
    if officer is not None:
        query = query.where(officers.may_see(officer))
    if status == OPEN:
        query = query.where(CertificateRequest.status.in_(DECIDABLE))
    elif status:
        query = query.where(CertificateRequest.status == status)
    if before is not None:
        query = query.where(CertificateRequest.id < before)
    return list(session.scalars(query.order_by(CertificateRequest.id.desc()).limit(limit)))


def open_count(session: Session, officer: User) -> int:
    """How many requests an officer may see are to be decided on.

    Args:
        session: The database session.
        officer: The officer.

    Returns:
        Those waiting or refused by the signer.
    """
    query = select(func.count()).where(
        CertificateRequest.status.in_(DECIDABLE), officers.may_see(officer)
    )
    return session.scalar(query) or 0


def find_request(session: Session, number: int, officer: User) -> CertificateRequest | None:
    """A request, if an officer may see it.

    Args:
        session: The database session.
        number: The request's number.
        officer: Who looks.

    Returns:
        The request, or None.
    """
    query = select(CertificateRequest).where(
        CertificateRequest.id == number, officers.may_see(officer)
    )
    return session.scalars(query).first()


def find_certificate(session: Session, number: int, officer: User) -> Certificate | None:
    """A certificate, if it was issued under one of an officer's profiles.

    Args:
        session: The database session.
        number: The certificate's number.
        officer: Who looks.

    Returns:
        The certificate, or None.
    """
    query = (
        select(Certificate)
        .join(CertificateRequest, Certificate.request_id == CertificateRequest.id)
        .where(Certificate.id == number, officers.may_see(officer, in_progress=False))
    )
    return session.scalars(query).first()


def certificates(
    session: Session,
    *,
    owner: User | None = None,
    officer: User | None = None,
    before: int | None = None,
    limit: int = 50,
    text: str = "",
) -> list[Certificate]:
    """List certificates, the newest first.

    Args:
        session: The database session.
        owner: Only this subscriber's.
        officer: Only those issued under this registration officer's profiles.
        before: Only those with a smaller number.
        limit: How many at most.
        text: Only those whose subject, serial number or owner contains this.

    Returns:
        The certificates.
    """
    query: Any = select(Certificate).options(selectinload(Certificate.request))
    if owner is not None:
        query = query.where(Certificate.owner_id == owner.id)
    if officer is not None:
        query = query.join(
            CertificateRequest, Certificate.request_id == CertificateRequest.id
        ).where(officers.may_see(officer, in_progress=False))
    if before is not None:
        query = query.where(Certificate.id < before)
    if text:
        query = query.join(User, Certificate.owner_id == User.id).where(
            Certificate.subject.icontains(text, autoescape=True)
            | Certificate.serial.icontains(text.replace(":", ""), autoescape=True)
            | User.username.icontains(text, autoescape=True)
        )
    return list(session.scalars(query.order_by(Certificate.id.desc()).limit(limit)))


def chain(certificate: Certificate) -> list[bytes]:
    """The certificate and the CAs above it, without the root.

    Args:
        certificate: The certificate.

    Returns:
        Certificates in DER, the end entity's first.
    """
    found = [certificate.certificate]
    ca: CertificateAuthority | None = certificate.authority
    while ca is not None and not ca.is_root:
        found.append(ca.certificate)
        ca = ca.parent
    return found
