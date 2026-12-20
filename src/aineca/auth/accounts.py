# SPDX-License-Identifier: GPL-3.0-or-later
"""Account operations shared by the web pages, the API and the command line.

Each operation that changes an account records it in the audit chain, in the
caller's transaction; the caller commits.
"""

from __future__ import annotations

import datetime
import hashlib
import re
import secrets
from collections.abc import Iterable
from typing import Any, Final, Literal

from sqlalchemy import Select, delete, event, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from aineca import audit, inputs, mail
from aineca.audit import chain, personal
from aineca.auth import locks, passwords
from aineca.auth.roles import ADMIN, CA, RA, ROLES, SUBSCRIBER
from aineca.models.audit import AuditEntry
from aineca.models.auth import (
    AccountOpening,
    CertificateChallenge,
    User,
    UserRole,
    WebSession,
    describe,
)

USERNAME: Final = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
SETUP_HOURS: Final = 72
MAX_SECRET_LENGTH: Final = 100
# An empty hash: no password is set, and none can match.
NO_PASSWORD: Final = ""
# Who agreed to make a CA administrator, or to reset one: the server's
# operator, through aineca-manage, or a second CA administrator, through the
# proposal with this number (:mod:`aineca.nominations`).
Agreement = Literal["server"] | int
# Where the entries that make or reset a CA administrator wait for the commit,
# to be told to the CA administrators (:mod:`aineca.nominations`).
TOLD: Final = "aineca.ca-admin-entries"


class AccountError(ValueError):
    """Raised for a change that is refused; ``code`` names the reason."""

    def __init__(self, code: str, message: str) -> None:
        """Create the error.

        Args:
            code: A short reason, such as ``exists`` or ``last-admin``.
            message: The explanation.
        """
        super().__init__(message)
        self.code = code


def target(user: User | str) -> str:
    """The audit target naming an account.

    Args:
        user: The account or its user name.

    Returns:
        ``user:<name>``.
    """
    return f"user:{user if isinstance(user, str) else user.username}"


def find(session: Session, username: str) -> User | None:
    """The account with this user name.

    Args:
        session: The database session.
        username: The user name, in any case.

    Returns:
        The account, or None.
    """
    username = username.strip().lower()
    if not USERNAME.fullmatch(username):
        return None
    return session.scalars(select(User).where(User.username == username)).first()


def _display_name(text: str) -> str:
    try:
        return inputs.line(text, inputs.TITLE)
    except inputs.InputError as exc:
        raise AccountError("display-name", f"the display name is refused: {exc}") from None


def _email(text: str) -> str:
    if not text.strip():
        return ""
    found = mail.normalise(text)
    if found is None:
        raise AccountError("email", "this is not an e-mail address")
    return found


# The constraint that keeps user names unique (models' naming convention).
USERNAME_TAKEN: Final = "uq_users_username"
CONFIRMED_EMAIL_TAKEN: Final = "uq_users_confirmed_email"


def _constraint(error: IntegrityError) -> str | None:
    diag = getattr(error.orig, "diag", None)
    return getattr(diag, "constraint_name", None)


def _check_roles(roles: Iterable[str]) -> list[str]:
    chosen = sorted(set(roles))
    unknown = [role for role in chosen if role not in ROLES]
    if unknown:
        raise AccountError("role", f"unknown role: {', '.join(unknown)}")
    return chosen


def _need_agreement(agreement: Agreement | None, what: str) -> None:
    """Refuse to make or reset a CA administrator without an agreement (A2-H3)."""
    if agreement is None:
        raise AccountError(
            "ca-agreement",
            f"{what} needs the server (aineca-manage) or a second CA administrator's agreement",
        )


def _ca_admin(change: str, agreement: Agreement | None) -> dict[str, Any]:
    """What the entry that makes or resets a CA administrator adds to its details."""
    return {"ca_admin": change, **({"proposal": agreement} if isinstance(agreement, int) else {})}


def tell_ca_admins(session: Session, entry: AuditEntry) -> None:
    """Have the CA administrators told of an entry by e-mail, once it is committed.

    Nothing is sent when AINECA sends no e-mail; the pages show it anyway.

    Args:
        session: The database session, in the entry's transaction.
        entry: The entry.
    """
    if mail.ready(session):
        session.info.setdefault(TOLD, []).append((entry.seq, entry.hash.hex()))


@event.listens_for(Session, "after_commit")
def _after_commit(session: Session) -> None:
    entries = session.info.pop(TOLD, None)
    if entries:
        from aineca import nominations  # noqa: PLC0415  (it builds on accounts)

        nominations.queue_notices(entries)


@event.listens_for(Session, "after_rollback")
def _after_rollback(session: Session) -> None:
    session.info.pop(TOLD, None)


def _hold_admins(session: Session) -> None:
    """Lock the administrators' rows until the commit, always in the same order."""
    session.execute(
        select(User.id)
        .join(UserRole)
        .where(UserRole.role == ADMIN)
        .order_by(User.id)
        .with_for_update(of=User, key_share=True)
    )


def _active_admins(session: Session) -> int:
    """Count the active administrators, holding their rows until the commit.

    Two administrators removed at the same moment would otherwise each see
    the other one left. Held, the second change waits for the first; it then
    counts in a statement of its own, which sees what the first one did.
    """
    _hold_admins(session)
    counted = session.scalar(
        select(func.count(User.id))
        .join(UserRole)
        .where(User.active.is_(True), UserRole.role == ADMIN)
    )
    return int(counted or 0)


def end_sessions(session: Session, user: User) -> None:
    """End every session of an account, on the server too; the caller commits.

    Args:
        session: The database session.
        user: The account.
    """
    user.session_epoch += 1
    session.execute(delete(WebSession).where(WebSession.user_id == user.id))
    # A proof started in one of them ends with it.
    session.execute(delete(CertificateChallenge).where(CertificateChallenge.user_id == user.id))


def new_setup_secret(user: User, hours: int = SETUP_HOURS, *, by_hand: bool = True) -> str:
    """Give the account a new one-time setup link secret.

    Args:
        user: The account.
        hours: How long the link works.
        by_hand: Whether a person hands it over, rather than an e-mail.

    Returns:
        The secret, to put in the link; only its hash is kept.
    """
    secret = secrets.token_urlsafe(32)
    user.setup_hash = hashlib.sha256(secret.encode()).digest()
    user.setup_expires = chain.now() + datetime.timedelta(hours=hours)
    user.setup_by_hand = by_hand
    return secret


def handed_over(user: User) -> bool:
    """Whether the account holds a setup link handed over that still works.

    Args:
        user: The account.

    Returns:
        True while such a link works: none goes by e-mail meanwhile.
    """
    return (
        user.setup_by_hand
        and user.setup_hash is not None
        and user.setup_expires is not None
        and user.setup_expires > chain.now()
    )


def find_by_setup_secret(session: Session, secret: str) -> User | None:
    """The account a setup link opens.

    Args:
        session: The database session.
        secret: The secret from the link.

    Returns:
        The account, or None if the link is unknown, used or expired.
    """
    if not secret or len(secret) > MAX_SECRET_LENGTH:
        return None
    digest = hashlib.sha256(secret.encode()).digest()
    user = session.scalars(select(User).where(User.setup_hash == digest)).first()
    if user is None or user.setup_expires is None or user.setup_expires <= chain.now():
        return None
    return user if user.active else None


def by_name(query: Select[Any], *, after: str = "", limit: int | None = None) -> Select[Any]:
    """Order a list of accounts by user name, one page of it.

    Args:
        query: The accounts.
        after: Only the names after this one.
        limit: The most accounts; all of them when None.

    Returns:
        The query, ordered and cut to the page.
    """
    if after:
        query = query.where(User.username > after)
    query = query.order_by(User.username)
    return query if limit is None else query.limit(limit)


def create(
    session: Session,
    *,
    actor: str,
    username: str,
    roles: Iterable[str],
    display_name: str = "",
    email: str = "",
    opened_by: User | None = None,
    agreement: Agreement | None = None,
) -> tuple[User, str]:
    """Create an account, to be set up by its owner through a one-time link.

    Args:
        session: The database session.
        actor: Who creates it.
        username: Lower-case letters, digits, dot, dash and underscore.
        roles: Its roles.
        display_name: The name shown.
        email: An e-mail address, which nobody has checked.
        opened_by: The account of who creates it, if any: it gets the link.
        agreement: Who agreed, for an account created a CA administrator.

    Returns:
        The account and its setup link secret.

    Raises:
        AccountError: If the name is invalid or taken, a role unknown, the
            address confirmed by another account, or the CA administrator
            role asked for without an agreement.
    """
    chosen = _check_roles(roles)
    if CA in chosen:
        _need_agreement(agreement, "making a CA administrator")
    username = username.strip().lower()
    if not USERNAME.fullmatch(username):
        raise AccountError("username", "invalid user name")
    if find(session, username) is not None:
        raise AccountError("exists", "this user name is taken")
    typed = _email(email)
    if _confirmed_elsewhere(session, None, typed):
        raise AccountError("email-taken", "another account has confirmed this address")
    user = User(
        username=username,
        display_name=_display_name(display_name),
        email=typed,
        active=True,
        password_hash=NO_PASSWORD,
        session_epoch=0,
        roles=[UserRole(role=role) for role in chosen],
    )
    secret = new_setup_secret(user)
    try:
        # The same name created twice at once: the second is told it is taken.
        with session.begin_nested():
            session.add(user)
            session.flush()
    except IntegrityError as exc:
        if _constraint(exc) != USERNAME_TAKEN:
            raise
        raise AccountError("exists", "this user name is taken") from None
    _opened(session, user, opened_by)
    details = personal.apart(session, "user.create", describe(user), user_id=user.id)
    if CA in chosen:
        details |= _ca_admin("named", agreement)
    entry = audit.record(
        session, actor=actor, action="user.create", target=target(user), details=details
    )
    if CA in chosen:
        tell_ca_admins(session, entry)
    return user, secret


def update(
    session: Session,
    user: User,
    *,
    actor: str,
    acting_user: User | None,
    roles: Iterable[str] | None = None,
    active: bool | None = None,
    display_name: str | None = None,
    email: str | None = None,
    agreement: Agreement | None = None,
) -> dict[str, Any]:
    """Change an account's roles, state or names.

    The last active administrator cannot lose the role or be disabled, and
    nobody can disable their own account, so that AINECA always keeps
    someone able to manage accounts. Nobody changes their own roles, and
    the CA administrator role is given only with an agreement (A2-H3).
    Requests the account can no longer stand for, as officer or subscriber,
    go back for approval (:func:`aineca.registration.start_over`).

    Args:
        session: The database session.
        user: The account.
        actor: Who changes it.
        acting_user: The account of who changes it, if any.
        roles: The new roles, or None to keep them.
        active: The new state, or None to keep it.
        display_name: The new display name, or None.
        email: The new e-mail address, or None.
        agreement: Who agreed, when the account becomes a CA administrator.

    Returns:
        The fields that changed, before and after, and under
        ``requests_sent_back`` the numbers of the requests sent back.

    Raises:
        AccountError: If the change is refused.
    """
    # Locked, so that no one attaches it to a profile while it loses the role.
    _lock(session, user)
    before = describe(user)
    was = (user.active, RA in user.role_names, CA in user.role_names, ADMIN in user.role_names)
    roles_before, address_before = set(user.role_names), user.email.lower()
    named = roles is not None and _change_roles(session, user, roles, acting_user, agreement)
    if active is not None and active != user.active:
        if not active and acting_user is not None and acting_user.id == user.id:
            raise AccountError("self", "you cannot disable your own account")
        if not active and ADMIN in user.role_names and _active_admins(session) <= 1:
            raise AccountError("last-admin", "this is the last active administrator")
        user.active = active
        if not active:
            end_sessions(session, user)
    if display_name is not None:
        user.display_name = _display_name(display_name)
    if email is not None and email.strip() != user.email:
        typed = _email(email)
        if _confirmed_elsewhere(session, user, typed):
            raise AccountError("email-taken", "another account has confirmed this address")
        # The same address in other letter case stays the one its owner proved.
        if typed.lower() != user.email.lower():
            # Whoever typed it is not its owner, who has proved nothing yet.
            user.email_verified = None
        user.email = typed
    withdrawn = _withdraw_mailed_link(user, roles_before, address_before)
    session.flush()
    after = describe(user)
    changes: dict[str, Any] = {
        name: {"before": before[name], "after": after[name]}
        for name in after
        if before[name] != after[name]
    }
    changes.update(_leave_duties(session, user, was, actor=actor))
    changes.update({"setup_link": "withdrawn"} if withdrawn else {})
    if changes:
        details = personal.apart(session, "user.update", changes, user_id=user.id)
        if named:
            details |= _ca_admin("named", agreement)
        entry = audit.record(
            session, actor=actor, action="user.update", target=target(user), details=details
        )
        if named:
            tell_ca_admins(session, entry)
    return changes


def _change_roles(
    session: Session,
    user: User,
    roles: Iterable[str],
    acting_user: User | None,
    agreement: Agreement | None,
) -> bool:
    """Give an account these roles, if allowed.

    Returns:
        Whether it became a CA administrator.

    Raises:
        AccountError: If the change is refused.
    """
    chosen, before = _check_roles(roles), set(user.role_names)
    if acting_user is not None and acting_user.id == user.id and set(chosen) != before:
        raise AccountError("self-roles", "you cannot change your own roles")
    named = CA in chosen and CA not in before
    if named:
        _need_agreement(agreement, "making a CA administrator")
    losing_admin = ADMIN in before and ADMIN not in chosen
    if losing_admin and user.active and _active_admins(session) <= 1:
        raise AccountError("last-admin", "this is the last active administrator")
    kept = [role for role in user.roles if role.role in chosen]
    added = [UserRole(role=name) for name in chosen if name not in before]
    user.roles = kept + added
    return named


def _lock(session: Session, user: User) -> None:
    """Lock an account's row and read it again, keeping what was not written yet.

    An administrator's row is locked with all the others first, in the order
    :func:`_active_admins` uses, so that two changes to administrators wait
    for each other instead of each holding a row the other needs.
    """
    session.flush()
    if ADMIN in user.role_names:
        _hold_admins(session)
    session.refresh(user, with_for_update=True)


def _leave_duties(
    session: Session, user: User, was: tuple[bool, bool, bool, bool], *, actor: str
) -> dict[str, Any]:
    """Undo what an account stood for, once disabled or no longer an officer.

    Args:
        session: The database session; the caller commits.
        user: The account, changed.
        was: Whether it was active, an officer, a CA administrator and an
            administrator, before.
        actor: Who changed it.

    Returns:
        What changed, for the audit log: the profiles it no longer decides
        on, the requests that go back for approval, and the proposals to
        two CA administrators it made that end.
    """
    found: dict[str, Any] = {}
    disabled = was[0] and not user.active
    no_longer_ca = was[2] and CA not in user.role_names
    no_longer_admin = was[3] and ADMIN not in user.role_names
    ending = disabled or no_longer_ca or no_longer_admin
    if ending:
        _hold_proposals(session, user)
    no_longer_officer = was[1] and RA not in user.role_names
    if no_longer_officer:
        detached = _detach(session, user)
        if detached:
            found["officer_of"] = detached
    if (was[0] and not user.active) or no_longer_officer:
        from aineca import registration  # noqa: PLC0415  (it builds on accounts)

        sent_back = registration.start_over(session, user, actor=actor)
        if sent_back:
            found["requests_sent_back"] = sent_back
    if ending:
        # Proposals about CAs and profiles go with the CA administrator role,
        # those about accounts with the administrator role, all when disabled.
        kinds = (
            None if disabled else _kinds(no_longer_ca=no_longer_ca, no_longer_admin=no_longer_admin)
        )
        found.update(_end_proposals(session, user, actor=actor, kinds=kinds))
    return found


def _kinds(*, no_longer_ca: bool, no_longer_admin: bool) -> frozenset[str]:
    from aineca import dual  # noqa: PLC0415  (it builds on accounts)

    return (dual.CA_KINDS if no_longer_ca else frozenset()) | (
        dual.ACCOUNT_KINDS if no_longer_admin else frozenset()
    )


def _hold_proposals(session: Session, user: User) -> None:
    """Lock the account's open proposals before anything is written to the audit log.

    An approval locks its proposal, then writes to the audit log: taken in
    the same order, the two wait for each other instead of deadlocking.
    """
    from aineca import dual  # noqa: PLC0415  (it builds on accounts)

    dual.hold_for(session, user)


def _end_proposals(
    session: Session, user: User, *, actor: str, kinds: frozenset[str] | None = None
) -> dict[str, Any]:
    """End the account's open proposals to a second CA administrator (ADR 0040)."""
    from aineca import dual  # noqa: PLC0415  (it builds on accounts)

    ended = dual.end_for(session, user, actor=actor, kinds=kinds)
    return {"proposals_ended": ended} if ended else {}


def _detach(session: Session, user: User) -> dict[str, Any]:
    """Detach a former officer from their profiles, so that the role alone gives nothing back.

    Args:
        session: The database session; the caller commits.
        user: The account that lost the officer's role.

    Returns:
        What it was attached to, for the audit log: profile names, and
        whether it was attached to every profile; empty if nothing.
    """
    from aineca.models.pki import Profile  # noqa: PLC0415  (models build on accounts)
    from aineca.models.ra import (  # noqa: PLC0415
        CertificateRequest,
        OfficerEverywhere,
        ProfileOfficer,
        RequestOfficer,
    )

    names = list(
        session.scalars(
            select(Profile.name)
            .join(ProfileOfficer, ProfileOfficer.profile_id == Profile.id)
            .where(ProfileOfficer.user_id == user.id)
            .order_by(Profile.name)
        )
    )
    everywhere = session.get(OfficerEverywhere, user.id) is not None
    session.execute(delete(ProfileOfficer).where(ProfileOfficer.user_id == user.id))
    session.execute(delete(OfficerEverywhere).where(OfficerEverywhere.user_id == user.id))
    # The requests filed while it was attached: it no longer decides on them either.
    open_requests = list(
        session.scalars(
            select(RequestOfficer.request_id)
            .join(CertificateRequest, RequestOfficer.request_id == CertificateRequest.id)
            .where(
                RequestOfficer.user_id == user.id,
                CertificateRequest.status.in_(("pending", "failed", "approved")),
            )
            .order_by(RequestOfficer.request_id)
        )
    )
    session.execute(
        delete(RequestOfficer).where(
            RequestOfficer.user_id == user.id, RequestOfficer.request_id.in_(open_requests)
        )
    )
    found: dict[str, Any] = {}
    if names:
        found["profiles"] = names
    if everywhere:
        found["every_profile"] = True
    if open_requests:
        found["requests"] = open_requests
    return found


def _confirmed_elsewhere(session: Session, user: User | None, email: str) -> bool:
    """Whether another account has confirmed this address, whatever its letter case.

    An address with a + part, such as ``ana+admin@example.org``, is another one.
    """
    if not email:
        return False
    query = select(User.id).where(
        func.lower(User.email) == email.lower(), User.email_verified.is_not(None)
    )
    if user is not None and user.id is not None:
        query = query.where(User.id != user.id)
    return session.scalar(query.limit(1)) is not None


def confirm_email(session: Session, user: User, *, actor: str, email: str) -> None:
    """Give an account an address that its owner proved to read.

    Args:
        session: The database session; the caller commits.
        user: The account.
        actor: Who proved it.
        email: The address.

    Raises:
        AccountError: If another account has confirmed this address.
    """
    if _confirmed_elsewhere(session, user, email):
        raise AccountError("email-taken", "another account has confirmed this address")
    before = describe(user)
    user.email = email
    user.email_verified = chain.now()
    user.confirmed_email = email
    try:
        session.flush()
    except IntegrityError as exc:
        if _constraint(exc) != CONFIRMED_EMAIL_TAKEN:
            raise
        # Confirmed by another account at the same moment.
        raise AccountError("email-taken", "another account has confirmed this address") from None
    after = describe(user)
    audit.record(
        session,
        actor=actor,
        action="user.email.confirm",
        target=target(user),
        details=personal.apart(
            session,
            "user.email.confirm",
            {
                name: {"before": before[name], "after": after[name]}
                for name in ("email", "email_verified")
                if before[name] != after[name]
            },
            user_id=user.id,
        ),
    )


def _withdraw_mailed_link(user: User, roles: set[str], address: str) -> bool:
    """Withdraw a setup link sent by e-mail once the address or the roles change.

    It went to the old address, which may be a typing mistake, or to an
    account that held a subscriber's rights only; whether its creator chose
    e-mail or its owner registered by themselves. A link handed over stays.

    Returns:
        Whether a link was withdrawn.
    """
    if user.setup_hash is None or user.setup_by_hand:
        return False
    if set(user.role_names) == roles and user.email.lower() == address:
        return False
    user.setup_hash = None
    user.setup_expires = None
    if set(user.role_names) != {SUBSCRIBER}:
        user.setup_by_mail = False
    return True


def _opened(session: Session, user: User, opened_by: User | None) -> None:
    """Note who got an account's setup link (:mod:`aineca.openings`)."""
    if opened_by is not None:
        session.add(AccountOpening(user_id=user.id, opened_by_id=opened_by.id))


def reset(
    session: Session,
    user: User,
    *,
    actor: str,
    opened_by: User | None = None,
    agreement: Agreement | None = None,
    setup_hash: bytes | None = None,
) -> str:
    """Remove every credential of an account and issue a setup link.

    For a lost security key or phone, or a credential that may have leaked:
    the password, second factors, API tokens and client certificates go,
    every session ends, and the owner sets the account up again. An
    officer's approvals of requests still waiting go too, as when the account
    is disabled (:func:`aineca.registration.start_over`).

    Args:
        session: The database session.
        user: The account.
        actor: Who resets it.
        opened_by: The account of who resets it, if any: it gets the link.
        agreement: Who agreed, for a CA administrator.
        setup_hash: The SHA-256 of a setup link given already, when its
            reset was proposed; a new link otherwise.

    A disabled account can be reset, so that leaked credentials go before
    it is enabled again; its link opens only once it is enabled.

    Returns:
        The new setup link secret, or an empty string with ``setup_hash``.

    Raises:
        AccountError: If the account is a CA administrator and nobody agreed.
    """
    _lock(session, user)
    ca_admin = CA in user.role_names
    if ca_admin:
        _need_agreement(agreement, "resetting a CA administrator")
    removed = {
        "webauthn": len(user.webauthn),
        "totp": user.totp is not None,
        "tokens": len(user.tokens),
        "certificates": len(user.certificates),
    }
    user.password_hash = NO_PASSWORD
    user.webauthn = []
    user.totp = None
    user.tokens = []
    user.certificates = []
    end_sessions(session, user)
    locks.forget_account(session, user.username)
    secret = new_setup_secret(user)
    if setup_hash is not None:
        user.setup_hash, secret = setup_hash, ""
    # Handed over: the owner no longer gets links by e-mail.
    user.setup_by_mail = False
    _opened(session, user, opened_by)
    session.flush()
    _hold_proposals(session, user)
    details: dict[str, Any] = {"removed": removed}
    if RA in user.role_names:
        from aineca import registration  # noqa: PLC0415  (it builds on accounts)

        sent_back = registration.start_over(session, user, actor=actor, reset=True)
        if sent_back:
            details["requests_sent_back"] = sent_back
    details.update(_end_proposals(session, user, actor=actor))
    if ca_admin:
        details |= _ca_admin("reset", agreement)
    entry = audit.record(
        session, actor=actor, action="user.reset", target=target(user), details=details
    )
    if ca_admin:
        tell_ca_admins(session, entry)
    return secret


def has_second_factor(user: User) -> bool:
    """Whether the account has a WebAuthn credential or a TOTP application."""
    return bool(user.webauthn) or user.totp is not None


def succeeded(user: User) -> None:
    """Note a sign-in.

    Args:
        user: The account.
    """
    user.last_login = chain.now()


def set_password(user: User, password: str) -> None:
    """Change the password, after the policy.

    Args:
        user: The account.
        password: The new password.

    Raises:
        passwords.PasswordPolicyError: If the policy refuses it.
    """
    passwords.check_policy(password, user.username)
    user.password_hash = passwords.hash_password(password)
