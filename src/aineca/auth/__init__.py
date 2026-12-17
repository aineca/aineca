# SPDX-License-Identifier: GPL-3.0-or-later
"""Who makes the request, and what they may do (ADR 0009, ADR 0027).

Web pages use a session opened by a password, then a second factor
(WebAuthn or TOTP), always. The REST API ignores the session cookie (it is
exempt from CSRF protection) and accepts an API token or, on the mTLS
listener only, a registered client certificate.

Every request goes through :func:`enforce`: the mTLS listener serves only the
API and the enrolment protocols; a blueprint is either public or needs a
signed-in account, and some blueprints need a permission; views add their
own with :func:`require`.
"""

from __future__ import annotations

import datetime
import functools
import hashlib
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Final, TypeVar, cast

from flask import Flask, abort, current_app, g, redirect, request, session, url_for
from sqlalchemy import delete, select
from werkzeug.wrappers import Response

from aineca import proxies
from aineca.audit import chain
from aineca.auth import mtls, tokens
from aineca.auth.roles import PERMISSIONS, permissions_of
from aineca.db import get_session
from aineca.models.auth import ClientCertificate, User, WebSession
from aineca.models.ra import Certificate

API_PREFIX: Final = "/api/v1/"
# Blueprints anyone may use.
PUBLIC_BLUEPRINTS: Final = frozenset(
    {
        "public",
        "signup",
        "authorities",
        "validation",
        "help",
        "ops",
        "protocols",
        "api",
        "health",
        "ca-certificates-api",
        "api-docs",
        "auth",
    }
)
# Blueprints that need a permission besides a signed-in account.
BLUEPRINT_PERMISSIONS: Final = {
    "ra": "ra.access",
    "registration-api": "ra.access",
    "subscribers": "subscribers.manage",
    "subscribers-api": "subscribers.manage",
    "my": "certificates.own",
    "my-api": "certificates.own",
    "ca": "ca.access",
    "ca_profiles": "ca.access",
    "profiles": "ca.access",
    "officers": "ca.access",
    "authorities-api": "ca.access",
    "ca-profiles-api": "ca.access",
    "profiles-api": "ca.access",
    "officers-api": "ca.access",
    "audit": "audit.read",
    "audit-log": "audit.read",
    "users": "users.read",
    "users-api": "users.read",
    "settings-api": "settings.manage",
}
# The longest session secret read from a cookie (``token_urlsafe(32)`` gives 43).
_SID_LENGTH: Final = 64

# Seconds between two updates of the session's last activity.
_SEEN_RESOLUTION: Final = 60
# Minutes between two updates of a token's last use.
_TOKEN_USE_RESOLUTION: Final = 300

F = TypeVar("F", bound=Callable[..., Any])


@dataclass(frozen=True)
class Principal:
    """The account behind the current request.

    Attributes:
        user: The account.
        via: ``session``, ``token`` or ``certificate``.
        detail: The factors used, the token's name or the certificate subject.
        permissions: What the account's roles allow.
    """

    user: User
    via: str
    detail: str
    permissions: frozenset[str]


def principal() -> Principal | None:
    """The account behind the current request, if any."""
    found: Principal | None = g.get("principal")
    return found


def current_user() -> User | None:
    """The signed-in account, if any."""
    found = principal()
    return found.user if found else None


def can(permission: str) -> bool:
    """Whether the current request may do something.

    Args:
        permission: A permission name from :data:`aineca.auth.roles.PERMISSIONS`.

    Returns:
        True if the account's roles allow it.
    """
    found = principal()
    return found is not None and permission in found.permissions


def current_actor() -> str:
    """Name who makes the current request, for the audit chain.

    Returns:
        The user name, with the token or certificate for API calls, or
        ``anonymous@<address>`` before signing in.
    """
    found = principal()
    if found is None:
        return f"anonymous@{request.remote_addr or 'unknown'}"
    if found.via == "token":
        return f"{found.user.username} (API token {found.detail})"
    if found.via == "certificate":
        return f"{found.user.username} (client certificate)"
    return found.user.username


def require(permission: str) -> Callable[[F], F]:
    """Refuse a view to requests whose roles do not allow ``permission``.

    Args:
        permission: The permission name.

    Returns:
        The decorator.
    """
    if permission not in PERMISSIONS:
        raise ValueError(f"unknown permission {permission}")

    def decorator(view: F) -> F:
        @functools.wraps(view)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            if principal() is None:
                abort(401)
            if not can(permission):
                abort(403)
            return view(*args, **kwargs)

        wrapper.aineca_permission = permission  # type: ignore[attr-defined]
        return cast("F", wrapper)

    return decorator


def public[V: Callable[..., Any]](view: V) -> V:
    """Open a view outside the public blueprints to anyone.

    Args:
        view: The view.

    Returns:
        The same view, marked.
    """
    view.aineca_public = True  # type: ignore[attr-defined]
    return view


def is_api_request() -> bool:
    """Whether the request is for the REST API."""
    return request.path.startswith(API_PREFIX)


# Sessions --------------------------------------------------------------------


def _sid_hash(sid: object) -> bytes | None:
    if not isinstance(sid, str) or not 0 < len(sid) <= _SID_LENGTH:
        return None
    return hashlib.sha256(sid.encode()).digest()


def start_session(user: User, factors: str) -> None:
    """Open a session for an account, after both factors.

    The old session's content is dropped, so an identifier planted before
    signing in is worth nothing after (session fixation). The session gets
    a row on the server, which signing out deletes; sessions older than
    the longest allowed are deleted meanwhile. The caller commits.

    Args:
        user: The account.
        factors: The factors used, such as ``password+webauthn``.
    """
    now = int(time.time())
    db = get_session()
    longest = datetime.timedelta(hours=current_app.config["AUTH_SESSION_HOURS"])
    db.execute(delete(WebSession).where(WebSession.started < chain.now() - longest))
    sid = secrets.token_urlsafe(32)
    db.add(WebSession(id_hash=_sid_hash(sid), user_id=user.id))
    session.clear()
    session.update(
        {
            "uid": user.id,
            "sid": sid,
            "epoch": user.session_epoch,
            "auth": now,
            "seen": now,
            "via": factors,
        }
    )


def end_session() -> None:
    """Close the session, on the server too, and commit."""
    found = _sid_hash(session.get("sid"))
    if found is not None:
        db = get_session()
        db.execute(delete(WebSession).where(WebSession.id_hash == found))
        db.commit()
    session.clear()


def end_sessions_of(user: User) -> None:
    """Delete the account's sessions on the server; the caller commits.

    The account's own present session goes too: open a new one after.

    Args:
        user: The account.
    """
    user.session_epoch += 1
    get_session().execute(delete(WebSession).where(WebSession.user_id == user.id))


def _load_session() -> None:
    uid = session.get("uid")
    if not isinstance(uid, int):
        return
    now = int(time.time())
    idle = current_app.config["AUTH_IDLE_MINUTES"] * 60
    longest = current_app.config["AUTH_SESSION_HOURS"] * 3600
    if now - int(session.get("seen", 0)) > idle or now - int(session.get("auth", 0)) > longest:
        session.clear()
        g.session_expired = True
        return
    db = get_session()
    user = db.get(User, uid)
    found = _sid_hash(session.get("sid"))
    kept = db.get(WebSession, found) if found is not None else None
    if (
        user is None
        or not user.active
        or user.session_epoch != session.get("epoch")
        or kept is None
        or kept.user_id != uid
    ):
        session.clear()
        g.session_expired = True
        return
    if now - int(session["seen"]) >= _SEEN_RESOLUTION:
        session["seen"] = now
    g.principal = Principal(
        user, "session", str(session.get("via", "")), permissions_of(user.role_names)
    )


def _load_api() -> None:
    authorization = request.headers.get("Authorization", "")
    if authorization:
        db = get_session()
        scheme, _, secret = authorization.partition(" ")
        token = tokens.find(db, secret.strip()) if scheme.lower() == "bearer" else None
        user = db.get(User, token.user_id) if token else None
        if token is None or user is None or not user.active:
            g.api_auth_failed = True
            return
        now = chain.now()
        if (
            token.last_used is None
            or (now - token.last_used).total_seconds() > _TOKEN_USE_RESOLUTION
        ):
            token.last_used = now
            db.commit()
        roles = user.role_names & frozenset(token.roles)
        g.principal = Principal(user, "token", token.name, permissions_of(roles))
        return
    cert = mtls.presented()
    if cert is None:
        return
    db = get_session()
    revoked = select(Certificate.id).where(
        Certificate.fingerprint == cert.fingerprint, Certificate.revoked_at.is_not(None)
    )
    if db.scalars(revoked).first() is not None:
        return
    row = db.scalars(
        select(ClientCertificate).where(ClientCertificate.fingerprint == cert.fingerprint)
    ).first()
    user = db.get(User, row.user_id) if row else None
    if user is not None and user.active:
        g.principal = Principal(user, "certificate", cert.subject, permissions_of(user.role_names))


def mtls_reachable() -> bool:
    """Whether the request may be served on the mTLS listener.

    Returns:
        True for the REST API and the enrolment protocols.
    """
    return is_api_request() or request.blueprint == "protocols"


def load() -> None:
    """Find the account behind the request (``before_request``)."""
    g.principal = None
    if request.endpoint in {None, "static"} or request.blueprint in {"ops"}:
        return
    if is_api_request():
        _load_api()
    elif not proxies.on_mtls_listener(request.environ):
        _load_session()


def enforce() -> Response | None:
    """Refuse what the request may not reach (``before_request``).

    Returns:
        A redirect to the sign-in page for a web page without a session, or
        None to go on.
    """
    if proxies.on_mtls_listener(request.environ) and not mtls_reachable():
        abort(404)
    if request.endpoint in {None, "static"} or request.blueprint in PUBLIC_BLUEPRINTS:
        return None
    view = current_app.view_functions.get(request.endpoint or "")
    if getattr(view, "aineca_public", False):
        return None
    found = principal()
    if found is None:
        if is_api_request():
            abort(401)
        if request.method == "GET" and request.headers.get("HX-Request") != "true":
            return redirect(url_for("auth.login", next=request.full_path.rstrip("?")))
        abort(401)
    needed = BLUEPRINT_PERMISSIONS.get(request.blueprint or "")
    if needed and needed not in found.permissions:
        abort(403)
    return None


def init_app(app: Flask) -> None:
    """Register the request hooks and template helpers.

    Args:
        app: The application.
    """
    app.before_request(load)
    app.before_request(enforce)
    app.jinja_env.globals["current_user"] = current_user
    app.jinja_env.globals["can"] = can
