# SPDX-License-Identifier: GPL-3.0-or-later
"""Signing in and out, and setting up an account from its one-time link.

Signing in takes two steps: a password, then a second factor, a WebAuthn
security key or a TOTP code. An account without a second factor cannot sign
in: its owner sets one up from the link an administrator gives them. Client
certificates never sign in to the web pages (ADR 0027).
"""

from __future__ import annotations

import time
from typing import Any

from flask import (
    Blueprint,
    abort,
    current_app,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_babel import gettext as _
from sqlalchemy import update
from werkzeug.wrappers import Response

from aineca import audit
from aineca.audit import chain
from aineca.auth import (
    accounts,
    current_actor,
    current_user,
    end_session,
    flows,
    locks,
    passwords,
    start_session,
    tokens,
    totp,
)
from aineca.auth import webauthn as wa
from aineca.blueprints import _inputs as inputs
from aineca.db import get_session
from aineca.models.auth import TotpSecret, User

bp = Blueprint("auth", __name__)

# The second setup step must follow the first within this time.
SETUP_STEP_SECONDS = 3600


def _record(action: str, user: User | str, outcome: str = "done", **details: Any) -> None:
    audit.record(
        get_session(),
        actor=current_actor(),
        action=action,
        outcome=outcome,
        target=accounts.target(user),
        details=details,
    )


# Signing in ----------------------------------------------------------------------


@bp.route("/login", methods=["GET", "POST"])
def login() -> Response | str | tuple[str, int]:
    """Ask for the user name and password.

    Returns:
        The form, or a redirect to the second factor.
    """
    target = flows.safe_next(inputs.query("next") or inputs.line("next"), url_for("account.index"))
    if current_user() is not None:
        return redirect(target)
    if request.method == "GET":
        return render_template("auth/login.html", next=target)
    if flows.address_blocked():
        return render_template(
            "auth/login.html",
            next=target,
            error=_(
                "Too many failed sign-ins from your address. Try again in a quarter of an hour."
            ),
        ), 429
    db = get_session()
    username = inputs.line("username").lower()
    password = inputs.secret("password")
    # What cannot be a user name is not logged: it may be a password typed in
    # the wrong field.
    typed = username if accounts.USERNAME.fullmatch(username) else "-"
    address = flows.client_key()
    user = accounts.find(db, username) if typed != "-" else None
    # Always one password check, whatever the outcome, so that time tells nothing.
    matches = passwords.verify_password(password, user.password_hash if user else "")
    failure = _("The user name or the password is wrong.")
    # A locked pair gets the answer of a wrong password, right password or not,
    # and is counted all the same (ADR 0038).
    reason = (
        "locked"
        if locks.locked(db, typed, address)
        else "unknown or disabled"
        if user is None or not user.active
        else "wrong password"
        if not matches
        else ""
    )
    if reason or user is None:
        locks.failed(db, typed, address)
        flows.address_failed()
        _record("auth.login", user or typed, "failed", step="password", reason=reason)
        db.commit()
        return render_template("auth/login.html", next=target, error=failure), 401
    if not accounts.has_second_factor(user):
        _record("auth.login", user, "refused", step="password", reason="no second factor")
        db.commit()
        return render_template(
            "auth/login.html",
            next=target,
            error=_("This account is not set up yet. Ask an administrator for a setup link."),
        ), 403
    locks.password_accepted(db, user.username, address)
    db.commit()
    return _pending(user, "password", target)


def _pending(user: User, first: str, target: str) -> Response:
    session.clear()
    session["pending"] = {
        "uid": user.id,
        "first": first,
        "at": int(time.time()),
        "next": target,
        # The second factor must come from where the password came from.
        "address": flows.client_key(),
    }
    return redirect(url_for("auth.second_factor"))


def _pending_user() -> tuple[User, dict[str, Any]] | None:
    pending = session.get("pending")
    if (
        not isinstance(pending, dict)
        or int(time.time()) - int(pending.get("at", 0)) > flows.PENDING_SECONDS
    ):
        return None
    address = flows.client_key()
    if pending.get("address") != address:
        return None
    db = get_session()
    user = db.get(User, pending.get("uid"))
    if (
        user is None
        or not user.active
        or locks.locked(db, user.username, address)
        or locks.second_factor_spent(db, user.username, address)
    ):
        return None
    return user, pending


@bp.get("/login/verify")
def second_factor() -> Response | str:
    """Ask for the second factor.

    Returns:
        The page, or the sign-in form when no sign-in is waiting.
    """
    found = _pending_user()
    if found is None:
        session.pop("pending", None)
        return redirect(url_for("auth.login"))
    user, _pending_data = found
    return render_template(
        "auth/second.html",
        user=user,
        webauthn_ready=bool(user.webauthn) and wa.relying_party() is not None,
        totp_ready=user.totp is not None,
    )


def _finish(user: User, pending: dict[str, Any], second: str) -> str:
    accounts.succeeded(user)
    locks.succeeded(get_session(), user.username, flows.client_key())
    factors = f"{pending['first']}+{second}"
    start_session(user, factors)
    audit.record(
        get_session(),
        actor=user.username,
        action="auth.login",
        target=accounts.target(user),
        details={"factors": factors},
    )
    get_session().commit()
    return str(pending.get("next") or url_for("account.index"))


def _second_failed(user: User, second: str, reason: str) -> None:
    db = get_session()
    count = locks.failed(db, user.username, flows.client_key(), second=True)
    flows.address_failed()
    _record("auth.login", user, "failed", step=second, reason=reason)
    if count.second_failures >= locks.SECOND_FACTOR_TRIES:
        session.pop("pending", None)  # the password again, under the pair's lock
    spread = locks.addresses_failing_second_factor(db, user.username)
    if spread > 1:
        # Someone with the password, trying the second factor from many places.
        _record("auth.login.spread", user, "failed", addresses=spread)
    db.commit()


@bp.post("/login/verify/totp")
def verify_totp() -> Response | tuple[str, int]:
    """Check a TOTP code.

    Returns:
        A redirect where the sign-in was heading, or the page with an error.
    """
    found = _pending_user()
    if found is None:
        return redirect(url_for("auth.login"))
    user, pending = found
    if user.totp is None:
        abort(400)
    seed = totp.unseal(user.totp.secret, current_app.config["SECRET_KEY"], user.id)
    step = totp.match(seed, inputs.secret("code"), user.totp.last_step)
    if step is None:
        _second_failed(user, "totp", "wrong code")
        return render_template(
            "auth/second.html",
            user=user,
            webauthn_ready=bool(user.webauthn) and wa.relying_party() is not None,
            totp_ready=True,
            error=_("This code is wrong or was already used. Wait for the next one."),
        ), 401
    # Taken in one statement: the same code sent twice at once opens one session.
    claimed = get_session().execute(
        update(TotpSecret)
        .where(TotpSecret.user_id == user.id, TotpSecret.last_step < step)
        .values(last_step=step)
    )
    if claimed.rowcount != 1:  # type: ignore[attr-defined]
        _second_failed(user, "totp", "code used already")
        return render_template(
            "auth/second.html",
            user=user,
            webauthn_ready=bool(user.webauthn) and wa.relying_party() is not None,
            totp_ready=True,
            error=_("This code is wrong or was already used. Wait for the next one."),
        ), 401
    return redirect(_finish(user, pending, "totp"))


@bp.post("/login/verify/webauthn/options")
def webauthn_login_options() -> Response:
    """Challenge the account's security keys.

    Returns:
        The options for ``navigator.credentials.get``.
    """
    found = _pending_user()
    rp = wa.relying_party()
    if found is None or rp is None or not found[0].webauthn:
        abort(400)
    options, challenge = wa.authentication_options(rp, found[0])
    flows.keep_challenge("login", challenge)
    return current_app.response_class(options, mimetype="application/json")


@bp.post("/login/verify/webauthn")
def verify_webauthn() -> tuple[Response, int] | Response:
    """Check the security key's answer.

    Returns:
        JSON with where to go next, or an error.
    """
    found = _pending_user()
    rp = wa.relying_party()
    challenge = flows.take_challenge("login")
    if found is None or rp is None or challenge is None:
        return jsonify(error=_("The sign-in took too long. Start again.")), 400
    user, pending = found
    try:
        credential = wa.verify_authentication(rp, challenge, request.get_data(as_text=True), user)
    except wa.WebAuthnError as exc:
        _second_failed(user, "webauthn", str(exc)[:200])
        return jsonify(error=_("The security key could not be verified.")), 401
    credential.last_used = chain.now()
    return jsonify(redirect=_finish(user, pending, "webauthn"))


@bp.post("/logout")
def logout() -> Response:
    """Sign out.

    Returns:
        A redirect to the portal.
    """
    user = current_user()
    if user is not None:
        audit.record(
            get_session(), actor=user.username, action="auth.logout", target=accounts.target(user)
        )
        get_session().commit()
    end_session()
    return redirect(url_for("public.index"), code=303)


# Setting up an account --------------------------------------------------------------


def _setup_user(secret: str) -> User:
    user = accounts.find_by_setup_secret(get_session(), secret)
    if user is None:
        abort(404)
    return user


@bp.route("/setup/<secret>", methods=["GET", "POST"])
def setup(secret: str) -> Response | str | tuple[str, int]:
    """First step of the setup: choose a password.

    Args:
        secret: The one-time link's secret.

    Returns:
        The form, or a redirect to the second step.
    """
    user = _setup_user(secret)
    if request.method == "GET":
        return render_template("auth/setup_password.html", user=user, secret=secret)
    password = inputs.secret("password")
    if password != inputs.secret("confirm"):
        error = _("The two passwords differ.")
    else:
        try:
            accounts.set_password(user, password)
        except passwords.PasswordPolicyError as exc:
            error = {
                "short": _(
                    "The password needs at least %(num)d characters.", num=passwords.MIN_LENGTH
                ),
                "long": _("The password is too long."),
                "username": _("The password cannot be the user name."),
            }[str(exc)]
        else:
            get_session().commit()
            session.clear()
            session["setup"] = {"uid": user.id, "at": int(time.time())}
            return redirect(url_for("auth.setup_factor", secret=secret))
    return render_template("auth/setup_password.html", user=user, secret=secret, error=error), 400


def _setup_ready(secret: str) -> User:
    user = _setup_user(secret)
    kept = session.get("setup")
    if (
        not isinstance(kept, dict)
        or kept.get("uid") != user.id
        or int(time.time()) - int(kept.get("at", 0)) > SETUP_STEP_SECONDS
        or not user.password_hash
    ):
        abort(403)
    return user


def _setup_page(user: User, secret: str, error: str | None = None) -> str:
    seed = flows.kept_totp_seed(user.id) or flows.new_totp_seed(user.id)
    uri = totp.provisioning_uri(seed, user.username, "AINECA")
    return render_template(
        "auth/setup_factor.html",
        user=user,
        secret=secret,
        webauthn_ready=wa.relying_party() is not None,
        seed_text=totp.seed_text(seed),
        qr=flows.totp_qr(uri, _("QR code for your authenticator application")),
        error=error,
    )


@bp.get("/setup/<secret>/factor")
def setup_factor(secret: str) -> str:
    """Second step of the setup: add a security key or an authenticator app.

    Args:
        secret: The one-time link's secret.

    Returns:
        The page.
    """
    return _setup_page(_setup_ready(secret), secret)


def _setup_done(user: User, factor: str) -> str:
    user.setup_hash = None
    user.setup_expires = None
    session.pop("setup", None)
    session.pop("totp_seed", None)
    audit.record(
        get_session(),
        actor=user.username,
        action="auth.setup",
        target=accounts.target(user),
        details={"factor": factor},
    )
    accounts.succeeded(user)
    start_session(user, f"setup+{factor}")
    get_session().commit()
    return url_for("account.index")


@bp.post("/setup/<secret>/totp")
def setup_totp(secret: str) -> Response | tuple[str, int]:
    """Confirm the authenticator app with its first code.

    Args:
        secret: The one-time link's secret.

    Returns:
        A redirect to the account page, or the page with an error.
    """
    user = _setup_ready(secret)
    seed = flows.kept_totp_seed(user.id)
    step = totp.match(seed, inputs.secret("code"), 0) if seed else None
    if seed is None or step is None:
        return _setup_page(
            user, secret, _("This code is wrong. Check the time on your phone.")
        ), 400
    user.totp = TotpSecret(
        user_id=user.id,
        secret=totp.seal(seed, current_app.config["SECRET_KEY"], user.id),
        last_step=step,
    )
    return redirect(_setup_done(user, "totp"))


@bp.post("/setup/<secret>/webauthn/options")
def setup_webauthn_options(secret: str) -> Response:
    """Ask the browser to create a credential.

    Args:
        secret: The one-time link's secret.

    Returns:
        The options for ``navigator.credentials.create``.
    """
    user = _setup_ready(secret)
    rp = wa.relying_party()
    if rp is None:
        abort(400)
    options, challenge = wa.registration_options(rp, user)
    flows.keep_challenge("setup", challenge)
    return current_app.response_class(options, mimetype="application/json")


@bp.post("/setup/<secret>/webauthn")
def setup_webauthn(secret: str) -> tuple[Response, int] | Response:
    """Store the new credential and finish the setup.

    Args:
        secret: The one-time link's secret.

    Returns:
        JSON with where to go next, or an error.
    """
    user = _setup_ready(secret)
    rp = wa.relying_party()
    challenge = flows.take_challenge("setup")
    if rp is None or challenge is None:
        return jsonify(error=_("This took too long. Start again.")), 400
    try:
        new = wa.verify_registration(rp, challenge, request.get_data(as_text=True))
    except wa.WebAuthnError:
        return jsonify(error=_("The security key could not be verified.")), 400
    name = inputs.query("name", tokens.MAX_NAME) or _("Security key")
    user.webauthn.append(wa.stored(user, new, name))
    return jsonify(redirect=_setup_done(user, "webauthn"))
