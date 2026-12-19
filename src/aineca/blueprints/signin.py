# SPDX-License-Identifier: GPL-3.0-or-later
"""Signing in and out, and setting up an account from its one-time link.

Signing in takes two steps: a password, then a second factor, a WebAuthn
security key or a TOTP code. An account without a second factor cannot sign
in: its owner sets one up from the link an administrator gives them. Client
certificates never sign in to the web pages (ADR 0027).
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidTag
from flask import (
    Blueprint,
    abort,
    current_app,
    g,
    jsonify,
    make_response,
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
from aineca.models.auth import SigninFailures, TotpSecret, User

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
    if request.method != "POST":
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
    # Held until the commit: attempts sent at once are checked one by one.
    pair = locks.hold(db, typed, address)
    user = accounts.find(db, username) if typed != "-" else None
    # Always one password check, whatever the outcome, so that time tells nothing.
    matches = passwords.verify_password(password, user.password_hash if user else "")
    failure = _("The user name or the password is wrong.")
    # A locked pair gets the answer of a wrong password, right password or not,
    # and is counted all the same (ADR 0038).
    reason = (
        "locked"
        if locks.is_locked(pair)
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
        # The name stays in the form, unless it may be a password typed there.
        kept = typed if typed != "-" else ""
        return render_template("auth/login.html", next=target, error=failure, username=kept), 401
    if not accounts.has_second_factor(user):
        _record("auth.login", user, "refused", step="password", reason="no second factor")
        db.commit()
        link_open = user.setup_hash is not None and (
            user.setup_expires is not None and user.setup_expires > chain.now()
        )
        error = (
            _(
                "This account is not set up yet: open again the setup link you received, "
                "to add a second factor."
            )
            if link_open
            else _(
                "This account is not set up yet, and its setup link has expired. Ask your "
                "registration officer or an administrator for a new one."
            )
        )
        return render_template(
            "auth/login.html", next=target, error=error, username=user.username
        ), 403
    locks.password_accepted(db, user.username, address)
    db.commit()
    return _pending(user, "password", target)


def _pending(user: User, first: str, target: str) -> Response:
    end_session()  # a session the browser still named ends on the server too
    session["pending"] = {
        "uid": user.id,
        "first": first,
        "at": int(time.time()),
        "next": target,
        # The second factor must come from where the password came from.
        "address": flows.client_key(),
    }
    return redirect(url_for("auth.second_factor"))


@dataclass
class _Waiting:
    """A sign-in waiting for its second factor, its rows held."""

    user: User
    pending: dict[str, Any]
    pair: SigninFailures


def _restart(message: str, status: int = 200) -> tuple[str, int]:
    """Back to the sign-in form, saying why."""
    session.pop("pending", None)
    return render_template("auth/login.html", next=url_for("account.index"), error=message), status


def _pending_user() -> _Waiting | None:
    """The sign-in waiting for a second factor, if it may still go on.

    The account's row and then the pair's are held until the commit, so that
    answers sent at the same time are checked and counted one by one. When
    it may not go on, ``g.restart_reason`` may say why.
    """
    pending = session.get("pending")
    if not isinstance(pending, dict):
        return None
    db = get_session()
    user = db.get(User, pending.get("uid"))
    expired = int(time.time()) - int(pending.get("at", 0)) > flows.PENDING_SECONDS
    if expired or user is None or not user.active:
        # A disabled account learns no more than a slow sign-in.
        g.restart_reason = _("The sign-in took too long. Start again.")
        return None
    address = flows.client_key()
    if pending.get("address") != address:
        g.restart_reason = _(
            "Your network address changed during the sign-in. Sign in again from here."
        )
        return None
    # Always in this order, the account's row first, so that no two wait on each other.
    everywhere = locks.hold(db, user.username, locks.EVERYWHERE)
    pair = locks.hold(db, user.username, address)
    if locks.is_locked(everywhere):
        g.restart_reason = _("Too many wrong second factors for this account. Try again later.")
        return None
    if locks.is_locked(pair) or pair.second_failures >= locks.SECOND_FACTOR_TRIES:
        g.restart_reason = _("Too many wrong answers. Give your password again.")
        return None
    return _Waiting(user, pending, pair)


def _not_waiting() -> Response | tuple[str, int]:
    reason = g.get("restart_reason")
    if reason:
        return _restart(reason)
    session.pop("pending", None)
    return redirect(url_for("auth.login"))


@bp.get("/login/verify")
def second_factor() -> Response | str | tuple[str, int]:
    """Ask for the second factor.

    Returns:
        The page, or the sign-in form when no sign-in is waiting.
    """
    found = _pending_user()
    if found is None:
        return _not_waiting()
    user = found.user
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


def _second_failed(user: User, second: str, reason: str) -> bool:
    """Count a wrong second factor, for the pair and for the account.

    Returns:
        Whether the password must now be given again.
    """
    db = get_session()
    count = locks.failed(db, user.username, flows.client_key(), second=True)
    locks.failed(db, user.username, locks.EVERYWHERE, second=True)
    flows.address_failed()
    _record("auth.login", user, "failed", step=second, reason=reason)
    spent = count.second_failures >= locks.SECOND_FACTOR_TRIES
    if spent:
        session.pop("pending", None)  # the password again, under the pair's lock
    spread = locks.addresses_failing_second_factor(db, user.username)
    # Someone with the password, trying the second factor from many places:
    # told once per account and quarter of an hour.
    if spread > 1 and flows.first_in_window("spread", key=user.username, unknown=True):
        _record("auth.login.spread", user, "failed", addresses=spread)
    db.commit()
    return spent


@bp.post("/login/verify/totp")
def verify_totp() -> Response | tuple[str, int]:
    """Check a TOTP code.

    Returns:
        A redirect where the sign-in was heading, or the page with an error.
    """
    found = _pending_user()
    if found is None:
        return _not_waiting()
    user, pending = found.user, found.pending
    if user.totp is None:
        abort(400)
    try:
        seed = totp.unseal(user.totp.secret, current_app.config["SECRET_KEY"], user.id)
    except InvalidTag:
        # Sealed with another secret key: no code can be checked any more.
        current_app.logger.warning(
            "the authenticator app of account %s cannot be read: secret_key changed",
            user.username,
        )
        _record("auth.login", user, "failed", step="totp", reason="sealed with another key")
        get_session().commit()
        message = _(
            "Your authenticator app can no longer be checked here, since the server's "
            "settings changed. Use a security key, or ask an administrator to reset "
            "your account."
        )
        return _second_page(user, message, totp_ready=False), 409
    step = totp.match(seed, inputs.secret("code"), user.totp.last_step)
    # Taken in one statement: the same code sent twice at once opens one session.
    claimed = step is not None and (
        get_session()
        .execute(
            update(TotpSecret)
            .where(TotpSecret.user_id == user.id, TotpSecret.last_step < step)
            .values(last_step=step)
        )
        .rowcount  # type: ignore[attr-defined]
        == 1
    )
    if not claimed:
        if _second_failed(user, "totp", "wrong code" if step is None else "code used already"):
            return _restart(_("Too many wrong answers. Give your password again."), 401)
        error = _("This code is wrong or was already used. Wait for the next one.")
        return _second_page(user, error), 401
    return redirect(_finish(user, pending, "totp"))


def _second_page(user: User, error: str, *, totp_ready: bool = True) -> str:
    """The page asking for a second factor, with an error."""
    return render_template(
        "auth/second.html",
        user=user,
        webauthn_ready=bool(user.webauthn) and wa.relying_party() is not None,
        totp_ready=totp_ready,
        error=error,
    )


@bp.post("/login/verify/webauthn/options")
def webauthn_login_options() -> Response:
    """Challenge the account's security keys.

    Returns:
        The options for ``navigator.credentials.get``.
    """
    found = _pending_user()
    rp = wa.relying_party()
    if found is None or rp is None or not found.user.webauthn:
        abort(400)
    options, challenge = wa.authentication_options(rp, found.user)
    flows.keep_challenge("login", challenge)
    # Kept on the server too, so that one answer opens one session.
    locks.keep_challenge(found.pair, challenge)
    get_session().commit()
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
        reason = g.get("restart_reason") or _("The sign-in took too long. Start again.")
        return jsonify(error=reason), 400
    taken = locks.take_challenge(found.pair, challenge)
    get_session().commit()  # taken once, whatever comes next
    if not taken:
        return jsonify(error=_("The sign-in took too long. Start again.")), 400
    user, pending = found.user, found.pending
    try:
        credential = wa.verify_authentication(
            rp, challenge, inputs.json_text(wa.MAX_RESPONSE), user
        )
    except wa.WebAuthnError as exc:
        if _second_failed(user, "webauthn", str(exc)[:200]):
            return jsonify(error=_("Too many wrong answers. Give your password again.")), 401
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
        # Still a 404, with a page that says what to do: the same for every reason.
        abort(make_response(render_template("auth/setup_expired.html"), 404))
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
    if request.method != "POST":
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
            end_session()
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
        hint = _(
            "This step of the setup took too long, or was opened in another browser. "
            "Open the setup link again."
        )
        abort(make_response(render_template("error.html", code=403, hint=hint), 403))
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
    locks.succeeded(get_session(), user.username, flows.client_key())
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
        new = wa.verify_registration(rp, challenge, inputs.json_text(wa.MAX_RESPONSE))
    except wa.WebAuthnError:
        return jsonify(error=_("The security key could not be verified.")), 400
    name = inputs.query("name", tokens.MAX_NAME) or _("Security key")
    user.webauthn.append(wa.stored(user, new, name))
    return jsonify(redirect=_setup_done(user, "webauthn"))
