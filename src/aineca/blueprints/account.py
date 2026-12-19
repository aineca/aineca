# SPDX-License-Identifier: GPL-3.0-or-later
"""The signed-in user's own account.

Second factors, password, API tokens, client certificates and sessions.

Changes need a recent sign-in (:data:`aineca.auth.flows.FRESH_SECONDS`), so
that a session left open cannot be used to add a factor or a token for later.
"""

from __future__ import annotations

import datetime
from collections.abc import Callable
from functools import wraps
from typing import Any, Final, cast

from flask import (
    Blueprint,
    abort,
    current_app,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_babel import get_locale
from flask_babel import gettext as _
from flask_babel import lazy_gettext as _l
from werkzeug.wrappers import Response

from aineca import audit, authorities, mail, signup, tokennames
from aineca.audit import chain, personal
from aineca.auth import (
    accounts,
    certproof,
    current_user,
    end_session,
    flows,
    locks,
    passwords,
    principal,
    start_session,
    tokens,
    totp,
)
from aineca.auth import webauthn as wa
from aineca.auth.roles import ROLE_LABELS, ROLE_SUMMARIES, permissions_of
from aineca.blueprints import _inputs as inputs
from aineca.blueprints._done import redirect_done, remember
from aineca.db import get_session
from aineca.models.auth import ApiToken, TotpSecret, User

bp = Blueprint("account", __name__, url_prefix="/account")


def _user() -> User:
    user = current_user()
    if user is None:  # enforce() already refused the request
        abort(401)
    return user


def _record(action: str, outcome: str = "done", **details: Any) -> None:
    user = _user()
    audit.record(
        get_session(),
        actor=user.username,
        action=action,
        outcome=outcome,
        target=accounts.target(user),
        # Names given to tokens and keys, and certificate names, kept apart.
        details=personal.apart(get_session(), action, details, user_id=user.id),
    )


def needs_fresh_sign_in[F: Callable[..., Any]](view: F) -> F:
    """Send the user to sign in again when their sign-in is too old.

    Args:
        view: The view changing the account.

    Returns:
        The wrapped view.
    """

    @wraps(view)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        if not flows.fresh():
            if request.is_json or request.path.endswith(("/options", "/webauthn")):
                return jsonify(error=_("Sign in again before changing your account.")), 403
            return _page(stale=True), 403
        return view(*args, **kwargs)

    return cast("F", wrapper)


# How this session was opened, as the sign-in records it.
SIGN_IN_METHODS: Final = {
    "password+totp": _l("Password and authenticator application"),
    "password+webauthn": _l("Password and security key"),
    "setup+totp": _l("Setup link and authenticator application"),
    "setup+webauthn": _l("Setup link and security key"),
}


def _page(**context: Any) -> str:
    user = _user()
    method = principal().detail if principal() else ""  # type: ignore[union-attr]
    return render_template(
        "account/index.html",
        user=user,
        roles=[(ROLE_LABELS[r], ROLE_SUMMARIES[r]) for r in sorted(user.role_names)],
        role_labels=ROLE_LABELS,
        token_roles=[(r, ROLE_LABELS[r], ROLE_SUMMARIES[r]) for r in sorted(user.role_names)],
        permissions=sorted(permissions_of(user.role_names)),
        webauthn_ready=wa.relying_party() is not None,
        mail_ready=mail.ready(get_session()),
        mtls_ready=bool(current_app.config["MTLS_BIND"]),
        fresh=flows.fresh(),
        sign_in_method=SIGN_IN_METHODS.get(method, method),
        now=chain.now(),
        **context,
    )


@bp.get("/")
def index() -> str:
    """Show the account.

    Returns:
        The page.
    """
    return _page()


@bp.post("/reauthenticate")
def reauthenticate() -> Response:
    """Sign out and back in, to refresh the sign-in.

    Returns:
        A redirect to the sign-in page.
    """
    end_session()
    return redirect(url_for("auth.login", next=url_for("account.index")), code=303)


# E-mail address ---------------------------------------------------------------------


@bp.post("/email")
@needs_fresh_sign_in
def email_change() -> Response | tuple[str, int]:
    """Send a link to a new address, or to the present one to confirm it.

    Returns:
        A redirect to the account page, or the page with an error.
    """
    user = _user()
    session_ = get_session()
    try:
        signup.ask_change(session_, user, email=inputs.line("email"), language=str(get_locale()))
    except signup.SignupError as exc:
        session_.rollback()
        message = {
            "address": _("This is not an e-mail address AINECA can write to."),
            "same": _("This address is confirmed already."),
            "often": _("Several messages were sent to this address already. Try again in an hour."),
            "worker": _(
                "AINECA cannot send messages now: its job worker is not running. Tell an "
                "administrator."
            ),
        }.get(exc.code, _("The message cannot be sent now. Try again later."))
        return _page(email_error=message), 503 if exc.code in {"mail", "queue", "worker"} else 400
    return redirect_done("email-sent", "account.index")


@bp.route("/email/<secret>", methods=["GET", "POST"])
def email_confirm(secret: str) -> Response | str | tuple[str, int]:
    """Use the address whose owner opened the link, after one more click.

    Opening the link changes nothing by itself: mail filters open links too.

    Args:
        secret: The link's secret.

    Returns:
        The question, or a redirect to the account page.
    """
    user = _user()
    confirmation = signup.find(get_session(), secret, user)
    if confirmation is None:
        # Still a 404, with a page that says what to do: the same for every reason.
        abort(make_response(render_template("account/email_expired.html"), 404))
    if request.method != "POST":
        return render_template(
            "account/email.html", user=user, email=confirmation.email, secret=secret
        )
    try:
        signup.change_address(get_session(), confirmation, user)
    except accounts.AccountError:
        get_session().rollback()
        error = _(
            "Another account has confirmed this address. Use another one: "
            "ana+admin@example.org, with +, is another address."
        )
        page = render_template(
            "account/email.html", user=user, email=confirmation.email, secret=secret, error=error
        )
        return page, 409
    return redirect_done("email", "account.index")


# Password and sessions --------------------------------------------------------------


@bp.post("/password")
@needs_fresh_sign_in
def change_password() -> Response | tuple[str, int]:
    """Change the password; other sessions end.

    Returns:
        A redirect to the account page, or the page with an error.
    """
    user = _user()
    # The page comes back with the box as it was sent.
    kept = {"revoke_tokens": inputs.ticked("revoke_tokens")}
    db, address = get_session(), flows.client_key()
    if flows.address_blocked():
        return _page(
            password_error=_(
                "Too many failed sign-ins from your address. Try again in a quarter of an hour."
            ),
            **kept,
        ), 429
    # Counted like a sign-in: a session taken over must not try passwords freely.
    pair = locks.hold(db, user.username, address)
    matches = passwords.verify_password(inputs.secret("current"), user.password_hash)
    if not matches or locks.is_locked(pair):
        locks.failed(db, user.username, address)
        flows.address_failed()
        if flows.first_in_window("current-password", unknown=True):
            _record("auth.password.change", "failed", reason="wrong current password")
        db.commit()
        return _page(password_error=_("The current password is wrong."), **kept), 400
    new = inputs.secret("password")
    if new != inputs.secret("confirm"):
        return _page(password_error=_("The two passwords differ."), **kept), 400
    try:
        accounts.set_password(user, new)
    except passwords.PasswordPolicyError as exc:
        message = {
            "short": _("The password needs at least %(num)d characters.", num=passwords.MIN_LENGTH),
            "long": _("The password is too long."),
            "username": _("The password cannot be the user name."),
        }[str(exc)]
        return _page(password_error=message, **kept), 400
    accounts.end_sessions(get_session(), user)
    _record("auth.password.change")
    _revoke_tokens_if_asked(user)
    _start_again(user)
    get_session().commit()
    return redirect_done("password", "account.index")


def _revoke_tokens_if_asked(user: User) -> None:
    """Revoke every API token of the account when its box is ticked."""
    if not inputs.ticked("revoke_tokens") or not user.tokens:
        return
    names = sorted(token.name for token in user.tokens)
    user.tokens = []
    for name in names:  # as when one is revoked
        _record("auth.token.revoke", name=name)


def _start_again(user: User) -> None:
    """Issue this browser a new session, as old as the one it replaces.

    A session issued again must not outlive the sign-in it came from.
    """
    signed_in_at = session.get("auth")
    start_session(
        user,
        str(session.get("via", "")),
        signed_in_at=signed_in_at if isinstance(signed_in_at, int) else 0,
    )


@bp.post("/sessions/end")
@needs_fresh_sign_in
def end_other_sessions() -> Response:
    """End every other session of the account, and its tokens if asked.

    Returns:
        A redirect to the account page.
    """
    user = _user()
    accounts.end_sessions(get_session(), user)
    _record("auth.sessions.end")
    _revoke_tokens_if_asked(user)
    _start_again(user)
    get_session().commit()
    return redirect_done("sessions", "account.index")


# Second factors -------------------------------------------------------------------


def _factor_count(user: User) -> int:
    return len(user.webauthn) + (1 if user.totp is not None else 0)


@bp.get("/totp")
@needs_fresh_sign_in
def totp_form() -> str:
    """Show a new authenticator app seed to scan.

    Returns:
        The page.
    """
    user = _user()
    seed = flows.new_totp_seed(user.id)
    return _totp_page(user, seed)


def _totp_page(user: User, seed: bytes, error: str | None = None) -> str:
    uri = totp.provisioning_uri(seed, user.username, "AINECA")
    return render_template(
        "account/totp.html",
        user=user,
        seed_text=totp.seed_text(seed),
        qr=flows.totp_qr(uri, _("QR code for your authenticator application")),
        error=error,
    )


@bp.post("/totp")
@needs_fresh_sign_in
def totp_add() -> Response | tuple[str, int]:
    """Confirm the new authenticator app with its first code.

    Returns:
        A redirect to the account page, or the form with an error.
    """
    user = _user()
    seed = flows.kept_totp_seed(user.id)
    if seed is None:
        return redirect(url_for("account.totp_form"))
    step = totp.match(seed, inputs.secret("code"), 0)
    if step is None:
        return _totp_page(user, seed, _("This code is wrong. Check the time on your phone.")), 400
    replaced = user.totp is not None
    sealed = totp.seal(seed, current_app.config["SECRET_KEY"], user.id)
    if user.totp is None:
        user.totp = TotpSecret(user_id=user.id, secret=sealed, last_step=step)
    else:
        user.totp.secret = sealed
        user.totp.last_step = step
    session.pop("totp_seed", None)
    _record("auth.factor.add", kind="totp", replaced=replaced)
    get_session().commit()
    return redirect_done("totp", "account.index")


@bp.post("/totp/remove")
@needs_fresh_sign_in
def totp_remove() -> Response | tuple[str, int]:
    """Remove the authenticator app, unless it is the only factor.

    Returns:
        A redirect to the account page.
    """
    user = _user()
    if user.totp is None:
        return redirect(url_for("account.index"))
    if _factor_count(user) <= 1:
        return _page(factor_error=_("Add another factor before removing your only one.")), 400
    user.totp = None
    _record("auth.factor.remove", kind="totp")
    get_session().commit()
    return redirect_done("removed", "account.index")


@bp.post("/webauthn/options")
@needs_fresh_sign_in
def webauthn_options() -> Response:
    """Ask the browser to create a credential.

    Returns:
        The options for ``navigator.credentials.create``.
    """
    rp = wa.relying_party()
    if rp is None:
        abort(400)
    options, challenge = wa.registration_options(rp, _user())
    flows.keep_challenge("account", challenge)
    return current_app.response_class(options, mimetype="application/json")


@bp.post("/webauthn")
@needs_fresh_sign_in
def webauthn_add() -> tuple[Response, int] | Response:
    """Store the new security key.

    Returns:
        JSON with where to go next, or an error.
    """
    user = _user()
    rp = wa.relying_party()
    challenge = flows.take_challenge("account")
    if rp is None or challenge is None:
        return jsonify(error=_("This took too long. Start again.")), 400
    try:
        new = wa.verify_registration(rp, challenge, inputs.json_text(wa.MAX_RESPONSE))
    except wa.WebAuthnError:
        return jsonify(error=_("The security key could not be verified.")), 400
    name = inputs.query("name", tokens.MAX_NAME) or _("Security key")
    user.webauthn.append(wa.stored(user, new, name))
    _record("auth.factor.add", kind="webauthn", name=name)
    get_session().commit()
    remember("webauthn")
    return jsonify(redirect=url_for("account.index"))


@bp.post("/webauthn/<int:credential_id>/remove")
@needs_fresh_sign_in
def webauthn_remove(credential_id: int) -> Response | tuple[str, int]:
    """Remove a security key, unless it is the only factor.

    Args:
        credential_id: The credential's row.

    Returns:
        A redirect to the account page.
    """
    user = _user()
    credential = next((c for c in user.webauthn if c.id == credential_id), None)
    if credential is None:
        abort(404)
    if _factor_count(user) <= 1:
        return _page(factor_error=_("Add another factor before removing your only one.")), 400
    user.webauthn.remove(credential)
    _record("auth.factor.remove", kind="webauthn", name=credential.name)
    get_session().commit()
    return redirect_done("removed", "account.index")


# API tokens -----------------------------------------------------------------------


@bp.post("/tokens")
@needs_fresh_sign_in
def token_create() -> str | tuple[str, int]:
    """Create an API token and show its secret once.

    Returns:
        The page with the secret.
    """
    user = _user()
    name = inputs.line("name", tokens.MAX_NAME)
    lifetime = inputs.whole("days")
    roles = frozenset(inputs.several("roles"))
    # A name of invisible characters only would show blank in the audit log.
    if not tokennames.fold(name) or not 1 <= lifetime <= tokens.MAX_DAYS:
        return _page(
            token_error=_(
                "Give the token a name, and a lifetime from 1 to %(num)d days.",
                num=tokens.MAX_DAYS,
            )
        ), 400
    if not roles or not roles <= user.role_names:
        return _page(token_error=_("Choose at least one of your roles for the token.")), 400
    try:
        token, secret = tokens.create(get_session(), user, name, lifetime, roles)
    except tokens.NameTakenError:
        return _page(
            token_error=_(
                "You already gave a token this name, or one that looks the same: the audit "
                "log tells tokens apart by their names. Choose another."
            )
        ), 400
    _record(
        "auth.token.create",
        name=name,
        expires=chain.format_time(token.expires),
        roles=sorted(roles),
    )
    get_session().commit()
    return _page(new_token=secret, new_token_name=name)


@bp.post("/tokens/<int:token_id>/revoke")
def token_revoke(token_id: int) -> Response:
    """Revoke one of the account's API tokens.

    Args:
        token_id: The token's row.

    Returns:
        A redirect to the account page.
    """
    user = _user()
    token = get_session().get(ApiToken, token_id)
    if token is None or token.user_id != user.id:
        abort(404)
    get_session().delete(token)
    _record("auth.token.revoke", name=token.name)
    get_session().commit()
    return redirect_done("revoked", "account.index")


# Client certificates -----------------------------------------------------------------


CERTIFICATE_ERRORS: Final = {
    "code": _l("This proof has expired or was replaced: start again."),
    "signature": _l(
        "The signature does not match this certificate and this proof: sign the text "
        "shown with the certificate's key."
    ),
    "unreadable": _l("No readable certificate was given."),
    "not-valid": _l("This certificate is not valid now."),
    "taken": _l("This certificate is already registered."),
}


def _proof_page(code: str, expires: datetime.datetime, error: str = "") -> str:
    return _page(
        proof_code=code,
        proof_statement=certproof.statement(code).decode(),
        proof_expires=expires,
        certificate_error=error,
    )


@bp.post("/certificates/proof")
@needs_fresh_sign_in
def certificate_proof() -> str:
    """Start proving that the account holds a client certificate's key.

    Returns:
        The page with the code and the two ways to use it.
    """
    code = certproof.start(get_session(), _user())
    get_session().commit()
    return _proof_page(code, chain.now() + certproof.LIFETIME)


@bp.post("/certificates")
@needs_fresh_sign_in
def certificate_add() -> Response | tuple[str, int]:
    """Register a client certificate uploaded with a signature made with its key.

    Returns:
        A redirect to the account page, or the page with an error.
    """
    code = inputs.line("code", certproof.CODE_LENGTH)
    session = get_session()
    # Only a code still good for this account is ever shown again.
    expires = certproof.pending(session, _user(), code)
    if expires is None:
        return _page(certificate_error=str(CERTIFICATE_ERRORS["code"])), 400
    data = inputs.upload("certificate", authorities.MAX_CERTIFICATE)
    signature = inputs.upload("signature", certproof.MAX_SIGNATURE)
    try:
        if not data:
            raise certproof.ProofError("unreadable")
        if not signature:
            raise certproof.ProofError("signature")
        certproof.register_signed(
            session,
            _user(),
            code=code,
            data=data,
            signature=signature,
            actor=_user().username,
        )
    except certproof.ProofError as exc:
        session.rollback()
        message = str(CERTIFICATE_ERRORS[exc.code])
        if exc.code == "code":
            return _page(certificate_error=message), 400
        return _proof_page(code, expires, message), 400
    session.commit()
    return redirect_done("certificate", "account.index")


@bp.post("/certificates/<int:certificate_id>/remove")
def certificate_remove(certificate_id: int) -> Response:
    """Unbind a client certificate.

    Args:
        certificate_id: The certificate's row.

    Returns:
        A redirect to the account page.
    """
    user = _user()
    cert = next((c for c in user.certificates if c.id == certificate_id), None)
    if cert is None:
        abort(404)
    user.certificates.remove(cert)
    _record("auth.certificate.remove", subject=cert.subject, sha256=cert.fingerprint.hex())
    get_session().commit()
    return redirect_done("removed", "account.index")
