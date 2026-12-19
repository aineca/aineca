# SPDX-License-Identifier: GPL-3.0-or-later
"""A subscriber's own requests and certificates."""

from __future__ import annotations

from flask import Blueprint, Response, abort, render_template, request
from flask_babel import gettext as _
from werkzeug.wrappers import Response as BaseResponse

from aineca import discussion, registration, revocation, subscribers
from aineca.auth import OWN, can, current_actor, current_user
from aineca.blueprints import _certificates as common
from aineca.blueprints import _inputs as inputs
from aineca.blueprints import _messages as messages
from aineca.blueprints import _numbers as numbers
from aineca.blueprints._done import redirect_done
from aineca.blueprints._pki_labels import problem_label
from aineca.db import get_session
from aineca.models.auth import User
from aineca.models.pki import Profile
from aineca.models.ra import Certificate, CertificateRequest
from aineca.profiles import SAN_TYPES, ProfileError, store
from aineca.profiles.identity import MAX_CSR

bp = Blueprint("my", __name__, url_prefix="/my")
bp.context_processor(common.context)


def _me() -> User:
    user = current_user()
    if user is None:  # enforce() refused anonymous requests already
        abort(401)
    return user


def _profiles() -> list[Profile]:
    if not can(OWN):  # a former subscriber: its certificates only
        return []
    return [p for p in subscribers.profiles_of(get_session(), _me()) if p.active]


def _request(number: int) -> CertificateRequest:
    found = get_session().get(CertificateRequest, number)
    if found is None or found.requester_id != _me().id:
        abort(404)
    return found


def _certificate(number: int) -> Certificate:
    found = get_session().get(Certificate, number)
    if found is None or found.owner_id != _me().id:
        abort(404)
    return found


@bp.get("/")
def index() -> str:
    """List the subscriber's certificates and latest requests.

    Returns:
        The page.
    """
    session, me, before = get_session(), _me(), numbers.before()
    found = registration.certificates(session, owner=me, before=before, limit=common.PAGE + 1)
    return render_template(
        "my/index.html",
        certificates=found[: common.PAGE],
        older=found[common.PAGE - 1].id if len(found) > common.PAGE else None,
        requests=registration.requests(session, requester=me, limit=10) if not before else [],
        profiles=_profiles(),
        subscriber=can(OWN),
    )


@bp.get("/requests")
def requests() -> str:
    """List all the subscriber's requests.

    Returns:
        The page.
    """
    found = registration.requests(
        get_session(), requester=_me(), before=numbers.before(), limit=common.PAGE + 1
    )
    return render_template(
        "my/requests.html",
        requests=found[: common.PAGE],
        older=found[common.PAGE - 1].id if len(found) > common.PAGE else None,
    )


def _form_page(profile: Profile, form: dict[str, str], errors: list[str]) -> str:
    return render_template(
        "my/new.html",
        profile=profile,
        spec=store.spec_of(profile.current),
        form=form,
        errors=errors,
    )


@bp.route("/requests/new", methods=["GET", "POST"])
def create() -> str | tuple[str, int] | BaseResponse:
    """Choose a profile, then file a request under it.

    Returns:
        The profiles, the form, or a redirect to the new request.
    """
    profiles = {p.name: p for p in _profiles()}
    name = inputs.query("profile") or inputs.line("profile")
    if not name and len(profiles) == 1:
        name = next(iter(profiles))
    if not name:
        specs = [(p, store.spec_of(p.current)) for p in profiles.values()]
        return render_template("my/choose.html", profiles=specs)
    profile = profiles.get(name)
    if profile is None:
        abort(404)
    if request.method != "POST":
        return _form_page(profile, {}, [])
    form = {"csr": inputs.prose("csr", MAX_CSR), "days": inputs.line("days")}
    form["comment"] = inputs.prose("comment")
    form |= {f"san-{kind}": inputs.prose(f"san-{kind}") for kind in SAN_TYPES}
    data = inputs.upload("file", MAX_CSR) or form["csr"].encode()
    if not data or len(data) > MAX_CSR:
        return _form_page(profile, form, [_("Choose a request file, or paste the request.")]), 400
    session = get_session()
    try:
        filed = registration.file_request(
            session,
            _me(),
            actor=current_actor(),
            profile=name,
            csr=data,
            names={kind: form[f"san-{kind}"].splitlines() for kind in SAN_TYPES},
            days=inputs.whole("days") if form["days"] else None,
            comment=form["comment"],
        )
    except ProfileError as exc:
        session.rollback()
        if any(p.code == "private-key" for p in exc.problems):
            form["csr"] = ""
        return _form_page(profile, form, [problem_label(p) for p in exc.problems]), 400
    session.commit()
    return redirect_done("filed", "my.show_request", number=filed.id)


@bp.get("/requests/<int:number>")
def show_request(number: int) -> str | Response:
    """Show one of the subscriber's requests.

    Args:
        number: The request's number.

    Returns:
        The page.
    """
    found = _request(number)
    return common.request_page(_request_page(found), found)


def _request_page(found: CertificateRequest, error: str = "") -> str:
    return render_template(
        "my/request.html",
        req=found,
        error=error,
        **messages.context(found, _me(), as_author=True, endpoint="my.message"),
    )


@bp.post("/requests/<int:number>/messages")
def message(number: int) -> BaseResponse | tuple[str, int]:
    """Write a message to the registration authority on one of the subscriber's requests.

    Args:
        number: The request's number.

    Returns:
        A redirect to the request, or its page with an error.
    """
    found = _request(number)
    try:
        return messages.post(found, _me(), endpoint="my.show_request")
    except discussion.DiscussionError as exc:
        sentence, status = messages.refusal(exc)
        return _request_page(_request(number), sentence), status


@bp.post("/requests/<int:number>/cancel")
def cancel(number: int) -> BaseResponse | tuple[str, int]:
    """Withdraw a request.

    Args:
        number: The request's number.

    Returns:
        A redirect to the request, or its page with an error.
    """
    session = get_session()
    try:
        registration.cancel(session, _request(number), actor=current_actor())
    except registration.RegistrationError as exc:
        session.rollback()
        return _request_page(_request(number), common.message(exc)), 409
    session.commit()
    return redirect_done("cancelled", "my.show_request", number=number)


@bp.get("/certificates/<int:number>")
def show(number: int) -> str:
    """Show one of the subscriber's certificates.

    Args:
        number: The certificate's number.

    Returns:
        The page.
    """
    return _certificate_page(number)


def _certificate_page(number: int, error: str = "") -> str:
    certificate = _certificate(number)
    return render_template(
        "my/certificate.html",
        certificate=certificate,
        error=error,
        reasons=registration.REVOCATION_REASONS,
        unattended=registration.decided_by_nobody(get_session(), certificate),
        reach=revocation.reach(get_session(), certificate),
        reported=registration.key_compromised(get_session(), certificate),
    )


@bp.post("/certificates/<int:number>/revocation")
def ask_revocation(number: int) -> BaseResponse | tuple[str, int]:
    """Ask the registration officers to revoke a certificate.

    Args:
        number: The certificate's number.

    Returns:
        A redirect to the certificate, or its page with an error.
    """
    session = get_session()
    try:
        registration.ask_revocation(
            session,
            _certificate(number),
            actor=current_actor(),
            reason=inputs.line("reason"),
            comment=inputs.prose("comment"),
        )
    except registration.RegistrationError as exc:
        session.rollback()
        return _certificate_page(number, common.message(exc)), 409
    session.commit()
    return redirect_done("asked", "my.show", number=number)


@bp.get("/certificates/<int:number>/<form>")
def download(number: int, form: str) -> Response:
    """Download one of the subscriber's certificates.

    Args:
        number: The certificate's number.
        form: ``pem``, ``crt`` or ``chain``.

    Returns:
        The file.
    """
    return common.download(_certificate(number), form)
