# SPDX-License-Identifier: GPL-3.0-or-later
"""Registration authority: deciding on requests, and revoking certificates.

Officers only reach the requests and certificates of their own profiles;
anything else does not exist for them.
"""

from __future__ import annotations

from flask import Blueprint, Response, abort, redirect, render_template, url_for
from werkzeug.wrappers import Response as BaseResponse

from aineca import discussion, officers, openings, registration, revocation
from aineca.auth import current_actor, current_user
from aineca.blueprints import _certificates as common
from aineca.blueprints import _inputs as inputs
from aineca.blueprints import _messages as messages
from aineca.blueprints import _numbers as numbers
from aineca.blueprints._done import redirect_done
from aineca.blueprints._pki_labels import STATUS_LABELS, problem_label
from aineca.db import get_session
from aineca.models.auth import User
from aineca.models.ra import Certificate, CertificateRequest
from aineca.profiles import ProfileError, store

bp = Blueprint("ra", __name__, url_prefix="/ra")
bp.context_processor(common.context)


def _officer() -> User:
    user = current_user()
    if user is None:  # enforce() refused anonymous requests already
        abort(401)
    return user


def _request(number: int) -> CertificateRequest:
    found = registration.find_request(get_session(), number, _officer())
    if found is None:
        abort(404)
    return found


def _certificate(number: int) -> Certificate:
    found = registration.find_certificate(get_session(), number, _officer())
    if found is None:
        abort(404)
    return found


@bp.get("/")
def index() -> str:
    """List the requests, by default those to decide on: waiting, or refused by the signer.

    Returns:
        The page.
    """
    status = inputs.query("status", default=registration.OPEN)
    if status not in {*STATUS_LABELS, registration.OPEN, "all"}:
        abort(404)
    found = registration.requests(
        get_session(),
        officer=_officer(),
        status="" if status == "all" else status,
        before=numbers.before(),
        limit=common.PAGE + 1,
    )
    return render_template(
        "ra/index.html",
        requests=found[: common.PAGE],
        older=found[common.PAGE - 1].id if len(found) > common.PAGE else None,
        status=status,
        attached=bool(officers.profiles_of(get_session(), _officer())),
        compromised=registration.compromised_valid(get_session(), _officer()),
        open_count=registration.open_count(get_session(), _officer()),
    )


def _request_page(number: int, error: str = "", found: CertificateRequest | None = None) -> str:
    session = get_session()
    found = found or _request(number)
    decidable = found.status in registration.DECIDABLE
    assessment = registration.assess(session, found) if decidable else None
    stands = registration.standing(session, found, _officer()) if decidable else None
    return render_template(
        "ra/request.html",
        req=found,
        error=error,
        assessment=assessment,
        problems=[problem_label(p) for p in assessment.problems] if assessment else [],
        stands=stands,
        opened_days=openings.OPENED_FOR.days,
        decides=registration.decides(session, found, _officer()),
        approved=_officer().id in {a.officer_id for a in found.approvals},
        same_key=registration.same_key(session, found, _officer()),
        spec=store.spec_of(found.version),
        **messages.context(found, _officer(), as_author=False, endpoint="ra.message"),
    )


@bp.post("/requests/<int:number>/messages")
def message(number: int) -> BaseResponse | tuple[str, int]:
    """Write a message to the author of a request.

    Args:
        number: The request's number.

    Returns:
        A redirect to the request, or its page with an error.
    """
    found = _request(number)
    try:
        return messages.post(found, _officer(), endpoint="ra.show_request")
    except discussion.DiscussionError as exc:
        sentence, status = messages.refusal(exc)
        return _request_page(number, sentence), status


@bp.get("/requests/<int:number>")
def show_request(number: int) -> str | Response:
    """Show a request and what it would issue.

    Args:
        number: The request's number.

    Returns:
        The page.
    """
    found = _request(number)
    return common.request_page(_request_page(number, found=found), found)


@bp.post("/requests/<int:number>/approve")
def approve(number: int) -> BaseResponse | tuple[str, int]:
    """Approve a request and ask the signer to issue it.

    Args:
        number: The request's number.

    Returns:
        A redirect to the request, or its page with an error.
    """
    session = get_session()
    found = _request(number)
    try:
        registration.approve(
            session,
            found,
            _officer(),
            actor=current_actor(),
            version=inputs.whole("version"),
            reason=inputs.prose("reason"),
        )
    except registration.RegistrationError as exc:
        session.rollback()
        return _request_page(number, common.message(exc)), 409
    except ProfileError:
        session.rollback()
        return _request_page(number), 409
    session.commit()
    if found.status == "pending":
        done = "recorded"
    else:
        done = "approved" if registration.send(session, found) else "not-sent"
    return redirect_done(done, "ra.show_request", number=number)


@bp.post("/requests/<int:number>/reject")
def reject(number: int) -> BaseResponse | tuple[str, int]:
    """Reject a request.

    Args:
        number: The request's number.

    Returns:
        A redirect to the request, or its page with an error.
    """
    session = get_session()
    try:
        registration.reject(
            session,
            _request(number),
            _officer(),
            actor=current_actor(),
            reason=inputs.prose("reason"),
        )
    except registration.RegistrationError as exc:
        session.rollback()
        return _request_page(number, common.message(exc)), 409
    session.commit()
    return redirect_done("rejected", "ra.show_request", number=number)


@bp.post("/requests/<int:number>/send")
def send(number: int) -> BaseResponse:
    """Ask the signer again for an approved request.

    Args:
        number: The request's number.

    Returns:
        A redirect to the request.
    """
    found = _request(number)
    sent = registration.resend(get_session(), found, actor=current_actor())
    done = "sent" if sent else "not-sent"
    return redirect_done(done, "ra.show_request", number=number)


@bp.get("/certificates")
def certificates() -> str:
    """List the certificates.

    Returns:
        The page.
    """
    text = inputs.query("q", 200)
    found = registration.certificates(
        get_session(),
        officer=_officer(),
        text=text,
        before=numbers.before(),
        limit=common.PAGE + 1,
    )
    return render_template(
        "ra/certificates.html",
        certificates=found[: common.PAGE],
        older=found[common.PAGE - 1].id if len(found) > common.PAGE else None,
        text=text,
    )


def _certificate_page(number: int, error: str = "") -> str:
    session, certificate = get_session(), _certificate(number)
    compromised = registration.key_compromised(session, certificate)
    return render_template(
        "ra/certificate.html",
        certificate=certificate,
        error=error,
        reasons=registration.REVOCATION_REASONS,
        compromised=compromised,
        reach=revocation.reach(session, certificate),
        same_key=registration.same_key_valid(session, certificate, _officer())
        if compromised
        else [],
        elsewhere=registration.same_key_elsewhere(session, certificate, _officer())
        if compromised
        else 0,
    )


@bp.get("/certificates/<int:number>")
def show_certificate(number: int) -> str:
    """Show a certificate.

    Args:
        number: The certificate's number.

    Returns:
        The page.
    """
    return _certificate_page(number)


@bp.get("/certificates/<int:number>/<form>")
def download(number: int, form: str) -> Response:
    """Download a certificate.

    Args:
        number: The certificate's number.
        form: ``pem``, ``crt`` or ``chain``.

    Returns:
        The file.
    """
    return common.download(_certificate(number), form)


@bp.post("/certificates/<int:number>/revoke")
def revoke(number: int) -> BaseResponse | tuple[str, int]:
    """Revoke a certificate.

    Args:
        number: The certificate's number.

    Returns:
        A redirect to the certificate, or its page with an error.
    """
    session, certificate = get_session(), _certificate(number)
    try:
        registration.revoke(
            session, certificate, actor=current_actor(), reason=inputs.prose("reason")
        )
    except registration.RegistrationError as exc:
        session.rollback()
        return _certificate_page(number, common.message(exc)), 409
    session.commit()
    revocation.announce(session, certificate.authority)
    return redirect_done("revoked", "ra.show_certificate", number=number)


@bp.post("/certificates/<int:number>/key-compromise")
def report_compromise(number: int) -> BaseResponse | tuple[str, int]:
    """Report the key of a certificate revoked or expired already as compromised.

    Args:
        number: The certificate's number.

    Returns:
        A redirect to the certificate, or its page with an error.
    """
    session, certificate = get_session(), _certificate(number)
    try:
        registration.report_compromise(session, certificate, actor=current_actor())
    except registration.RegistrationError as exc:
        session.rollback()
        return _certificate_page(number, common.message(exc)), 409
    session.commit()
    revocation.announce(session, certificate.authority)
    return redirect_done("reported", "ra.show_certificate", number=number)


@bp.post("/certificates/<int:number>/same-key/revoke")
def revoke_same_key(number: int) -> BaseResponse | tuple[str, int]:
    """Revoke the other valid certificates of a key reported as compromised.

    Args:
        number: The number of a certificate of that key.

    Returns:
        A redirect to the certificate, or its page with an error.
    """
    session, certificate = get_session(), _certificate(number)
    try:
        revoked = registration.revoke_same_key(
            session, certificate, _officer(), actor=current_actor()
        )
    except registration.RegistrationError as exc:
        session.rollback()
        return _certificate_page(number, common.message(exc)), 409
    session.commit()
    for authority in {other.authority_id: other.authority for other in revoked}.values():
        revocation.announce(session, authority)
    return redirect_done("same-key", "ra.show_certificate", number=number)


@bp.get("/revocations")
def revocations() -> str:
    """List the subscribers' revocation requests that wait for a decision.

    Returns:
        The page.
    """
    return render_template(
        "ra/revocations.html",
        requests=registration.revocation_requests(get_session(), _officer()),
    )


@bp.post("/certificates/<int:number>/keep")
def keep(number: int) -> BaseResponse | tuple[str, int]:
    """Refuse to revoke a certificate although its owner asked.

    Args:
        number: The certificate's number.

    Returns:
        A redirect to the certificate, or its page with an error.
    """
    session, certificate = get_session(), _certificate(number)
    waiting = next((r for r in certificate.revocation_requests if r.status == "pending"), None)
    if waiting is None:
        return redirect(url_for("ra.show_certificate", number=number), code=303)
    try:
        registration.refuse_revocation(
            session, waiting, actor=current_actor(), reason=inputs.prose("why")
        )
    except registration.RegistrationError as exc:
        session.rollback()
        return _certificate_page(number, common.message(exc)), 409
    session.commit()
    return redirect_done("kept", "ra.show_certificate", number=number)
