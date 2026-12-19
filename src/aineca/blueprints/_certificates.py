# SPDX-License-Identifier: GPL-3.0-or-later
"""What the subscribers' and the officers' pages show in the same way."""

from __future__ import annotations

from typing import Any, Final

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from flask import Response, abort, make_response
from flask_babel import gettext as _

from aineca import openings, registration
from aineca.blueprints import _inputs as inputs
from aineca.blueprints import _pki_labels as labels
from aineca.models.ra import Certificate, CertificateRequest

PAGE: Final = 50
FORMS: Final = {
    "pem": "application/x-pem-file",
    "crt": "application/pkix-cert",
    "chain": "application/x-pem-file",
}


def context() -> dict[str, Any]:
    """The labels, for templates.

    Returns:
        The template context.
    """
    return {"labels": labels}


def request_page(page: str, req: CertificateRequest) -> str | Response:
    """A request's page, whole once the signer is done with it.

    While the signer works, htmx asks for the page every few seconds and
    replaces only the state. Once it is done, the actions around change too,
    so the answer replaces the whole content.

    Args:
        page: The page.
        req: The request.

    Returns:
        The page, with the htmx headers that swap the content when it is done.
    """
    if req.status == "approved" or not inputs.is_htmx("progress"):
        return page
    whole = make_response(page)
    whole.headers.update({"HX-Retarget": "#main", "HX-Reselect": "#main", "HX-Reswap": "outerHTML"})
    return whole


def pem(ders: list[bytes]) -> str:
    """Write certificates in PEM.

    Args:
        ders: Certificates in DER.

    Returns:
        The PEM text, in the same order.
    """
    return "".join(
        x509.load_der_x509_certificate(der).public_bytes(serialization.Encoding.PEM).decode()
        for der in ders
    )


def download(certificate: Certificate, form: str) -> Response:
    """Send a certificate as a file.

    Args:
        certificate: The certificate.
        form: ``pem``, ``crt`` for DER, or ``chain`` for PEM with its CAs.

    Returns:
        The file.
    """
    if form not in FORMS:
        abort(404)
    if form == "crt":
        body: bytes | str = certificate.certificate
    elif form == "pem":
        body = pem([certificate.certificate])
    else:
        body = pem(registration.chain(certificate))
    name = f"{certificate.serial}{'-chain.pem' if form == 'chain' else f'.{form}'}"
    return Response(
        body,
        mimetype=FORMS[form],
        headers={"Content-Disposition": f'attachment; filename="{name}"'},
    )


def message(error: registration.RegistrationError) -> str:
    """Explain why an action on a request or certificate is refused.

    Args:
        error: The refusal.

    Returns:
        The message.
    """
    messages = {
        "status": _("This request was decided or withdrawn already."),
        "too-long": _("This text is too long."),
        "reason": _("Say why: the subscriber will read it."),
        "stale": _("The profile changed while you were reading. Check the request again."),
        "profile-disabled": _("The profile is disabled."),
        "not-allowed": _("The account is disabled, or may no longer use this profile."),
        "self-approval": _(
            "This is your own request: another registration officer must approve it."
        ),
        "opened-account": _(
            "You created or reset this account less than %(days)d days ago: your approval "
            "counts as the subscriber's own, so another registration officer must approve it.",
            days=openings.OPENED_FOR.days,
        ),
        "opened-only": _(
            "The officers who approved this request, and you, created or reset this account "
            "less than %(days)d days ago: a registration officer who did not must approve it.",
            days=openings.OPENED_FOR.days,
        ),
        "not-officer": _(
            "Your account is disabled, or no longer a registration officer's: you cannot approve."
        ),
        "not-attached": _(
            "You were not attached to this profile when the request was filed: the officers "
            "who were must decide."
        ),
        "already-approved": _("You approved this request already: another officer must."),
        "no-signer": _(
            "No signer serves the key of this profile's CA. Check that the signer of its key "
            "store runs, and restart it if the CA is new."
        ),
        "revocation-reason": _("Choose a reason."),
        "ca-revoked": _("The profile's CA is revoked: it issues nothing any more."),
        "already-asked": _("You asked already: a registration officer will decide."),
        "revoked": _("This certificate is revoked already."),
        "valid": _("This certificate is valid: revoke it, for a key compromise."),
        "reported": _("This key is reported as compromised already."),
        "not-reported": _("This key is not reported as compromised."),
        "expired": _("This certificate has expired: there is nothing to revoke."),
    }
    return str(messages[error.code])
