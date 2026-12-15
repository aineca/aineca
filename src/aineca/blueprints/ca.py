# SPDX-License-Identifier: GPL-3.0-or-later
"""The certification authorities: hierarchy, import and download."""

from __future__ import annotations

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from flask import Blueprint, Response, abort, redirect, render_template, request, url_for
from flask_babel import gettext as _
from werkzeug.wrappers import Response as BaseResponse

from aineca import authorities
from aineca.auth import current_actor
from aineca.blueprints._pki_labels import HIERARCHY_LABELS, KEY_TYPE_LABELS
from aineca.db import get_session
from aineca.models.pki import CertificateAuthority

bp = Blueprint("ca", __name__, url_prefix="/ca")


def _message(error: authorities.AuthorityError) -> str:
    messages = {
        "name": _(
            "A name has 1 to 64 lower-case letters, digits, dots, dashes or underscores, "
            "and starts with a letter or a digit."
        ),
        "exists": _("This name is taken."),
        "known": _("This CA has already been imported."),
        "private-key": _(
            "This file holds a private key. Nothing was kept, but the key has travelled: "
            "import only the certificate, and consider replacing the key."
        ),
        "several": _("The file holds several certificates. Import them one by one, root first."),
        "unreadable": _("This is not a certificate in PEM or DER format."),
        "fingerprint": _(
            "The certificate does not have the fingerprint you gave. Check the ceremony "
            "record: the file may have been replaced."
        ),
        "not-a-ca": _("This is not a CA certificate."),
        "floor": _(
            "This CA is too weak: AINECA accepts EC P-384 or larger, RSA 3072 bits or larger, "
            "or ML-DSA, signed with SHA-256 or stronger."
        ),
        "expired": _("This certificate has expired."),
        "signature": _("The certificate's signature does not verify."),
        "issuer": _("AINECA does not know the CA that signed this certificate. Import it first."),
        "path-length": _("The CA that signed this certificate may not certify other CAs."),
        "hierarchy": _("A CA never certifies a key of the other hierarchy."),
        "in-use": _("This CA cannot be removed: another CA or a profile version uses it."),
    }
    return str(messages[error.code])


def _load(name: str) -> CertificateAuthority:
    ca = authorities.find(get_session(), name)
    if ca is None:
        abort(404)
    return ca


@bp.get("/")
def index() -> str:
    """List the CAs, by hierarchy.

    Returns:
        The page.
    """
    everyone = authorities.list_all(get_session())
    groups = [
        (label, [ca for ca in everyone if ca.hierarchy == hierarchy])
        for hierarchy, label in HIERARCHY_LABELS.items()
    ]
    return render_template("ca/index.html", groups=groups, key_labels=KEY_TYPE_LABELS)


@bp.route("/import", methods=["GET", "POST"])
def import_ca() -> str | tuple[str, int] | BaseResponse:
    """Import a CA's certificate.

    Returns:
        The form, or a redirect to the CA.
    """
    if request.method == "GET":
        return render_template("ca/import.html", form={})
    form = {key: request.form.get(key, "") for key in ("name", "sha256", "pem")}
    upload = request.files.get("certificate")
    data = upload.read(authorities.MAX_CERTIFICATE) if upload and upload.filename else b""
    data = data or form["pem"].strip().encode()
    if not data:
        error = _("Choose a certificate file, or paste the certificate.")
        return render_template("ca/import.html", form=form, error=error), 400
    session = get_session()
    try:
        ca = authorities.import_certificate(
            session,
            actor=current_actor(),
            name=form["name"],
            data=data,
            expected_sha256=form["sha256"],
        )
    except authorities.AuthorityError as exc:
        session.rollback()
        if exc.code == "private-key":
            form["pem"] = ""
        return render_template("ca/import.html", form=form, error=_message(exc)), 400
    session.commit()
    return redirect(url_for("ca.show", name=ca.name, done="imported"), code=303)


@bp.get("/authorities/<name>")
def show(name: str) -> str:
    """Show a CA.

    Args:
        name: The CA's name.

    Returns:
        The page.
    """
    return _page(_load(name))


def _page(ca: CertificateAuthority, error: str = "") -> str:
    return render_template(
        "ca/show.html",
        ca=ca,
        error=error,
        hierarchy=HIERARCHY_LABELS[ca.hierarchy],
        key_label=KEY_TYPE_LABELS[ca.algorithm],
    )


@bp.get("/authorities/<name>/certificate.<form>")
def download(name: str, form: str) -> Response:
    """Download a CA's certificate.

    Args:
        name: The CA's name.
        form: ``pem``, or ``crt`` for DER.

    Returns:
        The file.
    """
    ca = _load(name)
    if form not in {"pem", "crt"}:
        abort(404)
    body, mimetype = ca.certificate, "application/pkix-cert"
    if form == "pem":
        certificate = x509.load_der_x509_certificate(ca.certificate)
        body = certificate.public_bytes(serialization.Encoding.PEM)
        mimetype = "application/x-pem-file"
    response = Response(body, mimetype=mimetype)
    response.headers.set("Content-Disposition", "attachment", filename=f"{ca.name}.{form}")
    return response


@bp.post("/authorities/<name>/remove")
def remove(name: str) -> BaseResponse | tuple[str, int]:
    """Forget a CA imported by mistake.

    Args:
        name: The CA's name.

    Returns:
        A redirect to the list, or the CA's page with the refusal.
    """
    session = get_session()
    try:
        authorities.remove(session, _load(name), actor=current_actor())
    except authorities.AuthorityError as exc:
        session.rollback()
        return _page(_load(name), _message(exc)), 409
    session.commit()
    return redirect(url_for("ca.index", done="removed"), code=303)
