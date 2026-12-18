# SPDX-License-Identifier: GPL-3.0-or-later
"""The certification authorities, for CA administrators: list, import, removal."""

from __future__ import annotations

from flask import Blueprint, abort, redirect, render_template, request, url_for
from flask_babel import gettext as _
from werkzeug.wrappers import Response as BaseResponse

from aineca import authorities, registration, revocation
from aineca.auth import current_actor
from aineca.blueprints import _inputs as inputs
from aineca.blueprints._pki_labels import HIERARCHY_LABELS, KEY_TYPE_LABELS, REVOCATION_LABELS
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
        "known": _("This certificate has already been imported."),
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
        "fingerprint-needed": _(
            "No signer of this instance holds the key that signed this certificate: give its "
            "fingerprint from the ceremony record."
        ),
        "not-a-ca": _("This is not a CA certificate."),
        "hidden": _("This CA's name holds control or invisible characters."),
        "floor": _(
            "This CA is too weak: AINECA accepts EC P-384 or larger, RSA 3072 bits or larger, "
            "or ML-DSA, signed with SHA-256 or stronger."
        ),
        "expired": _("This certificate has expired."),
        "signature": _("The certificate's signature does not verify."),
        "issuer": _("AINECA does not know the CA that signed this certificate. Import it first."),
        "path-length": _(
            "The CA that signed this certificate, or a CA above it, may not certify this many "
            "levels of CAs."
        ),
        "crl-sign": _("This CA may not sign CRLs, which AINECA makes for every CA."),
        "critical": _(
            "This certificate has a critical extension that AINECA does not know: clients "
            "would refuse it."
        ),
        "issuer-revoked": _("A CA above this one is revoked."),
        "issuer-expired": _("A CA above this one has expired."),
        "known-key": _(
            "Another CA already has this key. A new certificate for the same key updates that "
            "CA: open its page."
        ),
        "hierarchy": _("A CA never certifies a key of the other hierarchy."),
        "other-key": _(
            "This certificate is for another key. A CA with a new key is another CA: import it "
            "under another name."
        ),
        "other-subject": _("This certificate is for another CA name."),
        "identifier": _(
            "This certificate has another key identifier: clients would no longer link the "
            "certificates already issued to this CA."
        ),
        "older": _("This certificate is older than the one in place."),
        "kind": _("A root stays a root, and a subordinate CA stays subordinate."),
        "loop": _("This certificate is signed by a CA that this one certified."),
        "too-short": _("This certificate does not allow the CAs that are below this one."),
        "revoked": _("This CA is revoked. Make another one, with a new key."),
        "kept": _("A revoked CA cannot be removed: its revocation must stay known."),
        "in-use": _("This CA cannot be removed: another CA or a profile version uses it."),
    }
    return str(messages[error.code])


def _refusal(error: revocation.RevocationError) -> str:
    messages = {
        "unreadable": _("This is not a CRL in PEM or DER format."),
        "other-issuer": _("This is the CRL of another CA."),
        "signature": _("The CRL's signature does not verify with the key of this CA."),
        "partial": _("This CRL covers only part of the certificates: AINECA needs a full one."),
        "unnumbered": _("This CRL has no number, or does not say when the next one is due."),
        "number": _("This CRL's number is too large for AINECA, or negative."),
        "expired": _("This CRL has expired."),
        "future": _("This CRL is not valid yet. Check the clock of the machine that made it."),
        "older": _("A CRL with this number, or a newer one, is already here."),
        "missing": _(
            "This CRL leaves out a certificate that is revoked already. Make it again from the "
            "last one (--previous)."
        ),
        "same-key": _(
            "This CRL revokes a CA but leaves out other certificates of its key. List them all "
            "(repeat --revoke)."
        ),
        "hold": _("This CRL suspends a certificate: AINECA only knows revocations for good."),
        "served": _("A signer serves the key of this CA, and makes its CRLs."),
        "reason": _("Choose a reason."),
        "revoked": _("This CA is revoked already."),
        "root": _("Nobody can revoke a root: programs must stop trusting it."),
        "offline": _("The CA that certified this one is offline: make its CRL in a ceremony."),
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
    return render_template(
        "ca/index.html",
        groups=groups,
        key_labels=KEY_TYPE_LABELS,
        unattended=registration.unattended_revocations(get_session()),
        revocation_labels=REVOCATION_LABELS,
    )


def _submitted() -> tuple[dict[str, str], bytes]:
    """Read the form that carries a CA's certificate.

    Returns:
        The text fields, and the certificate file or the text pasted instead.
    """
    form = {key: inputs.line(key) for key in ("name", "sha256")}
    form["pem"] = inputs.prose("pem", authorities.MAX_CERTIFICATE)
    data = inputs.upload("certificate", authorities.MAX_CERTIFICATE)
    return form, data or form["pem"].encode()


@bp.route("/import", methods=["GET", "POST"])
def import_ca() -> str | tuple[str, int] | BaseResponse:
    """Import a CA's certificate.

    Returns:
        The form, or a redirect to the CA.
    """
    if request.method != "POST":
        return render_template("ca/import.html", form={})
    form, data = _submitted()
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
    session = get_session()
    found = revocation.publication(session, ca)
    return render_template(
        "ca/show.html",
        publication=found,
        addresses=revocation.addresses(ca, ocsp_ready=found.responder is not None),
        with_crl=(),
        parent_served=bool(ca.parent and registration.served_by(session, ca.parent)),
        reasons=revocation.CA_REASONS,
        revocation_labels=REVOCATION_LABELS,
        ca=ca,
        error=error,
        hierarchy=HIERARCHY_LABELS[ca.hierarchy],
        key_label=KEY_TYPE_LABELS[ca.algorithm],
    )


@bp.route("/authorities/<name>/update", methods=["GET", "POST"])
def update(name: str) -> str | tuple[str, int] | BaseResponse:
    """Replace a CA's certificate by a newer one, for the same key.

    Args:
        name: The CA's name.

    Returns:
        The form, or a redirect to the CA.
    """
    ca = _load(name)
    if request.method != "POST":
        return render_template("ca/update.html", ca=ca, form={})
    form, data = _submitted()
    if not data:
        error = _("Choose a certificate file, or paste the certificate.")
        return render_template("ca/update.html", ca=ca, form=form, error=error), 400
    session = get_session()
    try:
        authorities.update_certificate(
            session, ca, actor=current_actor(), data=data, expected_sha256=form["sha256"]
        )
    except authorities.AuthorityError as exc:
        session.rollback()
        if exc.code == "private-key":
            form["pem"] = ""
        return render_template(
            "ca/update.html", ca=_load(name), form=form, error=_message(exc)
        ), 400
    session.commit()
    return redirect(url_for("ca.show", name=name, done="updated"), code=303)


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


@bp.post("/authorities/<name>/publish")
def publish(name: str) -> BaseResponse:
    """Ask the signer of a CA for the CRL that is due.

    Args:
        name: The CA's name.

    Returns:
        A redirect to the CA.
    """
    asked = revocation.publish_now(get_session(), _load(name), actor=current_actor())
    return redirect(url_for("ca.show", name=name, done="asked" if asked else "not-asked"), code=303)


@bp.route("/authorities/<name>/crl", methods=["GET", "POST"])
def import_crl(name: str) -> str | tuple[str, int] | BaseResponse:
    """Import a CRL made in a ceremony.

    Args:
        name: The CA's name.

    Returns:
        The form, or a redirect to the CA.
    """
    ca = _load(name)
    if request.method != "POST":
        return render_template("ca/crl.html", ca=ca)
    data = inputs.upload("crl", revocation.MAX_CRL)
    if not data:
        return render_template("ca/crl.html", ca=ca, error=_("Choose a CRL file.")), 400
    if len(data) > revocation.MAX_CRL:
        error = _("This file is larger than 16 MiB, the most AINECA takes for a CRL.")
        return render_template("ca/crl.html", ca=ca, error=error), 400
    session = get_session()
    try:
        revocation.import_crl(session, ca, actor=current_actor(), data=data)
    except revocation.RevocationError as exc:
        session.rollback()
        return render_template("ca/crl.html", ca=_load(name), error=_refusal(exc)), 400
    session.commit()
    return redirect(url_for("ca.show", name=name, done="crl"), code=303)


@bp.post("/authorities/<name>/revoke")
def revoke(name: str) -> BaseResponse | tuple[str, int]:
    """Revoke a CA, for good.

    Args:
        name: The CA's name.

    Returns:
        A redirect to the CA, or its page with the refusal.
    """
    session, ca = get_session(), _load(name)
    if inputs.line("confirm") != ca.name:
        return _page(ca, _("Nothing was revoked: type the name of the CA to confirm.")), 400
    try:
        revocation.revoke_authority(
            session, ca, actor=current_actor(), reason=inputs.line("reason")
        )
    except revocation.RevocationError as exc:
        session.rollback()
        return _page(_load(name), _refusal(exc)), 409
    session.commit()
    for issuer in revocation.issuers(session, ca):
        revocation.announce(session, issuer)
    return redirect(url_for("ca.show", name=name, done="revoked"), code=303)
