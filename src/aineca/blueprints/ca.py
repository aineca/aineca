# SPDX-License-Identifier: GPL-3.0-or-later
"""The certification authorities, for CA administrators: list, import, removal."""

from __future__ import annotations

from flask import Blueprint, abort, render_template, request
from flask_babel import get_locale
from flask_babel import gettext as _
from werkzeug.wrappers import Response as BaseResponse

from aineca import authorities, dual, nominations, profiles, registration, revocation, signup
from aineca.auth import current_actor, current_user
from aineca.auth.roles import ROLE_LABELS
from aineca.blueprints import _dual
from aineca.blueprints import _inputs as inputs
from aineca.blueprints._done import redirect_done
from aineca.blueprints._pki_labels import HIERARCHY_LABELS, KEY_TYPE_LABELS, REVOCATION_LABELS
from aineca.db import get_session
from aineca.models.pki import CertificateAuthority
from aineca.models.ra import Proposal

bp = Blueprint("ca", __name__, url_prefix="/ca")


@bp.app_template_global("proposal_changes")
def _proposal_changes(proposal: Proposal) -> list[tuple[str, str, str]]:
    """What a proposal changes in its profile, for the pages that show it."""
    return dual.changes(get_session(), proposal)


@bp.app_template_global("opened_by_proposer")
def _opened_by_proposer(proposal: Proposal) -> list[str]:
    """The CA administrators whose setup link the one who proposed had, for the pages."""
    return nominations.opened_by_proposer(get_session(), proposal)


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
        "served": _(
            "A signer holds or held the key of this CA: it was not imported by mistake, "
            "and AINECA keeps it."
        ),
        "needs-second": _("Another issuer needs a second CA administrator: it is proposed."),
        "known-key": _(
            "Another CA already has this key. A new certificate for the same key updates that "
            "CA: open its page."
        ),
        "hierarchy": _("A CA never certifies a key of the other hierarchy."),
        "other-key": _(
            "This certificate is for another key. A CA with a new key is another CA: import it "
            "under another name."
        ),
        "other-subject": _(
            "This certificate is for another CA name, or writes the name in another way: "
            "a renewal keeps it exactly as before."
        ),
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
        "earlier": _("This CA cannot be removed: its earlier certificates must stay revocable."),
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
    # Its first CRL and OCSP responses now, not at the next round.
    revocation.announce(session, ca)
    return redirect_done("imported", "ca.show", name=ca.name)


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
        names_its_crl=revocation.names_its_crl(ca),
        with_crl=(),
        served=[
            issuer.name
            for issuer in revocation.issuers(session, ca)
            if registration.served_by(session, issuer)
        ],
        through=session.get(CertificateAuthority, ca.revoked_through_id)
        if ca.revoked_through_id
        else None,
        relisted=not ca.revoked_at or revocation.relisted(session, ca),
        reasons=revocation.CA_REASONS,
        proposal=dual.open_for(session, authority=ca),
        moving=dual.open_for(session, authority=ca, kind=dual.MOVE_CA),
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
        if exc.code == "needs-second":
            return _propose_update(name, data, form)
        if exc.code == "private-key":
            form["pem"] = ""
        return render_template(
            "ca/update.html", ca=_load(name), form=form, error=_message(exc)
        ), 400
    session.commit()
    return redirect_done("updated", "ca.show", name=name)


def _propose_update(
    name: str, data: bytes, form: dict[str, str]
) -> str | tuple[str, int] | BaseResponse:
    """Propose a new certificate that gives the CA another issuer (ADR 0040)."""
    session, user = get_session(), current_user()
    if user is None:  # the blueprint needs an account
        abort(401)
    try:
        dual.propose_update(
            session,
            _load(name),
            user=user,
            actor=current_actor(),
            data=data,
            expected_sha256=form["sha256"],
        )
    except dual.DualError as exc:
        session.rollback()
        error = _dual.refusal(exc)
        return render_template("ca/update.html", ca=_load(name), form=form, error=error), 409
    except authorities.AuthorityError as exc:
        session.rollback()
        error = _message(exc)
        return render_template("ca/update.html", ca=_load(name), form=form, error=error), 400
    session.commit()
    return redirect_done("proposed", "ca.show", name=name)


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
    return redirect_done("removed", "ca.index")


@bp.post("/authorities/<name>/publish")
def publish(name: str) -> BaseResponse:
    """Ask the signer of a CA for the CRL that is due.

    Args:
        name: The CA's name.

    Returns:
        A redirect to the CA.
    """
    ca = _load(name)
    if ca.expired:
        return redirect_done("expired", "ca.show", name=name)
    asked = revocation.publish_now(get_session(), ca, actor=current_actor())
    return redirect_done("asked" if asked else "not-asked", "ca.show", name=name)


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
    return redirect_done("crl", "ca.show", name=name)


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
        return _page(ca, _("Nothing was proposed: type the name of the CA to confirm.")), 400
    user = current_user()
    if user is None:  # the blueprint needs an account
        abort(401)
    try:
        dual.propose_revocation(
            session, ca, user=user, actor=current_actor(), reason=inputs.line("reason")
        )
    except revocation.RevocationError as exc:
        session.rollback()
        return _page(_load(name), _refusal(exc)), 409
    except dual.DualError as exc:
        session.rollback()
        return _page(_load(name), _dual.refusal(exc)), 409
    session.commit()
    return redirect_done("proposed", "ca.show", name=name)


def _proposal(number: int) -> Proposal:
    proposal = get_session().get(Proposal, number)
    if proposal is None:
        abort(404)
    return proposal


def _after(proposal: Proposal, done: str) -> BaseResponse:
    if proposal.user is not None:
        return redirect_done(done, "ca.proposals")
    if proposal.authority is not None:
        return redirect_done(done, "ca.show", name=proposal.authority.name)
    name = proposal.profile.name if proposal.profile is not None else ""
    return redirect_done(done, "profiles.show", name=name)


@bp.get("/proposals")
def proposals() -> str:
    """List what waits for a second CA administrator.

    Returns:
        The page.
    """
    return _proposals_page()


@bp.post("/proposals/<int:number>/approve")
def approve(number: int) -> BaseResponse | tuple[str, int]:
    """Approve a proposal as the second CA administrator, and carry it out.

    Args:
        number: The proposal's number.

    Returns:
        A redirect to the CA or the profile, or the list with the refusal.
    """
    session, proposal = get_session(), _proposal(number)
    ca, user = proposal.authority, current_user()
    if user is None:  # the blueprint needs an account
        abort(401)
    if ca is not None and proposal.kind == dual.REVOKE_CA and inputs.line("confirm") != ca.name:
        message = _("Nothing was revoked: type the name of the CA to confirm.")
        return _proposals_page(message), 400
    try:
        dual.approve(session, proposal, user=user, actor=current_actor())
    except dual.DualError as exc:
        session.rollback()
        return _proposals_page(_dual.refusal(exc)), 409
    except revocation.RevocationError as exc:
        session.rollback()
        return _proposals_page(_refusal(exc)), 409
    except profiles.ProfileError:
        session.rollback()
        return _proposals_page(_("The profile's content is refused now: propose it again.")), 409
    session.commit()
    if ca is not None:
        for issuer in revocation.issuers(session, ca):
            revocation.announce(session, issuer)
    if proposal.kind == dual.RESET_CA and proposal.user is not None:
        signup.tell_reset(session, proposal.user, language=str(get_locale()))
    return _after(proposal, "approved")


@bp.post("/proposals/<int:number>/withdraw")
def withdraw(number: int) -> BaseResponse | tuple[str, int]:
    """Withdraw one's own proposal.

    Args:
        number: The proposal's number.

    Returns:
        A redirect to the CA or the profile, or the list with the refusal.
    """
    session, proposal = get_session(), _proposal(number)
    user = current_user()
    if user is None:  # the blueprint needs an account
        abort(401)
    try:
        dual.withdraw(session, proposal, user=user, actor=current_actor())
    except dual.DualError as exc:
        session.rollback()
        return _proposals_page(_dual.refusal(exc)), 409
    session.commit()
    return _after(proposal, "withdrawn")


def _proposals_page(error: str = "") -> str:
    session = get_session()
    return render_template(
        "ca/proposals.html",
        proposals=dual.pending(session),
        recent=nominations.recent(session),
        role_labels=ROLE_LABELS,
        days=nominations.RECENT_DAYS,
        labels=REVOCATION_LABELS,
        error=error,
    )
