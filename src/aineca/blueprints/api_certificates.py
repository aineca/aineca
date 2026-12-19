# SPDX-License-Identifier: GPL-3.0-or-later
"""Registering a client certificate over the mTLS listener (ADR 0027).

The TLS handshake proves the key; the code from the account page says which
account it is for.
"""

from __future__ import annotations

from typing import Any

import marshmallow as ma
from flask import request
from flask.views import MethodView
from flask_smorest import Blueprint as ApiBlueprint
from flask_smorest import abort

from aineca import audit, proxies
from aineca.audit import personal
from aineca.auth import certproof, flows, mtls
from aineca.blueprints._api_fields import Line
from aineca.db import get_session

blp = ApiBlueprint(
    "certificate-registration-api",
    __name__,
    url_prefix="/api/v1/certificate-registrations",
    description=(
        "Registering a client certificate, on the mTLS listener only: start a proof on "
        "your account page, then send its code with the certificate."
    ),
)

ERRORS = {
    "code": "the code is unknown, expired or replaced: start a proof again on your account page",
    "not-valid": "the certificate is not valid now",
    "taken": "the certificate is already registered",
}


class CertificateCodeSchema(ma.Schema):
    """The code shown on the account page."""

    code = Line(certproof.CODE_LENGTH, required=True)


class RegisteredCertificateSchema(ma.Schema):
    """The certificate now registered."""

    username = ma.fields.String(required=True)
    subject = ma.fields.String(required=True)
    sha256 = ma.fields.String(required=True)


@blp.route("")
class Registrations(MethodView):
    """Registering the certificate this connection presents."""

    @blp.doc(security=[])  # type: ignore[untyped-decorator]
    @blp.arguments(CertificateCodeSchema)  # type: ignore[untyped-decorator]
    @blp.response(201, RegisteredCertificateSchema)  # type: ignore[untyped-decorator]
    @blp.alt_response(400, description="No client certificate was presented")  # type: ignore[untyped-decorator]
    @blp.alt_response(404, description="Not the mTLS listener")  # type: ignore[untyped-decorator]
    @blp.alt_response(409, description="Unknown code, or certificate not usable")  # type: ignore[untyped-decorator]
    @blp.alt_response(429, description="Too many wrong codes from this address")  # type: ignore[untyped-decorator]
    def post(self, data: dict[str, Any]) -> dict[str, str]:
        """Register the certificate of this connection to the account that asked for the code."""
        if not proxies.on_mtls_listener(request.environ):
            abort(404)
        cert = mtls.presented()
        if cert is None:
            abort(400, message="present the client certificate to register")
            raise AssertionError  # abort does not return
        if flows.address_blocked():
            abort(429, message="too many wrong codes from this address: wait a while")
        session = get_session()
        try:
            user, added = certproof.register_presented(session, cert, code=data["code"])
        except certproof.ProofError as exc:
            session.rollback()
            if exc.code == "code":
                # Codes are tried like passwords: counted per address (ADR 0038).
                flows.address_failed()
                if flows.first_in_window("certificate-code"):
                    audit.record(
                        session,
                        actor="anonymous (mTLS)",
                        action="auth.certificate.add",
                        outcome="failed",
                        target="api:certificate-registration",
                        # Whoever's certificate it is: no account to tie it to.
                        details=personal.apart(
                            session,
                            "auth.certificate.add",
                            {"reason": "unknown or expired code", "subject": cert.subject},
                            user_id=None,
                        ),
                    )
                    session.commit()
            abort(409, message=ERRORS.get(exc.code, exc.code))
            raise AssertionError from exc  # abort does not return
        session.commit()
        return {
            "username": user.username,
            "subject": added.subject,
            "sha256": cert.fingerprint.hex(),
        }
