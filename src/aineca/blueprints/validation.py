# SPDX-License-Identifier: GPL-3.0-or-later
"""What certificates point to: CRLs, CA certificates and OCSP (ADR 0033).

These addresses are written in the certificates issued, so they never change.
Programs fetch them over plain HTTP, without an account: everything here is
public and signed by a CA. OCSP requests are not logged, since they tell which
certificates someone meets.
"""

from __future__ import annotations

import base64
import binascii
import datetime
import urllib.parse
from typing import Final

from flask import Blueprint, Response, abort, request

from aineca import authorities, revocation
from aineca.audit.chain import now
from aineca.db import get_session
from aineca.models.pki import CertificateAuthority
from aineca.security import csrf

bp = Blueprint("validation", __name__, url_prefix="/pki")

_OCSP_REQUEST: Final = "application/ocsp-request"
_OCSP_RESPONSE: Final = "application/ocsp-response"


def _authority(name: str) -> CertificateAuthority:
    ca = authorities.find(get_session(), name)
    if ca is None:
        abort(404)
    return ca


def _cached(
    response: Response, until: datetime.datetime, changed: datetime.datetime | None = None
) -> Response:
    """Let clients and proxies keep a response, for an hour at most.

    Args:
        response: The response.
        until: When it stops being right.
        changed: When it was made.

    Returns:
        The same response, or "not modified" if the client has it already.
    """
    left = min(until - now(), revocation.CACHE)
    response.cache_control.public = True
    response.cache_control.max_age = max(int(left.total_seconds()), 0)
    response.cache_control.no_transform = True
    if changed is not None:
        response.last_modified = changed
    response.add_etag()
    response.make_conditional(request)
    return response


@bp.get("/crl/<name>.crl")
def crl(name: str) -> Response:
    """Send a CA's CRL, in DER.

    Args:
        name: The CA's name.

    Returns:
        The last one, even expired: clients check its dates.
    """
    found = revocation.latest_crl(get_session(), _authority(name))
    if found is None:
        abort(404)
    response = Response(found.crl, mimetype="application/pkix-crl")
    response.headers.set("Content-Disposition", "attachment", filename=f"{name}.crl")
    return _cached(response, found.next_update, found.this_update)


@bp.get("/ca/<name>.crt")
def ca_certificate(name: str) -> Response:
    """Send a CA's certificate, in DER, to complete a chain.

    Args:
        name: The CA's name.

    Returns:
        The certificate.
    """
    ca = _authority(name)
    response = Response(ca.certificate, mimetype="application/pkix-cert")
    response.headers.set("Content-Disposition", "attachment", filename=f"{name}.crt")
    return _cached(response, ca.not_after)


def _answer(body: bytes) -> Response:
    found = revocation.answer(get_session(), body)
    response = Response(found.body, mimetype=_OCSP_RESPONSE)
    if found.next_update is None:
        response.cache_control.no_store = True
        return response
    return _cached(response, found.next_update, found.this_update)


@bp.post("/ocsp")
@csrf.exempt  # type: ignore[untyped-decorator]
def ocsp_post() -> Response:
    """Answer an OCSP request sent as a body (RFC 6960, appendix A).

    Returns:
        The OCSP response.
    """
    if request.mimetype != _OCSP_REQUEST:
        abort(415)
    if (request.content_length or 0) > revocation.MAX_REQUEST:
        abort(413)
    body = request.get_data(cache=False)
    if len(body) > revocation.MAX_REQUEST:  # a chunked body does not say its length
        abort(413)
    return _answer(body)


# The encoded request may hold "//", which must not be taken for a mistake.
@bp.get("/ocsp/<path:encoded>", merge_slashes=False)
def ocsp_get(encoded: str) -> Response:
    """Answer an OCSP request sent in the address, which caches can keep.

    Args:
        encoded: The request, in base64.

    Returns:
        The OCSP response.
    """
    try:
        # Some clients encode the address twice.
        body = base64.b64decode(urllib.parse.unquote(encoded), validate=True)
    except (binascii.Error, ValueError):
        body = b""
    return _answer(body)
