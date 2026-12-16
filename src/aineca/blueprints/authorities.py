# SPDX-License-Identifier: GPL-3.0-or-later
"""The certification trees, and the CAs' certificates to download (ADR 0030).

Anyone may read these pages: a certificate is only worth something to those
who can get, and check, the certificates of the CAs above it.
"""

from __future__ import annotations

from typing import Final

from flask import Blueprint, Response, abort, render_template

from aineca import authorities, revocation
from aineca.blueprints._certificates import pem
from aineca.blueprints._pki_labels import HIERARCHY_LABELS
from aineca.db import get_session

bp = Blueprint("authorities", __name__, url_prefix="/authorities")

# What can be downloaded: (content, extension) and its media type.
_FILES: Final = {
    ("certificate", "pem"): "application/x-pem-file",
    ("certificate", "crt"): "application/pkix-cert",
    ("chain", "pem"): "application/x-pem-file",
    ("chain", "p7b"): "application/x-pkcs7-certificates",
}


@bp.get("/")
def index() -> str:
    """Draw the certification trees, by hierarchy.

    Returns:
        The page.
    """
    trees = authorities.trees(get_session())
    groups = [
        (label, found)
        for hierarchy, label in HIERARCHY_LABELS.items()
        if (found := [tree for tree in trees if tree.ca.hierarchy == hierarchy])
    ]
    return render_template(
        "authorities/index.html", groups=groups, with_crl=revocation.published(get_session())
    )


@bp.get("/<name>/<content>.<form>")
def download(name: str, content: str, form: str) -> Response:
    """Download a CA's certificate, or its chain up to the root.

    Args:
        name: The CA's name.
        content: ``certificate`` or ``chain``.
        form: ``pem``; for DER, ``crt`` for a certificate and ``p7b`` for a chain.

    Returns:
        The file.
    """
    mimetype = _FILES.get((content, form))
    ca = authorities.find(get_session(), name) if mimetype else None
    if ca is None:
        abort(404)
    ders = authorities.chain(ca) if content == "chain" else [ca.certificate]
    body: bytes | str
    if form == "pem":
        body = pem(ders)
    else:
        body = authorities.bundle(ders) if content == "chain" else ca.certificate
    filename = f"{ca.name}{'-chain' if content == 'chain' else ''}.{form}"
    response = Response(body, mimetype=mimetype)
    response.headers.set("Content-Disposition", "attachment", filename=filename)
    return response
