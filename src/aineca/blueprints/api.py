# SPDX-License-Identifier: GPL-3.0-or-later
"""REST API (flask-smorest), and an HTML page describing it."""

from __future__ import annotations

from typing import Any, Final

import marshmallow as ma
from flask import Blueprint, Flask, current_app, render_template, request
from flask.views import MethodView
from flask_smorest import Api, abort
from flask_smorest import Blueprint as ApiBlueprint

from aineca import __version__, db, jobs, security
from aineca.blueprints import (
    _api_reference,
    _inputs,
    api_audit,
    api_ca,
    api_ca_profiles,
    api_certificates,
    api_messages,
    api_ra,
    api_users,
)
from aineca.security import csrf

bp = Blueprint("api", __name__, url_prefix="/api")
EXTENSION = "aineca.api"

health = ApiBlueprint(
    "health",
    __name__,
    url_prefix="/api/v1/health",
    description="Service health, including the database and the job queue.",
)


@bp.get("/")
def index() -> str:
    """Show the API's reference, made from its specification.

    Returns:
        The page.
    """
    return render_template("api/index.html", groups=_api_reference.groups(_spec()))


def _spec() -> dict[str, Any]:
    api: Api = current_app.extensions[EXTENSION]
    if api.spec is None:  # pragma: no cover (set by init_app)
        raise RuntimeError("the API is not initialised")
    spec: dict[str, Any] = api.spec.to_dict()
    return spec


class HealthSchema(ma.Schema):
    """Health report."""

    status = ma.fields.String(
        required=True, metadata={"description": "ok, or degraded if a dependency fails"}
    )
    database = ma.fields.Boolean(required=True, metadata={"description": "Database reachable"})
    queue = ma.fields.Boolean(required=True, metadata={"description": "Valkey reachable"})


@health.route("")
class Health(MethodView):
    """Service health (no authentication)."""

    @health.doc(security=[])  # type: ignore[untyped-decorator]
    @health.response(200, HealthSchema)  # type: ignore[untyped-decorator]
    @health.alt_response(  # type: ignore[untyped-decorator]
        503, schema=HealthSchema, description="A dependency is down"
    )
    def get(self) -> tuple[dict[str, Any], int]:
        """Report whether the service and its dependencies work."""
        report: dict[str, Any] = {"database": db.check(), "queue": jobs.check()}
        healthy = all(report.values())
        report["status"] = "ok" if healthy else "degraded"
        return report, 200 if healthy else 503


# Endpoints that take a file, sent as multipart/form-data; every other write is JSON.
FILE_ENDPOINTS: Final = frozenset({"audit-log.Imports"})
# The API's blueprints, as registered: check_write looks at these only.
_GUARDED: set[str] = set()


def check_write() -> None:
    """Refuse an API write that a browser sends from another site (``before_request``).

    Any method but GET, HEAD and OPTIONS counts as a write.

    The API takes no session cookie, but a browser presents a registered
    client certificate by itself. So a write must not come from another
    site, by ``Sec-Fetch-Site`` or ``Origin``, and must say it sends JSON
    (or a file where one is expected), even without a body: a page of
    another site cannot send that without asking first, and AINECA allows
    no such cross-origin request.
    """
    if request.blueprint not in _GUARDED or request.method in ("GET", "HEAD", "OPTIONS"):
        return
    if _inputs.fetch_site() not in (None, "same-origin", "none"):
        abort(403, message="the API refuses writes sent by a page of another site")
    sent = _inputs.origin()
    if sent is not None and security.is_foreign_origin(sent):
        abort(403, message="the API refuses writes sent by a page of another site")
    expected = "multipart/form-data" if request.endpoint in FILE_ENDPOINTS else "application/json"
    if request.mimetype != expected:
        abort(415, message=f"send Content-Type: {expected}, even without a body")


def init_app(app: Flask) -> Api:
    """Register the API page and the flask-smorest API.

    Args:
        app: The application.

    Returns:
        The API, whose error handler answers in JSON.
    """
    app.config.update(
        API_TITLE="AINECA",
        API_VERSION=__version__,
        OPENAPI_VERSION="3.1.0",
        OPENAPI_URL_PREFIX="/api",
        OPENAPI_JSON_PATH="openapi.json",
        API_SPEC_OPTIONS={
            "info": {
                "description": (
                    "AINECA REST API. Authenticate with an API token created on your "
                    "account page (Authorization: Bearer), or with a client certificate "
                    "registered on your account, on AINECA's own mTLS address: a reverse "
                    "proxy never passes certificates on. A token acts with the roles it "
                    "was given that its account still holds, a certificate with its "
                    "account's roles. "
                    "Writes (POST, PUT, PATCH, DELETE) send Content-Type: application/json, "
                    "even without a body, or multipart/form-data where a file is expected; "
                    "any other type gets 415. Writes a browser sends from a page of another "
                    "site (Sec-Fetch-Site, Origin) get 403."
                ),
                "license": {"name": "GPL-3.0-or-later", "identifier": "GPL-3.0-or-later"},
            },
            "security": [{"bearerToken": []}, {"clientCertificate": []}],
            "components": {
                "securitySchemes": {
                    "bearerToken": {"type": "http", "scheme": "bearer"},
                    "clientCertificate": {"type": "mutualTLS"},
                }
            },
        },
    )
    app.register_blueprint(bp)
    api = Api(app)
    for blueprint in (
        health,
        api_ca.certificates,
        api_users.me,
        api_ra.my,
        api_ra.registry,
        api_ra.people,
        api_messages.admins,
        api_ca.authorities,
        api_ca_profiles.blp,
        api_ca.profiles,
        api_ca.proposals,
        api_ca.people,
        api_users.blp,
        api_users.options,
        api_audit.blp,
        api_certificates.blp,
    ):
        api.register_blueprint(blueprint)
        _GUARDED.add(blueprint.name)
        # The API authenticates with client certificates or tokens, never with the
        # session cookie (aineca.auth ignores it there), so it takes no CSRF token;
        # a browser presents a client certificate by itself, though, which
        # check_write answers.
        csrf.exempt(blueprint)
    app.before_request(check_write)
    app.extensions[EXTENSION] = api
    return api
