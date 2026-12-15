# SPDX-License-Identifier: GPL-3.0-or-later
"""REST API (flask-smorest), and an HTML page describing it."""

from __future__ import annotations

from typing import Any

import marshmallow as ma
from flask import Blueprint, Flask
from flask.views import MethodView
from flask_babel import lazy_gettext as _l
from flask_smorest import Api
from flask_smorest import Blueprint as ApiBlueprint

from aineca import __version__, db, jobs
from aineca.blueprints import api_audit, api_ca, api_users
from aineca.blueprints._placeholder import placeholder
from aineca.security import csrf

bp = Blueprint("api", __name__, url_prefix="/api")

health = ApiBlueprint(
    "health",
    __name__,
    url_prefix="/api/v1/health",
    description="Service health, including the database and the job queue.",
)


@bp.get("/")
def index() -> str:
    """Show the API's placeholder page.

    Returns:
        The page.
    """
    return placeholder(
        _l("REST API"),
        _l(
            "Everything the web pages do will also be available through a REST "
            "API, described by an OpenAPI 3.1 specification."
        ),
        [
            _l("OpenAPI specification at /api/openapi.json"),
            _l("Authentication with client certificates or tokens"),
            _l("Certificate requests, issuance and revocation"),
        ],
    )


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
                    "registered on your account when the reverse proxy passes them on. "
                    "The token or certificate acts with its account's roles."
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
    api.register_blueprint(health)
    api.register_blueprint(api_audit.blp)
    api.register_blueprint(api_ca.authorities)
    api.register_blueprint(api_ca.profiles)
    api.register_blueprint(api_users.blp)
    api.register_blueprint(api_users.me)
    # The API authenticates with client certificates or tokens, never with the
    # session cookie (aineca.auth ignores it there), so CSRF cannot apply.
    csrf.exempt(health)
    for blueprint in (
        api_audit.blp,
        api_ca.authorities,
        api_ca.profiles,
        api_users.blp,
        api_users.me,
    ):
        csrf.exempt(blueprint)
    return api
