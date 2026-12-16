# SPDX-License-Identifier: GPL-3.0-or-later
"""REST API for the profiles of the CAs' own certificates (ADR 0032)."""

from __future__ import annotations

from typing import Any

import marshmallow as ma
from flask.views import MethodView
from flask_smorest import Blueprint as ApiBlueprint
from flask_smorest import abort
from redis.exceptions import RedisError

from aineca import inputs
from aineca import profiles as common
from aineca.auth import current_actor
from aineca.blueprints import _numbers as numbers
from aineca.blueprints._api_fields import Line, Prose, computed
from aineca.blueprints.api_ca import ProfileStateSchema, SubjectRuleSchema, refuse, whole_number
from aineca.db import get_session
from aineca.models.pki import CAProfile, CAProfileVersion
from aineca.profiles import ca as rules
from aineca.profiles import ca_store as store
from aineca.profiles import handover

blp = ApiBlueprint(
    "ca-profiles-api",
    __name__,
    url_prefix="/api/v1/ca-profiles",
    description="Profiles for the certificates of CAs, used in key ceremonies.",
)


class CAProfileContentSchema(ma.Schema):
    """What a CA certificate profile says."""

    title = Line(inputs.TITLE, required=True)
    description = Prose(inputs.TEXT, load_default="")
    kind = ma.fields.String(
        required=True,
        validate=ma.validate.OneOf(rules.KINDS),
        metadata={"description": "The same in every version"},
    )
    key_types = ma.fields.List(
        ma.fields.String(validate=ma.validate.OneOf(common.KEY_TYPES)), required=True
    )
    subject = ma.fields.Dict(
        keys=ma.fields.String(validate=ma.validate.OneOf(tuple(common.SUBJECT_ATTRIBUTES))),
        values=ma.fields.Nested(SubjectRuleSchema),
        required=True,
        metadata={"description": "Attributes left out are forbidden; CN is required or fixed"},
    )
    path_length = ma.fields.Integer(
        load_default=None,
        allow_none=True,
        strict=True,
        validate=ma.validate.Range(-1, numbers.INTEGER),
        metadata={"description": "Levels of CAs allowed below; null for no limit"},
    )
    max_years = whole_number()
    default_years = whole_number()
    crl_url = Line(
        rules.MAX_ADDRESS,
        load_default="",
        metadata={"description": "http:// address of the CRL of the CA that signs"},
    )
    issuer_url = Line(
        rules.MAX_ADDRESS,
        load_default="",
        metadata={"description": "http:// address of the certificate of the CA that signs"},
    )


class NewCAProfileSchema(ma.Schema):
    """A new CA certificate profile."""

    name = Line(inputs.NAME, required=True)
    content = ma.fields.Nested(CAProfileContentSchema, required=True)


class CAProfileChangeSchema(ma.Schema):
    """A CA certificate profile's new content."""

    base_version = ma.fields.Integer(
        required=True,
        strict=True,
        validate=ma.validate.Range(0, numbers.INTEGER),
        metadata={"description": "The version this change starts from"},
    )
    content = ma.fields.Nested(CAProfileContentSchema, required=True)


class CAProfileSchema(ma.Schema):
    """A CA certificate profile, as it is now."""

    name = ma.fields.String(required=True)
    active = ma.fields.Boolean(required=True)
    version = ma.fields.Integer(required=True)
    content = computed("object", lambda p: p.current.content)
    created = ma.fields.AwareDateTime(required=True)


class CAProfileVersionSchema(ma.Schema):
    """A version of a CA certificate profile."""

    number = ma.fields.Integer(required=True)
    author = ma.fields.String(required=True)
    created = ma.fields.AwareDateTime(required=True)
    content = ma.fields.Dict(required=True)
    file = ma.fields.String(
        required=True,
        metadata={"description": "What to write, unchanged, in the file given to --profile"},
    )
    file_sha256 = ma.fields.String(
        required=True, metadata={"description": "What to give to --profile-sha256"}
    )


class CAProfileDownloadSchema(ma.Schema):
    """One download of a version, without signing in."""

    url = ma.fields.String(required=True)
    token = ma.fields.String(
        required=True,
        metadata={"description": "To send once as Authorization: Bearer; not shown again"},
    )
    expires = ma.fields.AwareDateTime(required=True)
    filename = ma.fields.String(required=True, attribute="file.filename")
    file_sha256 = ma.fields.String(required=True, attribute="file.sha256")
    command = ma.fields.String(
        required=True, metadata={"description": "Shell commands that fetch the file and check it"}
    )


def _profile(name: str) -> CAProfile:
    profile = store.find(get_session(), name)
    if profile is None:
        abort(404, message="no such profile")
    return profile  # type: ignore[return-value]


def _version(profile: CAProfile, number: int) -> CAProfileVersion:
    version = next((v for v in profile.versions if v.number == number), None)
    if version is None:
        abort(404, message="no such version")
    return version  # type: ignore[return-value]


@blp.route("")
class CAProfiles(MethodView):
    """The CA certificate profiles."""

    @blp.response(200, CAProfileSchema(many=True))  # type: ignore[untyped-decorator]
    def get(self) -> list[CAProfile]:
        """List the CA certificate profiles."""
        return store.list_all(get_session())

    @blp.arguments(NewCAProfileSchema)  # type: ignore[untyped-decorator]
    @blp.response(201, CAProfileSchema)  # type: ignore[untyped-decorator]
    def post(self, data: dict[str, Any]) -> CAProfile:
        """Create a CA certificate profile."""
        session = get_session()
        try:
            profile = store.create(session, actor=current_actor(), **data)
        except common.ProfileError as exc:
            refuse(exc)
        session.commit()
        return profile


@blp.route("/<name>")
class CAProfileItem(MethodView):
    """One CA certificate profile."""

    @blp.response(200, CAProfileSchema)  # type: ignore[untyped-decorator]
    def get(self, name: str) -> CAProfile:
        """Return a CA certificate profile, as it is now."""
        return _profile(name)

    @blp.arguments(CAProfileChangeSchema)  # type: ignore[untyped-decorator]
    @blp.response(200, CAProfileSchema)  # type: ignore[untyped-decorator]
    def put(self, data: dict[str, Any], name: str) -> CAProfile:
        """Replace a CA certificate profile's content, as a new version."""
        session = get_session()
        profile = _profile(name)
        try:
            store.update(
                session,
                profile,
                actor=current_actor(),
                base=data["base_version"],
                content=data["content"],
            )
        except common.ProfileError as exc:
            refuse(exc)
        except store.StaleVersionError as exc:
            session.rollback()
            abort(409, message=str(exc))
        except store.UnchangedError:
            session.rollback()
            return _profile(name)
        session.commit()
        return profile

    @blp.arguments(ProfileStateSchema)  # type: ignore[untyped-decorator]
    @blp.response(200, CAProfileSchema)  # type: ignore[untyped-decorator]
    def patch(self, data: dict[str, Any], name: str) -> CAProfile:
        """Enable or disable a CA certificate profile."""
        profile = _profile(name)
        store.set_active(get_session(), profile, actor=current_actor(), active=data["active"])
        get_session().commit()
        return profile


@blp.route("/<name>/versions")
class CAProfileVersions(MethodView):
    """A CA certificate profile's versions."""

    @blp.response(200, CAProfileVersionSchema(many=True))  # type: ignore[untyped-decorator]
    def get(self, name: str) -> list[dict[str, Any]]:
        """List the versions, the last one first, with the file a ceremony reads."""
        profile = _profile(name)
        found = []
        for version in profile.versions:
            file = store.file_of(profile, version)
            found.append(
                {
                    "number": version.number,
                    "author": version.author,
                    "created": version.created,
                    "content": version.content,
                    "file": file.dump().decode(),
                    "file_sha256": file.sha256,
                }
            )
        return found


@blp.route("/<name>/versions/<int:number>/downloads")
class CAProfileDownloads(MethodView):
    """Downloads of a version by a machine that does not sign in."""

    @blp.response(201, CAProfileDownloadSchema)  # type: ignore[untyped-decorator]
    def post(self, name: str, number: int) -> handover.Download:
        """Allow one download of a version's file, within 15 minutes."""
        profile = _profile(name)
        version = _version(profile, number)
        session = get_session()
        try:
            found = handover.allow(session, profile, version, actor=current_actor())
        except handover.HandoverError as exc:
            session.rollback()
            abort(409, message=str(exc))
        except RedisError:
            session.rollback()
            abort(503, message="Valkey is out of reach")
        session.commit()
        return found
