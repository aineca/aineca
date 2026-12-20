# SPDX-License-Identifier: GPL-3.0-or-later
"""REST API for the certification authorities and the certificate profiles."""

from __future__ import annotations

from typing import Any, NoReturn

import marshmallow as ma
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from flask import Response, g, jsonify
from flask.views import MethodView
from flask_babel import get_locale
from flask_smorest import Blueprint as ApiBlueprint
from flask_smorest import abort
from sqlalchemy import select

from aineca import authorities as cas
from aineca import dual, inputs, officers, revocation, signup
from aineca import profiles as rules
from aineca.auth import current_actor, current_user
from aineca.blueprints import _numbers as numbers
from aineca.blueprints._api_fields import Line, NamePageSchema, Prose, computed, lines
from aineca.blueprints._certificates import pem
from aineca.db import get_session
from aineca.models.auth import User
from aineca.models.pki import CertificateAuthority, Profile, ProfileVersion
from aineca.models.ra import Proposal
from aineca.models.status import CRL
from aineca.profiles import store, templates

certificates = ApiBlueprint(
    "ca-certificates-api",
    __name__,
    url_prefix="/api/v1/ca-certificates",
    description="The CAs' certificates and chains, for whoever must trust them.",
)
authorities = ApiBlueprint(
    "authorities-api",
    __name__,
    url_prefix="/api/v1/authorities",
    description="The certification authorities, known by their certificates.",
)
profiles = ApiBlueprint(
    "profiles-api",
    __name__,
    url_prefix="/api/v1/profiles",
    description="Certificate profiles and their versions.",
)
proposals = ApiBlueprint(
    "proposals-api",
    __name__,
    url_prefix="/api/v1/proposals",
    description=(
        "What two CA administrators do: revoke a CA, open or widen an exception to the floor. "
        "One proposes, another approves (ADR 0040)."
    ),
)
people = ApiBlueprint(
    "officers-api",
    __name__,
    url_prefix="/api/v1/officers",
    description="Registration officers and the profiles they decide under (CA administrators).",
)


class AuthoritySchema(ma.Schema):
    """A CA."""

    name = ma.fields.String(required=True)
    subject = ma.fields.String(required=True)
    parent = computed(
        ["string", "null"],
        lambda ca: ca.parent.name if ca.parent else None,
        "The issuer's name; null for a root",
    )
    hierarchy = ma.fields.String(required=True, metadata={"description": "classical or ml-dsa"})
    algorithm = ma.fields.String(required=True)
    serial = ma.fields.String(required=True, metadata={"description": "Hexadecimal"})
    sha256 = computed("string", lambda ca: ca.fingerprint.hex(), "The certificate's fingerprint")
    public_key_sha256 = computed("string", lambda ca: ca.public_key_sha256.hex())
    not_before = ma.fields.AwareDateTime(required=True)
    not_after = ma.fields.AwareDateTime(required=True)
    revoked_at = ma.fields.AwareDateTime(allow_none=True)
    revocation_reason = ma.fields.String(allow_none=True)
    certificate = computed("string", lambda ca: pem([ca.certificate]), "PEM")


class AuthorityChainSchema(AuthoritySchema):
    """A CA with its chain."""

    chain = computed(
        "string",
        lambda ca: pem(cas.chain(ca)),
        "PEM: the certificate, then the CAs above it, the root last",
    )


class NewAuthoritySchema(ma.Schema):
    """A CA to import."""

    name = Line(inputs.NAME, required=True)
    certificate = Prose(cas.MAX_CERTIFICATE, required=True, metadata={"description": "PEM"})
    sha256 = Line(
        200,
        load_default="",
        metadata={
            "description": "The expected fingerprint, from the ceremony record; needed "
            "when no signer of this instance holds the key that signed it"
        },
    )


class AuthorityUpdateSchema(ma.Schema):
    """A CA's renewed certificate."""

    certificate = Prose(cas.MAX_CERTIFICATE, required=True, metadata={"description": "PEM"})
    sha256 = Line(
        200,
        load_default="",
        metadata={
            "description": "The expected fingerprint, from the ceremony record; needed "
            "when no signer of this instance holds the key that signed it"
        },
    )


class CRLSchema(ma.Schema):
    """A CA's certificate revocation list."""

    number = ma.fields.Integer(required=True)
    this_update = ma.fields.AwareDateTime(required=True)
    next_update = ma.fields.AwareDateTime(required=True)
    entries = ma.fields.Integer(
        required=True, metadata={"description": "How many certificates it revokes"}
    )
    imported = ma.fields.Boolean(
        required=True, metadata={"description": "Made in a ceremony, not by a signer"}
    )
    sha256 = computed("string", lambda crl: crl.fingerprint.hex())
    crl = computed(
        "string",
        lambda crl: (
            x509.load_der_x509_crl(crl.crl).public_bytes(serialization.Encoding.PEM).decode()
        ),
        "PEM",
    )


class NewCRLSchema(ma.Schema):
    """A CRL made in a ceremony."""

    crl = Prose(revocation.MAX_CRL, required=True, metadata={"description": "PEM"})


class ProposalSchema(ma.Schema):
    """An action that waits for, or got, a second CA administrator."""

    id = ma.fields.Integer(required=True)
    kind = ma.fields.String(
        required=True,
        metadata={
            "description": "ca.revoke, ca.update (another issuer), profile.exception, user.ca "
            "(make an account a CA administrator) or user.reset (reset a CA administrator)"
        },
    )
    status = ma.fields.String(
        required=True, metadata={"description": "open, done, withdrawn or ended"}
    )
    authority = computed(
        ["string", "null"],
        lambda p: p.authority.name if p.authority else None,
        "The CA to revoke or to give another issuer",
    )
    issuer = computed(
        ["string", "null"],
        lambda p: (p.content or {}).get("issuer") if p.kind == "ca.update" else None,
        "For ca.update: the CA's new issuer",
    )
    profile = computed(["string", "null"], lambda p: p.profile.name if p.profile else None)
    account = computed(
        ["string", "null"],
        lambda p: p.user.username if p.user else None,
        "For user.ca and user.reset: the account",
    )
    base_version = ma.fields.Integer(allow_none=True)
    content_sha256 = computed(
        ["string", "null"],
        lambda p: p.content_sha256.hex() if p.content_sha256 else None,
        "Names the profile content proposed, or the CA's new certificate",
    )
    key_types = computed(
        "array",
        lambda p: list((p.content or {}).get("legacy_key_types") or ()),
        "The key types below the floor that the content proposed allows",
    )
    reason = ma.fields.String(
        required=True, metadata={"description": "The revocation reason; enable for a profile"}
    )
    proposed_by = computed("string", lambda p: p.proposed_by.username)
    proposed_at = ma.fields.AwareDateTime(required=True)
    decided_by = computed(
        ["string", "null"], lambda p: p.decided_by.username if p.decided_by else None
    )
    closed_at = ma.fields.AwareDateTime(allow_none=True)


def proposed(proposal: Proposal) -> Response:
    """Answer 202 with the proposal, committed: a second CA administrator approves it."""
    get_session().commit()
    answer = jsonify(ProposalSchema().dump(proposal))
    answer.status_code = 202
    return answer


def _user() -> User:
    user = current_user()
    if user is None:  # the blueprint needs an account
        abort(401)
    return user  # type: ignore[return-value]


class AuthorityRevocationSchema(ma.Schema):
    """Why a CA is revoked."""

    reason = ma.fields.String(required=True, validate=ma.validate.OneOf(revocation.CA_REASONS))


def _authority(name: str) -> CertificateAuthority:
    ca = cas.find(get_session(), name)
    if ca is None:
        abort(404, message="no such CA")
    return ca  # type: ignore[return-value]


@certificates.route("")
class CACertificates(MethodView):
    """The CAs' certificates (no authentication)."""

    @certificates.doc(security=[])  # type: ignore[untyped-decorator]
    @certificates.response(200, AuthoritySchema(many=True))  # type: ignore[untyped-decorator]
    def get(self) -> list[CertificateAuthority]:
        """List the CAs with their certificates, each after its issuer."""
        return cas.list_all(get_session())


@certificates.route("/<name>")
class CACertificate(MethodView):
    """One CA's certificate (no authentication)."""

    @certificates.doc(security=[])  # type: ignore[untyped-decorator]
    @certificates.response(200, AuthorityChainSchema)  # type: ignore[untyped-decorator]
    def get(self, name: str) -> CertificateAuthority:
        """Return a CA's certificate and its chain."""
        return _authority(name)


@authorities.route("")
class Authorities(MethodView):
    """The CAs."""

    @authorities.response(200, AuthoritySchema(many=True))  # type: ignore[untyped-decorator]
    def get(self) -> list[CertificateAuthority]:
        """List the CAs, each after its issuer."""
        return cas.list_all(get_session())

    @authorities.arguments(NewAuthoritySchema)  # type: ignore[untyped-decorator]
    @authorities.response(201, AuthoritySchema)  # type: ignore[untyped-decorator]
    def post(self, data: dict[str, Any]) -> CertificateAuthority:
        """Import a CA's certificate, the root first."""
        session = get_session()
        try:
            ca = cas.import_certificate(
                session,
                actor=current_actor(),
                name=data["name"],
                data=data["certificate"].encode(),
                expected_sha256=data["sha256"],
            )
        except cas.AuthorityError as exc:
            session.rollback()
            abort(409 if exc.code in {"exists", "known", "known-key"} else 422, message=str(exc))
        session.commit()
        # Its first CRL and OCSP responses now, not at the next round.
        revocation.announce(session, ca)
        return ca


@authorities.route("/<name>")
class Authority(MethodView):
    """One CA."""

    @authorities.response(200, AuthoritySchema)  # type: ignore[untyped-decorator]
    def get(self, name: str) -> CertificateAuthority:
        """Return a CA."""
        return _authority(name)

    @authorities.arguments(AuthorityUpdateSchema)  # type: ignore[untyped-decorator]
    @authorities.response(200, AuthoritySchema)  # type: ignore[untyped-decorator]
    @authorities.alt_response(  # type: ignore[untyped-decorator]
        202, schema=ProposalSchema, description="It gives the CA another issuer: proposed"
    )
    def put(self, data: dict[str, Any], name: str) -> CertificateAuthority | Response:
        """Replace a CA's certificate by a newer one, for the same key and name.

        A certificate that gives the CA another issuer is proposed instead,
        for a second CA administrator to approve.
        """
        session, ca = get_session(), _authority(name)
        certificate = data["certificate"].encode()
        try:
            cas.update_certificate(
                session, ca, actor=current_actor(), data=certificate, expected_sha256=data["sha256"]
            )
        except cas.AuthorityError as exc:
            session.rollback()
            if exc.code != "needs-second":
                abort(409 if exc.code == "known" else 422, message=str(exc))
            return _propose_update(name, certificate, data["sha256"])
        session.commit()
        return ca

    @authorities.response(204)  # type: ignore[untyped-decorator]
    def delete(self, name: str) -> None:
        """Forget a CA imported by mistake, if nothing uses it."""
        session = get_session()
        try:
            cas.remove(session, _authority(name), actor=current_actor())
        except cas.AuthorityError as exc:
            session.rollback()
            abort(409, message=str(exc))
        session.commit()


@authorities.route("/<name>/crl")
class AuthorityCRL(MethodView):
    """A CA's CRL."""

    @authorities.response(200, CRLSchema)  # type: ignore[untyped-decorator]
    def get(self, name: str) -> CRL:
        """Return the CRL in force. Programs fetch it at /pki/crl/<name>.crl."""
        found = revocation.latest_crl(get_session(), _authority(name))
        if found is None:
            abort(404, message="this CA has no CRL yet")
        return found  # type: ignore[return-value]

    @authorities.arguments(NewCRLSchema)  # type: ignore[untyped-decorator]
    @authorities.response(200, CRLSchema)  # type: ignore[untyped-decorator]
    def put(self, data: dict[str, Any], name: str) -> CRL:
        """Publish a CRL made in a ceremony, for a CA whose key no signer serves."""
        session = get_session()
        try:
            found = revocation.import_crl(
                session, _authority(name), actor=current_actor(), data=data["crl"].encode()
            )
        except revocation.RevocationError as exc:
            session.rollback()
            abort(409 if exc.code in {"served", "older"} else 422, message=str(exc))
        session.commit()
        return found


@authorities.route("/<name>/revocation")
class AuthorityRevocation(MethodView):
    """Revoking a CA."""

    @authorities.arguments(AuthorityRevocationSchema)  # type: ignore[untyped-decorator]
    @authorities.response(202, ProposalSchema)  # type: ignore[untyped-decorator]
    def post(self, data: dict[str, Any], name: str) -> Response:
        """Propose to revoke a CA, when a signer serves its issuer's key.

        A second CA administrator approves it (``/api/v1/proposals``); only
        then is the CA revoked.
        """
        session, ca = get_session(), _authority(name)
        try:
            found = dual.propose_revocation(
                session, ca, user=_user(), actor=current_actor(), reason=data["reason"]
            )
        except (revocation.RevocationError, dual.DualError) as exc:
            session.rollback()
            abort(409, message=str(exc))
        return proposed(found)


def whole_number() -> ma.fields.Integer:
    """A whole number that the database can hold."""
    return ma.fields.Integer(
        required=True, strict=True, validate=ma.validate.Range(0, numbers.INTEGER)
    )


def _choices(values: Any, description: str = "") -> ma.fields.Field[Any]:
    return ma.fields.List(
        ma.fields.String(validate=ma.validate.OneOf(tuple(values))),
        load_default=list,
        metadata={"description": description} if description else {},
    )


class SubjectRuleSchema(ma.Schema):
    """What a subject attribute must be."""

    rule = ma.fields.String(required=True, validate=ma.validate.OneOf(rules.SUBJECT_RULES))
    value = Line(
        inputs.TITLE, load_default="", metadata={"description": "The value, when the rule is fixed"}
    )


class ProfileContentSchema(ma.Schema):
    """What a profile says."""

    title = Line(inputs.TITLE, required=True)
    description = Prose(inputs.TEXT, load_default="")
    authorities = ma.fields.Dict(
        keys=ma.fields.String(validate=ma.validate.OneOf(rules.HIERARCHIES)),
        values=Line(inputs.NAME),
        load_default=dict,
        metadata={"description": "The issuing CA's name for each hierarchy"},
    )
    key_types = _choices(rules.KEY_TYPES, "Key types allowed, on the crypto floor")
    legacy_key_types = _choices(
        rules.LEGACY_KEY_TYPES, "Exception: key types allowed below the crypto floor"
    )
    legacy_reason = Prose(
        inputs.TEXT, load_default="", metadata={"description": "Required with legacy_key_types"}
    )
    key_usage = _choices(rules.KEY_USAGES)
    extended_key_usage = _choices(rules.EXTENDED_KEY_USAGES)
    subject = ma.fields.Dict(
        keys=ma.fields.String(validate=ma.validate.OneOf(tuple(rules.SUBJECT_ATTRIBUTES))),
        values=ma.fields.Nested(SubjectRuleSchema),
        load_default=dict,
        metadata={"description": "Attributes left out are forbidden"},
    )
    san = ma.fields.Dict(
        keys=ma.fields.String(validate=ma.validate.OneOf(rules.SAN_TYPES)),
        values=ma.fields.String(validate=ma.validate.OneOf(rules.SAN_RULES)),
        load_default=dict,
        metadata={"description": "Kinds of alternative names left out are forbidden"},
    )
    domains = lines(
        inputs.LINE,
        load_default=list,
        metadata={
            "description": "Domains that DNS names, e-mail addresses and the hosts of URIs "
            "must be in"
        },
    )
    networks = lines(
        inputs.LINE,
        load_default=list,
        metadata={"description": "Networks that IP addresses must be in, such as 192.0.2.0/24"},
    )
    wildcards = ma.fields.Boolean(load_default=False)
    max_days = whole_number()
    default_days = whole_number()


class NewProfileSchema(ma.Schema):
    """A new profile."""

    name = Line(inputs.NAME, required=True)
    content = ma.fields.Nested(ProfileContentSchema, required=True)


class ProfileChangeSchema(ma.Schema):
    """A profile's new content."""

    base_version = ma.fields.Integer(
        required=True,
        strict=True,
        validate=ma.validate.Range(0, numbers.INTEGER),
        metadata={"description": "The version this change starts from"},
    )
    content = ma.fields.Nested(ProfileContentSchema, required=True)


class ProfileStateSchema(ma.Schema):
    """Whether certificates may be issued under the profile."""

    active = ma.fields.Boolean(required=True)


class ApprovalRuleSchema(ma.Schema):
    """Who decides under a profile. Requests already filed keep the rule they had."""

    approvals = ma.fields.Integer(
        required=True,
        strict=True,
        validate=ma.validate.Range(0, numbers.INTEGER),
        metadata={"description": "How many officers approve each request"},
    )
    officers = lines(
        inputs.NAME,
        required=True,
        metadata={"description": "User names of those attached to this very profile"},
    )
    every_profile = ma.fields.List(
        ma.fields.String(),
        dump_only=True,
        metadata={"description": "User names of those attached to every profile"},
    )
    self_approval = ma.fields.Boolean(
        metadata={
            "description": "Whether an officer may approve their own request under it, with "
            "one approval only; it counts only while administrators allow self-approval. "
            "Left out, it stays as it is"
        },
    )


def _everywhere() -> set[int]:
    """The officers attached to every profile, read once per request."""
    if "officers_everywhere" not in g:
        g.officers_everywhere = officers.everywhere(get_session())
    found: set[int] = g.officers_everywhere
    return found


def _officer_profiles(officer: User) -> list[Profile]:
    listed = g.get("listed_officer_profiles", {})
    if officer.id in listed:
        found: list[Profile] = listed[officer.id]
        return found
    return officers.profiles_of(get_session(), officer)


class OfficerSchema(ma.Schema):
    """A registration officer."""

    username = ma.fields.String(required=True)
    active = ma.fields.Boolean(required=True)
    every_profile = computed("boolean", lambda o: o.id in _everywhere(), "Later ones included")
    profiles = computed("array", lambda o: [p.name for p in _officer_profiles(o)])


class OfficerChangeSchema(ma.Schema):
    """Whether an officer decides under every profile."""

    every_profile = ma.fields.Boolean(required=True)


class ProfileSchema(ma.Schema):
    """A profile, as it is now."""

    name = ma.fields.String(required=True)
    active = ma.fields.Boolean(required=True)
    version = ma.fields.Integer(required=True)
    legacy = computed(
        "boolean",
        lambda p: bool(p.current.content["legacy_key_types"]),
        "Whether it allows keys below the crypto floor",
    )
    content = computed("object", lambda p: store.spec_of(p.current).content())
    self_approval = ma.fields.Boolean(
        required=True,
        metadata={
            "description": "Whether its officers may approve their own requests, set by "
            "a CA administrator in its approval rule; it counts only while administrators "
            "allow self-approval"
        },
    )
    created = ma.fields.AwareDateTime(required=True)


class ProfileVersionSchema(ma.Schema):
    """A version of a profile."""

    number = ma.fields.Integer(required=True)
    author = ma.fields.String(required=True)
    created = ma.fields.AwareDateTime(required=True)
    content = ma.fields.Dict(required=True)


def _profile(name: str) -> Profile:
    profile = store.find(get_session(), name)
    if profile is None:
        abort(404, message="no such profile")
    return profile  # type: ignore[return-value]


def refuse(error: rules.ProfileError) -> NoReturn:
    """Answer that a profile is refused, with what is wrong in each field.

    Args:
        error: The refusal.

    Raises:
        HTTPException: 409 if the name is taken, 422 otherwise.
    """
    get_session().rollback()
    fields: dict[str, list[str]] = {}
    for problem in error.problems:
        fields.setdefault(problem.field, []).append(problem.message)
    status = 409 if any(p.code == "exists" for p in error.problems) else 422
    abort(status, message="the profile is refused", errors=fields)
    raise AssertionError  # abort() raised


@profiles.route("")
class Profiles(MethodView):
    """The profiles."""

    @profiles.response(200, ProfileSchema(many=True))  # type: ignore[untyped-decorator]
    def get(self) -> list[Profile]:
        """List the profiles."""
        return list(get_session().scalars(select(Profile).order_by(Profile.name)))

    @profiles.arguments(NewProfileSchema)  # type: ignore[untyped-decorator]
    @profiles.response(201, ProfileSchema)  # type: ignore[untyped-decorator]
    def post(self, data: dict[str, Any]) -> Profile:
        """Create a profile."""
        session = get_session()
        try:
            profile = store.create(session, actor=current_actor(), **data)
        except rules.ProfileError as exc:
            refuse(exc)
        session.commit()
        return profile


TemplatesSchema = ma.Schema.from_dict(
    {name: ma.fields.Nested(ProfileContentSchema) for name in templates.TEMPLATES},
    name="ProfileTemplatesSchema",
)


@profiles.route("/templates")
class ProfileTemplates(MethodView):
    """Starting points for new profiles."""

    @profiles.response(200, TemplatesSchema)  # type: ignore[untyped-decorator]
    def get(self) -> Any:
        """Return each template's content, for both hierarchies."""
        return {name: templates.content(name, rules.HIERARCHIES) for name in templates.TEMPLATES}


@profiles.route("/<name>")
class ProfileItem(MethodView):
    """One profile."""

    @profiles.response(200, ProfileSchema)  # type: ignore[untyped-decorator]
    def get(self, name: str) -> Profile:
        """Return a profile, as it is now."""
        return _profile(name)

    @profiles.arguments(ProfileChangeSchema)  # type: ignore[untyped-decorator]
    @profiles.response(200, ProfileSchema)  # type: ignore[untyped-decorator]
    @profiles.alt_response(  # type: ignore[untyped-decorator]
        202, schema=ProposalSchema, description="It opens or widens the exception: proposed"
    )
    def put(self, data: dict[str, Any], name: str) -> Profile | Response:
        """Replace a profile's content, as a new version.

        A content that opens or widens the exception to the floor is proposed
        instead, for a second CA administrator to approve.
        """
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
        except rules.ProfileError as exc:
            refuse(exc)
        except store.StaleVersionError as exc:
            session.rollback()
            abort(409, message=str(exc))
        except store.UnchangedError:
            session.rollback()
            return _profile(name)
        except store.NeedsSecondError:
            session.rollback()
            return _propose(_profile(name), data["base_version"], data["content"], "")
        session.commit()
        return profile

    @profiles.arguments(ProfileStateSchema)  # type: ignore[untyped-decorator]
    @profiles.response(200, ProfileSchema)  # type: ignore[untyped-decorator]
    @profiles.alt_response(  # type: ignore[untyped-decorator]
        202, schema=ProposalSchema, description="Enabled with an exception: proposed"
    )
    def patch(self, data: dict[str, Any], name: str) -> Profile | Response:
        """Enable or disable a profile.

        Enabling one with an exception to the floor is proposed instead, for a
        second CA administrator to approve.
        """
        session, profile = get_session(), _profile(name)
        try:
            store.set_active(session, profile, actor=current_actor(), active=data["active"])
        except store.NeedsSecondError:
            session.rollback()
            profile = _profile(name)
            return _propose(profile, profile.version, dict(profile.current.content), "enable")
        session.commit()
        return profile


@profiles.route("/<name>/exception")
class ProfileException(MethodView):
    """The exception to the floor in force, for a second CA administrator."""

    @profiles.response(202, ProposalSchema)  # type: ignore[untyped-decorator]
    def post(self, name: str) -> Response:
        """Propose the exception in force, as it is, for a second CA administrator.

        Until one approves it, the signer signs no key below the floor under
        the profile; a disabled profile is enabled with it once approved.
        """
        profile = _profile(name)
        why = "" if profile.active else "enable"
        return _propose(profile, profile.version, dict(profile.current.content), why)


def _propose_update(name: str, certificate: bytes, sha256: str) -> Response:
    session = get_session()
    try:
        found = dual.propose_update(
            session,
            _authority(name),
            user=_user(),
            actor=current_actor(),
            data=certificate,
            expected_sha256=sha256,
        )
    except cas.AuthorityError as exc:
        session.rollback()
        abort(422, message=str(exc))
    except dual.DualError as exc:
        session.rollback()
        abort(409, message=str(exc))
    return proposed(found)


def _propose(profile: Profile, base: int, content: dict[str, Any], why: str) -> Response:
    session = get_session()
    try:
        found = dual.propose_exception(
            session,
            profile,
            user=_user(),
            actor=current_actor(),
            base=base,
            content=content,
            why=why,
        )
    except rules.ProfileError as exc:
        refuse(exc)
    except (store.StaleVersionError, dual.DualError) as exc:
        session.rollback()
        abort(409, message=str(exc))
    return proposed(found)


@proposals.route("")
class Proposals(MethodView):
    """What waits for a second CA administrator."""

    @proposals.response(200, ProposalSchema(many=True))  # type: ignore[untyped-decorator]
    def get(self) -> list[Proposal]:
        """List the open proposals, oldest first."""
        return dual.pending(get_session())


def _proposal(number: int) -> Proposal:
    found = get_session().get(Proposal, number)
    if found is None:
        abort(404, message="no such proposal")
    return found  # type: ignore[return-value]


@proposals.route("/<int:number>")
class ProposalItem(MethodView):
    """One proposal."""

    @proposals.response(200, ProposalSchema)  # type: ignore[untyped-decorator]
    def get(self, number: int) -> Proposal:
        """Return a proposal, open or not."""
        return _proposal(number)

    @proposals.response(204)  # type: ignore[untyped-decorator]
    def delete(self, number: int) -> None:
        """Withdraw one's own proposal."""
        session = get_session()
        try:
            dual.withdraw(session, _proposal(number), user=_user(), actor=current_actor())
        except dual.DualError as exc:
            session.rollback()
            abort(409, message=str(exc))
        session.commit()


@proposals.route("/<int:number>/approval")
class ProposalApproval(MethodView):
    """Approving a proposal."""

    @proposals.response(200, ProposalSchema)  # type: ignore[untyped-decorator]
    def post(self, number: int) -> Proposal:
        """Approve a proposal as the second CA administrator, and carry it out."""
        session, found = get_session(), _proposal(number)
        ca = found.authority
        try:
            dual.approve(session, found, user=_user(), actor=current_actor())
        except rules.ProfileError as exc:
            refuse(exc)
        except (dual.DualError, revocation.RevocationError) as exc:
            session.rollback()
            abort(409, message=str(exc))
        session.commit()
        if ca is not None:
            for issuer in revocation.issuers(session, ca):
                revocation.announce(session, issuer)
        if found.kind == dual.RESET_CA and found.user is not None:
            signup.tell_reset(session, found.user, language=str(get_locale()))
        return found


@profiles.route("/<name>/versions")
class ProfileVersions(MethodView):
    """A profile's versions."""

    @profiles.response(200, ProfileVersionSchema(many=True))  # type: ignore[untyped-decorator]
    def get(self, name: str) -> list[ProfileVersion]:
        """List a profile's versions, the last one first."""
        return _profile(name).versions


def _rule(profile: Profile) -> dict[str, Any]:
    session = get_session()
    every, chosen = officers.everywhere(session), officers.chosen(session, profile)
    everyone = officers.list_all(session)
    return {
        "approvals": profile.approvals,
        "officers": [o.username for o in everyone if o.id in chosen],
        "every_profile": [o.username for o in everyone if o.id in every],
        "self_approval": profile.self_approval,
    }


@profiles.route("/<name>/approval")
class ProfileApproval(MethodView):
    """Who decides under a profile, and how many must approve."""

    @profiles.response(200, ApprovalRuleSchema)  # type: ignore[untyped-decorator]
    def get(self, name: str) -> dict[str, Any]:
        """Return a profile's officers and the approvals it asks for."""
        return _rule(_profile(name))

    @profiles.arguments(ApprovalRuleSchema)  # type: ignore[untyped-decorator]
    @profiles.response(200, ApprovalRuleSchema)  # type: ignore[untyped-decorator]
    @profiles.alt_response(  # type: ignore[untyped-decorator]
        409, description="Fewer officers than approvals, or self-approval with several"
    )
    def put(self, data: dict[str, Any], name: str) -> dict[str, Any]:
        """Set a profile's officers and the approvals it asks for."""
        session, profile = get_session(), _profile(name)
        try:
            officers.set_approval(
                session,
                profile,
                actor=current_actor(),
                approvals=data["approvals"],
                names=data["officers"],
                self_approval=data.get("self_approval"),
            )
        except officers.OfficerError as exc:
            session.rollback()
            abort(409 if exc.code in {"not-enough", "self-approval"} else 422, message=str(exc))
        session.commit()
        return _rule(profile)


@people.route("")
class Officers(MethodView):
    """The registration officers."""

    @people.arguments(NamePageSchema, location="query")  # type: ignore[untyped-decorator]
    @people.response(200, OfficerSchema(many=True))  # type: ignore[untyped-decorator]
    def get(self, page: dict[str, Any]) -> list[User]:
        """List the registration officers by user name, a page at a time."""
        found = officers.list_all(get_session(), **page)
        g.listed_officer_profiles = officers.profiles_of_all(get_session(), found)
        return found


@people.route("/<username>")
class OfficerItem(MethodView):
    """One registration officer."""

    @people.arguments(OfficerChangeSchema)  # type: ignore[untyped-decorator]
    @people.response(200, OfficerSchema)  # type: ignore[untyped-decorator]
    def patch(self, data: dict[str, Any], username: str) -> User:
        """Attach an officer to every profile, or stop."""
        session = get_session()
        user = next((o for o in officers.list_all(session) if o.username == username), None)
        if user is None:
            abort(404, message="no such officer")
        try:
            officers.set_everywhere(
                session,
                user,  # type: ignore[arg-type]
                actor=current_actor(),
                value=data["every_profile"],
            )
        except officers.OfficerError as exc:
            session.rollback()
            abort(409, message=str(exc))
        session.commit()
        return user  # type: ignore[return-value]
