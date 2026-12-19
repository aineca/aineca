# SPDX-License-Identifier: GPL-3.0-or-later
"""REST API for certificate requests, certificates and subscribers."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, NoReturn

import marshmallow as ma
from flask import abort as http_abort
from flask import g
from flask.views import MethodView
from flask_babel import get_locale
from flask_smorest import Blueprint as ApiBlueprint
from flask_smorest import abort

from aineca import inputs, lookalikes, mail, officers, registration, revocation, signup, subscribers
from aineca.auth import accounts, current_actor, current_user, flows
from aineca.blueprints import _numbers as numbers
from aineca.blueprints._accounts import SETUP_MAIL_STATUS
from aineca.blueprints._api_fields import (
    SEND_LINK,
    Line,
    NamePageSchema,
    Prose,
    computed,
    lines,
    link_sent_field,
    setup_link_field,
)
from aineca.blueprints._certificates import pem
from aineca.blueprints.api_users import CONFLICTS, ERRORS
from aineca.db import get_session
from aineca.models.auth import User
from aineca.models.pki import Profile
from aineca.models.ra import STATUSES, Certificate, CertificateRequest, RevocationRequest
from aineca.profiles import SAN_TYPES, ProfileError
from aineca.profiles.identity import MAX_CSR, MAX_NAMES, MAX_URI

my = ApiBlueprint(
    "my-api",
    __name__,
    url_prefix="/api/v1/my",
    description="The caller's own certificate requests and certificates (subscribers).",
)
registry = ApiBlueprint(
    "registration-api",
    __name__,
    url_prefix="/api/v1/registration",
    description="Deciding on requests and revoking certificates (registration officers).",
)
people = ApiBlueprint(
    "subscribers-api",
    __name__,
    url_prefix="/api/v1/subscribers",
    description="Subscribers' accounts (registration officers).",
)


class IdentitySchema(ma.Schema):
    """Who a certificate names."""

    subject = ma.fields.Dict(keys=ma.fields.String(), values=ma.fields.String())
    san = ma.fields.Dict(
        keys=ma.fields.String(validate=ma.validate.OneOf(SAN_TYPES)),
        values=ma.fields.List(ma.fields.String()),
    )


def _lookalikes(of: Callable[[Any], list[lookalikes.Lookalike]]) -> ma.fields.Function:
    return computed(
        "array",
        lambda found: [
            {
                "field": item.field,
                "text": item.text,
                "shown": item.shown,
                "letters": [
                    {"code": one.code, "name": one.name, "looks_like": one.looks_like}
                    for one in item.letters
                ],
            }
            for item in of(found)
        ],
        "Names with letters that look like others, such as a Cyrillic a; warn whoever reads them",
    )


class RequestSchema(ma.Schema):
    """A certificate request."""

    id = ma.fields.Integer(required=True)
    subscriber = computed("string", lambda r: r.requester.username)
    profile = computed("string", lambda r: r.profile.name)
    profile_version = computed(
        "integer",
        lambda r: r.version.number,
        "The version approved, or the one now in force",
    )
    status = ma.fields.String(required=True, validate=ma.validate.OneOf(STATUSES))
    identity = ma.fields.Nested(IdentitySchema)
    lookalikes = _lookalikes(lambda r: lookalikes.in_identity(r.identity))
    key_type = ma.fields.String(required=True)
    public_key_sha256 = computed("string", lambda r: r.public_key_sha256.hex())
    days = ma.fields.Integer(required=True)
    comment = ma.fields.String(required=True)
    created = ma.fields.AwareDateTime(required=True)
    approvals_required = ma.fields.Integer(
        required=True, metadata={"description": "How many officers must approve it"}
    )
    approvals_given = computed("integer", lambda r: len(r.approvals))
    decided_at = ma.fields.AwareDateTime(allow_none=True)
    decision_reason = ma.fields.String(required=True)
    self_approved = ma.fields.Boolean(required=True)
    certificate = computed(
        ["integer", "null"],
        lambda r: r.certificate.id if r.certificate else None,
        "The certificate's id, once issued",
    )


class GivenApprovalSchema(ma.Schema):
    """One officer's approval."""

    officer = computed("string", lambda a: a.officer.username)
    note = ma.fields.String(required=True)
    created = ma.fields.AwareDateTime(required=True)


class OfficerRequestSchema(RequestSchema):
    """A certificate request, as officers see it."""

    approvals = ma.fields.List(ma.fields.Nested(GivenApprovalSchema))

    decided_by = computed(
        ["string", "null"], lambda r: r.decided_by.username if r.decided_by else None
    )
    failure = ma.fields.String(
        required=True, metadata={"description": "Why the signer did not issue"}
    )


class CertificateSchema(ma.Schema):
    """A certificate."""

    id = ma.fields.Integer(required=True)
    request = computed("integer", lambda c: c.request_id)
    subscriber = computed("string", lambda c: c.owner.username)
    authority = computed("string", lambda c: c.authority.name)
    serial = ma.fields.String(required=True, metadata={"description": "Hexadecimal"})
    subject = ma.fields.String(required=True)
    sha256 = computed("string", lambda c: c.fingerprint.hex())
    state = ma.fields.String(
        required=True,
        metadata={"description": "Its own state: valid, expired or revoked; see also ca_revoked"},
    )
    ca_revoked = ma.fields.Boolean(
        required=True,
        metadata={"description": "Its CA, or one above, is revoked: nobody should trust it"},
    )
    not_before = ma.fields.AwareDateTime(required=True)
    not_after = ma.fields.AwareDateTime(required=True)
    revoked_at = ma.fields.AwareDateTime(allow_none=True)
    revocation_reason = ma.fields.String(allow_none=True)
    certificate = computed("string", lambda c: pem([c.certificate]), "PEM")


class CertificateChainSchema(CertificateSchema):
    """A certificate with its chain."""

    chain = computed(
        "string",
        lambda c: pem(registration.chain(c)),
        "PEM: the certificate, then its CAs without the root",
    )


class NewRequestSchema(ma.Schema):
    """A request to file."""

    profile = Line(inputs.NAME, required=True)
    csr = Prose(
        MAX_CSR,
        required=True,
        metadata={"description": "PKCS#10 in PEM"},
    )
    names = ma.fields.Dict(
        keys=ma.fields.String(validate=ma.validate.OneOf(SAN_TYPES)),
        values=lines(MAX_URI, MAX_NAMES),
        load_default=dict,
        metadata={"description": "Alternative names besides those in the request"},
    )
    days = ma.fields.Integer(
        load_default=None,
        allow_none=True,
        strict=True,
        validate=ma.validate.Range(1, numbers.INTEGER),
        metadata={"description": "The profile's usual validity by default"},
    )
    comment = Prose(inputs.TEXT, load_default="")


class PageSchema(ma.Schema):
    """Where a list starts."""

    before = ma.fields.Integer(
        validate=ma.validate.Range(min=1, max=numbers.INTEGER),
        metadata={"description": "Only ids smaller than this one"},
    )
    limit = ma.fields.Integer(load_default=50, validate=ma.validate.Range(1, 500))


class AfterSchema(ma.Schema):
    """Where a list, oldest first, starts."""

    after = ma.fields.Integer(
        load_default=0,
        validate=ma.validate.Range(min=0, max=numbers.INTEGER),
        metadata={"description": "Only ids larger than this one"},
    )
    limit = ma.fields.Integer(load_default=50, validate=ma.validate.Range(1, 500))


class RequestPageSchema(PageSchema):
    """Which requests."""

    status = ma.fields.String(
        load_default="",
        validate=ma.validate.OneOf(("", "open", *STATUSES)),
        metadata={"description": "open: waiting for approval or refused by the signer"},
    )


class CertificatePageSchema(PageSchema):
    """Which certificates."""

    text = Line(
        200, load_default="", metadata={"description": "In the subject, serial number or user name"}
    )


class MyProfileSchema(ma.Schema):
    """A profile the caller may use."""

    name = ma.fields.String(required=True)
    version = ma.fields.Integer(required=True)
    content = computed("object", lambda p: p.current.content)


class ApprovalSchema(ma.Schema):
    """An approval."""

    profile_version = ma.fields.Integer(
        required=True,
        strict=True,
        validate=ma.validate.Range(1, numbers.INTEGER),
        metadata={"description": "The profile version the decision is based on"},
    )
    reason = Prose(inputs.TEXT, load_default="")


class RejectionSchema(ma.Schema):
    """A rejection."""

    reason = Prose(inputs.TEXT, required=True, metadata={"description": "The subscriber reads it"})


class RevocationSchema(ma.Schema):
    """A revocation."""

    reason = ma.fields.String(
        required=True, validate=ma.validate.OneOf(registration.REVOCATION_REASONS)
    )


class RevocationAskSchema(RevocationSchema):
    """A subscriber's request to revoke a certificate."""

    comment = Prose(
        inputs.TEXT, load_default="", metadata={"description": "The registration officers read it"}
    )


class RevocationRequestSchema(ma.Schema):
    """A request to revoke a certificate."""

    id = ma.fields.Integer(required=True)
    certificate = computed("integer", lambda r: r.certificate_id)
    subscriber = computed("string", lambda r: r.certificate.owner.username)
    subject = computed("string", lambda r: r.certificate.subject)
    serial = computed("string", lambda r: r.certificate.serial, "Hexadecimal")
    reason = ma.fields.String(required=True)
    comment = ma.fields.String(required=True)
    status = ma.fields.String(
        required=True, metadata={"description": "pending, accepted or refused"}
    )
    created = ma.fields.AwareDateTime(required=True)
    decided_at = ma.fields.AwareDateTime(allow_none=True)
    decision_reason = ma.fields.String(
        required=True, metadata={"description": "Why it was refused"}
    )


def _my_profile_ids() -> set[int]:
    """The caller's profiles, read once per request."""
    if "my_profile_ids" not in g:
        g.my_profile_ids = {p.id for p in officers.profiles_of(get_session(), _caller())}
    found: set[int] = g.my_profile_ids
    return found


def _listed(users: list[User]) -> list[User]:
    """Read what the list shows of each subscriber at once, for the schema below."""
    session = get_session()
    g.listed_charged = subscribers.charged(session, _caller(), users)
    g.listed_profiles = subscribers.profiles_of_all(session, users)
    return users


def _manageable(user: User) -> bool:
    if user.id in g.get("listed_profiles", {}):
        return user.id in g.listed_charged
    return subscribers.in_charge(get_session(), _caller(), user)


def _shown_profiles(user: User) -> list[str]:
    mine = _my_profile_ids()
    listed = g.get("listed_profiles", {})
    found = listed[user.id] if user.id in listed else subscribers.profiles_of(get_session(), user)
    return [p.name for p in found if p.id in mine]


class SubscriberSchema(ma.Schema):
    """A subscriber."""

    username = ma.fields.String(required=True)
    display_name = ma.fields.String(required=True)
    email = ma.fields.String(required=True)
    email_verified = computed(
        "boolean",
        lambda u: u.email_verified is not None,
        "Whether the owner proved they read this address",
    )
    active = ma.fields.Boolean(required=True)
    lookalikes = _lookalikes(lookalikes.in_account)
    manageable = computed(
        "boolean",
        _manageable,
        "False if the account has other roles, no profile, or profiles that are not yours",
    )
    profiles = computed("array", _shown_profiles, "Only those you are attached to")


class NewSubscriberSchema(ma.Schema):
    """A subscriber to invite."""

    username = Line(inputs.NAME, required=True)
    display_name = Line(inputs.TITLE, load_default="")
    email = Line(mail.MAX_ADDRESS, load_default="")
    profiles = lines(inputs.NAME, load_default=list)
    send_link = ma.fields.Boolean(load_default=False, metadata={"description": SEND_LINK})


class SubscriberChangeSchema(ma.Schema):
    """Changes to a subscriber; omitted fields stay as they are."""

    display_name = Line(
        inputs.TITLE,
    )
    email = Line(
        mail.MAX_ADDRESS,
    )
    active = ma.fields.Boolean()
    profiles = lines(inputs.NAME)


class SelfApprovalProfilesSchema(ma.Schema):
    """The caller's profiles under which officers may approve their own requests."""

    profiles = lines(
        inputs.NAME,
        required=True,
        metadata={
            "description": "Among those you are attached to; a CA administrator chooses "
            "them. Counts only while administrators allow self-approval"
        },
    )


class OpenProfilesSchema(ma.Schema):
    """The caller's profiles that people who register by themselves may use."""

    profiles = lines(
        inputs.NAME,
        required=True,
        metadata={"description": "Among those you are attached to; your others are closed"},
    )


class SubscriberSetupSchema(ma.Schema):
    """A subscriber and their one-time setup link."""

    subscriber = ma.fields.Nested(SubscriberSchema, required=True)
    setup_link = setup_link_field(accounts.SETUP_HOURS)
    link_sent = link_sent_field()


def _caller() -> User:
    user = current_user()
    if user is None:  # enforce() refused anonymous requests already
        http_abort(401)
    return user


def _request(number: int, owner: User | None = None) -> CertificateRequest:
    """One of the owner's requests or, without an owner, of the calling officer's profiles."""
    if owner is None:
        found = registration.find_request(get_session(), number, _caller())
    else:
        found = get_session().get(CertificateRequest, number)
    if found is None or (owner is not None and found.requester_id != owner.id):
        abort(404, message="no such request")
    return found  # type: ignore[return-value]


def _certificate(number: int, owner: User | None = None) -> Certificate:
    """One of the owner's certificates or, without an owner, of the calling officer's profiles."""
    if owner is None:
        found = registration.find_certificate(get_session(), number, _caller())
    else:
        found = get_session().get(Certificate, number)
    if found is None or (owner is not None and found.owner_id != owner.id):
        abort(404, message="no such certificate")
    return found  # type: ignore[return-value]


def _revocation_request(number: int) -> RevocationRequest:
    """A revocation request for a certificate of the calling officer's profiles."""
    found = get_session().get(RevocationRequest, number)
    if found is None:
        abort(404, message="no such revocation request")
    _certificate(found.certificate_id)  # type: ignore[union-attr]
    return found  # type: ignore[return-value]


def _refuse(error: ProfileError | registration.RegistrationError) -> NoReturn:
    get_session().rollback()
    if isinstance(error, ProfileError):
        fields: dict[str, list[str]] = {}
        for problem in error.problems:
            text = f"{problem.value}: {problem.message}" if problem.value else problem.message
            fields.setdefault(problem.field, []).append(text)
        abort(422, message="the request is refused", errors=fields)
    else:
        abort(422 if error.code in {"reason", "too-long"} else 409, message=str(error))
    raise AssertionError  # abort() raised


# Subscribers' own ---------------------------------------------------------------------


@my.route("/profiles")
class MyProfiles(MethodView):
    """The profiles the caller may use."""

    @my.response(200, MyProfileSchema(many=True))  # type: ignore[untyped-decorator]
    def get(self) -> list[Profile]:
        """List the profiles the caller may request certificates under."""
        return [p for p in subscribers.profiles_of(get_session(), _caller()) if p.active]


@my.route("/requests")
class MyRequests(MethodView):
    """The caller's requests."""

    @my.arguments(RequestPageSchema, location="query")  # type: ignore[untyped-decorator]
    @my.response(200, RequestSchema(many=True))  # type: ignore[untyped-decorator]
    def get(self, page: dict[str, Any]) -> list[CertificateRequest]:
        """List the caller's requests, the newest first."""
        return registration.requests(get_session(), requester=_caller(), **page)

    @my.arguments(NewRequestSchema)  # type: ignore[untyped-decorator]
    @my.response(201, RequestSchema)  # type: ignore[untyped-decorator]
    def post(self, data: dict[str, Any]) -> CertificateRequest:
        """File a certificate request."""
        session = get_session()
        data["csr"] = data["csr"].encode()
        try:
            filed = registration.file_request(session, _caller(), actor=current_actor(), **data)
        except ProfileError as exc:
            _refuse(exc)
        session.commit()
        return filed


@my.route("/requests/<int:number>")
class MyRequest(MethodView):
    """One of the caller's requests."""

    @my.response(200, RequestSchema)  # type: ignore[untyped-decorator]
    def get(self, number: int) -> CertificateRequest:
        """Return a request, to follow its state."""
        return _request(number, _caller())


@my.route("/requests/<int:number>/withdrawal")
class MyWithdrawal(MethodView):
    """Withdrawing a request."""

    @my.response(200, RequestSchema)  # type: ignore[untyped-decorator]
    def post(self, number: int) -> CertificateRequest:
        """Withdraw a request before the signer signs it."""
        session = get_session()
        found = _request(number, _caller())
        try:
            registration.cancel(session, found, actor=current_actor())
        except registration.RegistrationError as exc:
            _refuse(exc)
        session.commit()
        return found


@my.route("/certificates")
class MyCertificates(MethodView):
    """The caller's certificates."""

    @my.arguments(PageSchema, location="query")  # type: ignore[untyped-decorator]
    @my.response(200, CertificateSchema(many=True))  # type: ignore[untyped-decorator]
    def get(self, page: dict[str, Any]) -> list[Certificate]:
        """List the caller's certificates, the newest first."""
        return registration.certificates(get_session(), owner=_caller(), **page)


@my.route("/certificates/<int:number>")
class MyCertificate(MethodView):
    """One of the caller's certificates."""

    @my.response(200, CertificateChainSchema)  # type: ignore[untyped-decorator]
    def get(self, number: int) -> Certificate:
        """Return a certificate and its chain."""
        return _certificate(number, _caller())


@my.route("/certificates/<int:number>/revocation-requests")
class MyRevocationRequests(MethodView):
    """Asking to revoke one of the caller's certificates."""

    @my.response(200, RevocationRequestSchema(many=True))  # type: ignore[untyped-decorator]
    def get(self, number: int) -> list[RevocationRequest]:
        """List the revocation requests made for a certificate, the newest first."""
        return _certificate(number, _caller()).revocation_requests

    @my.arguments(RevocationAskSchema)  # type: ignore[untyped-decorator]
    @my.response(201, RevocationRequestSchema)  # type: ignore[untyped-decorator]
    def post(self, data: dict[str, Any], number: int) -> RevocationRequest:
        """Ask the registration officers to revoke a certificate."""
        session, found = get_session(), _certificate(number, _caller())
        try:
            asked = registration.ask_revocation(session, found, actor=current_actor(), **data)
        except registration.RegistrationError as exc:
            _refuse(exc)
        session.commit()
        return asked


# Registration officers ----------------------------------------------------------------


@registry.route("/requests")
class Requests(MethodView):
    """The requests under the caller's profiles."""

    @registry.arguments(RequestPageSchema, location="query")  # type: ignore[untyped-decorator]
    @registry.response(200, OfficerRequestSchema(many=True))  # type: ignore[untyped-decorator]
    def get(self, page: dict[str, Any]) -> list[CertificateRequest]:
        """List the requests under your profiles, the newest first."""
        return registration.requests(get_session(), officer=_caller(), **page)


@registry.route("/requests/<int:number>")
class Request(MethodView):
    """One request."""

    @registry.response(200, OfficerRequestSchema)  # type: ignore[untyped-decorator]
    def get(self, number: int) -> CertificateRequest:
        """Return a request."""
        return _request(number)


@registry.route("/requests/<int:number>/approval")
class Approval(MethodView):
    """Approving a request."""

    @registry.arguments(ApprovalSchema)  # type: ignore[untyped-decorator]
    @registry.response(202, OfficerRequestSchema)  # type: ignore[untyped-decorator]
    def post(self, data: dict[str, Any], number: int) -> CertificateRequest:
        """Approve a request; after the last approval, the signer issues the certificate."""
        session = get_session()
        found = _request(number)
        try:
            registration.approve(
                session,
                found,
                _caller(),
                actor=current_actor(),
                version=data["profile_version"],
                reason=data["reason"],
            )
        except (ProfileError, registration.RegistrationError) as exc:
            _refuse(exc)
        session.commit()
        if found.status == "approved" and not registration.send(session, found):
            abort(503, message="approved, but the signer's queue is out of reach: send it again")
        return found


@registry.route("/requests/<int:number>/signing")
class Signing(MethodView):
    """Sending an approved request to the signer again."""

    @registry.response(202, OfficerRequestSchema)  # type: ignore[untyped-decorator]
    def post(self, number: int) -> CertificateRequest:
        """Send an approved request again; it is never issued twice."""
        found = _request(number)
        if found.status != "approved":
            abort(409, message=f"the request is {found.status}")
        if not registration.resend(get_session(), found, actor=current_actor()):
            abort(503, message="the signer's queue is out of reach")
        return found


@registry.route("/requests/<int:number>/rejection")
class Rejection(MethodView):
    """Rejecting a request."""

    @registry.arguments(RejectionSchema)  # type: ignore[untyped-decorator]
    @registry.response(200, OfficerRequestSchema)  # type: ignore[untyped-decorator]
    def post(self, data: dict[str, Any], number: int) -> CertificateRequest:
        """Reject a request."""
        session = get_session()
        found = _request(number)
        try:
            registration.reject(session, found, _caller(), actor=current_actor(), **data)
        except registration.RegistrationError as exc:
            _refuse(exc)
        session.commit()
        return found


@registry.route("/certificates")
class Certificates(MethodView):
    """The certificates under the caller's profiles."""

    @registry.arguments(CertificatePageSchema, location="query")  # type: ignore[untyped-decorator]
    @registry.response(200, CertificateSchema(many=True))  # type: ignore[untyped-decorator]
    def get(self, page: dict[str, Any]) -> list[Certificate]:
        """List the certificates under your profiles, the newest first."""
        return registration.certificates(get_session(), officer=_caller(), **page)


@registry.route("/certificates/<int:number>")
class CertificateItem(MethodView):
    """One certificate."""

    @registry.response(200, CertificateChainSchema)  # type: ignore[untyped-decorator]
    def get(self, number: int) -> Certificate:
        """Return a certificate and its chain."""
        return _certificate(number)


@registry.route("/certificates/<int:number>/revocation")
class Revocation(MethodView):
    """Revoking a certificate."""

    @registry.arguments(RevocationSchema)  # type: ignore[untyped-decorator]
    @registry.response(200, CertificateSchema)  # type: ignore[untyped-decorator]
    def post(self, data: dict[str, Any], number: int) -> Certificate:
        """Revoke a certificate for good; the next CRL and OCSP responses say so."""
        session = get_session()
        found = _certificate(number)
        try:
            registration.revoke(session, found, actor=current_actor(), **data)
        except registration.RegistrationError as exc:
            _refuse(exc)
        session.commit()
        revocation.announce(session, found.authority)
        return found


@registry.route("/certificates/<int:number>/key-compromise")
class KeyCompromise(MethodView):
    """Reporting the key of a revoked or expired certificate."""

    @registry.response(200, CertificateSchema)  # type: ignore[untyped-decorator]
    def post(self, number: int) -> Certificate:
        """Report the key of a revoked or expired certificate as compromised.

        No certificate is signed for the key again; a revoked certificate's
        reason becomes a key compromise. Revoke a valid certificate instead.
        """
        session = get_session()
        found = _certificate(number)
        try:
            registration.report_compromise(session, found, actor=current_actor())
        except registration.RegistrationError as exc:
            _refuse(exc)
        session.commit()
        revocation.announce(session, found.authority)
        return found


@registry.route("/revocation-requests")
class RevocationRequests(MethodView):
    """The subscribers' revocation requests."""

    @registry.arguments(AfterSchema, location="query")  # type: ignore[untyped-decorator]
    @registry.response(200, RevocationRequestSchema(many=True))  # type: ignore[untyped-decorator]
    def get(self, page: dict[str, Any]) -> list[RevocationRequest]:
        """List those waiting for your decision, the oldest first, a page at a time.

        To accept one, revoke its certificate; for an expired certificate whose
        key leaked, report the key as compromised.
        """
        return registration.revocation_requests(get_session(), _caller(), **page)


@registry.route("/revocation-requests/<int:number>/refusal")
class RevocationRefusal(MethodView):
    """Refusing a revocation request."""

    @registry.arguments(RejectionSchema)  # type: ignore[untyped-decorator]
    @registry.response(200, RevocationRequestSchema)  # type: ignore[untyped-decorator]
    def post(self, data: dict[str, Any], number: int) -> RevocationRequest:
        """Refuse a revocation request: the certificate stays valid."""
        session = get_session()
        found = _revocation_request(number)
        try:
            registration.refuse_revocation(session, found, actor=current_actor(), **data)
        except registration.RegistrationError as exc:
            _refuse(exc)
        session.commit()
        return found


@registry.route("/open-profiles")
class SelfRegistration(MethodView):
    """The profiles open to self-registration."""

    @registry.response(200, OpenProfilesSchema)  # type: ignore[untyped-decorator]
    def get(self) -> dict[str, Any]:
        """List which of your profiles are open to self-registration."""
        mine = officers.profiles_of(get_session(), _caller())
        return {"profiles": [p.name for p in mine if p.self_registration]}

    @registry.arguments(OpenProfilesSchema)  # type: ignore[untyped-decorator]
    @registry.response(200, OpenProfilesSchema)  # type: ignore[untyped-decorator]
    def put(self, data: dict[str, Any]) -> dict[str, Any]:
        """Choose which of your profiles are open to self-registration."""
        session = get_session()
        try:
            signup.set_profiles(session, _caller(), actor=current_actor(), names=data["profiles"])
        except signup.SignupError as exc:
            session.rollback()
            abort(422, message=str(exc))
        session.commit()
        return self.get()  # type: ignore[no-any-return]


@registry.route("/self-approval-profiles")
class SelfApproval(MethodView):
    """The profiles under which officers may approve their own requests."""

    @registry.response(200, SelfApprovalProfilesSchema)  # type: ignore[untyped-decorator]
    def get(self) -> dict[str, Any]:
        """List which of your profiles let officers approve their own requests."""
        mine = officers.profiles_of(get_session(), _caller())
        return {"profiles": [p.name for p in mine if p.self_approval]}


# Subscribers' accounts ----------------------------------------------------------------


def _subscriber(username: str) -> User:
    user = subscribers.find(get_session(), username, _caller())
    if user is None:
        abort(404, message="no such subscriber")
    return user  # type: ignore[return-value]


def _account_error(error: accounts.AccountError) -> NoReturn:
    get_session().rollback()
    message = str(error) if error.code in {"profile", "no-profile"} else ERRORS[error.code]
    abort(409 if error.code in CONFLICTS else 422, message=message)
    raise AssertionError  # abort() raised


@people.route("")
class Subscribers(MethodView):
    """The subscribers."""

    @people.arguments(NamePageSchema, location="query")  # type: ignore[untyped-decorator]
    @people.response(200, SubscriberSchema(many=True))  # type: ignore[untyped-decorator]
    def get(self, page: dict[str, Any]) -> list[User]:
        """List the subscribers by user name, a page at a time."""
        return _listed(subscribers.list_all(get_session(), _caller(), **page))

    @people.arguments(NewSubscriberSchema)  # type: ignore[untyped-decorator]
    @people.response(201, SubscriberSetupSchema)  # type: ignore[untyped-decorator]
    def post(self, data: dict[str, Any]) -> dict[str, Any]:
        """Create a subscriber's account; its owner sets it up from the link returned or sent."""
        session = get_session()
        send = data.pop("send_link")
        try:
            user, secret = subscribers.create(
                session, actor=current_actor(), officer=_caller(), **data
            )
            given = signup.give_setup_link(
                session, user, secret, send=send, actor=current_actor(), language=str(get_locale())
            )
        except accounts.AccountError as exc:
            _account_error(exc)
        except signup.SignupError as exc:
            session.rollback()
            abort(SETUP_MAIL_STATUS.get(exc.code, 503), message=str(exc))
        return {
            "subscriber": user,
            "setup_link": flows.setup_link(given.secret) if given.secret else None,
            "link_sent": given.sent_to is not None,
        }


@people.route("/<username>")
class SubscriberItem(MethodView):
    """One subscriber."""

    @people.response(200, SubscriberSchema)  # type: ignore[untyped-decorator]
    def get(self, username: str) -> User:
        """Return a subscriber."""
        return _subscriber(username)

    @people.arguments(SubscriberChangeSchema)  # type: ignore[untyped-decorator]
    @people.response(200, SubscriberSchema)  # type: ignore[untyped-decorator]
    def patch(self, data: dict[str, Any], username: str) -> User:
        """Change a subscriber's profiles (among yours), names or state."""
        session = get_session()
        user = _subscriber(username)
        names = data.pop("profiles", None)
        try:
            # Changes first, decided on the profiles the subscriber had before.
            if data:
                subscribers.update(
                    session, user, actor=current_actor(), acting_user=_caller(), **data
                )
            if names is not None:
                subscribers.set_profiles(
                    session, user, actor=current_actor(), officer=_caller(), names=names
                )
        except accounts.AccountError as exc:
            _account_error(exc)
        except subscribers.NotManageableError as exc:
            session.rollback()
            abort(403, message=str(exc))
        session.commit()
        return user


@people.route("/<username>/reset")
class SubscriberReset(MethodView):
    """Resetting a subscriber who lost a factor."""

    @people.response(200, SubscriberSetupSchema)  # type: ignore[untyped-decorator]
    def post(self, username: str) -> dict[str, Any]:
        """Remove the password and second factors, and return a new setup link."""
        session = get_session()
        user = _subscriber(username)
        try:
            secret = subscribers.reset(session, user, actor=current_actor(), officer=_caller())
        except subscribers.NotManageableError as exc:
            session.rollback()
            abort(403, message=str(exc))
        session.commit()
        signup.tell_reset(session, user, language=str(get_locale()))
        return {"subscriber": user, "setup_link": flows.setup_link(secret), "link_sent": False}
