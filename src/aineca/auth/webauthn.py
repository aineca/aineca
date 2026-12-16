# SPDX-License-Identifier: GPL-3.0-or-later
"""WebAuthn security keys and passkeys, through py_webauthn (ADR 0027).

The relying party is the origin in the ``PUBLIC_URL`` setting: without it,
WebAuthn is off, because an origin taken from request headers could be
chosen by whoever sends them. Attestation is not requested: AINECA does not
restrict authenticator makes.
"""

from __future__ import annotations

import ipaddress
import json
import urllib.parse
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from flask import current_app
from webauthn import (
    base64url_to_bytes,
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    AuthenticatorTransport,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from aineca.models.auth import User, WebAuthnCredential

RP_NAME = "AINECA"
TIMEOUT_MS = 120_000

_TRANSPORTS = tuple(str(t.value) for t in AuthenticatorTransport)
# What the library raises for an answer that is not one, deep nesting included.
_MALFORMED = (WebAuthnException, ValueError, KeyError, TypeError, AttributeError, RecursionError)


class WebAuthnError(ValueError):
    """Raised when a WebAuthn response does not verify."""


@dataclass(frozen=True)
class RelyingParty:
    """Where WebAuthn credentials are bound."""

    id: str
    origin: str


def relying_party() -> RelyingParty | None:
    """The relying party, from the ``PUBLIC_URL`` setting only.

    The RP ID and the expected origin never come from the request (``Host``
    or forwarded headers): a credential is bound to the configured name, and
    an assertion made for any other origin is refused.

    Returns:
        The relying party, or None when ``PUBLIC_URL`` is not set or names
        an IP address, which WebAuthn does not accept as an RP ID.
    """
    url = current_app.config["PUBLIC_URL"]
    if not url:
        return None
    parts = urllib.parse.urlsplit(url)
    host = parts.hostname or ""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return None
    default_port = {"https": 443, "http": 80}[parts.scheme]
    port = "" if parts.port in {None, default_port} else f":{parts.port}"
    return RelyingParty(id=host, origin=f"{parts.scheme}://{host}{port}")


def _descriptors(credentials: Sequence[WebAuthnCredential]) -> list[PublicKeyCredentialDescriptor]:
    descriptors = []
    for credential in credentials:
        transports = []
        for name in credential.transports:
            try:
                transports.append(AuthenticatorTransport(name))
            except ValueError:
                continue
        descriptors.append(
            PublicKeyCredentialDescriptor(id=credential.credential_id, transports=transports)
        )
    return descriptors


def registration_options(rp: RelyingParty, user: User) -> tuple[str, bytes]:
    """Options for adding a credential to an account.

    Args:
        rp: The relying party.
        user: The account.

    Returns:
        The options as JSON for the browser, and the challenge to keep.
    """
    options = generate_registration_options(
        rp_id=rp.id,
        rp_name=RP_NAME,
        user_name=user.username,
        user_id=f"aineca-user-{user.id}".encode(),
        user_display_name=user.label,
        timeout=TIMEOUT_MS,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.DISCOURAGED,
            user_verification=UserVerificationRequirement.PREFERRED,
        ),
        exclude_credentials=_descriptors(user.webauthn),
    )
    return options_to_json(options), options.challenge


@dataclass(frozen=True)
class NewCredential:
    """A verified new credential."""

    credential_id: bytes
    public_key: bytes
    sign_count: int
    backed_up: bool
    transports: list[str]


def verify_registration(rp: RelyingParty, challenge: bytes, response: str) -> NewCredential:
    """Verify the browser's answer to :func:`registration_options`.

    Args:
        rp: The relying party.
        challenge: The challenge that was sent.
        response: The browser's JSON.

    Returns:
        The credential to store.

    Raises:
        WebAuthnError: If it does not verify.
    """
    try:
        verified = verify_registration_response(
            credential=response,
            expected_challenge=challenge,
            expected_rp_id=rp.id,
            expected_origin=rp.origin,
        )
        transports = json.loads(response)["response"].get("transports")
    except _MALFORMED as exc:
        raise WebAuthnError(str(exc)) from exc
    return NewCredential(
        credential_id=verified.credential_id,
        public_key=verified.credential_public_key,
        sign_count=verified.sign_count,
        backed_up=verified.credential_backed_up,
        transports=[t for t in _TRANSPORTS if isinstance(transports, list) and t in transports],
    )


def stored(user: User, new: NewCredential, name: str) -> WebAuthnCredential:
    """The database row for a verified new credential.

    Args:
        user: The owner.
        new: The credential.
        name: The name the user gave it.

    Returns:
        The row, not yet added to the session.
    """
    return WebAuthnCredential(
        user_id=user.id,
        name=name,
        credential_id=new.credential_id,
        public_key=new.public_key,
        sign_count=new.sign_count,
        transports=new.transports,
        backed_up=new.backed_up,
    )


def authentication_options(rp: RelyingParty, user: User) -> tuple[str, bytes]:
    """Options for signing in with one of the account's credentials.

    Args:
        rp: The relying party.
        user: The account.

    Returns:
        The options as JSON for the browser, and the challenge to keep.
    """
    options = generate_authentication_options(
        rp_id=rp.id,
        timeout=TIMEOUT_MS,
        allow_credentials=_descriptors(user.webauthn),
        user_verification=UserVerificationRequirement.PREFERRED,
    )
    return options_to_json(options), options.challenge


def _raw_id(response: str) -> bytes:
    data: Any = json.loads(response)
    return base64url_to_bytes(str(data["rawId"]))


def verify_authentication(
    rp: RelyingParty, challenge: bytes, response: str, user: User
) -> WebAuthnCredential:
    """Verify the browser's answer to :func:`authentication_options`.

    Updates the credential's signature counter and last use.

    Args:
        rp: The relying party.
        challenge: The challenge that was sent.
        response: The browser's JSON.
        user: The account signing in.

    Returns:
        The credential used.

    Raises:
        WebAuthnError: If it does not verify, or names another account's
            credential.
    """
    try:
        raw_id = _raw_id(response)
    except _MALFORMED as exc:
        raise WebAuthnError("malformed response") from exc
    credential = next((c for c in user.webauthn if c.credential_id == raw_id), None)
    if credential is None:
        raise WebAuthnError("unknown credential")
    try:
        verified = verify_authentication_response(
            credential=response,
            expected_challenge=challenge,
            expected_rp_id=rp.id,
            expected_origin=rp.origin,
            credential_public_key=credential.public_key,
            credential_current_sign_count=credential.sign_count,
        )
    except _MALFORMED as exc:
        raise WebAuthnError(str(exc)) from exc
    credential.sign_count = verified.new_sign_count
    credential.backed_up = verified.credential_backed_up
    return credential
