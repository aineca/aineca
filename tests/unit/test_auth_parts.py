# SPDX-License-Identifier: GPL-3.0-or-later
"""Authentication building blocks that need no database."""

from __future__ import annotations

import base64
import datetime
import re
import urllib.parse

import pytest
from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from flask import Flask

from aineca.auth import mtls, passwords, totp, webauthn
from aineca.auth.flows import safe_next, totp_qr
from aineca.auth.roles import PERMISSIONS, ROLES, permissions_of
from aineca.config import ConfigError, load_settings

# RFC 6238 appendix B, SHA-1 seed, truncated to six digits.
RFC_SEED = b"12345678901234567890"


@pytest.mark.parametrize(
    ("time", "code"),
    [(59, "287082"), (1111111109, "081804"), (1234567890, "005924"), (2000000000, "279037")],
)
def test_totp_rfc_6238_vectors(time: int, code: str) -> None:
    assert totp.code_at(RFC_SEED, totp.current_step(time)) == code


def test_totp_window_and_replay() -> None:
    now = 1_800_000_000.0
    step = totp.current_step(now)
    assert totp.match(RFC_SEED, totp.code_at(RFC_SEED, step - 1), 0, now) == step - 1
    assert totp.match(RFC_SEED, totp.code_at(RFC_SEED, step + 1), 0, now) == step + 1
    assert totp.match(RFC_SEED, totp.code_at(RFC_SEED, step - 2), 0, now) is None
    # A step already used, or older, never matches again.
    assert totp.match(RFC_SEED, totp.code_at(RFC_SEED, step), step, now) is None
    assert totp.match(RFC_SEED, totp.code_at(RFC_SEED, step - 1), step, now) is None
    spaced = totp.code_at(RFC_SEED, step)
    assert totp.match(RFC_SEED, f"{spaced[:3]} {spaced[3:]}", 0, now) == step
    assert totp.match(RFC_SEED, "12345", 0, now) is None
    assert totp.match(RFC_SEED, "abcdef", 0, now) is None


def test_totp_seed_is_sealed_to_its_account() -> None:
    sealed = totp.seal(RFC_SEED, "secret", 7)
    assert RFC_SEED not in sealed
    assert totp.unseal(sealed, "secret", 7) == RFC_SEED
    with pytest.raises(InvalidTag):
        totp.unseal(sealed, "secret", 8)
    with pytest.raises(InvalidTag):
        totp.unseal(sealed, "another secret", 7)


def test_provisioning_uri() -> None:
    uri = totp.provisioning_uri(RFC_SEED, "max", "AINECA")
    parts = urllib.parse.urlsplit(uri)
    assert (parts.scheme, parts.netloc) == ("otpauth", "totp")
    assert urllib.parse.unquote(parts.path) == "/AINECA:max"
    query = urllib.parse.parse_qs(parts.query)
    assert query["secret"] == [base64.b32encode(RFC_SEED).decode().rstrip("=")]
    assert query["issuer"] == ["AINECA"]
    assert totp.seed_text(RFC_SEED).replace(" ", "") == query["secret"][0]


def test_qr_code_scales_without_cropping() -> None:
    svg = str(totp_qr("otpauth://totp/AINECA:max?secret=ABCDEFGH&issuer=AINECA", "QR"))
    root = svg[: svg.index(">")]
    assert 'role="img"' in root
    assert re.search(r'viewBox="0 0 (\d+) \1"', root)
    assert "width=" not in root
    assert "height=" not in root


def test_password_policy_and_hash() -> None:
    with pytest.raises(passwords.PasswordPolicyError, match="short"):
        passwords.check_policy("x" * 11, "max")
    with pytest.raises(passwords.PasswordPolicyError, match="long"):
        passwords.check_policy("x" * 257, "max")
    with pytest.raises(passwords.PasswordPolicyError, match="username"):
        passwords.check_policy("Administrator", "administrator")
    passwords.check_policy("correct horse battery", "max")
    encoded = passwords.hash_password("correct horse battery")
    assert encoded.startswith("$argon2id$v=19$m=65536,t=3,p=4$")
    assert passwords.verify_password("correct horse battery", encoded)
    assert not passwords.verify_password("correct horse batterY", encoded)
    assert not passwords.verify_password("anything", "")
    assert not passwords.verify_password("anything", "not a hash")


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("/admin/users/", "/admin/users/"),
        ("/admin/audit/?action=key.", "/admin/audit/?action=key."),
        ("https://evil.example/", "/account/"),
        ("//evil.example/", "/account/"),
        ("/\\evil.example/", "/account/"),
        ("/a\r\nLocation: x", "/account/"),
        ("", "/account/"),
        (None, "/account/"),
    ],
)
def test_next_stays_on_the_site(target: str | None, expected: str) -> None:
    assert safe_next(target, "/account/") == expected


@pytest.mark.parametrize(
    "url",
    ["https://pki.example.org", "https://pki.example.org:8443/", "http://localhost:5000"],
)
def test_public_url_accepted(url: str) -> None:
    assert (
        load_settings({"SECRET_KEY": "a-test-secret-of-at-least-32-bytes", "PUBLIC_URL": url})[
            "PUBLIC_URL"
        ]
        == url
    )


@pytest.mark.parametrize(
    "url",
    [
        "http://pki.example.org",
        "https://pki.example.org/aineca",
        "https://user@pki.example.org",
        "ftp://pki.example.org",
        "pki.example.org",
    ],
)
def test_public_url_refused(url: str) -> None:
    with pytest.raises(ConfigError, match="PUBLIC_URL"):
        load_settings({"SECRET_KEY": "a-test-secret-of-at-least-32-bytes", "PUBLIC_URL": url})


def test_session_lengths_must_be_positive() -> None:
    with pytest.raises(ConfigError, match="AUTH_IDLE_MINUTES"):
        load_settings({"SECRET_KEY": "a-test-secret-of-at-least-32-bytes", "AUTH_IDLE_MINUTES": 0})


def test_role_permissions() -> None:
    """The table Max validates (ADR 0027, then the subscriber role of step 7)."""
    assert set(ROLES) == {"admin", "ca", "ra", "auditor", "subscriber"}
    assert permissions_of(["admin"]) == {
        "users.read",
        "users.manage",
        "settings.manage",
        "requests.messages",
        "audit.read",
        "audit.verify",
        "audit.checkpoint",
        "audit.import",
        "demo.run",
    }
    assert permissions_of(["ca"]) == {
        "ca.access",
        "audit.read",
        "audit.verify",
        "audit.checkpoint",
        "audit.import",
    }
    assert permissions_of(["ra"]) == {"ra.access", "subscribers.manage"}
    assert permissions_of(["subscriber"]) == {"certificates.own"}
    assert permissions_of(["auditor"]) == {
        "users.read",
        "audit.read",
        "audit.verify",
        "audit.checkpoint",
    }
    assert permissions_of([]) == frozenset()
    assert all(roles <= set(ROLES) for roles in PERMISSIONS.values())


def _certificate(days: int = 30) -> x509.Certificate:
    key = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "max")])
    now = datetime.datetime.now(datetime.UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=days))
        .sign(key, hashes.SHA384())
    )


def test_client_certificate_files() -> None:
    cert = _certificate()
    der = cert.public_bytes(serialization.Encoding.DER)
    pem = cert.public_bytes(serialization.Encoding.PEM)
    parsed = [mtls.parse(data) for data in (der, pem)]
    assert len({p.fingerprint for p in parsed}) == 1
    assert parsed[0].subject == "CN=max"
    assert parsed[0].valid_now()
    for bad in (b"not a certificate", b"-----BEGIN CERTIFICATE-----\nnope\n"):
        with pytest.raises(mtls.CertificateError):
            mtls.parse(bad)


@pytest.mark.parametrize(
    ("url", "rp_id", "origin"),
    [
        ("https://PKI.example.org", "pki.example.org", "https://pki.example.org"),
        ("https://pki.example.org:443/", "pki.example.org", "https://pki.example.org"),
        ("https://pki.example.org:8443", "pki.example.org", "https://pki.example.org:8443"),
        ("http://localhost:5000", "localhost", "http://localhost:5000"),
    ],
)
def test_relying_party_is_the_public_name(url: str, rp_id: str, origin: str) -> None:
    app = Flask(__name__)
    app.config["PUBLIC_URL"] = url
    with app.app_context():
        rp = webauthn.relying_party()
    assert rp is not None
    assert (rp.id, rp.origin) == (rp_id, origin)


@pytest.mark.parametrize("url", ["", "http://127.0.0.1:5000"])
def test_no_relying_party(url: str) -> None:
    """Without a public name (an IP address is none), WebAuthn is off."""
    app = Flask(__name__)
    app.config["PUBLIC_URL"] = url
    with app.app_context():
        assert webauthn.relying_party() is None
