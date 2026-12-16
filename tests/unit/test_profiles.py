# SPDX-License-Identifier: GPL-3.0-or-later
"""What a profile may say: the crypto floor, its exception, and the checks."""

from __future__ import annotations

from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, rsa

from aineca import profiles
from aineca.profiles import templates


def _content(**changes: Any) -> dict[str, Any]:
    return {**templates.content("tls-server"), "title": "Web", **changes}


def _problems(**changes: Any) -> set[tuple[str, str]]:
    with pytest.raises(profiles.ProfileError) as caught:
        profiles.parse(_content(**changes))
    return {(p.field, p.code) for p in caught.value.problems}


@pytest.mark.parametrize("hierarchies", [["classical"], ["ml-dsa"], ["classical", "ml-dsa"]])
@pytest.mark.parametrize("name", templates.TEMPLATES)
def test_templates_are_valid_and_on_the_floor(name: str, hierarchies: list[str]) -> None:
    spec = profiles.parse({**templates.content(name, hierarchies), "title": name})
    assert not spec.legacy_key_types
    assert list(spec.hierarchies) == hierarchies
    assert profiles.load(spec.content()) == spec


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        ({"title": " "}, ("title", "title")),
        ({"title": "x" * 201}, ("title", "too-long")),
        ({"description": "x" * 2001}, ("description", "too-long")),
        ({"key_types": []}, ("key_types", "key-types")),
        ({"key_types": ["rsa-2048"]}, ("key_types", "unknown")),
        ({"legacy_key_types": ["rsa-1024"]}, ("legacy_key_types", "unknown")),
        ({"legacy_key_types": ["rsa-2048"]}, ("legacy_reason", "legacy-reason")),
        ({"authorities": {"ml-dsa": "pq"}}, ("authorities", "authority-unused")),
        ({"authorities": {"other": "pq"}}, ("authorities", "unknown")),
        ({"key_usage": ["key_encipherment"]}, ("key_usage", "key-usage")),
        ({"key_usage": ["crl_sign"]}, ("key_usage", "unknown")),
        ({"extended_key_usage": []}, ("extended_key_usage", "purpose")),
        ({"extended_key_usage": ["any"]}, ("extended_key_usage", "unknown")),
        (
            {"extended_key_usage": ["code_signing"], "key_usage": ["content_commitment"]},
            ("key_usage", "signature-needed"),
        ),
        ({"san": {"email": "required"}}, ("san", "server-san")),
        ({"extended_key_usage": ["email_protection"]}, ("san", "email-san")),
        ({"san": {"dns": "maybe"}}, ("san", "unknown")),
        ({"subject": {"O": {"rule": "fixed"}}}, ("subject.O", "fixed-value")),
        ({"subject": {"C": {"rule": "fixed", "value": "France"}}}, ("subject.C", "country")),
        ({"subject": {"CN": {"rule": "fixed", "value": "x" * 65}}}, ("subject.CN", "too-long")),
        ({"subject": {"UID": {"rule": "optional"}}}, ("subject", "unknown")),
        (
            {"extended_key_usage": ["client_auth"], "san": {}, "subject": {}},
            ("subject", "no-identity"),
        ),
        ({"domains": ["*.example.org"]}, ("domains", "domain")),
        ({"max_days": 0}, ("max_days", "days")),
        ({"max_days": 1826}, ("max_days", "days")),
        ({"max_days": True}, ("max_days", "days")),
        ({"max_days": 30, "default_days": 31}, ("default_days", "default-days")),
    ],
)
def test_wrong_contents_are_refused(changes: dict[str, Any], expected: tuple[str, str]) -> None:
    assert expected in _problems(**changes)


def test_every_problem_is_reported_at_once() -> None:
    fields = {f for f, _code in _problems(title="", key_types=[], max_days=0)}
    assert fields >= {"title", "key_types", "max_days"}


def test_contents_are_normalised() -> None:
    spec = profiles.parse(
        _content(
            title=" Web ",
            key_types=["rsa-3072", "ec-p384", "ec-p384"],
            legacy_reason="left over",
            subject={"CN": {"rule": "optional", "value": "ignored"}, "O": {"rule": "forbidden"}},
            san={"dns": "required", "ip": "forbidden"},
            domains=["Example.org.", "example.org", ""],
            authorities={"classical": ""},
        )
    )
    assert spec.title == "Web"
    assert spec.key_types == ("ec-p384", "rsa-3072")
    assert spec.legacy_reason == ""
    assert spec.subject == {"CN": {"rule": "optional", "value": ""}}
    assert spec.san == {"dns": "required"}
    assert spec.domains == ("example.org",)
    assert spec.missing_authorities == ("classical",)


# Keys --------------------------------------------------------------------------------


def _rsa(bits: int) -> Any:
    return rsa.generate_private_key(public_exponent=65537, key_size=bits).public_key()


def test_keys_below_the_floor_need_the_exception() -> None:
    p256 = ec.generate_private_key(ec.SECP256R1()).public_key()
    strict = profiles.parse(_content())
    for key in (p256, _rsa(2048)):
        with pytest.raises(profiles.KeyRefusedError, match="below the crypto floor"):
            profiles.check_key(strict, key)
    legacy = profiles.parse(
        _content(legacy_key_types=["ec-p256"], legacy_reason="certbot on old servers")
    )
    assert profiles.check_key(legacy, p256) == "ec-p256"
    with pytest.raises(profiles.KeyRefusedError):
        profiles.check_key(legacy, _rsa(2048))


def test_no_exception_goes_lower() -> None:
    everything = profiles.parse(
        _content(legacy_key_types=list(profiles.LEGACY_KEY_TYPES), legacy_reason="test")
    )
    for key in (
        _rsa(1024),
        ec.generate_private_key(ec.SECP224R1()).public_key(),
        ed25519.Ed25519PrivateKey.generate().public_key(),
    ):
        with pytest.raises(profiles.KeyRefusedError, match="below the floor"):
            profiles.check_key(everything, key)


def test_a_strong_key_must_still_be_allowed() -> None:
    spec = profiles.parse(_content(key_types=["ec-p384"]))
    with pytest.raises(profiles.KeyRefusedError, match="does not allow rsa-3072"):
        profiles.check_key(spec, _rsa(3072))


def test_each_key_gets_the_usages_it_can_have() -> None:
    spec = profiles.parse({**templates.content("email", profiles.HIERARCHIES), "title": "Mail"})

    def usage(key: Any) -> tuple[bool, bool, bool]:
        found = next(
            e for e, _c in profiles.usage_extensions(spec, key) if isinstance(e, x509.KeyUsage)
        )
        return found.digital_signature, found.key_encipherment, found.key_agreement

    assert usage(_rsa(3072)) == (True, True, False)
    assert usage(ec.generate_private_key(ec.SECP384R1()).public_key()) == (True, False, True)
    assert usage(mldsa.MLDSA65PrivateKey.generate().public_key()) == (True, False, False)


def test_every_problem_has_a_translated_message() -> None:
    """The web pages must be able to show any code the checks produce."""
    import inspect
    import re

    from aineca.blueprints._pki_labels import PROBLEM_LABELS
    from aineca.profiles import ca, ca_store, store

    source = "".join(inspect.getsource(m) for m in (profiles, store, ca, ca_store))
    codes = set(re.findall(r'yield (?:f?"[^"]+"|name), "([a-z-]+)"', source))
    codes |= {f"years-{kind}" for kind in ca.KINDS}
    codes |= set(re.findall(r'found = \("([a-z-]+)"', source))
    codes |= set(re.findall(r'Problem\(\s*"(?:name|self_approval|kind)",\s*"([a-z-]+)"', source))
    assert len(codes) > 20
    assert codes == set(PROBLEM_LABELS)
