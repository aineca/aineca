# SPDX-License-Identifier: GPL-3.0-or-later
"""What a certificate request may ask for under a profile."""

from __future__ import annotations

import ipaddress
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from cryptography.x509.oid import NameOID

from aineca.profiles import ProfileError, ProfileSpec, parse, templates
from aineca.profiles.identity import Identity, check, load_csr
from tests.registration import make_csr


def _spec(template: str = "tls-server", **changes: Any) -> ProfileSpec:
    return parse({**templates.content(template), "title": "x", **changes})


def _check(spec: ProfileSpec, csr: bytes, names: Any = None) -> Identity:
    return check(spec, load_csr(csr), names)[0]


def _codes(spec: ProfileSpec, csr: bytes, names: Any = None) -> set[tuple[str, str]]:
    with pytest.raises(ProfileError) as caught:
        _check(spec, csr, names)
    return {(p.field, p.code) for p in caught.value.problems}


def _subject(**attributes: str) -> x509.Name:
    return x509.Name(
        [x509.NameAttribute(getattr(NameOID, name), value) for name, value in attributes.items()]
    )


def test_names_are_normalised_and_merged() -> None:
    spec = _spec(domains=["example.org"])
    csr = make_csr("WWW.example.org", ["WWW.Example.org", "a.example.org"])
    identity = _check(spec, csr, {"dns": ["a.example.org.", " b.example.org ", ""]})
    assert identity.san["dns"] == ("www.example.org", "a.example.org", "b.example.org")


def test_fixed_subject_wins_over_the_request() -> None:
    spec = _spec(subject={"O": {"rule": "fixed", "value": "Right"}, "CN": {"rule": "optional"}})
    subject = _subject(ORGANIZATION_NAME="Wrong", COMMON_NAME="a.example.org")
    identity = _check(spec, make_csr(dns=["a.example.org"], subject=subject))
    assert identity.subject == {"O": "Right", "CN": "a.example.org"}
    assert identity.name().rfc4514_string() == "CN=a.example.org,O=Right"


@pytest.mark.parametrize(
    ("names", "code"),
    [
        (["bad_name.example.org"], "bad-name"),
        (["*.*.example.org"], "bad-name"),
        (["*.org"], "bad-name"),
        (["10.0.0.1"], "bad-name"),
        (["exa mple.example.org"], "bad-name"),
        (["*.example.org"], "wildcard"),
        (["evilexample.org"], "outside-domains"),
        (["example.org.evil.test"], "outside-domains"),
    ],
)
def test_dns_names_refused(names: list[str], code: str) -> None:
    spec = _spec(domains=["example.org"])
    assert ("san.dns", code) in _codes(spec, make_csr(), {"dns": names})


def test_wildcards_when_allowed() -> None:
    spec = _spec(domains=["example.org"], wildcards=True)
    assert _check(spec, make_csr(dns=["*.example.org"])).san == {"dns": ("*.example.org",)}
    assert ("san.dns", "outside-domains") in _codes(spec, make_csr(dns=["*.example.net"]))


def test_other_kinds_of_names() -> None:
    spec = _spec(
        "tls-client",
        san={"ip": "optional", "email": "optional", "uri": "optional"},
        subject={"CN": {"rule": "optional"}},
        domains=["example.org"],
    )
    asked = {"ip": ["2001:DB8::1"], "email": ["Ana@EXAMPLE.org"], "uri": ["urn:device:7"]}
    identity = _check(
        spec, make_csr(names=[x509.IPAddress(ipaddress.ip_address("10.0.0.1"))]), asked
    )
    assert identity.san == {
        "ip": ("10.0.0.1", "2001:db8::1"),
        "email": ("Ana@example.org",),
        "uri": ("urn:device:7",),
    }
    bad = {"ip": ["10.0.0.256"], "email": ["x@evil.test", "@example.org"], "uri": ["no scheme"]}
    assert _codes(spec, make_csr("x"), bad) == {
        ("san.ip", "bad-name"),
        ("san.email", "outside-domains"),
        ("san.email", "bad-name"),
        ("san.uri", "bad-name"),
    }
    network = x509.IPAddress(ipaddress.ip_network("10.0.0.0/8"))
    assert ("san.ip", "bad-name") in _codes(spec, make_csr("x", names=[network]))


@pytest.mark.parametrize(
    ("uri", "code"),
    [
        ("https://www.example.org/a", ""),
        ("https://WWW.example.org:8443/", ""),
        ("spiffe://example.org/service", ""),
        ("urn:uuid:9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d", ""),
        ("https://[2001:db8::7]/", ""),
        ("javascript:alert(1)", "uri-scheme"),
        ("data:text/html,x", "uri-scheme"),
        ("file:///etc/passwd", "uri-scheme"),
        ("https://evil.test/", "outside-domains"),
        ("https://example.org.evil.test/", "outside-domains"),
        ("https://user@www.example.org/", "bad-name"),
        ("https://192.0.2.7/", "outside-networks"),
        ("https:///path", "bad-name"),
        ("https://www.example.org./", ""),
        ("https://www.example.org:99999/", "bad-name"),
        ("https://www.example.org:abc/", "bad-name"),
        ("https://[v1.x]/", "bad-name"),
        ("https://[fe80::1%25eth0]/", "bad-name"),
        ("spiffe://Example.org/x", "bad-name"),
        ("spiffe://example.org:8443/x", "bad-name"),
        ("spiffe://example.org/x?q", "bad-name"),
        ("urn:x", "bad-name"),
    ],
)
def test_uris_are_held_to_the_profile(uri: str, code: str) -> None:
    spec = _spec(
        "tls-client",
        san={"uri": "optional"},
        subject={"CN": {"rule": "optional"}},
        domains=["example.org"],
        networks=["2001:db8::/32"],
    )
    if not code:
        assert _check(spec, make_csr("x"), {"uri": [uri]}).san["uri"] == (uri,)
    else:
        assert _codes(spec, make_csr("x"), {"uri": [uri]}) == {("san.uri", code)}


@pytest.mark.parametrize(
    ("uri", "code"),
    [
        ("https://192.0.2.5/", ""),
        ("https://10.0.0.1./", "outside-networks"),
        ("https://10.0.0.1../", "bad-name"),
        ("https://127.1/", "bad-name"),
        ("https://0x7f.1/", "bad-name"),
        ("https://2130706433/", "bad-name"),
        ("spiffe://10.0.0.1./x", "bad-name"),
        ("https://www.example.net/", ""),
    ],
)
def test_uri_hosts_that_are_addresses(uri: str, code: str) -> None:
    spec = _spec(
        "tls-client",
        san={"uri": "optional"},
        subject={"CN": {"rule": "optional"}},
        networks=["192.0.2.0/24"],
    )
    if not code:
        assert _check(spec, make_csr("x"), {"uri": [uri]}).san["uri"] == (uri,)
    else:
        assert _codes(spec, make_csr("x"), {"uri": [uri]}) == {("san.uri", code)}


def test_a_profile_held_to_domains_takes_no_address_for_a_name() -> None:
    spec = _spec(
        "tls-client",
        san={"uri": "optional"},
        subject={"CN": {"rule": "optional"}},
        domains=["example.org"],
    )
    asked = {"uri": ["https://203.0.113.5/"]}
    assert _codes(spec, make_csr("x"), asked) == {("san.uri", "outside-domains")}


def test_ip_addresses_are_held_to_the_profile_networks() -> None:
    spec = _spec(
        "tls-client",
        san={"ip": "optional"},
        subject={"CN": {"rule": "optional"}},
        networks=["192.0.2.0/24", "2001:db8::/32"],
    )
    asked = {"ip": ["192.0.2.9", "2001:db8::1"]}
    assert _check(spec, make_csr("x"), asked).san["ip"] == ("192.0.2.9", "2001:db8::1")
    scoped = {"ip": ["fe80::1%eth0"]}
    assert _codes(spec, make_csr("x"), scoped) == {("san.ip", "bad-name")}
    outside = {"ip": ["198.51.100.1"]}
    assert _codes(spec, make_csr("x"), outside) == {("san.ip", "outside-networks")}
    anywhere = _spec("tls-client", san={"ip": "optional"}, subject={"CN": {"rule": "optional"}})
    assert _check(anywhere, make_csr("x"), outside).san["ip"] == ("198.51.100.1",)


@pytest.mark.parametrize(
    "network", ["192.0.2.1/24", "192.0.2.0/33", "example.org", "2001:db8::/129"]
)
def test_networks_are_written_exactly(network: str) -> None:
    with pytest.raises(ProfileError) as caught:
        _spec("tls-server", san={"dns": "optional", "ip": "optional"}, networks=[network])
    assert ("networks", "network") in {(p.field, p.code) for p in caught.value.problems}


def test_names_the_profile_forbids_or_requires() -> None:
    spec = _spec(san={"dns": "required"})
    assert ("san.dns", "required") in _codes(spec, make_csr("a.example.org"))
    assert ("san.email", "forbidden") in _codes(
        spec, make_csr(dns=["a.example.org"]), {"email": ["a@example.org"]}
    )
    assert ("san", "name-kind") in _codes(
        spec, make_csr(dns=["a.example.org"], names=[x509.RegisteredID(NameOID.COMMON_NAME)])
    )
    assert ("san", "name-kind") in _codes(spec, make_csr(), {"dirname": ["x"]})
    many = {"dns": [f"h{i}.example.org" for i in range(101)]}
    assert ("san", "too-many") in _codes(spec, make_csr(), many)


def test_subject_rules() -> None:
    spec = _spec("tls-client", subject={"CN": {"rule": "required"}, "C": {"rule": "optional"}})
    assert ("subject.CN", "required") in _codes(spec, make_csr())
    assert ("subject.O", "forbidden") in _codes(
        spec, make_csr(subject=_subject(COMMON_NAME="x", ORGANIZATION_NAME="y"))
    )
    assert ("subject", "attribute-kind") in _codes(
        spec, make_csr(subject=_subject(COMMON_NAME="x", SERIAL_NUMBER="1"))
    )
    assert ("subject.C", "country") in _codes(
        spec, make_csr(subject=_subject(COMMON_NAME="x", COUNTRY_NAME="fr"))
    )
    assert ("subject.CN", "bad-value") in _codes(spec, make_csr("a\nb"))
    twice = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, n) for n in "ab"])
    assert ("subject.CN", "twice") in _codes(spec, make_csr(subject=twice))


def test_a_server_is_named_by_its_alternative_names() -> None:
    """The common name cannot smuggle in a host that the checks did not see."""
    spec = _spec(domains=["example.org"], san={"dns": "optional"})
    csr = make_csr("evil.test", ["a.example.org"])
    assert ("subject.CN", "cn-host") in _codes(spec, csr)
    assert ("san", "server-san") in _codes(spec, make_csr("a.example.org"))


def test_nobody_is_not_an_identity() -> None:
    spec = _spec("tls-client", subject={"CN": {"rule": "optional"}}, san={})
    assert ("subject", "no-identity") in _codes(spec, make_csr())


def test_keys_below_the_floor_are_refused() -> None:
    spec = _spec()
    for key in (
        ec.generate_private_key(ec.SECP256R1()),
        rsa.generate_private_key(65537, 2048),
    ):
        assert ("csr", "key-refused") in _codes(spec, make_csr(dns=["a.example.org"], key=key))


def test_a_key_of_another_kind_is_refused() -> None:
    builder = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([]))
    csr = builder.sign(ed25519.Ed25519PrivateKey.generate(), None).public_bytes(Encoding.PEM)
    assert ("csr", "key-refused") in _codes(_spec(), csr, {"dns": ["a.example.org"]})


def test_requests_that_cannot_be_read() -> None:
    good = load_csr(make_csr("x")).public_bytes(Encoding.DER)
    assert load_csr(good)
    key = ec.generate_private_key(ec.SECP384R1())
    secret = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    for data, code in (
        (b"", "csr-unreadable"),
        (b"hello", "csr-unreadable"),
        (good[:-40], "csr-unreadable"),
        (good[:-1] + bytes([good[-1] ^ 1]), "csr-signature"),
        (secret, "private-key"),
        (make_csr("x") + secret, "private-key"),
    ):
        with pytest.raises(ProfileError) as caught:
            load_csr(data)
        assert [p.code for p in caught.value.problems] == [code]
