# SPDX-License-Identifier: GPL-3.0-or-later
"""What a certificate request asks for, checked against a profile.

The web application checks a request when it is filed and when it is approved;
the signer checks it again before it signs. All three use this module, which
knows neither Flask nor the database.

Only the key, the subject and the alternative names are read from a request.
Any other extension it asks for is ignored: the profile decides those.
"""

from __future__ import annotations

import ipaddress
import re
import urllib.parse
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import Any, Final

from cryptography import x509
from cryptography.x509.oid import NameOID

from aineca import readx509
from aineca.cryptofloor import KeyAlgorithm, LegacyKeyType
from aineca.inputs import is_line
from aineca.profiles import (
    DOMAIN,
    SAN_TYPES,
    SUBJECT_ATTRIBUTES,
    KeyRefusedError,
    Problem,
    ProfileError,
    ProfileSpec,
    check_key,
)

MAX_CSR: Final = 64 * 1024
MAX_NAMES: Final = 100
MAX_URI: Final = 2000
# Kinds of URI a certificate may name: web addresses, SPIFFE identities and
# URNs. Not those a program would run or open, such as javascript: or file:.
URI_SCHEMES: Final = frozenset({"http", "https", "spiffe", "urn"})
# urn:<namespace>:<name> (RFC 8141), the namespace being 2 to 32 letters,
# digits or hyphens.
_URN: Final = re.compile(r"urn:[A-Za-z0-9][A-Za-z0-9-]{0,30}[A-Za-z0-9]:\S+", re.IGNORECASE)
_MAX_EMAIL: Final = 254
# From the most general to the most specific, the usual order in a subject.
_OIDS: Final = {
    "C": NameOID.COUNTRY_NAME,
    "ST": NameOID.STATE_OR_PROVINCE_NAME,
    "L": NameOID.LOCALITY_NAME,
    "O": NameOID.ORGANIZATION_NAME,
    "OU": NameOID.ORGANIZATIONAL_UNIT_NAME,
    "CN": NameOID.COMMON_NAME,
}
_ATTRIBUTES: Final = {oid: name for name, oid in _OIDS.items()}
_LOCAL_PART: Final = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}$")
_COUNTRY: Final = re.compile(r"^[A-Z]{2}$")


@dataclass(frozen=True)
class Identity:
    """Who a certificate names.

    Attributes:
        subject: Each attribute and its value, in the order of the certificate.
        san: The alternative names of each kind.
    """

    subject: dict[str, str]
    san: dict[str, tuple[str, ...]]

    def content(self) -> dict[str, Any]:
        """The identity as JSON, for the database and the API."""
        return {"subject": self.subject, "san": {k: list(v) for k, v in self.san.items()}}

    def name(self) -> x509.Name:
        """The certificate's subject."""
        return x509.Name([x509.NameAttribute(_OIDS[a], v) for a, v in self.subject.items()])

    def alternative_names(self) -> x509.SubjectAlternativeName | None:
        """The certificate's alternative names, or None if it has none."""
        make = {
            "dns": x509.DNSName,
            "ip": lambda value: x509.IPAddress(ipaddress.ip_address(value)),
            "email": x509.RFC822Name,
            "uri": x509.UniformResourceIdentifier,
        }
        names = [make[kind](value) for kind, values in self.san.items() for value in values]
        return x509.SubjectAlternativeName(names) if names else None


def load_csr(data: bytes) -> x509.CertificateSigningRequest:
    """Read a certificate request (PKCS#10), in PEM or DER.

    Args:
        data: The request.

    Returns:
        The request, its signature verified.

    Raises:
        ProfileError: If it is not a request, or not signed by its own key.
    """
    if b"PRIVATE KEY-----" in data:
        raise ProfileError([Problem("csr", "private-key", "this holds a private key")])
    try:
        csr = readx509.request(data)
    except readx509.UnreadableError:
        problem = Problem("csr", "csr-unreadable", "this is not a certificate request")
        raise ProfileError([problem]) from None
    if not readx509.is_signed(csr):
        raise ProfileError(
            [Problem("csr", "csr-signature", "the request is not signed by its own key")]
        )
    return csr


def _in_domains(spec: ProfileSpec, name: str) -> bool:
    return not spec.domains or any(name == d or name.endswith(f".{d}") for d in spec.domains)


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def _dns(spec: ProfileSpec, value: str) -> tuple[str, str]:
    """Check a DNS name.

    Args:
        spec: The profile.
        value: The name.

    Returns:
        The name as it goes into the certificate, and a problem's code or
        nothing.
    """
    name = value.lower().rstrip(".")
    base = name.removeprefix("*.")
    if not DOMAIN.fullmatch(base) or _is_ip(base) or (base != name and "." not in base):
        return name, "bad-name"
    if base != name and not spec.wildcards:
        return name, "wildcard"
    return name, "" if _in_domains(spec, base) else "outside-domains"


def _ip(spec: ProfileSpec, value: str) -> tuple[str, str]:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return value, "bad-name"
    if isinstance(address, ipaddress.IPv6Address) and address.scope_id is not None:
        return value, "bad-name"
    inside = not spec.networks or any(address in ipaddress.ip_network(n) for n in spec.networks)
    return str(address), "" if inside else "outside-networks"


def _email(spec: ProfileSpec, value: str) -> tuple[str, str]:
    local, _, domain = value.rpartition("@")
    domain = domain.lower()
    if not _LOCAL_PART.fullmatch(local) or not DOMAIN.fullmatch(domain) or len(value) > _MAX_EMAIL:
        return value, "bad-name"
    return f"{local}@{domain}", "" if _in_domains(spec, domain) else "outside-domains"


def _uri(spec: ProfileSpec, value: str) -> tuple[str, str]:
    return value, _uri_problem(spec, value)


def _uri_problem(spec: ProfileSpec, value: str) -> str:
    if not value.isascii() or not is_line(value) or " " in value or len(value) > MAX_URI:
        return "bad-name"
    try:
        parts = urllib.parse.urlsplit(value)
        host, _port = parts.hostname, parts.port
    except ValueError:
        return "bad-name"
    scheme = parts.scheme.lower()
    if scheme not in URI_SCHEMES:
        return "uri-scheme"
    if scheme == "urn":
        return "" if _URN.fullmatch(value) else "bad-name"
    if host is None or _bad_authority(parts, host, scheme):
        return "bad-name"
    return _host_problem(spec, host, bracketed="[" in parts.netloc)


def _bad_authority(parts: urllib.parse.SplitResult, host: str, scheme: str) -> bool:
    if not host or parts.username is not None or parts.password is not None:
        return True
    # A SPIFFE identity names a trust domain and a path, nothing more.
    return scheme == "spiffe" and bool(
        parts.port is not None
        or parts.query
        or parts.fragment
        or parts.netloc != parts.netloc.lower()
        or _is_ip(host.removesuffix("."))
    )


def _host_problem(spec: ProfileSpec, host: str, *, bracketed: bool) -> str:
    """What is wrong with the host of a URI under a profile, if anything."""
    if bracketed:
        try:
            address = ipaddress.IPv6Address(host)
        except ValueError:
            return "bad-name"
        return _address_problem(spec, address)
    if host.endswith(".."):
        return "bad-name"
    host = host.removesuffix(".")
    try:
        return _address_problem(spec, ipaddress.IPv4Address(host))
    except ValueError:
        pass
    # Hosts that a browser would read as an IPv4 address, such as 127.1 or 0x7f.1.
    last = host.rpartition(".")[2]
    if not DOMAIN.fullmatch(host) or last.isdigit() or last.startswith("0x"):
        return "bad-name"
    return "" if _in_domains(spec, host) else "outside-domains"


def _address_problem(
    spec: ProfileSpec, address: ipaddress.IPv4Address | ipaddress.IPv6Address
) -> str:
    if isinstance(address, ipaddress.IPv6Address) and address.scope_id is not None:
        return "bad-name"
    if spec.domains and not spec.networks:
        # A profile held to domains does not let an address stand in for a name.
        return "outside-domains"
    return "" if _ip(spec, str(address))[1] == "" else "outside-networks"


_KINDS: Final = {"dns": _dns, "ip": _ip, "email": _email, "uri": _uri}
_MESSAGES: Final = {
    "bad-name": "this name is not valid",
    "wildcard": "the profile does not allow wildcard names",
    "outside-domains": "this name is outside the profile's domains",
    "outside-networks": "this address is outside the profile's networks",
    "uri-scheme": "this kind of URI is not accepted",
}


def _requested_names(
    csr: x509.CertificateSigningRequest, extra: Mapping[str, Iterable[str]]
) -> tuple[dict[str, list[str]], list[Problem]]:
    found: dict[str, list[str]] = {kind: [] for kind in SAN_TYPES}
    problems = []
    kinds: dict[type[x509.GeneralName], str] = {
        x509.DNSName: "dns",
        x509.IPAddress: "ip",
        x509.RFC822Name: "email",
        x509.UniformResourceIdentifier: "uri",
    }
    try:
        names = list(csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value)
    except x509.ExtensionNotFound:
        names = []
    except (ValueError, x509.DuplicateExtension, x509.UnsupportedGeneralNameType):
        names = []
        problems.append(Problem("csr", "csr-unreadable", "its extensions cannot be read"))
    for name in names:
        kind = kinds.get(type(name))
        if kind is None:
            problems.append(
                Problem("san", "name-kind", "this kind of alternative name is not supported")
            )
        else:
            found[kind].append(str(name.value))
    for kind, values in extra.items():
        if kind not in found:
            problems.append(Problem("san", "name-kind", f"unknown kind of name: {kind}"))
            continue
        found[kind] += [v.strip() for v in values if v.strip()]
    return found, problems


def _names(
    spec: ProfileSpec, requested: Mapping[str, list[str]], problems: list[Problem]
) -> dict[str, tuple[str, ...]]:
    checked: dict[str, tuple[str, ...]] = {}
    for kind, values in requested.items():
        rule = spec.san.get(kind, "forbidden")
        if values and rule == "forbidden":
            problems.append(
                Problem(f"san.{kind}", "forbidden", "the profile does not allow it", values[0])
            )
            continue
        if not values and rule == "required":
            problems.append(Problem(f"san.{kind}", "required", "the profile requires it"))
        good = []
        for value in values:
            name, code = _KINDS[kind](spec, value)
            if code:
                problems.append(Problem(f"san.{kind}", code, _MESSAGES[code], value[:200]))
            elif name not in good:
                good.append(name)
        if good:
            checked[kind] = tuple(good)
    if sum(len(values) for values in requested.values()) > MAX_NAMES:
        problems.append(Problem("san", "too-many", f"at most {MAX_NAMES} alternative names"))
    return checked


def _check_value(attribute: str, value: str) -> Iterator[tuple[str, str]]:
    if len(value) > SUBJECT_ATTRIBUTES[attribute] or not is_line(value) or value != value.strip():
        yield "bad-value", "this value is too long or not valid"
    elif attribute == "C" and not _COUNTRY.fullmatch(value):
        yield "country", "a country is two capital letters, such as FR"


def _subject(
    spec: ProfileSpec, csr: x509.CertificateSigningRequest, problems: list[Problem]
) -> dict[str, str]:
    asked: dict[str, str] = {}
    for attribute in csr.subject:
        name = _ATTRIBUTES.get(attribute.oid)
        value = str(attribute.value)
        if name is None:
            kind = attribute.rfc4514_attribute_name
            problems.append(
                Problem("subject", "attribute-kind", "this attribute is not supported", kind)
            )
        elif name in asked:
            problems.append(Problem(f"subject.{name}", "twice", "this attribute appears twice"))
        elif value:
            asked[name] = value
    checked = {}
    for name in _OIDS:
        wanted = spec.subject.get(name, {"rule": "forbidden", "value": ""})
        value = asked.get(name, "")
        if wanted["rule"] == "fixed":
            checked[name] = wanted["value"]
        elif value and wanted["rule"] == "forbidden":
            problems.append(
                Problem(f"subject.{name}", "forbidden", "the profile does not allow it", value)
            )
        elif value:
            bad = [Problem(f"subject.{name}", *p, value[:200]) for p in _check_value(name, value)]
            problems += bad
            checked[name] = value
        elif wanted["rule"] == "required":
            problems.append(Problem(f"subject.{name}", "required", "the profile requires it"))
    return checked


def check(
    spec: ProfileSpec,
    csr: x509.CertificateSigningRequest,
    names: Mapping[str, Iterable[str]] | None = None,
) -> tuple[Identity, KeyAlgorithm | LegacyKeyType]:
    """Check a request against a profile.

    Args:
        spec: The profile.
        csr: The request.
        names: Alternative names asked for besides those in the request.

    Returns:
        Who the certificate will name, and the type of its key.

    Raises:
        ProfileError: If the profile does not allow the request; it lists
            every problem.
    """
    problems: list[Problem] = []
    key_type = None
    try:
        key_type = check_key(spec, csr.public_key())
    except KeyRefusedError as exc:
        problems.append(Problem("csr", "key-refused", str(exc)))
    except Exception:  # noqa: BLE001 (a key that cannot be read at all)
        problems.append(Problem("csr", "key-refused", "this kind of key is not supported"))
    subject = _subject(spec, csr, problems)
    requested, unreadable = _requested_names(csr, names or {})
    problems += unreadable
    san = _names(spec, requested, problems)
    hosts = {*san.get("dns", ()), *san.get("ip", ())}
    purposes = set(spec.extended_key_usage)
    if not problems:
        if "server_auth" in purposes and not hosts:
            problems.append(
                Problem("san", "server-san", "a server certificate needs a DNS name or IP address")
            )
        if "email_protection" in purposes and "email" not in san:
            problems.append(
                Problem("san", "email-san", "an e-mail certificate needs an e-mail address")
            )
        # Some clients still read the name there: it must not escape the checks.
        free = spec.subject.get("CN", {}).get("rule") != "fixed"
        name = subject.get("CN", "")
        if "server_auth" in purposes and free and name and name.lower() not in hosts:
            problems.append(
                Problem(
                    "subject.CN",
                    "cn-host",
                    "a server's common name must be one of its alternative names",
                    name,
                )
            )
        if not subject and not san:
            problems.append(Problem("subject", "no-identity", "the request names nobody"))
    if problems or key_type is None:
        raise ProfileError(problems)
    return Identity(subject, san), key_type
