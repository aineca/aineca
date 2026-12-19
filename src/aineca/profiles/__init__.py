# SPDX-License-Identifier: GPL-3.0-or-later
"""What a certificate profile says, and whether it is valid (ADR 0020, ADR 0029).

This module knows neither Flask nor the database, so that the signer can
rebuild a certificate from a profile with the same rules as the web pages
and the API that wrote it.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import asdict, dataclass, field
from typing import Any, Final

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.types import PublicKeyTypes
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from aineca.cryptofloor import KeyAlgorithm, LegacyKeyType, end_entity_key_type, hierarchy
from aineca.inputs import is_line

HIERARCHIES: Final = ("classical", "ml-dsa")
KEY_TYPES: Final = tuple(a.value for a in KeyAlgorithm)
LEGACY_KEY_TYPES: Final = tuple(a.value for a in LegacyKeyType)
KEY_USAGES: Final = ("digital_signature", "content_commitment", "key_encipherment", "key_agreement")
EXTENDED_KEY_USAGES: Final = {
    "server_auth": ExtendedKeyUsageOID.SERVER_AUTH,
    "client_auth": ExtendedKeyUsageOID.CLIENT_AUTH,
    "email_protection": ExtendedKeyUsageOID.EMAIL_PROTECTION,
    "code_signing": ExtendedKeyUsageOID.CODE_SIGNING,
}
# Attribute and longest value (RFC 5280, appendix A).
SUBJECT_ATTRIBUTES: Final = {"CN": 64, "O": 64, "OU": 64, "L": 128, "ST": 128, "C": 2}
SUBJECT_RULES: Final = ("forbidden", "optional", "required", "fixed")
SAN_TYPES: Final = ("dns", "ip", "email", "uri")
SAN_RULES: Final = ("forbidden", "optional", "required")

MAX_DAYS: Final = 1825
MAX_TITLE: Final = 200
MAX_TEXT: Final = 2000
MAX_DOMAINS: Final = 100
NAME: Final = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
DOMAIN: Final = re.compile(
    r"^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$"
)
# The object identifier of each subject attribute, in the order of a name.
SUBJECT_OIDS: Final = {
    "C": NameOID.COUNTRY_NAME,
    "ST": NameOID.STATE_OR_PROVINCE_NAME,
    "L": NameOID.LOCALITY_NAME,
    "O": NameOID.ORGANIZATION_NAME,
    "OU": NameOID.ORGANIZATIONAL_UNIT_NAME,
    "CN": NameOID.COMMON_NAME,
}
COUNTRY: Final = re.compile(r"^[A-Z]{2}$")
# Key usages only some keys can have: an RSA key encrypts another key, an EC
# key agrees on one, an ML-DSA key only signs (RFC 5480, RFC 8017, RFC 9881).
_USAGE_FAMILY: Final = {"key_encipherment": "rsa", "key_agreement": "ec"}


@dataclass(frozen=True)
class Problem:
    """Something wrong in a profile.

    Attributes:
        field: The field, as named in :class:`ProfileSpec`.
        code: A short reason, which the web pages translate.
        message: The explanation, in English.
        value: What is refused, if it helps to find it.
    """

    field: str
    code: str
    message: str
    value: str = ""


class ProfileError(ValueError):
    """Raised for a profile that is refused, with every problem found."""

    def __init__(self, problems: Iterable[Problem]) -> None:
        """Create the error.

        Args:
            problems: What is wrong.
        """
        self.problems = list(problems)
        super().__init__("; ".join(f"{p.field}: {p.message}" for p in self.problems))


class KeyRefusedError(ValueError):
    """Raised for a key that a profile does not allow."""


@dataclass(frozen=True)
class ProfileSpec:
    """The content of one profile version.

    Attributes:
        title: The name shown.
        description: What it is for.
        authorities: The issuing CA's name, for each hierarchy; may be empty.
        key_types: Key types allowed, on the crypto floor.
        legacy_key_types: Key types allowed below the floor, by exception.
        legacy_reason: Why the exception is needed.
        key_usage: Key usages; each key gets those its type can have.
        extended_key_usage: Purposes.
        subject: For each attribute, its rule and, if fixed, its value.
        san: For each kind of alternative name, its rule.
        domains: Domains that DNS names, e-mail addresses and the hosts of
            URIs must be in; any domain if empty.
        networks: Networks that IP addresses must be in; any address if
            empty.
        wildcards: Whether DNS names such as ``*.example.org`` are allowed.
        max_days: The longest validity.
        default_days: The validity given when the request asks for none.
    """

    title: str
    key_types: tuple[str, ...]
    key_usage: tuple[str, ...]
    extended_key_usage: tuple[str, ...]
    max_days: int
    default_days: int
    description: str = ""
    authorities: dict[str, str] = field(default_factory=dict)
    legacy_key_types: tuple[str, ...] = ()
    legacy_reason: str = ""
    subject: dict[str, dict[str, str]] = field(default_factory=dict)
    san: dict[str, str] = field(default_factory=dict)
    domains: tuple[str, ...] = ()
    networks: tuple[str, ...] = ()
    wildcards: bool = False

    def content(self) -> dict[str, Any]:
        """The profile as JSON, for the database, the API and the audit log."""
        return {k: list(v) if isinstance(v, tuple) else v for k, v in asdict(self).items()}

    @property
    def all_key_types(self) -> tuple[KeyAlgorithm | LegacyKeyType, ...]:
        """Every key type allowed, the legacy ones last."""
        return (
            *(KeyAlgorithm(k) for k in self.key_types),
            *(LegacyKeyType(k) for k in self.legacy_key_types),
        )

    @property
    def hierarchies(self) -> tuple[str, ...]:
        """The hierarchies its keys belong to."""
        used = {hierarchy(k) for k in self.all_key_types}
        return tuple(h for h in HIERARCHIES if h in used)

    @property
    def missing_authorities(self) -> tuple[str, ...]:
        """The hierarchies it needs an issuing CA for and has none."""
        return tuple(h for h in self.hierarchies if not self.authorities.get(h))


def _usages_for(key_type: KeyAlgorithm | LegacyKeyType, usages: Iterable[str]) -> list[str]:
    family = key_type.value.rsplit("-", 1)[0]
    return [u for u in usages if _USAGE_FAMILY.get(u, family) == family]


def ordered(values: Iterable[str], known: Iterable[str]) -> tuple[str, ...]:
    """Drop duplicates and put values in a fixed order, so versions compare.

    Args:
        values: The values chosen.
        known: The values that exist, in order.

    Returns:
        The values chosen, in order, then any unknown one.
    """
    chosen = set(values)
    first = [v for v in known if v in chosen]
    return (*first, *sorted(chosen - set(first)))


def whole_number(value: Any, wrong: int = 0) -> int:
    """Read a whole number.

    Args:
        value: What was given.
        wrong: What anything else gives, such as a number out of range.

    Returns:
        The number.
    """
    return value if isinstance(value, int) and not isinstance(value, bool) else wrong


def normalise_subject(rules: Mapping[str, Any]) -> dict[str, dict[str, str]]:
    """Read the rules of subject attributes, without checking them.

    Args:
        rules: For each attribute, its rule and its value.

    Returns:
        The same, without the forbidden ones nor the values that no rule uses.
    """
    subject = {}
    for attribute, wanted in rules.items():
        rule = {"rule": str(wanted.get("rule", "")), "value": str(wanted.get("value", "")).strip()}
        if rule["rule"] != "fixed":
            rule["value"] = ""
        if rule["rule"] != "forbidden":
            subject[str(attribute)] = rule
    return subject


def load(data: Mapping[str, Any]) -> ProfileSpec:
    """Read a profile's content without checking it, such as a stored version.

    A stored version stays readable even if the rules have changed since.

    Args:
        data: The content, with the fields of :class:`ProfileSpec`.

    Returns:
        The profile, normalised.
    """
    legacy = ordered(data.get("legacy_key_types") or (), LEGACY_KEY_TYPES)
    domains = {str(d).strip().lower().rstrip(".") for d in data.get("domains") or ()}
    return ProfileSpec(
        title=str(data.get("title", "")).strip(),
        description=str(data.get("description", "")).strip(),
        authorities={str(h): str(n) for h, n in (data.get("authorities") or {}).items() if n},
        key_types=ordered(data.get("key_types") or (), KEY_TYPES),
        legacy_key_types=legacy,
        legacy_reason=str(data.get("legacy_reason", "")).strip() if legacy else "",
        key_usage=ordered(data.get("key_usage") or (), KEY_USAGES),
        extended_key_usage=ordered(data.get("extended_key_usage") or (), EXTENDED_KEY_USAGES),
        subject=normalise_subject(data.get("subject") or {}),
        san={str(k): str(r) for k, r in (data.get("san") or {}).items() if r != "forbidden"},
        domains=tuple(sorted(domains - {""})),
        networks=tuple(sorted({str(n).strip() for n in data.get("networks") or ()} - {""})),
        wildcards=bool(data.get("wildcards", False)),
        max_days=whole_number(data.get("max_days")),
        default_days=whole_number(data.get("default_days")),
    )


def read[T](load: Callable[[Mapping[str, Any]], T], data: Mapping[str, Any]) -> T:
    """Read a content that may not even have the shape of a profile.

    Args:
        load: What reads it.
        data: The content.

    Returns:
        What was read.

    Raises:
        ProfileError: If a list is given for a text, for instance.
    """
    try:
        return load(data)
    except (AttributeError, TypeError):
        problem = Problem("content", "bad-value", "this is not the content of a profile")
        raise ProfileError([problem]) from None


_Found = Iterable[tuple[str, str, str]]


def check_text(title: str, **texts: str) -> _Found:
    """Check a profile's title and its longer texts, for either kind of profile.

    Args:
        title: The title.
        **texts: Each other text, by the name of its field.

    Yields:
        The field, the code and the explanation of each problem.
    """
    if not title:
        yield "title", "title", "a title is required"
    elif len(title) > MAX_TITLE:
        yield "title", "too-long", "this text is too long"
    for name, text in texts.items():
        if len(text) > MAX_TEXT:
            yield name, "too-long", "this text is too long"


def _check_text(spec: ProfileSpec) -> _Found:
    return check_text(spec.title, description=spec.description, legacy_reason=spec.legacy_reason)


def _check_keys(spec: ProfileSpec) -> _Found:
    known = True
    if set(spec.key_types) - set(KEY_TYPES):
        known = False
        yield "key_types", "unknown", "unknown key type, or one below the crypto floor"
    if set(spec.legacy_key_types) - set(LEGACY_KEY_TYPES):
        known = False
        yield "legacy_key_types", "unknown", "no exception exists for this key type"
    if not spec.key_types and not spec.legacy_key_types:
        yield "key_types", "key-types", "allow at least one key type"
    if spec.legacy_key_types and not spec.legacy_reason:
        yield "legacy_reason", "legacy-reason", "say why keys below the crypto floor are needed"
    if not known:
        return
    for name in spec.authorities:
        if name not in HIERARCHIES:
            yield "authorities", "unknown", "unknown hierarchy"
        elif name not in spec.hierarchies:
            yield "authorities", "authority-unused", "no key type allowed belongs to this hierarchy"
    if set(spec.key_usage) <= set(KEY_USAGES):
        without = [k for k in spec.all_key_types if not _usages_for(k, spec.key_usage)]
        if without:
            names = ", ".join(without)
            yield "key_usage", "key-usage", f"no key usage chosen suits these keys: {names}"


def _check_usages(spec: ProfileSpec) -> _Found:
    usage, purposes = set(spec.key_usage), set(spec.extended_key_usage)
    if usage - set(KEY_USAGES):
        yield "key_usage", "unknown", "unknown key usage"
    if purposes - set(EXTENDED_KEY_USAGES):
        yield "extended_key_usage", "unknown", "unknown purpose"
    if not purposes:
        yield "extended_key_usage", "purpose", "choose at least one purpose"
    signs = "digital_signature" in usage
    if ("code_signing" in purposes and not signs) or (
        "client_auth" in purposes and not signs and "key_agreement" not in usage
    ):
        yield "key_usage", "signature-needed", "this purpose needs the digital signature usage"
    if "server_auth" in purposes and not spec.san.keys() & {"dns", "ip"}:
        yield "san", "server-san", "a server certificate needs DNS names or IP addresses"
    if "email_protection" in purposes and "email" not in spec.san:
        yield "san", "email-san", "an e-mail certificate needs e-mail addresses"


def check_subject_rules(rules: Mapping[str, Mapping[str, str]]) -> _Found:
    """Check the rules of subject attributes.

    Args:
        rules: For each attribute, its rule and its value.

    Yields:
        For each problem: the field, a code and an explanation.
    """
    for attribute, wanted in rules.items():
        longest = SUBJECT_ATTRIBUTES.get(attribute)
        value = wanted["value"]
        if longest is None or wanted["rule"] not in SUBJECT_RULES:
            yield "subject", "unknown", f"unknown subject attribute or rule: {attribute}"
        elif wanted["rule"] == "fixed" and not value:
            yield f"subject.{attribute}", "fixed-value", "a fixed attribute needs its value"
        elif attribute == "C" and value and not COUNTRY.fullmatch(value):
            yield "subject.C", "country", "a country is two capital letters, such as FR"
        elif len(value) > longest:
            yield f"subject.{attribute}", "too-long", "this text is too long"
        elif not is_line(value):
            yield f"subject.{attribute}", "characters", "control or invisible characters"


def _check_names(spec: ProfileSpec) -> _Found:
    yield from check_subject_rules(spec.subject)
    if any(k not in SAN_TYPES or r not in SAN_RULES for k, r in spec.san.items()):
        yield "san", "unknown", "unknown kind of alternative name, or unknown rule"
    if not spec.subject and not spec.san:
        yield "subject", "no-identity", "the certificate would name nobody"
    bad = [d for d in spec.domains if not DOMAIN.fullmatch(d)]
    if bad or len(spec.domains) > MAX_DOMAINS:
        yield "domains", "domain", "one domain per line, such as example.org"
    if not all(_is_network(n) for n in spec.networks) or len(spec.networks) > MAX_DOMAINS:
        yield "networks", "network", "one network per line, such as 192.0.2.0/24"


def _is_network(text: str) -> bool:
    """Whether a text is a network written exactly, without host bits."""
    try:
        return str(ipaddress.ip_network(text)) == text
    except ValueError:
        return False


def _check_validity(spec: ProfileSpec) -> _Found:
    if not 1 <= spec.max_days <= MAX_DAYS:
        yield "max_days", "days", f"from 1 to {MAX_DAYS} days"
    elif not 1 <= spec.default_days <= spec.max_days:
        yield "default_days", "default-days", "from 1 day to the longest validity"


_CHECKS: tuple[Callable[[ProfileSpec], _Found], ...] = (
    _check_text,
    _check_keys,
    _check_usages,
    _check_names,
    _check_validity,
)


def parse(data: Mapping[str, Any]) -> ProfileSpec:
    """Read a profile's content and check it.

    Whether its issuing CAs exist is for the caller to check.

    Args:
        data: The content, with the fields of :class:`ProfileSpec`.

    Returns:
        The profile, normalised.

    Raises:
        ProfileError: If anything is wrong; it lists every problem.
    """
    spec = read(load, data)
    problems = [Problem(*found) for check in _CHECKS for found in check(spec)]
    if problems:
        raise ProfileError(problems)
    return spec


def check_key(spec: ProfileSpec, public_key: PublicKeyTypes) -> KeyAlgorithm | LegacyKeyType:
    """Check an end-entity key against the crypto floor and the profile.

    Args:
        spec: The profile.
        public_key: The key to certify.

    Returns:
        The key's type.

    Raises:
        KeyRefusedError: If the key is below the floor and the profile has no
            exception for it, or if the profile does not allow its type.
    """
    try:
        found = end_entity_key_type(public_key)
    except ValueError as exc:
        raise KeyRefusedError(str(exc)) from None
    if found not in spec.all_key_types:
        floor = ", below the crypto floor" if isinstance(found, LegacyKeyType) else ""
        raise KeyRefusedError(f"the profile does not allow {found} keys{floor}")
    return found


def usage_extensions(
    spec: ProfileSpec, public_key: PublicKeyTypes
) -> list[tuple[x509.ExtensionType, bool]]:
    """The extensions that the profile alone decides, for a key it allows.

    Args:
        spec: The profile.
        public_key: The key to certify.

    Returns:
        Basic constraints, key usage and extended key usage, each with
        whether it is critical.

    Raises:
        KeyRefusedError: If the profile does not allow the key.
    """
    usages = _usages_for(check_key(spec, public_key), spec.key_usage)
    return [
        (x509.BasicConstraints(ca=False, path_length=None), True),
        (
            x509.KeyUsage(
                digital_signature="digital_signature" in usages,
                content_commitment="content_commitment" in usages,
                key_encipherment="key_encipherment" in usages,
                key_agreement="key_agreement" in usages,
                data_encipherment=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            True,
        ),
        (x509.ExtendedKeyUsage([EXTENDED_KEY_USAGES[p] for p in spec.extended_key_usage]), False),
    ]
