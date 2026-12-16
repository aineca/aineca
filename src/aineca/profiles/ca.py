# SPDX-License-Identifier: GPL-3.0-or-later
"""Profiles for the CAs' own certificates, and the file that carries one (ADR 0032).

A CA certificate is made in a key ceremony, often on a machine without a
database. Its profile travels there as a file, checked by its SHA-256. Like
:mod:`aineca.profiles`, this module knows neither Flask nor the database: the
web pages, the API and the ceremonies share its rules.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable, Iterable, Mapping
from dataclasses import asdict, dataclass, field, fields
from typing import Any, Final
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.x509.oid import NameOID

from aineca.cryptofloor import KeyAlgorithm, hierarchy
from aineca.inputs import is_line
from aineca.profiles import (
    HIERARCHIES,
    KEY_TYPES,
    MAX_TEXT,
    MAX_TITLE,
    NAME,
    SUBJECT_ATTRIBUTES,
    Problem,
    ProfileError,
    check_subject_rules,
    normalise_subject,
    ordered,
    read,
    whole_number,
)

ROOT: Final = "root"
SUBORDINATE: Final = "subordinate"
KINDS: Final = (ROOT, SUBORDINATE)
MAX_YEARS: Final = {ROOT: 30, SUBORDINATE: 15}
MAX_PATH_LENGTH: Final = 5
MAX_ADDRESS: Final = 500
MAX_FILE: Final = 64 * 1024
_FORMAT: Final = "aineca-ca-profile"
_FORMAT_VERSION: Final = 1
_OIDS: Final = {
    "C": NameOID.COUNTRY_NAME,
    "ST": NameOID.STATE_OR_PROVINCE_NAME,
    "L": NameOID.LOCALITY_NAME,
    "O": NameOID.ORGANIZATION_NAME,
    "OU": NameOID.ORGANIZATIONAL_UNIT_NAME,
    "CN": NameOID.COMMON_NAME,
}


class ProfileFileError(ValueError):
    """Raised for a file that is not the profile expected."""


class SubjectRefusedError(ValueError):
    """Raised for a CA name that a profile does not allow."""


@dataclass(frozen=True)
class CASpec:
    """The content of one version of a CA certificate profile.

    Attributes:
        title: The name shown.
        kind: ``root`` or ``subordinate``; the same in every version.
        key_types: Key types allowed, on the crypto floor, without exception.
        max_years: The longest validity.
        default_years: The validity given when the ceremony asks for none.
        path_length: How many levels of CAs may come below; None for no limit.
        description: What it is for.
        subject: For each attribute, its rule and, if fixed, its value.
        crl_url: Where the CRL of the CA that signs is published.
        issuer_url: Where the certificate of the CA that signs is published.
    """

    title: str
    kind: str
    key_types: tuple[str, ...]
    max_years: int
    default_years: int
    path_length: int | None = None
    description: str = ""
    subject: dict[str, dict[str, str]] = field(default_factory=dict)
    crl_url: str = ""
    issuer_url: str = ""

    def content(self) -> dict[str, Any]:
        """The profile as JSON, for the database, the API, the file and the audit log."""
        return {k: list(v) if isinstance(v, tuple) else v for k, v in asdict(self).items()}

    @property
    def hierarchies(self) -> tuple[str, ...]:
        """The hierarchies its keys belong to."""
        used = {hierarchy(KeyAlgorithm(k)) for k in self.key_types}
        return tuple(h for h in HIERARCHIES if h in used)


FIELDS: Final = frozenset(f.name for f in fields(CASpec))

_NAMED: Final = {"rule": "required", "value": ""}
_MAYBE: Final = {"rule": "optional", "value": ""}
TEMPLATES: Final[dict[str, dict[str, Any]]] = {
    ROOT: {
        "kind": ROOT,
        "max_years": 25,
        "default_years": 20,
        "path_length": None,
        "subject": {"CN": _NAMED, "O": _MAYBE, "C": _MAYBE},
    },
    SUBORDINATE: {
        "kind": SUBORDINATE,
        "max_years": 10,
        "default_years": 10,
        "path_length": 0,
        "subject": {"CN": _NAMED, "O": _MAYBE, "C": _MAYBE},
    },
}


def template(kind: str) -> dict[str, Any]:
    """A starting point for a new profile.

    Args:
        kind: ``root`` or ``subordinate``.

    Returns:
        The content, without a title.
    """
    return {
        "title": "",
        "description": "",
        "key_types": ["ec-p384", "ec-p521", "rsa-4096"],
        "crl_url": "",
        "issuer_url": "",
        **TEMPLATES[kind],
    }


def load(data: Mapping[str, Any]) -> CASpec:
    """Read a profile's content without checking it, such as a stored version.

    Args:
        data: The content, with the fields of :class:`CASpec`.

    Returns:
        The profile, normalised.
    """
    path_length = data.get("path_length")
    return CASpec(
        title=str(data.get("title", "")).strip(),
        description=str(data.get("description", "")).strip(),
        kind=str(data.get("kind", "")),
        key_types=ordered(data.get("key_types") or (), KEY_TYPES),
        subject=normalise_subject(data.get("subject") or {}),
        path_length=None if path_length is None else whole_number(path_length, wrong=-1),
        max_years=whole_number(data.get("max_years")),
        default_years=whole_number(data.get("default_years")),
        crl_url=str(data.get("crl_url", "")).strip(),
        issuer_url=str(data.get("issuer_url", "")).strip(),
    )


_Found = Iterable[tuple[str, str, str]]


def _check_text(spec: CASpec) -> _Found:
    if not spec.title:
        yield "title", "title", "a title is required"
    elif len(spec.title) > MAX_TITLE:
        yield "title", "too-long", "this text is too long"
    if len(spec.description) > MAX_TEXT:
        yield "description", "too-long", "this text is too long"


def _check_keys(spec: CASpec) -> _Found:
    if set(spec.key_types) - set(KEY_TYPES):
        yield "key_types", "unknown", "unknown key type, or one below the crypto floor"
    elif not spec.key_types:
        yield "key_types", "key-types", "allow at least one key type"
    elif len(spec.hierarchies) > 1 and (spec.crl_url or spec.issuer_url):
        # Both addresses are those of one CA, which certifies one hierarchy.
        yield "key_types", "one-hierarchy", "with addresses, allow the keys of one hierarchy only"


def _check_subject(spec: CASpec) -> _Found:
    yield from check_subject_rules(spec.subject)
    if spec.subject.get("CN", {}).get("rule") not in {"required", "fixed"}:
        yield "subject.CN", "ca-name", "a CA needs a common name"


def _check_place(spec: CASpec) -> _Found:
    if spec.kind not in KINDS:
        yield "kind", "unknown", "a profile is for a root or a subordinate CA"
        return
    least = 1 if spec.kind == ROOT else 0
    if spec.path_length is not None and not least <= spec.path_length <= MAX_PATH_LENGTH:
        yield "path_length", "path-length", f"from {least} to {MAX_PATH_LENGTH} levels, or no limit"
    longest = MAX_YEARS[spec.kind]
    if not 1 <= spec.max_years <= longest:
        yield "max_years", f"years-{spec.kind}", f"from 1 to {longest} years"
    elif not 1 <= spec.default_years <= spec.max_years:
        yield "default_years", "default-years", "from 1 year to the longest validity"


def _is_address(text: str) -> bool:
    """Whether a text can be an address in a certificate.

    Only plain HTTP: a client checking an HTTPS server would need another
    certificate checked first, and what is published is signed already.

    Args:
        text: The text.

    Returns:
        Whether it is.
    """
    if len(text) > MAX_ADDRESS or not text.isascii() or not text.isprintable() or " " in text:
        return False
    try:
        parts = urlsplit(text)
        return parts.scheme == "http" and bool(parts.hostname) and parts.username is None
    except ValueError:
        return False


def _check_addresses(spec: CASpec) -> _Found:
    for name in ("crl_url", "issuer_url"):
        value = getattr(spec, name)
        if value and spec.kind == ROOT:
            yield name, "root-address", "a root is signed by no other CA: leave it empty"
        elif value and not _is_address(value):
            yield name, "address", "an http:// address, such as http://pki.example.org/root.crl"


_CHECKS: tuple[Callable[[CASpec], _Found], ...] = (
    _check_text,
    _check_keys,
    _check_subject,
    _check_place,
    _check_addresses,
)


def parse(data: Mapping[str, Any]) -> CASpec:
    """Read a profile's content and check it.

    Args:
        data: The content, with the fields of :class:`CASpec`.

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


@dataclass(frozen=True)
class ProfileFile:
    """A profile version, as carried to a ceremony."""

    name: str
    version: int
    spec: CASpec

    def dump(self) -> bytes:
        """Write the file; the same version always gives the same bytes."""
        data = {
            "format": _FORMAT,
            "format_version": _FORMAT_VERSION,
            "name": self.name,
            "version": self.version,
            "content": self.spec.content(),
        }
        text = json.dumps(data, ensure_ascii=False, indent=2, sort_keys=True)
        return f"{text}\n".encode()

    @property
    def sha256(self) -> str:
        """The file's fingerprint, in hexadecimal."""
        return hashlib.sha256(self.dump()).hexdigest()

    @property
    def filename(self) -> str:
        """The name offered for the file."""
        return f"{self.name}-v{self.version}.json"


def read_file(data: bytes, expected_sha256: str) -> ProfileFile:
    """Read a profile file, once its fingerprint is the one expected.

    Args:
        data: The file.
        expected_sha256: The fingerprint shown by the web pages.

    Returns:
        The profile version.

    Raises:
        ProfileFileError: If it is another file, or not a profile that this
            version of AINECA understands in full.
    """
    found = hashlib.sha256(data).hexdigest()
    if found != "".join(expected_sha256.split()).replace(":", "").lower():
        raise ProfileFileError(
            f"the profile's sha256 is {found}, not the one given: it is not the file "
            "that the web pages made"
        )
    try:
        document = json.loads(data.decode())
        if document["format"] != _FORMAT:
            raise ValueError(document["format"])
        name, version, content = (document[k] for k in ("name", "version", "content"))
        unknown = document["format_version"] != _FORMAT_VERSION or set(content) - FIELDS
    except (ValueError, KeyError, TypeError, RecursionError):
        raise ProfileFileError("this is not a CA certificate profile") from None
    if unknown:
        # An option left out in silence would give another certificate.
        raise ProfileFileError(
            "this profile was made by a newer AINECA: update AINECA on this machine"
        )
    if not (isinstance(name, str) and NAME.fullmatch(name) and whole_number(version) > 0):
        raise ProfileFileError("this is not a CA certificate profile")
    try:
        return ProfileFile(name, version, parse(content))
    except (ProfileError, AttributeError, TypeError) as exc:
        raise ProfileFileError(f"the profile is refused: {exc}") from None


def subject(spec: CASpec, wanted: x509.Name, *, complete: bool) -> x509.Name:
    """Check a CA's name against a profile.

    Args:
        spec: The profile.
        wanted: The name asked for.
        complete: Whether to add the fixed attributes left out, instead of
            refusing the name.

    Returns:
        The name to use.

    Raises:
        SubjectRefusedError: If the profile does not allow it.
    """
    known = {oid: attribute for attribute, oid in _OIDS.items()}
    values: dict[str, str] = {}
    for item in wanted:
        attribute = known.get(item.oid)
        if attribute is None or attribute not in spec.subject:
            raise SubjectRefusedError(
                f"the profile does not allow {item.rfc4514_attribute_name} in a CA's name"
            )
        if attribute in values:
            raise SubjectRefusedError(f"{attribute} appears twice in the name")
        values[attribute] = str(item.value)
    added = False
    for attribute, rule in spec.subject.items():
        value = values.get(attribute)
        if rule["rule"] == "fixed" and value is None and complete:
            values[attribute] = rule["value"]
            added = True
        elif value is None and rule["rule"] != "optional":
            needed = f"={rule['value']}" if rule["rule"] == "fixed" else ""
            raise SubjectRefusedError(f"the profile requires {attribute}{needed} in the CA's name")
        elif value is not None and rule["rule"] == "fixed" and value != rule["value"]:
            raise SubjectRefusedError(f"the profile wants {attribute}={rule['value']}")
        elif value is not None and len(value) > SUBJECT_ATTRIBUTES[attribute]:
            raise SubjectRefusedError(f"{attribute} is too long")
        elif value is not None and not is_line(value):
            raise SubjectRefusedError(f"{attribute} holds control or invisible characters")
    if not added:
        return wanted
    return x509.Name(
        [x509.NameAttribute(oid, values[a]) for a, oid in _OIDS.items() if a in values]
    )
