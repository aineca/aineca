# SPDX-License-Identifier: GPL-3.0-or-later
"""Names shown for hierarchies, key types, usages and profile problems."""

from __future__ import annotations

from typing import Final

from flask_babel import LazyString
from flask_babel import gettext as _
from flask_babel import lazy_gettext as _l

from aineca.officers import OfficerError
from aineca.profiles import MAX_DAYS, Problem
from aineca.profiles.ca import MAX_YEARS

HIERARCHY_LABELS: Final[dict[str, LazyString]] = {
    "classical": _l("Classical hierarchy"),
    "ml-dsa": _l("Post-quantum hierarchy"),
}
KEY_TYPE_LABELS: Final[dict[str, str]] = {
    "ec-p384": "EC P-384",
    "ec-p521": "EC P-521",
    "rsa-3072": "RSA 3072",
    "rsa-4096": "RSA 4096",
    "ml-dsa-44": "ML-DSA-44",
    "ml-dsa-65": "ML-DSA-65",
    "ml-dsa-87": "ML-DSA-87",
    "ec-p256": "EC P-256",
    "rsa-2048": "RSA 2048",
}
CA_KIND_LABELS: Final[dict[str, LazyString]] = {
    "root": _l("Root CA"),
    "subordinate": _l("Subordinate CA"),
}
CA_KIND_HEADINGS: Final[dict[str, LazyString]] = {
    "root": _l("Create a root profile"),
    "subordinate": _l("Create a subordinate CA profile"),
}
KEY_USAGE_LABELS: Final[dict[str, LazyString]] = {
    "digital_signature": _l("Digital signature"),
    "content_commitment": _l("Content commitment (non-repudiation)"),
    "key_encipherment": _l("Key encipherment (RSA keys only)"),
    "key_agreement": _l("Key agreement (EC keys only)"),
}
PURPOSE_LABELS: Final[dict[str, LazyString]] = {
    "server_auth": _l("TLS server"),
    "client_auth": _l("TLS client"),
    "email_protection": _l("E-mail protection (S/MIME)"),
    "code_signing": _l("Code signing"),
}
SUBJECT_LABELS: Final[dict[str, LazyString]] = {
    "CN": _l("Common name (CN)"),
    "O": _l("Organisation (O)"),
    "OU": _l("Organisational unit (OU)"),
    "L": _l("Locality (L)"),
    "ST": _l("State or province (ST)"),
    "C": _l("Country (C)"),
}
SAN_LABELS: Final[dict[str, LazyString]] = {
    "dns": _l("DNS names"),
    "ip": _l("IP addresses"),
    "email": _l("E-mail addresses"),
    "uri": _l("URIs"),
}
# Where aineca.lookalikes found a letter.
LOOKALIKE_FIELDS: Final[dict[str, str | LazyString]] = {
    **SUBJECT_LABELS,
    **SAN_LABELS,
    "display_name": _l("Name"),
    "email": _l("E-mail"),
}
RULE_LABELS: Final[dict[str, LazyString]] = {
    "forbidden": _l("Not allowed"),
    "optional": _l("Optional"),
    "required": _l("Required"),
    "fixed": _l("Fixed value"),
}
TEMPLATE_LABELS: Final[dict[str, tuple[LazyString, LazyString]]] = {
    "tls-server": (_l("TLS server"), _l("Web servers and other services reached over TLS.")),
    "tls-client": (
        _l("TLS client"),
        _l("People, devices or programs that prove who they are to a server."),
    ),
    "email": (_l("E-mail (S/MIME)"), _l("Signing and encrypting e-mail.")),
    "code-signing": (_l("Code signing"), _l("Signing programs and scripts.")),
}
PROBLEM_LABELS: Final[dict[str, LazyString]] = {
    "name": _l(
        "A name has 1 to 64 lower-case letters, digits, dots, dashes or underscores, "
        "and starts with a letter or a digit."
    ),
    "exists": _l("This name is taken."),
    "title": _l("Give the profile a title."),
    "too-long": _l("This text is too long."),
    "unknown": _l("This value is unknown or not allowed."),
    "key-types": _l("Allow at least one key type."),
    "legacy-reason": _l("Say why keys below the crypto floor are needed."),
    "authority": _l("This CA does not exist in this hierarchy."),
    "authority-root": _l("A root only certifies CAs: choose a subordinate CA."),
    "authority-expired": _l("This CA has expired."),
    "authority-revoked": _l("This CA, or one above it, is revoked."),
    "authority-unused": _l("No key type allowed belongs to this hierarchy: choose no CA for it."),
    "key-usage": _l(
        "Each key type allowed needs a usage that suits it. Digital signature suits them all."
    ),
    "purpose": _l("Choose at least one purpose."),
    "signature-needed": _l("This purpose needs the digital signature usage."),
    "server-san": _l("A server certificate needs DNS names or IP addresses."),
    "email-san": _l("An e-mail certificate needs e-mail addresses."),
    "fixed-value": _l("Give the fixed value."),
    "characters": _l("This value holds control or invisible characters."),
    "country": _l("A country is two capital letters, such as FR."),
    "no-identity": _l("Allow at least one subject field or alternative name."),
    "domain": _l("Write one domain per line, such as example.org, 100 at most."),
    "network": _l(
        "Write one network per line in its short form, without host bits, such as "
        "192.0.2.0/24 or 2001:db8::/32, 100 at most."
    ),
    "days": _l("Choose from 1 to %(days)s days.", days=MAX_DAYS),
    "default-days": _l("Choose from 1 day to the longest validity."),
    "ca-name": _l("A CA needs a common name: make it required or fixed."),
    "one-hierarchy": _l(
        "The addresses belong to one CA, which certifies one hierarchy only: allow either "
        "ML-DSA keys or the others."
    ),
    "path-length": _l("Choose one of the levels offered."),
    "years-root": _l("Choose from 1 to %(years)s years.", years=MAX_YEARS["root"]),
    "years-subordinate": _l("Choose from 1 to %(years)s years.", years=MAX_YEARS["subordinate"]),
    "default-years": _l("Choose from 1 year to the longest validity."),
    "address": _l("Give an http:// address, such as http://pki.example.org/root.crl."),
    "root-address": _l("A root is signed by no other CA: leave the addresses empty."),
    "kind-change": _l("A profile keeps its kind: root or subordinate CA."),
}
REQUEST_PROBLEM_LABELS: Final[dict[str, LazyString]] = {
    "profile": _l("Choose one of your profiles."),
    "no-officers": _l(
        "Too few registration officers can approve requests under this profile. Ask a CA "
        "administrator to attach some."
    ),
    "too-long": _l("This text is too long."),
    "ca-revoked": _l("The CA for this kind of key is revoked: it issues nothing any more."),
    "ca-expired": _l("The CA for this kind of key has expired: it issues nothing any more."),
    "no-signer": _l(
        "No signer has said it holds the key of this CA. Ask an administrator to check the signer."
    ),
    "private-key": _l(
        "This holds a private key: it was not kept. Send the certificate request only. "
        "If this key left your machine, make a new one."
    ),
    "csr-unreadable": _l("This is not a certificate request (PKCS#10) that AINECA can read."),
    "csr-signature": _l("The request is not signed by its own key."),
    "key-refused": _l("The profile does not allow this type or size of key."),
    "compromised": _l("This key was reported as compromised. Make a new one."),
    "no-authority": _l("The profile has no CA for this kind of key."),
    "bad-name": _l("This name is not valid."),
    "wildcard": _l("The profile does not allow wildcard names."),
    "outside-domains": _l("This name is outside the profile's domains."),
    "outside-networks": _l("This address is outside the profile's networks."),
    "uri-scheme": _l("Only http, https, spiffe and urn URIs are accepted."),
    "name-kind": _l("The request has a kind of alternative name that AINECA does not support."),
    "too-many": _l("A request has 100 alternative names at most."),
    "forbidden": _l("The profile does not allow this."),
    "required": _l("The profile requires this."),
    "attribute-kind": _l("The subject has an attribute that AINECA does not support."),
    "twice": _l("This attribute appears twice in the subject."),
    "bad-value": _l("This value is too long or not valid."),
    "country": _l("A country is two capital letters, such as FR."),
    "server-san": _l("A server certificate needs a DNS name or an IP address."),
    "email-san": _l("An e-mail certificate needs an e-mail address."),
    "cn-host": _l("A server's common name must also be one of its alternative names."),
    "no-identity": _l("The request names nobody: add a subject or an alternative name."),
    "days": _l("The profile does not allow this validity."),
    "outlives": _l("The issuing CA expires before that: ask for a shorter validity."),
}
STATUS_LABELS: Final[dict[str, LazyString]] = {
    "pending": _l("waiting for approval"),
    "approved": _l("approved, being signed"),
    "issued": _l("issued"),
    "rejected": _l("rejected"),
    "cancelled": _l("withdrawn"),
    "failed": _l("refused by the signer"),
}
STATE_LABELS: Final[dict[str, LazyString]] = {
    "valid": _l("valid"),
    "expired": _l("expired"),
    "revoked": _l("revoked"),
}
REVOCATION_LABELS: Final[dict[str, LazyString]] = {
    "unspecified": _l("No particular reason"),
    "key_compromise": _l("The key leaked, or may have leaked"),
    "affiliation_changed": _l("The owner left or changed organisation"),
    "superseded": _l("Replaced by another certificate"),
    "cessation_of_operation": _l("No longer used"),
    "privilege_withdrawn": _l("The owner is no longer entitled to it"),
    "ca_compromise": _l("The CA's key leaked, or may have leaked"),
}
REVOCATION_REQUEST_LABELS: Final[dict[str, LazyString]] = {
    "pending": _l("waiting for a decision"),
    "accepted": _l("accepted"),
    "refused": _l("refused"),
}


def problem_label(problem: Problem) -> str:
    """Explain why a certificate request is refused.

    Args:
        problem: The problem.

    Returns:
        The field it is about, what is wrong, and the value refused.
    """
    prefix, _sep, name = problem.field.partition(".")
    labels = {"subject": SUBJECT_LABELS, "san": SAN_LABELS}.get(prefix, {})
    parts = [str(labels[name])] if name in labels else []
    if problem.value:
        parts.append(problem.value)
    parts.append(str(REQUEST_PROBLEM_LABELS[problem.code]))
    return ": ".join(parts)


def officer_error(error: OfficerError) -> str:
    """Explain why a change to a profile's officers is refused.

    Args:
        error: The refusal.

    Returns:
        The message.
    """
    messages = {
        "approvals": _("At least one officer must approve."),
        "not-enough": _(
            "The profile %(name)s would need more approvals than it has active officers. "
            "Attach more officers, or ask for fewer approvals.",
            name=error.profile,
        ),
        "self-approval": _(
            "An officer may approve their own requests under this profile only if it asks "
            "for one approval: ask for one, or untick self-approval."
        ),
        "unknown": _("This account is not a registration officer."),
    }
    return str(messages[error.code])
