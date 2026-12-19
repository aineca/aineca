# SPDX-License-Identifier: GPL-3.0-or-later
"""Hostile data for everything that AINECA parses.

Random bytes stop at the first check of an ASN.1 structure, or at its
signature. Here valid files are taken apart, changed and signed again, so that
the code behind these checks is reached too.
"""

from __future__ import annotations

import base64
import contextlib
import datetime
import hashlib
import ipaddress
import json
import random
import re
import sys
import tomllib
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import cbor2
import flask
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding

from aineca import authorities, inputs, markdown, readx509, revocation, security, tokennames
from aineca.audit import LogImportError, _offline_lines, syslog
from aineca.audit.chain import AuditFormatError, canonical
from aineca.auth import certproof, mtls, webauthn
from aineca.blueprints import _inputs
from aineca.config import ConfigError, load_settings
from aineca.keystore import KeyAlgorithm, KeyStoreError
from aineca.keystore.software import METADATA, SoftwareKeyStore
from aineca.models.auth import User, WebAuthnCredential
from aineca.profiles import ProfileError, identity, parse
from aineca.profiles import ca as ca_profiles
from aineca.proxies import TrustedProxies
from aineca.signer import certificates, configs
from aineca.signer.audit import JsonLinesAudit
from tests.pki import TestCA, make_ca

TEXTS = [
    "", "\0", "a\nb", "\x1b[2J", "\u202egnp.exe", "\u200b", "\ufeff", "\x85", "\u2028",
    "é" * 70, "A" * 5000, "<script>alert(1)</script>", "' OR 1=1 --", "${7*7}", "{{7*7}}",
    "../../etc/passwd", "%00", "=1+1", "²", "٣", "-1", "9" * 5000, "1e999", "NaN", "\U000e0041",
]  # fmt: skip
VALUES: list[Any] = [
    None,
    True,
    -1,
    0,
    2**31,
    2**63,
    2**200,
    1.5,
    float("nan"),
    [],
    {},
    [[]],
    *TEXTS,
]
BYTES = [t.encode() for t in TEXTS] + [b"\xff", b"\xc0\x80", b"\xed\xa0\x80", b"\x80" * 40]


# DER, taken apart and put together again.


@dataclass
class Node:
    """One element: its tag, and its contents or its children."""

    tag: int
    value: bytes = b""
    children: list[Node] | None = None
    prefix: bytes = b""

    def encode(self) -> bytes:
        body = self.value
        if self.children is not None:
            body = self.prefix + b"".join(c.encode() for c in self.children)
        size = len(body)
        if size < 128:
            return bytes([self.tag, size]) + body
        length = size.to_bytes((size.bit_length() + 7) // 8, "big")
        return bytes([self.tag, 0x80 | len(length)]) + length + body

    def walk(self) -> list[Node]:
        return [self, *(n for c in self.children or () for n in c.walk())]


def read_der(data: bytes, depth: int = 0) -> list[Node]:
    """Take DER apart, octet and bit strings that hold DER included."""
    nodes = []
    while data:
        if len(data) < 2 or data[0] & 0x1F == 0x1F or depth > 30:
            raise ValueError("not DER")
        tag, size, start = data[0], data[1], 2
        if size & 0x80:
            start += size & 0x7F
            size = int.from_bytes(data[2:start], "big")
        body, data = data[start : start + size], data[start + size :]
        if len(body) != size:
            raise ValueError("cut")
        node = Node(tag, body)
        if tag & 0x20:
            node.children = read_der(body, depth + 1)
        elif tag in {0x03, 0x04} and len(body) > 4:
            prefix, inner = (body[:1], body[1:]) if tag == 0x03 else (b"", body)
            if inner[:1] in {b"\x30", b"\x03", b"\x04", b"\x02", b"\x0a"}:
                try:
                    node.children, node.prefix = read_der(inner, depth + 1), prefix
                except ValueError:
                    node.children = None
        nodes.append(node)
    return nodes


TAGS = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x0A, 0x0C, 0x13, 0x14, 0x16, 0x17, 0x18, 0x1A,
        0x1C, 0x1E, 0x30, 0x31, 0x80, 0x82, 0x86, 0x87, 0xA0, 0xA1, 0xA3]  # fmt: skip
TIMES = [b"000101000000Z", b"99991231235959Z", b"00000101000000Z", b"20260231000000Z",
         b"491231235959Z", b"500101000000Z", b"260101000000+0100", b"18500101000000Z"]  # fmt: skip
OIDS = [x509.ObjectIdentifier(o) for o in (
    "2.5.29.15", "2.5.29.17", "2.5.29.19", "2.5.29.20", "2.5.29.21", "2.5.29.24", "2.5.29.27",
    "2.5.29.28", "2.5.29.31", "2.5.29.32", "2.5.29.35", "2.5.29.37", "2.5.4.3", "2.5.4.6",
    "2.5.4.10", "2.5.4.45", "1.2.840.113549.1.9.14", "1.2.840.10045.2.1", "1.3.132.0.34",
    "1.3.101.112", "1.2.840.113549.1.1.1", "2.16.840.1.101.3.4.2.1", "1.3.14.3.2.26",
    "1.2.3.4.5", "2.5.29.18", "1.3.6.1.5.5.7.48.1.2", "1.3.6.1.5.5.7.1.24",
)]  # fmt: skip


def _oid(oid: x509.ObjectIdentifier) -> bytes:
    parts = [int(p) for p in oid.dotted_string.split(".")]
    out = bytearray()
    for number in [parts[0] * 40 + parts[1], *parts[2:]]:
        chunk = [number & 0x7F]
        while number := number >> 7:
            chunk.append(number & 0x7F | 0x80)
        out += bytes(reversed(chunk))
    return bytes(out)


def change_der(rng: random.Random, root: Node) -> None:  # noqa: PLR0912
    """Change one element of a structure, in place."""
    nodes = root.walk()
    node = rng.choice(nodes)
    parents = [n for n in nodes if n.children]
    what = rng.randrange(12)
    if what == 0:
        node.tag = rng.choice(TAGS)
    elif what == 1:
        node.children, node.value = None, rng.choice(BYTES)
    elif what == 2 and parents:
        parent = rng.choice(parents)
        del parent.children[rng.randrange(len(parent.children))]  # type: ignore[index,arg-type]
    elif what == 3 and parents:
        parent = rng.choice(parents)
        twin = rng.choice(parent.children)  # type: ignore[arg-type]
        copies = read_der(twin.encode()) * rng.choice([1, 1, 2, 150])
        at = rng.randrange(len(parent.children) + 1)  # type: ignore[arg-type]
        parent.children[at:at] = copies  # type: ignore[index]
    elif what == 4 and parents:
        rng.shuffle(rng.choice(parents).children)  # type: ignore[arg-type]
    elif what == 5:
        other = read_der(rng.choice(nodes).encode())[0]
        node.tag, node.value = other.tag, other.value
        node.children, node.prefix = other.children, other.prefix
    elif what in {6, 7}:
        texts = [
            n for n in nodes if n.children is None and n.tag in {0x0C, 0x13, 0x16, 0x82, 0x86, 0x81}
        ]
        if texts:
            text = rng.choice(texts)
            text.value = rng.choice(BYTES)
            if rng.random() < 0.3:
                text.tag = rng.choice([0x0C, 0x13, 0x14, 0x16, 0x1C, 0x1E, 0x1A])
    elif what == 8:
        oids = [n for n in nodes if n.tag == 0x06]
        if oids:
            rng.choice(oids).value = _oid(rng.choice(OIDS))
    elif what == 9:
        numbers = [n for n in nodes if n.tag in {0x02, 0x0A, 0x01}]
        if numbers:
            rng.choice(numbers).value = rng.choice(
                [
                    b"",
                    b"\0",
                    b"\x80",
                    b"\xff" * 8,
                    b"\x7f" + b"\xff" * 30,
                    b"\x01" * 300,
                    b"\x02",
                    b"\x06",
                ]
            )
    elif what == 10:
        times = [n for n in nodes if n.tag in {0x17, 0x18}]
        if times:
            when = rng.choice(times)
            when.value = rng.choice(TIMES)
            when.tag = 0x18 if len(when.value) == 15 else 0x17
    elif node.children is None and node.value:
        value = bytearray(node.value)
        value[rng.randrange(len(value))] ^= 1 << rng.randrange(8)
        node.value = bytes(value)


def change_signed(rng: random.Random, der: bytes, key: ec.EllipticCurvePrivateKey) -> bytes:
    """Change a certificate, CRL or request, and nearly always sign it again."""
    (root,) = read_der(der)
    body = root.children[0] if root.children else root
    for _ in range(rng.choice([1, 1, 1, 2, 3, 6])):
        change_der(rng, body)
    if rng.random() < 0.1:
        change_der(rng, root)
    if root.children and len(root.children) == 3 and rng.random() < 0.95:
        signature = key.sign(root.children[0].encode(), ec.ECDSA(hashes.SHA384()))
        root.children[2] = Node(0x03, b"\0" + signature)
    return root.encode()


def change_bytes(rng: random.Random, data: bytes) -> bytes:
    """Change some bytes, without knowing the format."""
    out = bytearray(data)
    for _ in range(rng.choice([1, 2, 4, 16])):
        at, what = rng.randrange(len(out) + 1), rng.randrange(6)
        if what == 0 and at < len(out):
            out[at] ^= 1 << rng.randrange(8)
        elif what == 1:
            out[at:at] = rng.choice(BYTES)
        elif what == 2:
            del out[at : at + rng.randrange(1, 40)]
        elif what == 3:
            del out[at:]
        elif what == 4:
            out[at:at] = out[at : at + rng.randrange(1, 200)]
        else:
            out[at : at + 4] = rng.randbytes(4)
    return bytes(out)


def change_json(rng: random.Random, value: Any) -> Any:
    """Change one value somewhere in a JSON document."""
    if isinstance(value, dict) and value and rng.random() < 0.85:
        key = rng.choice(list(value))
        out = dict(value)
        what = rng.random()
        if what < 0.08:
            del out[key]
        elif what < 0.16:
            out[rng.choice(TEXTS)] = rng.choice(VALUES)
        else:
            out[key] = change_json(rng, value[key])
        return out
    if isinstance(value, list) and value and rng.random() < 0.7:
        items = list(value)
        at = rng.randrange(len(items))
        items[at] = change_json(rng, items[at])
        return items * rng.choice([1, 1, 1, 50])
    if rng.random() < 0.05:
        return [value]
    return rng.choice(VALUES)


def deep(opening: str = "[", times: int = 30_000) -> str:
    """Brackets in brackets."""
    return opening * times


def change_json_bytes(rng: random.Random, seed: bytes) -> bytes:
    """Change a JSON file, as a document or as bytes."""
    luck = rng.random()
    if luck < 0.02:
        return rng.choice([deep(), deep('{"a":'), deep("[", 900), "9" * 5000]).encode()
    if luck < 0.15:
        return change_bytes(rng, seed)
    document = json.loads(seed)
    for _ in range(rng.choice([1, 1, 2, 3])):
        document = change_json(rng, document)
    return json.dumps(document, ensure_ascii=rng.random() < 0.5).encode("utf-8", "surrogatepass")


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


# What each parser is given, and what it may answer.


@dataclass
class Target:
    """A parser: files to start from, how to change them, what to run."""

    seeds: list[bytes]
    run: Callable[[bytes], bool]
    change: Callable[[random.Random, bytes], bytes] = change_bytes
    accepted: int = field(default=0)


def _csr(key: Any, subject: str, *names: x509.GeneralName) -> bytes:
    builder = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name.from_rfc4514_string(subject)
    )
    if names:
        builder = builder.add_extension(x509.SubjectAlternativeName(names), critical=False)
    return builder.sign(key, hashes.SHA384()).public_bytes(Encoding.DER)


def csr_pem(key: Any) -> bytes:
    """A request that the test profiles accept."""
    request = x509.load_der_x509_csr(
        _csr(key, "CN=www.example.org", x509.DNSName("www.example.org"))
    )
    return request.public_bytes(Encoding.PEM)


def sample_crl(issuer: x509.Certificate, key: Any, number: int = 7) -> bytes:
    """A CRL with two certificates."""
    now = datetime.datetime.now(datetime.UTC).replace(microsecond=0)
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(issuer.subject)
        .last_update(now)
        .next_update(now + datetime.timedelta(days=9))
        .add_extension(x509.CRLNumber(number), critical=False)
    )
    for serial in (5, 2**100):
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder()
            .serial_number(serial)
            .revocation_date(now)
            .add_extension(x509.CRLReason(x509.ReasonFlags.key_compromise), critical=False)
            .build()
        )
    return builder.sign(key, hashes.SHA384()).public_bytes(Encoding.DER)


ANY = "optional"
OPEN = {
    "subject": {a: {"rule": ANY, "value": ""} for a in ("CN", "O", "OU", "L", "ST", "C")},
    "san": {"dns": ANY, "ip": ANY, "email": ANY, "uri": ANY},
}


def _passkey(rp: webauthn.RelyingParty) -> tuple[bytes, bytes, bytes]:
    """A passkey: its public key, and the browser's answers to create and use it."""
    key = ec.generate_private_key(ec.SECP256R1())
    point = key.public_key().public_numbers()
    x, y = (number.to_bytes(32, "big") for number in (point.x, point.y))
    cose: bytes = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: x, -3: y})
    place = hashlib.sha256(rp.id.encode()).digest()
    client = {"type": "webauthn.create", "challenge": _b64(b"challenge"), "origin": rp.origin}
    data = place + b"\x45" + bytes(20) + b"\0\x03" + bytes(3) + cose
    named = {"id": "AAAA", "rawId": "AAAA", "type": "public-key"}
    created = {
        "attestationObject": _b64(cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": data})),
        "clientDataJSON": _b64(json.dumps(client).encode()),
        "transports": ["usb"],
    }
    told = json.dumps({**client, "type": "webauthn.get"}).encode()
    data = place + b"\x05" + b"\0\0\0\x09"
    signature = key.sign(data + hashlib.sha256(told).digest(), ec.ECDSA(hashes.SHA256()))
    answered = {
        "authenticatorData": _b64(data),
        "clientDataJSON": _b64(told),
        "signature": _b64(signature),
        "userHandle": None,
    }
    return (
        cose,
        json.dumps({**named, "response": created}).encode(),
        json.dumps({**named, "response": answered}).encode(),
    )


def open_profile(base: dict[str, Any]) -> Any:
    """A profile that lets requests choose as much as possible."""
    return parse({**base, **OPEN, "domains": [], "extended_key_usage": ["client_auth"]})


def targets(  # noqa: PLR0915
    profile: dict[str, Any], ca_profile: dict[str, Any], scratch: Path
) -> dict[str, Target]:
    """Every parser that needs neither a database nor a web request."""
    key = ec.generate_private_key(ec.SECP384R1())
    root: TestCA = make_ca("Root", key=key)
    spec = open_profile(profile)
    now = datetime.datetime.now(datetime.UTC).replace(microsecond=0)

    def signed(rng: random.Random, seed: bytes) -> bytes:
        return change_signed(rng, seed, key) if rng.random() < 0.9 else change_bytes(rng, seed)

    def csr(data: bytes) -> bool:
        try:
            request = identity.load_csr(data)
            found, _ = identity.check(spec, request)
        except ProfileError as exc:
            for problem in exc.problems:
                str(problem)
            return False
        content = found.content()
        texts = [*content["subject"].values(), *(v for vs in content["san"].values() for v in vs)]
        assert all(inputs.is_line(text) for text in texts), texts
        # What was accepted must fit in a certificate, as the signer makes it.
        builder = (
            x509.CertificateBuilder()
            .subject_name(certificates._readable(found.name()))
            .issuer_name(root.certificate.subject)
            .public_key(request.public_key())
            .serial_number(1)
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=1))
        )
        if names := found.alternative_names():
            builder = builder.add_extension(names, critical=False)
        builder.sign(key, hashes.SHA384()).public_bytes(Encoding.DER)
        return True

    def crl(data: bytes) -> bool:
        try:
            found, number = revocation.check_crl(data, root.certificate)
            entries = revocation.read_entries(found)
        except revocation.RevocationError:
            return False
        assert number >= 0
        assert all(e.reason in revocation.REASONS for e in entries)
        revocation.digest(entries)
        return True

    def certificate(data: bytes) -> bool:
        ok = False
        try:
            found = authorities.load(data)
            authorities._check_ca(found)
            readx509.is_issued_by(found, root.certificate)
            found.subject.rfc4514_string()
            found.public_bytes(Encoding.PEM)
            assert readx509.shows_as_is(found.subject)
            ok = True
        except authorities.AuthorityError:
            pass
        try:
            client = mtls.parse(data)
            assert inputs.is_line(client.subject), client.subject
        except mtls.CertificateError:
            pass
        return ok

    def profile_file(data: bytes) -> bool:
        try:
            ca_profiles.read_file(data, hashlib.sha256(data).hexdigest())
        except ca_profiles.ProfileFileError:
            return False
        return True

    def profile_content(data: bytes) -> bool:
        try:
            content = json.loads(data)
        except (ValueError, RecursionError):
            return False
        if not isinstance(content, dict):  # the API's schema asks for an object
            return False
        good = False
        for rules in (parse, ca_profiles.parse):
            try:
                rules(content)
                good = True
            except ProfileError:
                pass
        return good

    def subject(data: bytes) -> bool:
        try:
            name = certificates.parse_subject(data.decode("utf-8", "surrogateescape"))
            certificates._readable(name)
        except certificates.CertificateError:
            return False
        name.rfc4514_string()
        name.public_bytes()
        return True

    proof_key = ec.generate_private_key(ec.SECP384R1())
    proof_cert = make_ca("Proof", key=proof_key, ca=False).certificate
    proof_statement = certproof.statement("p" * certproof.CODE_LENGTH)

    def proof_signature(data: bytes) -> bool:
        try:
            certproof._verify(proof_cert, data, proof_statement)
        except certproof.ProofError:
            return False
        return True

    def origin(data: bytes) -> bool:
        try:
            text = data.decode()
        except UnicodeDecodeError:
            return False
        found = security._origin(text)
        if found is None:
            return False
        scheme, host, port = found
        assert scheme
        assert host == host.lower()
        assert port is None or 0 <= port <= 65535
        return True

    bare = flask.Flask("fuzz")

    def headers(data: bytes) -> bool:
        """The same bytes as each header, number and body the readers take."""
        text = data.decode("latin-1")
        try:
            context = bare.test_request_context(
                "/",
                method="POST",
                data=data,
                query_string={"before": text},
                headers={"Authorization": text, "Referer": text, "HX-Request": text},
            )
        except ValueError:
            return False  # not a request a client can send
        taken = 0
        with context:
            with contextlib.suppress(_inputs.RefusedInputError):
                secret = _inputs.bearer()
                assert secret is None or (len(secret) <= inputs.LINE and inputs.is_usable(secret))
                taken += bool(secret)
            with contextlib.suppress(_inputs.RefusedInputError):
                address = _inputs.referrer()
                assert address is None or inputs.is_usable(address)
                taken += address is not None
            number = _inputs.query_number("before", 2**31 - 1)
            assert number is None or 0 <= number <= 2**31 - 1
            taken += number is not None
            with contextlib.suppress(_inputs.RefusedInputError):
                assert inputs.is_usable(_inputs.json_text(webauthn.MAX_RESPONSE))
            assert _inputs.is_htmx() is (text == "true")
        return taken > 0

    def log(data: bytes) -> bool:
        try:
            _offline_lines(data)
        except LogImportError:
            return False
        return True

    rp = webauthn.RelyingParty(id="pki.example.org", origin="https://pki.example.org")

    def passkey(data: bytes) -> bool:
        text = data.decode("utf-8", "replace")
        good = False
        try:
            found = webauthn.verify_registration(rp, b"challenge", text)
            assert all(isinstance(t, str) for t in found.transports)
            good = True
        except webauthn.WebAuthnError:
            pass
        user = User(username="a")
        user.webauthn = [WebAuthnCredential(credential_id=b"\0\0\0", public_key=cose, sign_count=0)]
        try:
            webauthn.verify_authentication(rp, b"challenge", text, user)
        except webauthn.WebAuthnError:
            return good
        return True

    def syslog_target(data: bytes) -> bool:
        text = data.decode("utf-8", "replace")
        good = False
        for args in (
            (text, "authpriv", "aineca@32473"),
            ("off", "authpriv", text),
            ("off", text, "a@1"),
        ):
            try:
                syslog.parse_target(*args)
                good = True
            except syslog.SyslogConfigError:
                pass
        return good

    def settings(data: bytes) -> bool:
        path = scratch / "aineca.toml"
        path.write_bytes(data)
        try:
            load_settings(None, {"AINECA_CONFIG": str(path)}, require_secret_key=False)
        except ConfigError:
            return False
        return True

    def signer_settings(data: bytes) -> bool:
        try:
            config = tomllib.loads(data.decode("utf-8"))
        except (ValueError, RecursionError):  # TOMLDecodeError, digits, UTF-8
            return False
        try:
            files = configs.split(config)
            texts = {store: configs.dumps(content) for store, content in files.items()}
        except configs.SignerConfigError:
            return False
        allowed = {*configs.SHARED, *(f"{n}_file" for n in configs.SHARED), "keystores"}
        for store, text in texts.items():
            assert tomllib.loads(text) == files[store]
            assert set(files[store]) <= allowed
            assert store in files[store]["keystores"]
        return bool(files)

    def forwarded(data: bytes) -> bool:
        text = data.decode("latin-1")
        seen: dict[str, Any] = {}

        def inner(environ: Any, _start: Any) -> list[bytes]:
            seen.update(environ)
            return []

        middle = TrustedProxies(inner, ["10.0.0.0/8", "::1"])
        for peer in ("10.0.0.1", "::1", "203.0.113.9"):
            middle(
                {"REMOTE_ADDR": peer, "wsgi.url_scheme": "http",
                 "HTTP_X_FORWARDED_FOR": text, "HTTP_X_FORWARDED_PROTO": text},
                None,
            )  # fmt: skip
            ipaddress.ip_address(seen["REMOTE_ADDR"])
            assert seen["wsgi.url_scheme"] in {"http", "https"}
            assert peer != "203.0.113.9" or seen["REMOTE_ADDR"] == peer
        return True

    def prose(data: bytes) -> bool:
        html = str(markdown.render(data.decode("utf-8", "replace"))).lower()
        assert not re.search(r"<(script|iframe|style|object|svg|form)", html)
        assert not re.search(r'(href|src)="\s*(javascript|data|vbscript):', html)
        return True

    def texts(data: bytes) -> bool:
        text = data.decode("utf-8", "surrogateescape")
        shown = inputs.visible(text)
        assert inputs.is_line(shown), shown
        for reader in (inputs.line, inputs.prose):
            try:
                kept = reader(text, 100)
            except inputs.InputError:
                continue
            assert len(kept) <= 100
            assert reader(kept, 100) == kept
            assert inputs.is_usable(kept)
        return True

    def token_names(data: bytes) -> bool:
        text = data.decode("utf-8", "replace")
        folded = tokennames.fold(text)
        assert tokennames.fold(folded) == folded
        assert tokennames.name_digest(1, text) == tokennames.name_digest(1, folded)
        return True

    syslog_place = syslog.parse_target("udp:127.0.0.1:514", "authpriv", "aineca@32473")

    def syslog_message(data: bytes) -> bool:
        try:
            entry = json.loads(data)
        except (ValueError, RecursionError):
            return False
        if not isinstance(entry, dict):
            return False
        entry["outcome"] = "done"  # one of OUTCOMES, always
        entry["time"] = "2026-01-01T00:00:00.000000Z"
        try:
            canonical(entry)
        except AuditFormatError:  # nothing is recorded, so nothing is copied
            return False
        line = syslog.rfc5424(entry, syslog_place, "host").decode()
        assert inputs.is_line(line), line
        syslog._journal_payload(entry, syslog_place)
        return True

    store_files = scratch / "store"
    made = SoftwareKeyStore.create("root", store_files, None, demo=True)
    with made.session(None):
        made.generate_key("root-2026", KeyAlgorithm.EC_P384)
    metadata_path = store_files / METADATA
    (key_path,) = store_files.glob("*.key")

    def store_file(path: Path) -> Callable[[bytes], bool]:
        def run(data: bytes) -> bool:
            before = path.read_bytes()
            path.write_bytes(data)
            try:
                store = SoftwareKeyStore("root", store_files, demo=True)
                store.peek_keys()
                store.peek_public_keys()
                with store.session(None):
                    store.list_keys()
                return True
            except KeyStoreError:
                return False
            finally:
                path.write_bytes(before)

        return run

    crl_der = sample_crl(root.certificate, key)
    names = [
        x509.DNSName("www.example.org"), x509.IPAddress(ipaddress.ip_address("192.0.2.1")),
        x509.RFC822Name("a@example.org"), x509.UniformResourceIdentifier("https://example.org/a"),
    ]  # fmt: skip
    ca_der = root.certificate.public_bytes(Encoding.DER)
    ca_file = {"format": ca_profiles._FORMAT, "format_version": ca_profiles._FORMAT_VERSION,
               "name": "root", "version": 1, "content": ca_profile}  # fmt: skip
    config = (
        b'public_url = "https://pki.example.org"\ntrusted_proxies = ["10.0.0.0/8"]\n'
        b'smtp_host = "mail.example.org"\nsmtp_port = 587\nmail_from = "a@example.org"\n'
        b'audit_syslog = "udp:127.0.0.1:514"\nvalidation_url = "http://pki.example.org"\n'
    )
    cose, created, answered = _passkey(rp)

    def change_passkey(rng: random.Random, seed: bytes) -> bytes:
        document = json.loads(seed)
        parts = document.get("response") if isinstance(document, dict) else None
        if isinstance(parts, dict) and rng.random() < 0.7:
            name = rng.choice([n for n in parts if isinstance(parts[n], str)] or ["x"])
            try:
                raw = base64.urlsafe_b64decode(str(parts.get(name, "")) + "==")
            except ValueError:
                raw = b""
            parts[name] = _b64(
                change_json_bytes(rng, raw)
                if name == "clientDataJSON" and raw[:1] == b"{"
                else change_bytes(rng, raw)
            )
            return json.dumps(document).encode()
        return change_json_bytes(rng, seed)

    def job_data(data: bytes) -> bool:
        """What a worker reads of a job in Valkey: refused, or exactly right."""
        from redis import Redis
        from rq.exceptions import DeserializationError

        from aineca.jobs import SERIALIZER, DemoWorkerJob
        from aineca.signer.main import SignerJob

        accepted = False
        for job_class in (DemoWorkerJob, SignerJob):
            job = job_class(connection=Redis(), serializer=SERIALIZER)
            job.data = data
            before = set(sys.modules)
            try:
                reason = job.refusal()
            except DeserializationError:
                continue
            assert set(sys.modules) == before, "reading a job imported a module"
            if reason is None:
                shape = job_class.allowed[job.func_name]
                assert len(job.args) == len(shape)
                assert not job.kwargs
                assert job.instance is None
                assert all(type(value) in (int, float, str) for value in job.args)
                accepted = True
        return accepted

    logs = scratch / "logs"
    logs.mkdir(exist_ok=True)

    def chained_after(head: bytes) -> bytes:
        """A log of ``head``, unchained as before step 4, then a chained line covering it."""
        path = logs / f"{hashlib.sha256(head).hexdigest()}.jsonl"
        path.write_bytes(head.rstrip(b"\n") + b"\n")
        JsonLinesAudit(path, "a").write("ca.create-root", target="ca:CN=R", details={"x": [1]})
        data = path.read_bytes()
        path.unlink()
        return data

    log_lines = chained_after(
        b'{"action":"key.generate","actor":"a","store":"root","key_id":"1","outcome":"done"}'
    )

    def change_log(rng: random.Random, seed: bytes) -> bytes:
        lines = seed.splitlines()
        if rng.random() < 0.5:
            # Any head the chain then covers: what the import keeps must be stored as is.
            return chained_after(change_json_bytes(rng, lines[0]))
        at = rng.randrange(len(lines))
        lines[at] = change_json_bytes(rng, lines[at])
        return b"\n".join(lines)

    return {
        "csr": Target(
            [_csr(key, "CN=www.example.org,O=Org,C=FR", *names), _csr(key, "CN=a")], csr, signed
        ),
        "crl": Target([crl_der], crl, signed),
        "certificate": Target([ca_der], certificate, signed),
        "ca-profile-file": Target([json.dumps(ca_file).encode()], profile_file, change_json_bytes),
        "profile": Target(
            [json.dumps(profile).encode(), json.dumps(ca_profile).encode()],
            profile_content, change_json_bytes,
        ),
        "ca-name": Target([b"CN=Root CA,O=Org,C=FR", rb"CN=a\,b+OU=\23x"], subject),
        "origin": Target([b"https://pki.example.org", b"https://[::1]:8443", b"null"], origin),
        "proof-signature": Target(
            [proof_key.sign(proof_statement, ec.ECDSA(hashes.SHA256()))], proof_signature
        ),
        "headers": Target([b"Bearer abc.def", b"https://pki.example.org/ra/?q=a", b"42"], headers),
        "offline-log": Target([log_lines], log, change_log),
        "passkey": Target([created, answered], passkey, change_passkey),
        "syslog-settings": Target(
            [b"udp:host:514", b"aineca@32473", b"tcp:[::1]:514"], syslog_target
        ),
        "settings-file": Target([config], settings),
        "signer-settings": Target(
            [config + b'ocsp_keystore = "ocsp"\nsecret_key_file = "/etc/aineca/secret_key"\n'
             b'[keystores.issuing]\nbackend = "software"\n'
             b'[keystores.ocsp]\nbackend = "software"\n'],
            signer_settings,
        ),
        "forwarded-headers": Target([b"203.0.113.1, 10.0.0.2", b"[::1]:80, https"], forwarded),
        "syslog-message": Target(
            [json.dumps({"seq": 1, "actor": "user:a", "action": "x", "outcome": "done",
                         "target": "t", "details": {"a": ["b", 1]}, "prev": "00"}).encode()],
            syslog_message, change_json_bytes,
        ),
        "key-file": Target([key_path.read_bytes()], store_file(key_path), change_json_bytes),
        "key-store": Target(
            [metadata_path.read_bytes()], store_file(metadata_path), change_json_bytes
        ),
        "markdown": Target(
            [b"# T\n\n[a](https://b) `c` <b>x</b>\n\n* d\n\n| a |\n|---|\n| b |\n"], prose
        ),
        "texts": Target(["Zoé\r\nd'Aÿ \u202e".encode()], texts),
        "token-names": Target(
            [
                "B\u0430ck\u0301up \u13aa\ufe0f\u03f2\u017f\uff22".encode(),
                "\u3164\uffa0\u2800\U000e0100\u115f".encode(),
            ],
            token_names,
        ),
        "job-data": Target(
            [b'["aineca.signer.jobs.issue_certificate", null, [12], {}]',
             b'["aineca.jobs.mail.trial", null, ["3f2a"], {}]',
             b'["aineca.jobs.demo.demo_progress", null, [10, 0.5], {}]'],
            job_data, change_json_bytes,
        ),
    }  # fmt: skip
