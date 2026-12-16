# SPDX-License-Identifier: GPL-3.0-or-later
"""The PKCS#11 key store: keys in a token, through python-pkcs11 (ADR 0006).

The store is one token, found by its label in a PKCS#11 module (SoftHSMv2 in
CI and for demos, a USB HSM from phase 4). Opening logs in as the token's user
with its PIN and keeps one read-write session for as long as the store is open;
the signer serialises operations on it.

Keys are generated on the token as sensitive and non-extractable, with a
random 16-byte ``CKA_ID``; nothing ever reads a private key out. The store
hashes messages itself and asks the token for the raw signature (``CKM_ECDSA``,
``CKM_RSA_PKCS``, ``CKM_RSA_PKCS_PSS``): every token has these mechanisms, while
the combined hash-and-sign ones vary (SoftHSMv2 lacks ``CKM_ECDSA_SHA384``).

ML-DSA keys stay in the software key store until a token with ML-DSA is
available (roadmap, ADR 0006): this backend generates EC and RSA keys only.

Opening the store checks every key on the token, as the software key store
does: a key below the floor, an extractable or non-sensitive private key, or a
private key without its public half refuses the whole store.
"""

from __future__ import annotations

import contextlib
import hashlib
import secrets
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

import pkcs11
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from pkcs11 import Attribute, KeyType, Mechanism, ObjectClass
from pkcs11.util.ec import encode_ec_public_key, encode_named_curve_parameters

from aineca.cryptofloor import KeyAlgorithm, key_algorithm
from aineca.keystore import (
    CorruptKeyError,
    KeyHandle,
    KeyNotFoundError,
    KeyStore,
    KeyStoreClosedError,
    KeyStoreError,
    SecretRequiredError,
    SignatureMechanism,
    UnsupportedAlgorithmError,
    WrongSecretError,
    check_label,
    check_mechanism,
)

_KEY_ID_BYTES = 16
_CURVES = {KeyAlgorithm.EC_P384: "secp384r1", KeyAlgorithm.EC_P521: "secp521r1"}
_RSA_BITS = {KeyAlgorithm.RSA_3072: 3072, KeyAlgorithm.RSA_4096: 4096}
_EC_NEEDS = frozenset({Mechanism.EC_KEY_PAIR_GEN, Mechanism.ECDSA})
_RSA_NEEDS = frozenset(
    {Mechanism.RSA_PKCS_KEY_PAIR_GEN, Mechanism.RSA_PKCS, Mechanism.RSA_PKCS_PSS}
)
# DER DigestInfo prefix for SHA-384 (RFC 8017, section 9.2, note 1).
_SHA384_DIGEST_INFO = bytes.fromhex("3041300d060960864801650304020205000430")
_PSS_SHA384 = (Mechanism.SHA384, pkcs11.MGF.SHA384, 48)

_PRIVATE_TEMPLATE: dict[Attribute, Any] = {
    Attribute.TOKEN: True,
    Attribute.PRIVATE: True,
    Attribute.SENSITIVE: True,
    Attribute.EXTRACTABLE: False,
    Attribute.SIGN: True,
    Attribute.DECRYPT: False,
    Attribute.UNWRAP: False,
    Attribute.DERIVE: False,
}
_PUBLIC_TEMPLATE: dict[Attribute, Any] = {
    Attribute.TOKEN: True,
    Attribute.VERIFY: True,
    Attribute.ENCRYPT: False,
    Attribute.WRAP: False,
}


class Pkcs11KeyStore(KeyStore):
    """Keys on a PKCS#11 token, used through one logged-in session."""

    def __init__(self, name: str, module: Path | str, token_label: str) -> None:
        """Describe a store; :meth:`open` logs in.

        Args:
            name: The store's name in AINECA.
            module: Path of the token's PKCS#11 library.
            token_label: The token's label (``CKA_LABEL`` of the token).
        """
        self.name = name
        self.module = str(module)
        self.token_label = token_label
        self._session: pkcs11.Session | None = None
        self._supported: frozenset[KeyAlgorithm] = frozenset()
        self._keys: dict[str, tuple[KeyHandle, pkcs11.SignMixin, bytes]] = {}

    # Session

    @property
    def is_open(self) -> bool:
        """Whether the store is open."""
        return self._session is not None

    def open(self, secret: bytes | None) -> None:
        """Log in to the token and check every key on it.

        Args:
            secret: The user PIN.

        Raises:
            SecretRequiredError: If no PIN is given.
            WrongSecretError: If the PIN is wrong.
            CorruptKeyError: If a key on the token breaks the rules above.
            KeyStoreError: If the module or token cannot be used, or the PIN
                is locked.
        """
        self.close()
        if not secret:
            raise SecretRequiredError(f"key store {self.name} needs the token's user PIN")
        try:
            pin = secret.decode("utf-8")
        except UnicodeDecodeError:
            raise WrongSecretError(f"the PIN for key store {self.name} is not UTF-8 text") from None
        try:
            token = pkcs11.lib(self.module).get_token(token_label=self.token_label)
            mechanisms = frozenset(token.slot.get_mechanisms())
            session = token.open(rw=True, user_pin=pin)
        except pkcs11.PinIncorrect:
            raise WrongSecretError(f"wrong PIN for key store {self.name}") from None
        except pkcs11.UserAlreadyLoggedIn:
            raise KeyStoreError(
                f"the token of key store {self.name} is already open in this process"
            ) from None
        except pkcs11.PinLocked:
            raise KeyStoreError(f"the PIN of key store {self.name} is locked") from None
        except pkcs11.NoSuchToken:
            raise KeyStoreError(f"no token labelled {self.token_label!r}") from None
        except (pkcs11.PKCS11Error, RuntimeError, OSError) as exc:
            raise KeyStoreError(f"cannot open key store {self.name}: {exc!r}") from exc
        supported: set[KeyAlgorithm] = set()
        if mechanisms >= _EC_NEEDS:
            supported |= set(_CURVES)
        if mechanisms >= _RSA_NEEDS:
            supported |= set(_RSA_BITS)
        try:
            keys = self._load_keys(session)
        except BaseException:
            session.close()
            raise
        self._session, self._supported, self._keys = session, frozenset(supported), keys

    def close(self) -> None:
        """Log out and close the session."""
        session, self._session, self._keys = self._session, None, {}
        if session is not None:
            # A token that went away leaves nothing to close.
            with contextlib.suppress(pkcs11.PKCS11Error):
                session.close()

    # Keys

    def supported_algorithms(self) -> frozenset[KeyAlgorithm]:
        """Tell which algorithms the token's mechanisms allow.

        Returns:
            EC and RSA algorithms the token can generate and sign with.
        """
        self._require_open()
        return self._supported

    def generate_key(self, label: str, algorithm: KeyAlgorithm) -> KeyHandle:
        """Generate a sensitive, non-extractable key pair on the token.

        Args:
            label: The key's label.
            algorithm: The key's algorithm.

        Returns:
            A handle to the new key.
        """
        session = self._require_open()
        check_label(label)
        algorithm = KeyAlgorithm(algorithm)
        if algorithm not in self._supported:
            raise UnsupportedAlgorithmError(f"key store {self.name} cannot hold {algorithm} keys")
        key_id = secrets.token_bytes(_KEY_ID_BYTES)
        try:
            if algorithm in _CURVES:
                parameters = session.create_domain_parameters(
                    KeyType.EC,
                    {Attribute.EC_PARAMS: encode_named_curve_parameters(_CURVES[algorithm])},
                    local=True,
                )
                public, private = parameters.generate_keypair(
                    store=True,
                    id=key_id,
                    label=label,
                    public_template=_PUBLIC_TEMPLATE,
                    private_template=_PRIVATE_TEMPLATE,
                )
            else:
                public, private = session.generate_keypair(
                    KeyType.RSA,
                    _RSA_BITS[algorithm],
                    public_template={
                        **_PUBLIC_TEMPLATE,
                        Attribute.PUBLIC_EXPONENT: b"\x01\x00\x01",
                    },
                    private_template=_PRIVATE_TEMPLATE,
                    store=True,
                    id=key_id,
                    label=label,
                )
        except pkcs11.PKCS11Error as exc:
            raise KeyStoreError(f"key generation failed on key store {self.name}: {exc!r}") from exc
        handle = KeyHandle(self.name, key_id.hex(), label, algorithm)
        spki = _spki(public)
        self._keys[handle.key_id] = (handle, cast("pkcs11.SignMixin", private), spki)
        return handle

    def peek_keys(self) -> list[tuple[str, str]]:
        """Read the public key objects, in a session without the PIN.

        Every AINECA key has a public key object with its ``CKA_ID`` and
        label, readable without logging in.

        Returns:
            ``(key id, label)`` pairs.

        Raises:
            KeyStoreError: If the module or token cannot be used.
        """
        return self._peek(lambda o: (bytes(o[Attribute.ID]).hex(), str(o[Attribute.LABEL])))

    def peek_public_keys(self) -> list[tuple[str, bytes]]:
        """Read the public key objects, in a session without the PIN.

        Returns:
            ``(label, DER SubjectPublicKeyInfo)`` pairs.

        Raises:
            KeyStoreError: If the module or token cannot be used.
        """
        found = self._peek(lambda o: (str(o[Attribute.LABEL]), _spki(o)))
        return [(label, spki) for label, spki in found if spki]

    def _peek[T](self, read: Callable[[Any], T]) -> list[T]:
        """Read each public key object, in a session without the PIN.

        Args:
            read: What to take from an object.

        Returns:
            What was read.

        Raises:
            KeyStoreError: If the module or token cannot be used.
        """
        try:
            token = pkcs11.lib(self.module).get_token(token_label=self.token_label)
            with token.open() as session:
                wanted = {Attribute.CLASS: ObjectClass.PUBLIC_KEY}
                return [read(found) for found in session.get_objects(wanted)]
        except (pkcs11.PKCS11Error, RuntimeError, OSError) as exc:
            raise KeyStoreError(f"cannot read key store {self.name}: {exc}") from None

    def list_keys(self) -> list[KeyHandle]:
        """List the token's keys.

        Returns:
            Handles to every key, ordered by label then identifier.
        """
        self._require_open()
        return sorted(
            (entry[0] for entry in self._keys.values()), key=lambda h: (h.label, h.key_id)
        )

    def get_key(self, key_id: str) -> KeyHandle:
        """Find a key by its identifier (``CKA_ID`` in hexadecimal).

        Args:
            key_id: The identifier.

        Returns:
            The key's handle.
        """
        return self._entry(key_id)[0]

    def public_key(self, key: KeyHandle) -> bytes:
        """Return a key's DER SubjectPublicKeyInfo.

        Args:
            key: The key.

        Returns:
            The public key.
        """
        return self._entry_for(key)[2]

    def sign(self, key: KeyHandle, data: bytes, mechanism: SignatureMechanism) -> bytes:
        """Hash the message and have the token sign the digest.

        Args:
            key: The key.
            data: The message.
            mechanism: The signature scheme.

        Returns:
            The signature, DER-encoded for ECDSA.
        """
        check_mechanism(key, mechanism)
        private = self._entry_for(key)[1]
        mechanism = SignatureMechanism(mechanism)
        try:
            match mechanism:
                case SignatureMechanism.ECDSA_SHA384 | SignatureMechanism.ECDSA_SHA512:
                    name = "sha384" if mechanism is SignatureMechanism.ECDSA_SHA384 else "sha512"
                    raw = private.sign(hashlib.new(name, data).digest(), mechanism=Mechanism.ECDSA)
                    half = len(raw) // 2
                    return encode_dss_signature(
                        int.from_bytes(raw[:half], "big"), int.from_bytes(raw[half:], "big")
                    )
                case SignatureMechanism.RSA_PKCS1_SHA384:
                    digest_info = _SHA384_DIGEST_INFO + hashlib.sha384(data).digest()
                    return bytes(private.sign(digest_info, mechanism=Mechanism.RSA_PKCS))
                case SignatureMechanism.RSA_PSS_SHA384:
                    return bytes(
                        private.sign(
                            hashlib.sha384(data).digest(),
                            mechanism=Mechanism.RSA_PKCS_PSS,
                            mechanism_param=_PSS_SHA384,
                        )
                    )
                case _:
                    raise UnsupportedAlgorithmError(
                        f"key store {self.name} cannot sign {mechanism}"
                    )
        except pkcs11.PKCS11Error as exc:
            raise KeyStoreError(f"signing failed on key store {self.name}: {exc!r}") from exc

    def _destroy_key(self, key: KeyHandle) -> None:
        """Destroy both halves of a key on the token.

        Args:
            key: The key.
        """
        session = self._require_open()
        key_id = bytes.fromhex(key.key_id)
        try:
            for item in list(session.get_objects({Attribute.ID: key_id})):
                item.destroy()
        except pkcs11.PKCS11Error as exc:
            raise KeyStoreError(f"destroying key {key.key_id} failed: {exc!r}") from exc
        del self._keys[key.key_id]

    # Internals

    def _require_open(self) -> pkcs11.Session:
        if self._session is None:
            raise KeyStoreClosedError(f"key store {self.name} is not open")
        return self._session

    def _entry(self, key_id: str) -> tuple[KeyHandle, pkcs11.SignMixin, bytes]:
        self._require_open()
        try:
            return self._keys[key_id]
        except KeyError:
            raise KeyNotFoundError(f"no key {key_id} in key store {self.name}") from None

    def _entry_for(self, key: KeyHandle) -> tuple[KeyHandle, pkcs11.SignMixin, bytes]:
        if key.store != self.name:
            raise KeyNotFoundError(f"key {key.key_id} belongs to key store {key.store}")
        entry = self._entry(key.key_id)
        if entry[0] != key:
            raise KeyNotFoundError(f"key {key.key_id} does not match its handle")
        return entry

    def _load_keys(
        self, session: pkcs11.Session
    ) -> dict[str, tuple[KeyHandle, pkcs11.SignMixin, bytes]]:
        publics: dict[bytes, pkcs11.PublicKey] = {}
        for found in session.get_objects({Attribute.CLASS: ObjectClass.PUBLIC_KEY}):
            public = cast("pkcs11.PublicKey", found)  # the query returns public keys only
            publics[bytes(public[Attribute.ID])] = public
        keys: dict[str, tuple[KeyHandle, pkcs11.SignMixin, bytes]] = {}
        for found in session.get_objects({Attribute.CLASS: ObjectClass.PRIVATE_KEY}):
            private = cast("pkcs11.SignMixin", found)  # the query returns private keys only
            handle, spki = self._check_key(private, publics)
            if handle.key_id in keys:
                raise CorruptKeyError(f"two private keys share the identifier {handle.key_id}")
            keys[handle.key_id] = (handle, private, spki)
        return keys

    def _check_key(
        self, private: pkcs11.SignMixin, publics: dict[bytes, pkcs11.PublicKey]
    ) -> tuple[KeyHandle, bytes]:
        try:
            key_id = bytes(private[Attribute.ID])
            label = str(private[Attribute.LABEL])
            sensitive = bool(private[Attribute.SENSITIVE])
            extractable = bool(private[Attribute.EXTRACTABLE])
        except pkcs11.PKCS11Error as exc:
            raise CorruptKeyError(f"a private key on key store {self.name} is unreadable") from exc
        where = f"key {key_id.hex() or '(no CKA_ID)'} ({label!r}) on key store {self.name}"
        if not key_id:
            raise CorruptKeyError(f"{where} has no identifier")
        if extractable or not sensitive:
            raise CorruptKeyError(f"{where} can be extracted from the token")
        public = publics.get(key_id)
        if public is None:
            raise CorruptKeyError(f"{where} has no public key object")
        spki = _spki(public)
        try:
            algorithm = key_algorithm(serialization.load_der_public_key(spki))
        except ValueError as exc:
            raise CorruptKeyError(f"{where} is a key AINECA may not hold: {exc}") from None
        try:
            check_label(label)
        except ValueError:
            raise CorruptKeyError(f"{where} has an invalid label") from None
        return KeyHandle(self.name, key_id.hex(), label, algorithm), spki


def _spki(public: pkcs11.PublicKey) -> bytes:
    """Build the DER SubjectPublicKeyInfo of a public key object.

    Args:
        public: The token's public key object.

    Returns:
        The SubjectPublicKeyInfo.
    """
    if public.key_type == KeyType.EC:
        return encode_ec_public_key(public)
    if public.key_type == KeyType.RSA:
        numbers = rsa.RSAPublicNumbers(
            int.from_bytes(public[Attribute.PUBLIC_EXPONENT], "big"),
            int.from_bytes(public[Attribute.MODULUS], "big"),
        )
        return numbers.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    # Any other type (DSA, EdDSA, ML-DSA for now) is refused by the caller.
    return b""
