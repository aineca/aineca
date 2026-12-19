# SPDX-License-Identifier: GPL-3.0-or-later
"""The software key store: private keys in files, encrypted under a passphrase.

Layout of a store directory, which must be private to the signer's user
(mode 0700, ADR 0006)::

    keystore.json           the store's name, protection and key derivation
    <key id>.key            one file per key (mode 0600)
    keystore.json.previous  only while the passphrase changes: the old
                            metadata, until every key is sealed again

With a passphrase (the only choice outside demo mode, ADR 0023), a
key-encryption key is derived from it with Argon2id, using a random salt and
the parameters stored in ``keystore.json``. Each private key, in PKCS#8 DER, is
sealed with AES-256-GCM under that key; the authenticated data is the key
file's metadata, so a changed label, algorithm or public key is detected. A
check value in ``keystore.json`` tells a wrong passphrase from a damaged key.

A demo store has no passphrase: its keys are stored in clear, and it opens only
in demo mode. The format is described in ADR 0022.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import fcntl
import json
import os
import pwd
import secrets
import stat
from collections.abc import Callable, Iterator
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, padding, rsa
from cryptography.hazmat.primitives.asymmetric.types import PrivateKeyTypes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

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
    UnprotectedStoreError,
    WeakSecretError,
    WrongSecretError,
    check_label,
    check_mechanism,
)

STORE_FORMAT = "aineca-software-keystore"
KEY_FORMAT = "aineca-software-key"
VERSION = 1
METADATA = "keystore.json"
PREVIOUS = "keystore.json.previous"
PROTECTED = "argon2id-aes256gcm"
UNPROTECTED = "none"
_CHECK = b"AINECA software key store check value"
_KEY_ID_BYTES = 16
_SALT_BYTES = 16
_NONCE_BYTES = 12
MINIMUM_PASSPHRASE = 16


def check_passphrase(passphrase: bytes, *, demo: bool) -> None:
    """Refuse a passphrase shorter than 16 characters, except in demo mode.

    Characters are counted in UTF-8; a passphrase that is not valid UTF-8
    (random bytes from a credential file) is counted in bytes.

    Args:
        passphrase: The passphrase.
        demo: Whether demo mode is on.

    Raises:
        WeakSecretError: If it is empty, or too short outside demo mode.
    """
    try:
        length = len(passphrase.decode("utf-8"))
    except UnicodeDecodeError:
        length = len(passphrase)
    if length == 0:
        raise WeakSecretError("the passphrase is empty")
    if length < MINIMUM_PASSPHRASE and not demo:
        raise WeakSecretError(
            f"a key store passphrase needs at least {MINIMUM_PASSPHRASE} characters"
        )


type _SigningKey = (
    ec.EllipticCurvePrivateKey
    | rsa.RSAPrivateKey
    | mldsa.MLDSA44PrivateKey
    | mldsa.MLDSA65PrivateKey
    | mldsa.MLDSA87PrivateKey
)


@dataclass(frozen=True, slots=True)
class Argon2Parameters:
    """Argon2id cost parameters, stored with each store.

    Attributes:
        iterations: Passes over memory (``t``).
        memory_kib: Memory in KiB (``m``).
        lanes: Degree of parallelism (``p``).
    """

    iterations: int = 4
    memory_kib: int = 256 * 1024
    lanes: int = 4

    def check(self) -> None:
        """Refuse parameters weaker than RFC 9106's second recommended option.

        Raises:
            ValueError: If any parameter is below ``t=3``, ``m=64 MiB``, ``p=1``.
        """
        if self.iterations < 3 or self.memory_kib < 64 * 1024 or self.lanes < 1:  # noqa: PLR2004
            raise ValueError("Argon2id parameters below t=3, m=64 MiB, p=1 are refused")

    def derive(self, passphrase: bytes, salt: bytes) -> bytes:
        """Derive a 256-bit key-encryption key.

        Args:
            passphrase: The store's passphrase.
            salt: The store's salt.

        Returns:
            The key.
        """
        kdf = Argon2id(
            salt=salt,
            length=32,
            iterations=self.iterations,
            lanes=self.lanes,
            memory_cost=self.memory_kib,
        )
        return kdf.derive(passphrase)


def is_unprotected(directory: Path) -> bool:
    """Tell whether the store in a directory is a demo store, without a passphrase.

    Only used to decide whether to ask for a passphrase: opening the store
    checks everything again.

    Args:
        directory: The store's directory.

    Returns:
        True if its metadata says it has no passphrase.
    """
    try:
        metadata = json.loads((directory / METADATA).read_bytes())
    except (OSError, ValueError, RecursionError):
        return False
    return isinstance(metadata, dict) and metadata.get("protection") == UNPROTECTED


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: object) -> bytes:
    if not isinstance(text, str):
        raise ValueError("expected base64 text")
    return base64.b64decode(text, validate=True)


def _canonical(document: dict[str, Any]) -> bytes:
    return json.dumps(document, sort_keys=True, separators=(",", ":")).encode()


def _write_private(path: Path, data: bytes) -> None:
    """Write a file readable by its owner only, atomically.

    Args:
        path: The file to write.
        data: Its content.
    """
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        temporary.replace(path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    _sync_directory(path.parent)


def _sync_directory(path: Path) -> None:
    """Make a directory's entries durable after a rename or unlink.

    Args:
        path: The directory.
    """
    directory = os.open(path, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def _user_name(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return f"uid {uid}"


def _check_private_directory(directory: Path) -> None:
    """Refuse a store directory that other users could read or write.

    Args:
        directory: The store directory.

    Raises:
        KeyStoreError: If it is missing, not owned by this user, or open to
            its group or others.
    """
    try:
        info = directory.stat()
    except OSError as exc:
        raise KeyStoreError(f"key store directory {directory}: {exc.strerror}") from exc
    if not stat.S_ISDIR(info.st_mode):
        raise KeyStoreError(f"{directory} is not a directory")
    if info.st_uid != os.geteuid():
        raise KeyStoreError(
            f"key store directory {directory} belongs to {_user_name(info.st_uid)}, "
            f"not to {_user_name(os.geteuid())}: run the command as {_user_name(info.st_uid)}"
        )
    if info.st_mode & 0o077:
        raise KeyStoreError(f"key store directory {directory} must have mode 0700")


def _sealed_metadata(
    base: dict[str, Any], passphrase: bytes, parameters: Argon2Parameters
) -> tuple[dict[str, Any], bytes]:
    """Protect a store's metadata with a new salt and check value.

    Args:
        base: The store's format, version and name.
        passphrase: The passphrase.
        parameters: The Argon2id parameters.

    Returns:
        The metadata, and the key-encryption key derived for it.
    """
    salt = secrets.token_bytes(_SALT_BYTES)
    kek = parameters.derive(passphrase, salt)
    nonce = secrets.token_bytes(_NONCE_BYTES)
    metadata = {**base, "protection": PROTECTED}
    metadata["kdf"] = {"algorithm": "argon2id", "salt": _b64(salt), **asdict(parameters)}
    check = AESGCM(kek).encrypt(nonce, _CHECK, _canonical(metadata))
    metadata["check"] = {"nonce": _b64(nonce), "ciphertext": _b64(check)}
    return metadata, kek


class SoftwareKeyStore(KeyStore):
    """Keys in files, sealed with AES-256-GCM under an Argon2id-derived key."""

    def __init__(self, name: str, directory: Path, *, demo: bool = False) -> None:
        """Describe a store; :meth:`open` unlocks it.

        Args:
            name: The store's name, as recorded when it was created.
            directory: The store's directory.
            demo: Whether demo mode is on: only then does an unprotected store
                open.
        """
        self.name = name
        self.directory = directory
        self.demo = demo
        self._kek: bytes | None = None
        self._protected = True
        self._keys: dict[str, tuple[KeyHandle, _SigningKey, bytes]] = {}
        self._opened = False
        self._check: object = None

    # Creation

    @classmethod
    def create(
        cls,
        name: str,
        directory: Path,
        passphrase: bytes | None,
        *,
        demo: bool = False,
        kdf: Argon2Parameters | None = None,
    ) -> SoftwareKeyStore:
        """Create an empty store in a new or empty private directory.

        Args:
            name: The store's name.
            directory: Where to create it; made with mode 0700 if missing.
            passphrase: The passphrase protecting every key. ``None`` creates
                an unprotected demo store, which needs demo mode.
            demo: Whether demo mode is on.
            kdf: Argon2id parameters; the defaults when ``None``.

        Returns:
            The new store, closed.

        Raises:
            SecretRequiredError: If there is no passphrase outside demo mode.
            WeakSecretError: If the passphrase is empty, or shorter than 16
                characters outside demo mode.
            KeyStoreError: If the directory is not private or not empty.
            ValueError: If the name is not a valid label, or the Argon2id
                parameters are too weak.
        """
        check_label(name)
        if passphrase is None and not demo:
            raise SecretRequiredError("a key store needs a passphrase outside demo mode")
        if passphrase is not None:
            check_passphrase(passphrase, demo=demo)
        parameters = kdf or Argon2Parameters()
        parameters.check()
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        _check_private_directory(directory)
        if any(directory.iterdir()):
            raise KeyStoreError(f"key store directory {directory} is not empty")
        metadata: dict[str, Any] = {
            "format": STORE_FORMAT,
            "version": VERSION,
            "name": name,
        }
        if passphrase is None:
            metadata["protection"] = UNPROTECTED
        else:
            metadata, _kek = _sealed_metadata(metadata, passphrase, parameters)
        _write_private(directory / METADATA, json.dumps(metadata, indent=2).encode() + b"\n")
        return cls(name, directory, demo=demo)

    # Session

    @property
    def is_open(self) -> bool:
        """Whether the store is open."""
        return self._opened

    @property
    def protected(self) -> bool:
        """Whether the store's keys are encrypted (false for a demo store)."""
        return self._protected

    def open(self, secret: bytes | None) -> None:
        """Unlock the store and load every key, checking each one.

        Args:
            secret: The passphrase; ``None`` only for a demo store.

        Raises:
            SecretRequiredError: If the store has a passphrase and none is given.
            WeakSecretError: If the passphrase is shorter than 16 characters
                outside demo mode.
            WrongSecretError: If the passphrase is wrong.
            UnprotectedStoreError: If the store is a demo store and demo mode is
                off, or a passphrase is given for a demo store.
            CorruptKeyError: If a key file is damaged or altered, or holds a
                key below the floor.
            KeyStoreError: If the store is missing, not private, or not this
                store.
        """
        self.close()
        _check_private_directory(self.directory)
        with self._locked():
            self._open(secret)

    def _open(self, secret: bytes | None) -> None:
        if (self.directory / PREVIOUS).exists():
            raise KeyStoreError(
                f"the change of passphrase of key store {self.name} was interrupted: "
                "run it again with the same two passphrases"
            )
        metadata = self._read_metadata()
        if metadata["protection"] == UNPROTECTED:
            if not self.demo:
                raise UnprotectedStoreError(
                    f"key store {self.name} is an unprotected demo store; demo mode is off"
                )
            if secret is not None:
                raise UnprotectedStoreError(f"key store {self.name} has no passphrase")
            self._protected = False
            kek = None
        else:
            if not secret:
                raise SecretRequiredError(f"key store {self.name} needs its passphrase")
            check_passphrase(secret, demo=self.demo)
            self._protected = True
            kek = self._unlock(metadata, secret)
        keys: dict[str, tuple[KeyHandle, _SigningKey, bytes]] = {}
        for path in sorted(self.directory.glob("*.key")):
            handle, private, public = self._load_key(path, kek)
            keys[handle.key_id] = (handle, private, public)
        self._kek, self._keys, self._opened = kek, keys, True
        self._check = metadata.get("check")

    def close(self) -> None:
        """Forget the key-encryption key and every unlocked key."""
        self._kek = None
        self._keys = {}
        self._opened = False
        self._check = None

    def change_passphrase(
        self, old: bytes, new: bytes, *, kdf: Argon2Parameters | None = None
    ) -> int:
        """Seal every key again under a new passphrase, with a new salt.

        The store must be closed. Every key is checked before anything
        changes. The old metadata is kept aside until every key is sealed
        again, and the store does not open meanwhile: if the change stops
        half-way, running it again with the same two passphrases finishes it.
        Each key file is replaced whole.

        Args:
            old: The current passphrase.
            new: The new one.
            kdf: Argon2id parameters for the new one; the defaults when
                ``None``.

        Returns:
            How many keys the store holds, all sealed under the new passphrase.

        Raises:
            WeakSecretError: If the new passphrase is empty, or shorter than
                16 characters outside demo mode.
            WrongSecretError: If a passphrase is wrong.
            UnprotectedStoreError: If the store has no passphrase.
            CorruptKeyError: If a key file is damaged or altered; nothing
                changes then.
            KeyStoreError: If the store is open, missing, not private or not
                this store, or the new passphrase is the current one.
            ValueError: If the Argon2id parameters are too weak.
        """
        if self._opened:
            raise KeyStoreError(f"close key store {self.name} before changing its passphrase")
        check_passphrase(new, demo=self.demo)
        if new == old:
            raise KeyStoreError("the new passphrase is the current one")
        parameters = kdf or Argon2Parameters()
        parameters.check()
        _check_private_directory(self.directory)
        with self._locked():
            return self._change_passphrase(old, new, parameters)

    def _change_passphrase(self, old: bytes, new: bytes, parameters: Argon2Parameters) -> int:
        aside = self.directory / PREVIOUS
        current = self._read_metadata()
        if current["protection"] == UNPROTECTED:
            raise UnprotectedStoreError(f"key store {self.name} has no passphrase")
        keys = sorted(self.directory.glob("*.key"))
        if aside.exists():
            previous = self._read_metadata(aside)
            old_kek = self._unlock(previous, old)
            # Stopped before the new metadata was written: start again.
            new_kek = None if current == previous else self._unlock_new(current, new)
        else:
            previous, old_kek, new_kek = current, self._unlock(current, old), None
        # Copies left by a write that stopped before its rename.
        for stale in self.directory.glob(".*.tmp"):
            stale.unlink()
        if new_kek is None:
            for path in keys:
                self._load_key(path, old_kek)
            _write_private(aside, (self.directory / METADATA).read_bytes())
            base = {k: previous[k] for k in ("format", "version", "name")}
            current, new_kek = _sealed_metadata(base, new, parameters)
            _write_private(
                self.directory / METADATA, json.dumps(current, indent=2).encode() + b"\n"
            )
        for path in keys:
            try:
                self._load_key(path, new_kek)
            except CorruptKeyError:
                handle, private, public = self._load_key(path, old_kek)
                self._write_key(handle, private, public, new_kek)
        aside.unlink()
        _sync_directory(self.directory)
        return len(keys)

    def _unlock_new(self, metadata: dict[str, Any], new: bytes) -> bytes:
        try:
            return self._unlock(metadata, new)
        except WrongSecretError:
            raise WrongSecretError(
                f"the new passphrase is not the one of the interrupted change of key store "
                f"{self.name}"
            ) from None

    @contextlib.contextmanager
    def _locked(self) -> Iterator[None]:
        """Keep other processes from changing the store meanwhile."""
        try:
            descriptor = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
        except OSError as exc:
            raise KeyStoreError(f"key store directory {self.directory}: {exc.strerror}") from exc
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            yield
        finally:
            os.close(descriptor)

    def _still_current(self) -> None:
        """Refuse to write a key when the passphrase changed since the store opened."""
        if self._kek is not None and self._read_metadata().get("check") != self._check:
            raise KeyStoreError(
                f"the passphrase of key store {self.name} changed since it was opened: "
                "open it again"
            )

    # Keys

    def supported_algorithms(self) -> frozenset[KeyAlgorithm]:
        """Tell which algorithms the store holds: all of them.

        Returns:
            Every :class:`KeyAlgorithm`.
        """
        return frozenset(KeyAlgorithm)

    def generate_key(self, label: str, algorithm: KeyAlgorithm) -> KeyHandle:
        """Generate a key pair and store it sealed.

        Args:
            label: The key's label.
            algorithm: The key's algorithm.

        Returns:
            A handle to the new key.
        """
        self._require_open()
        check_label(label)
        private = _generate(KeyAlgorithm(algorithm))
        public = private.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        handle = KeyHandle(self.name, secrets.token_hex(_KEY_ID_BYTES), label, algorithm)
        with self._locked():
            self._still_current()
            self._write_key(handle, private, public, self._kek)
        self._keys[handle.key_id] = (handle, private, public)
        return handle

    def _write_key(
        self, handle: KeyHandle, private: _SigningKey, public: bytes, kek: bytes | None
    ) -> None:
        """Write a key's file, sealed under a key-encryption key if there is one."""
        header = self._key_header(handle, public)
        pkcs8 = private.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        document: dict[str, Any] = dict(header)
        if kek is None:
            document["private_key"] = _b64(pkcs8)
        else:
            nonce = secrets.token_bytes(_NONCE_BYTES)
            sealed = AESGCM(kek).encrypt(nonce, pkcs8, _canonical(header))
            document["sealed_private_key"] = {"nonce": _b64(nonce), "ciphertext": _b64(sealed)}
        path = self.directory / f"{handle.key_id}.key"
        _write_private(path, json.dumps(document, indent=2).encode() + b"\n")

    def peek_keys(self) -> list[tuple[str, str]]:
        """Read the identifiers and labels in the clear part of the key files.

        Returns:
            ``(key id, label)`` pairs.

        Raises:
            KeyStoreError: If the directory cannot be read.
        """
        return [(str(d["key_id"]), str(d["label"])) for d in self._peek("key_id", "label")]

    def peek_public_keys(self) -> list[tuple[str, bytes]]:
        """Read the labels and public keys in the clear part of the key files.

        Returns:
            ``(label, DER SubjectPublicKeyInfo)`` pairs.

        Raises:
            KeyStoreError: If the directory cannot be read.
        """
        found = []
        for document in self._peek("label", "public_key"):
            with contextlib.suppress(ValueError):
                found.append((str(document["label"]), _unb64(document["public_key"])))
        return found

    def _peek(self, *needed: str) -> list[dict[str, Any]]:
        """Read the key files that can be, without checking them.

        Args:
            needed: The fields that each one must have.

        Returns:
            Their contents.

        Raises:
            KeyStoreError: If the directory cannot be read.
        """
        found = []
        try:
            for path in sorted(self.directory.glob("*.key")):
                with contextlib.suppress(OSError, ValueError, RecursionError):
                    document = json.loads(path.read_bytes())
                    if isinstance(document, dict) and all(
                        isinstance(document.get(name), str) for name in needed
                    ):
                        found.append(document)
        except OSError as exc:
            raise KeyStoreError(f"cannot read key store {self.name}: {exc}") from None
        return found

    def list_keys(self) -> list[KeyHandle]:
        """List the store's keys.

        Returns:
            Handles to every key, ordered by label then identifier.
        """
        self._require_open()
        return sorted(
            (entry[0] for entry in self._keys.values()), key=lambda h: (h.label, h.key_id)
        )

    def get_key(self, key_id: str) -> KeyHandle:
        """Find a key by its identifier.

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
        """Sign a message.

        Args:
            key: The key.
            data: The message.
            mechanism: The signature scheme.

        Returns:
            The signature.
        """
        check_mechanism(key, mechanism)
        private = self._entry_for(key)[1]
        return _sign(private, data, SignatureMechanism(mechanism))

    def _destroy_key(self, key: KeyHandle) -> None:
        """Delete a key's file and forget the key.

        The sealed file is unlinked, not overwritten: on journalling file
        systems and SSDs overwriting gives no guarantee, and the content is
        sealed. Backups keep their sealed copy.

        Args:
            key: The key.
        """
        with self._locked():
            (self.directory / f"{key.key_id}.key").unlink()
            for stale in self.directory.glob(f".{key.key_id}.key.*.tmp"):
                stale.unlink()
            _sync_directory(self.directory)
        del self._keys[key.key_id]

    # Internals

    def _require_open(self) -> None:
        if not self._opened:
            raise KeyStoreClosedError(f"key store {self.name} is not open")

    def _entry(self, key_id: str) -> tuple[KeyHandle, _SigningKey, bytes]:
        self._require_open()
        try:
            return self._keys[key_id]
        except KeyError:
            raise KeyNotFoundError(f"no key {key_id} in key store {self.name}") from None

    def _entry_for(self, key: KeyHandle) -> tuple[KeyHandle, _SigningKey, bytes]:
        if key.store != self.name:
            raise KeyNotFoundError(f"key {key.key_id} belongs to key store {key.store}")
        entry = self._entry(key.key_id)
        if entry[0] != key:
            raise KeyNotFoundError(f"key {key.key_id} does not match its handle")
        return entry

    def _read_metadata(self, path: Path | None = None) -> dict[str, Any]:
        path = path or self.directory / METADATA
        try:
            metadata = json.loads(path.read_bytes())
        except OSError as exc:
            raise KeyStoreError(f"no key store in {self.directory}: {exc.strerror}") from exc
        except (ValueError, RecursionError) as exc:
            raise KeyStoreError(f"{path} is not valid JSON") from exc
        if (
            not isinstance(metadata, dict)
            or metadata.get("format") != STORE_FORMAT
            or metadata.get("version") != VERSION
            or metadata.get("protection") not in (PROTECTED, UNPROTECTED)
        ):
            raise KeyStoreError(f"{path} is not a version {VERSION} AINECA software key store")
        if metadata.get("name") != self.name:
            raise KeyStoreError(f"{self.directory} holds key store {metadata.get('name')!r}")
        return metadata

    def _unlock(self, metadata: dict[str, Any], secret: bytes) -> bytes:
        try:
            kdf = metadata["kdf"]
            parameters = Argon2Parameters(
                iterations=int(kdf["iterations"]),
                memory_kib=int(kdf["memory_kib"]),
                lanes=int(kdf["lanes"]),
            )
            parameters.check()
            salt = _unb64(kdf["salt"])
            nonce = _unb64(metadata["check"]["nonce"])
            check = _unb64(metadata["check"]["ciphertext"])
        except (KeyError, TypeError, ValueError, binascii.Error) as exc:
            raise KeyStoreError(f"key store {self.name} has damaged metadata") from exc
        kek = parameters.derive(secret, salt)
        authenticated = {k: v for k, v in metadata.items() if k != "check"}
        try:
            plain = AESGCM(kek).decrypt(nonce, check, _canonical(authenticated))
        except InvalidTag:
            raise WrongSecretError(f"wrong passphrase for key store {self.name}") from None
        if plain != _CHECK:
            raise KeyStoreError(f"key store {self.name} has damaged metadata")
        return kek

    def _key_header(self, handle: KeyHandle, public: bytes) -> dict[str, Any]:
        return {
            "format": KEY_FORMAT,
            "version": VERSION,
            "store": handle.store,
            "key_id": handle.key_id,
            "label": handle.label,
            "algorithm": handle.algorithm.value,
            "public_key": _b64(public),
        }

    def _load_key(self, path: Path, kek: bytes | None) -> tuple[KeyHandle, _SigningKey, bytes]:
        try:
            if path.stat().st_mode & 0o077:
                raise CorruptKeyError(f"{path} must have mode 0600")
            document = json.loads(path.read_bytes())
            handle = KeyHandle(
                store=document["store"],
                key_id=document["key_id"],
                label=check_label(document["label"]),
                algorithm=KeyAlgorithm(document["algorithm"]),
            )
            public = _unb64(document["public_key"])
            header = self._key_header(handle, public)
            if (
                document["format"] != KEY_FORMAT
                or document["version"] != VERSION
                or handle.store != self.name
                or path.stem != handle.key_id
                or {k: document[k] for k in header} != header
            ):
                raise CorruptKeyError(f"{path} is not a key of key store {self.name}")
            if kek is None:
                if "private_key" not in document:
                    raise CorruptKeyError(f"{path} is sealed but the store is not")
                pkcs8 = _unb64(document["private_key"])
            else:
                if "private_key" in document:
                    raise CorruptKeyError(f"{path} holds an unsealed key")
                sealed = document["sealed_private_key"]
                pkcs8 = AESGCM(kek).decrypt(
                    _unb64(sealed["nonce"]), _unb64(sealed["ciphertext"]), _canonical(header)
                )
        except CorruptKeyError:
            raise
        except InvalidTag:
            raise CorruptKeyError(f"{path} has been altered or damaged") from None
        except (OSError, KeyError, TypeError, ValueError, RecursionError) as exc:
            raise CorruptKeyError(f"{path} is not a valid key file") from exc
        private = _load_private(path, pkcs8)
        actual = private.public_key()
        try:
            found = key_algorithm(actual)
        except ValueError as exc:
            raise CorruptKeyError(f"{path} holds a key AINECA may not hold: {exc}") from None
        derived_public = actual.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        if found != handle.algorithm or derived_public != public:
            raise CorruptKeyError(f"{path} does not hold the key its metadata describes")
        return handle, private, public


def _load_private(path: Path, pkcs8: bytes) -> _SigningKey:
    try:
        private: PrivateKeyTypes = serialization.load_der_private_key(pkcs8, password=None)
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise CorruptKeyError(f"{path} does not hold a readable private key") from exc
    if not isinstance(
        private,
        ec.EllipticCurvePrivateKey
        | rsa.RSAPrivateKey
        | mldsa.MLDSA44PrivateKey
        | mldsa.MLDSA65PrivateKey
        | mldsa.MLDSA87PrivateKey,
    ):
        raise CorruptKeyError(f"{path} holds a {type(private).__name__}, below the floor")
    return private


_GENERATORS: dict[KeyAlgorithm, Callable[[], _SigningKey]] = {
    KeyAlgorithm.EC_P384: lambda: ec.generate_private_key(ec.SECP384R1()),
    KeyAlgorithm.EC_P521: lambda: ec.generate_private_key(ec.SECP521R1()),
    KeyAlgorithm.RSA_3072: lambda: rsa.generate_private_key(public_exponent=65537, key_size=3072),
    KeyAlgorithm.RSA_4096: lambda: rsa.generate_private_key(public_exponent=65537, key_size=4096),
    KeyAlgorithm.ML_DSA_44: mldsa.MLDSA44PrivateKey.generate,
    KeyAlgorithm.ML_DSA_65: mldsa.MLDSA65PrivateKey.generate,
    KeyAlgorithm.ML_DSA_87: mldsa.MLDSA87PrivateKey.generate,
}


def _generate(algorithm: KeyAlgorithm) -> _SigningKey:
    return _GENERATORS[algorithm]()


def _sign(private: _SigningKey, data: bytes, mechanism: SignatureMechanism) -> bytes:
    if isinstance(private, ec.EllipticCurvePrivateKey):
        digest: hashes.HashAlgorithm = (
            hashes.SHA384() if mechanism is SignatureMechanism.ECDSA_SHA384 else hashes.SHA512()
        )
        return private.sign(data, ec.ECDSA(digest))
    if isinstance(private, rsa.RSAPrivateKey):
        if mechanism is SignatureMechanism.RSA_PSS_SHA384:
            pss = padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=48)
            return private.sign(data, pss, hashes.SHA384())
        return private.sign(data, padding.PKCS1v15(), hashes.SHA384())
    return private.sign(data)
