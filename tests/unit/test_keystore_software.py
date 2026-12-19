# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

import base64
import fcntl
import json
import os
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from aineca.keystore import (
    CorruptKeyError,
    KeyAlgorithm,
    KeyHandle,
    KeyStore,
    KeyStoreError,
    SecretRequiredError,
    SignatureMechanism,
    UnprotectedStoreError,
    WeakSecretError,
    WrongSecretError,
)
from aineca.keystore.software import Argon2Parameters, SoftwareKeyStore
from tests.keystore_contract import KeyStoreContract, Populated, RecordingAudit, Reopen

PASSPHRASE = b"correct horse battery staple"
# The weakest parameters the store accepts, to keep the tests fast.
FAST = Argon2Parameters(iterations=3, memory_kib=64 * 1024, lanes=1)


def _create(
    directory: Path, passphrase: bytes | None = PASSPHRASE, **kwargs: bool
) -> SoftwareKeyStore:
    return SoftwareKeyStore.create("test-store", directory, passphrase, kdf=FAST, **kwargs)


class TestSoftwareKeyStoreContract(KeyStoreContract):
    @pytest.fixture(scope="class")
    @classmethod
    def populated(cls, tmp_path_factory: pytest.TempPathFactory) -> Iterator[Populated]:
        store = _create(tmp_path_factory.mktemp("populated") / "store")
        store.open(PASSPHRASE)
        keys = {
            algorithm: store.generate_key(f"key {algorithm}", algorithm)
            for algorithm in KeyAlgorithm
        }
        yield store, keys
        store.close()

    @pytest.fixture
    def fresh(self, tmp_path: Path) -> Iterator[KeyStore]:
        store = _create(tmp_path / "store")
        store.open(PASSPHRASE)
        yield store
        store.close()

    @pytest.fixture
    def reopen(self) -> Reopen:
        def _reopen(store: KeyStore) -> KeyStore:
            assert isinstance(store, SoftwareKeyStore)
            store.close()
            again = SoftwareKeyStore(store.name, store.directory)
            again.open(PASSPHRASE)
            return again

        return _reopen


# Passphrase and demo mode (ADR 0023)


def test_passphrase_required_outside_demo_mode(tmp_path: Path) -> None:
    with pytest.raises(SecretRequiredError):
        _create(tmp_path / "store", None)
    assert not (tmp_path / "store").exists()


def test_empty_passphrase_refused(tmp_path: Path) -> None:
    for demo in (False, True):
        with pytest.raises(WeakSecretError, match="empty"):
            _create(tmp_path / "store", b"", demo=demo)


@pytest.mark.parametrize(
    ("passphrase", "accepted"),
    [
        (b"fifteen chars!!", False),
        (b"sixteen chars!!!", True),
        ("\u00e9t\u00e9 \u00e0 la plage!!".encode(), True),
        ("\u00e9t\u00e9 \u00e0 la plage".encode(), False),
        (bytes(range(128, 144)), True),
    ],
    ids=["15", "16", "16-accented", "14-accented-in-17-bytes", "16-binary"],
)
def test_passphrase_length(tmp_path: Path, passphrase: bytes, accepted: bool) -> None:
    if accepted:
        _create(tmp_path / "store", passphrase)
        SoftwareKeyStore("test-store", tmp_path / "store").open(passphrase)
    else:
        with pytest.raises(WeakSecretError, match="16 characters"):
            _create(tmp_path / "store", passphrase)


def test_short_passphrase_only_in_demo_mode(tmp_path: Path) -> None:
    _create(tmp_path / "store", b"demo", demo=True)
    with pytest.raises(WeakSecretError):
        SoftwareKeyStore("test-store", tmp_path / "store").open(b"demo")
    SoftwareKeyStore("test-store", tmp_path / "store", demo=True).open(b"demo")


def test_protected_store_needs_its_passphrase(tmp_path: Path) -> None:
    _create(tmp_path / "store")
    store = SoftwareKeyStore("test-store", tmp_path / "store")
    for missing in (None, b""):
        with pytest.raises(SecretRequiredError):
            store.open(missing)
    with pytest.raises(WrongSecretError):
        store.open(b"wrong horse battery staple")
    assert not store.is_open
    store.open(PASSPHRASE)
    assert store.is_open
    assert store.protected


def test_demo_store_opens_only_in_demo_mode(tmp_path: Path) -> None:
    _create(tmp_path / "store", None, demo=True)
    with pytest.raises(UnprotectedStoreError, match="demo mode is off"):
        SoftwareKeyStore("test-store", tmp_path / "store").open(None)
    demo = SoftwareKeyStore("test-store", tmp_path / "store", demo=True)
    with pytest.raises(UnprotectedStoreError, match="no passphrase"):
        demo.open(PASSPHRASE)
    with demo.session(None) as store:
        handle = store.generate_key("demo CA", KeyAlgorithm.EC_P384)
        assert not demo.protected
    document = json.loads((tmp_path / "store" / f"{handle.key_id}.key").read_text())
    assert "private_key" in document
    assert "sealed_private_key" not in document
    assert not demo.is_open


def test_demo_mode_still_accepts_a_protected_store(tmp_path: Path) -> None:
    _create(tmp_path / "store", demo=True)
    store = SoftwareKeyStore("test-store", tmp_path / "store", demo=True)
    with pytest.raises(SecretRequiredError):
        store.open(None)
    store.open(PASSPHRASE)
    assert store.protected


# Argon2id parameters


def test_default_parameters_exceed_the_minimum() -> None:
    default = Argon2Parameters()
    default.check()
    assert (default.iterations, default.memory_kib, default.lanes) == (4, 262144, 4)


@pytest.mark.parametrize(
    "weak",
    [
        Argon2Parameters(iterations=2, memory_kib=65536, lanes=1),
        Argon2Parameters(iterations=3, memory_kib=65535, lanes=1),
        Argon2Parameters(iterations=3, memory_kib=65536, lanes=0),
    ],
)
def test_weak_parameters_refused(tmp_path: Path, weak: Argon2Parameters) -> None:
    with pytest.raises(ValueError, match="Argon2id"):
        SoftwareKeyStore.create("test-store", tmp_path / "store", PASSPHRASE, kdf=weak)


def test_parameters_are_stored_and_checked_on_open(tmp_path: Path) -> None:
    _create(tmp_path / "store")
    metadata_path = tmp_path / "store" / "keystore.json"
    metadata = json.loads(metadata_path.read_text())
    assert metadata["kdf"]["algorithm"] == "argon2id"
    assert metadata["kdf"]["iterations"] == FAST.iterations
    assert len(base64.b64decode(metadata["kdf"]["salt"])) == 16
    metadata["kdf"]["iterations"] = 1
    metadata_path.write_text(json.dumps(metadata))
    with pytest.raises(KeyStoreError, match="damaged metadata"):
        SoftwareKeyStore("test-store", tmp_path / "store").open(PASSPHRASE)


# Files and permissions


def test_files_are_private(tmp_path: Path) -> None:
    store = _create(tmp_path / "store")
    with store.session(PASSPHRASE):
        handle = store.generate_key("root", KeyAlgorithm.EC_P384)
    directory = tmp_path / "store"
    assert directory.stat().st_mode & 0o777 == 0o700
    for path in (directory / "keystore.json", directory / f"{handle.key_id}.key"):
        assert path.stat().st_mode & 0o777 == 0o600
    assert sorted(p.name for p in directory.iterdir()) == sorted(
        ["keystore.json", f"{handle.key_id}.key"]
    )


def test_private_key_is_sealed(tmp_path: Path) -> None:
    store = _create(tmp_path / "store")
    with store.session(PASSPHRASE):
        handle = store.generate_key("root", KeyAlgorithm.EC_P384)
    raw = (tmp_path / "store" / f"{handle.key_id}.key").read_bytes()
    document = json.loads(raw)
    assert "private_key" not in document
    assert set(document["sealed_private_key"]) == {"nonce", "ciphertext"}
    assert PASSPHRASE not in raw


@pytest.mark.parametrize("mode", [0o750, 0o705, 0o777])
def test_open_directory_refused(tmp_path: Path, mode: int) -> None:
    directory = tmp_path / "store"
    directory.mkdir(mode=0o700)
    directory.chmod(mode)
    with pytest.raises(KeyStoreError, match="0700"):
        _create(directory)
    directory.chmod(0o700)
    _create(directory)
    directory.chmod(mode)
    with pytest.raises(KeyStoreError, match="0700"):
        SoftwareKeyStore("test-store", directory).open(PASSPHRASE)


def test_non_empty_directory_refused(tmp_path: Path) -> None:
    directory = tmp_path / "store"
    directory.mkdir(mode=0o700)
    (directory / "stray").write_text("x")
    with pytest.raises(KeyStoreError, match="not empty"):
        _create(directory)


def test_missing_store(tmp_path: Path) -> None:
    with pytest.raises(KeyStoreError):
        SoftwareKeyStore("test-store", tmp_path / "nowhere").open(PASSPHRASE)
    (tmp_path / "empty").mkdir(mode=0o700)
    with pytest.raises(KeyStoreError, match="no key store"):
        SoftwareKeyStore("test-store", tmp_path / "empty").open(PASSPHRASE)


def test_store_name_must_match(tmp_path: Path) -> None:
    _create(tmp_path / "store")
    with pytest.raises(KeyStoreError, match="holds key store 'test-store'"):
        SoftwareKeyStore("other", tmp_path / "store").open(PASSPHRASE)


def test_not_a_store(tmp_path: Path) -> None:
    directory = tmp_path / "store"
    directory.mkdir(mode=0o700)
    (directory / "keystore.json").write_text("{not json")
    with pytest.raises(KeyStoreError, match="not valid JSON"):
        SoftwareKeyStore("test-store", directory).open(PASSPHRASE)
    (directory / "keystore.json").write_text('{"format": "something else"}')
    with pytest.raises(KeyStoreError, match="not a version 1"):
        SoftwareKeyStore("test-store", directory).open(PASSPHRASE)


# Tampering: the store refuses to open rather than use an altered key.


@pytest.fixture
def sealed(tmp_path: Path) -> tuple[Path, KeyHandle, KeyHandle]:
    store = _create(tmp_path / "store")
    with store.session(PASSPHRASE):
        first = store.generate_key("first", KeyAlgorithm.EC_P384)
        second = store.generate_key("second", KeyAlgorithm.EC_P384)
    return tmp_path / "store", first, second


def _edit(path: Path, **changes: object) -> None:
    document = json.loads(path.read_text())
    document.update(changes)
    path.write_text(json.dumps(document))


@pytest.mark.parametrize(
    "changes",
    [
        {"label": "renamed"},
        {"algorithm": "ec-p521"},
        {"algorithm": "rsa-2048"},
        {"store": "elsewhere"},
        {"key_id": "11" * 16},
        {"version": 2},
    ],
    ids=str,
)
def test_altered_metadata_detected(
    sealed: tuple[Path, KeyHandle, KeyHandle], changes: dict[str, object]
) -> None:
    directory, first, _ = sealed
    _edit(directory / f"{first.key_id}.key", **changes)
    with pytest.raises(CorruptKeyError):
        SoftwareKeyStore("test-store", directory).open(PASSPHRASE)


def test_swapped_ciphertext_detected(sealed: tuple[Path, KeyHandle, KeyHandle]) -> None:
    directory, first, second = sealed
    other = json.loads((directory / f"{second.key_id}.key").read_text())
    _edit(directory / f"{first.key_id}.key", sealed_private_key=other["sealed_private_key"])
    with pytest.raises(CorruptKeyError, match="altered"):
        SoftwareKeyStore("test-store", directory).open(PASSPHRASE)


def test_swapped_public_key_detected(sealed: tuple[Path, KeyHandle, KeyHandle]) -> None:
    directory, first, second = sealed
    other = json.loads((directory / f"{second.key_id}.key").read_text())
    _edit(directory / f"{first.key_id}.key", public_key=other["public_key"])
    with pytest.raises(CorruptKeyError):
        SoftwareKeyStore("test-store", directory).open(PASSPHRASE)


def test_unsealed_key_in_protected_store_refused(sealed: tuple[Path, KeyHandle, KeyHandle]) -> None:
    directory, first, _ = sealed
    pkcs8 = ec.generate_private_key(ec.SECP384R1()).private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    _edit(directory / f"{first.key_id}.key", private_key=base64.b64encode(pkcs8).decode())
    with pytest.raises(CorruptKeyError, match="unsealed"):
        SoftwareKeyStore("test-store", directory).open(PASSPHRASE)


def test_downgrade_to_demo_store_refused(sealed: tuple[Path, KeyHandle, KeyHandle]) -> None:
    directory, _, _ = sealed
    _edit(directory / "keystore.json", protection="none")
    with pytest.raises(UnprotectedStoreError):
        SoftwareKeyStore("test-store", directory).open(None)
    with pytest.raises(CorruptKeyError, match="sealed"):
        SoftwareKeyStore("test-store", directory, demo=True).open(None)


def test_altered_store_metadata_detected(sealed: tuple[Path, KeyHandle, KeyHandle]) -> None:
    directory, _, _ = sealed
    metadata = json.loads((directory / "keystore.json").read_text())
    metadata["kdf"]["salt"] = base64.b64encode(b"\x00" * 16).decode()
    (directory / "keystore.json").write_text(json.dumps(metadata))
    with pytest.raises(WrongSecretError):
        SoftwareKeyStore("test-store", directory).open(PASSPHRASE)


def test_key_file_must_be_private(sealed: tuple[Path, KeyHandle, KeyHandle]) -> None:
    directory, first, _ = sealed
    (directory / f"{first.key_id}.key").chmod(0o644)
    with pytest.raises(CorruptKeyError, match="0600"):
        SoftwareKeyStore("test-store", directory).open(PASSPHRASE)


def test_garbage_key_file(sealed: tuple[Path, KeyHandle, KeyHandle]) -> None:
    directory, first, _ = sealed
    (directory / f"{first.key_id}.key").write_text("garbage")
    with pytest.raises(CorruptKeyError, match="not a valid key file"):
        SoftwareKeyStore("test-store", directory).open(PASSPHRASE)


# The floor holds even for a key planted in a store.


def _plant(directory: Path, private: object, algorithm: str) -> None:
    assert isinstance(private, ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey)
    key_id = "ab" * 16
    public = private.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    pkcs8 = private.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    path = directory / f"{key_id}.key"
    path.write_text(
        json.dumps(
            {
                "format": "aineca-software-key",
                "version": 1,
                "store": "test-store",
                "key_id": key_id,
                "label": "planted",
                "algorithm": algorithm,
                "public_key": base64.b64encode(public).decode(),
                "private_key": base64.b64encode(pkcs8).decode(),
            }
        )
    )
    path.chmod(0o600)


@pytest.mark.parametrize(
    ("make", "claimed", "message"),
    [
        (lambda: ec.generate_private_key(ec.SECP256R1()), "ec-p384", "below the floor"),
        (
            lambda: rsa.generate_private_key(public_exponent=65537, key_size=2048),
            "rsa-3072",
            "below the floor",
        ),
        (lambda: ec.generate_private_key(ec.SECP521R1()), "ec-p384", "metadata describes"),
    ],
    ids=["p256", "rsa2048", "p521-as-p384"],
)
def test_planted_key_refused(tmp_path: Path, make: object, claimed: str, message: str) -> None:
    _create(tmp_path / "store", None, demo=True)
    assert callable(make)
    _plant(tmp_path / "store", make(), claimed)
    with pytest.raises(CorruptKeyError, match=message):
        SoftwareKeyStore("test-store", tmp_path / "store", demo=True).open(None)


def test_reopening_replaces_the_session(tmp_path: Path) -> None:
    store = _create(tmp_path / "store")
    store.open(PASSPHRASE)
    handle = store.generate_key("root", KeyAlgorithm.ML_DSA_87)
    store.open(PASSPHRASE)
    assert store.list_keys() == [handle]
    with pytest.raises(WrongSecretError):
        store.open(b"wrong horse battery staple")
    assert not store.is_open


def test_planted_ed25519_key_refused(tmp_path: Path) -> None:
    _create(tmp_path / "store", None, demo=True)
    key_id = "cd" * 16
    private = ed25519.Ed25519PrivateKey.generate()
    pkcs8 = private.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    path = tmp_path / "store" / f"{key_id}.key"
    document = {
        "format": "aineca-software-key",
        "version": 1,
        "store": "test-store",
        "key_id": key_id,
        "label": "planted",
        "algorithm": "ec-p384",
        "public_key": base64.b64encode(b"x").decode(),
        "private_key": base64.b64encode(pkcs8).decode(),
    }
    path.write_text(json.dumps(document))
    path.chmod(0o600)
    with pytest.raises(CorruptKeyError, match="Ed25519"):
        SoftwareKeyStore("test-store", tmp_path / "store", demo=True).open(None)
    document["private_key"] = base64.b64encode(b"not a key").decode()
    path.write_text(json.dumps(document))
    with pytest.raises(CorruptKeyError, match="readable private key"):
        SoftwareKeyStore("test-store", tmp_path / "store", demo=True).open(None)
    document["private_key"] = 42
    path.write_text(json.dumps(document))
    with pytest.raises(CorruptKeyError, match="not a valid key file"):
        SoftwareKeyStore("test-store", tmp_path / "store", demo=True).open(None)


def test_store_path_must_be_a_directory(tmp_path: Path) -> None:
    (tmp_path / "file").write_text("x")
    with pytest.raises(KeyStoreError, match="not a directory"):
        SoftwareKeyStore("test-store", tmp_path / "file").open(PASSPHRASE)


def test_key_files_reach_the_disk_before_they_count(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Written, then synced, then renamed: a crash leaves the old file or the new one."""
    import os

    from aineca.keystore import software

    synced: list[str] = []
    real = os.fsync

    def fsync(descriptor: int) -> None:
        synced.append(str(Path(f"/proc/self/fd/{descriptor}").readlink()))
        real(descriptor)

    target = tmp_path / "key.json"
    with monkeypatch.context() as patch:
        patch.setattr(software.os, "fsync", fsync)
        software._write_private(target, b"{}")
    file, directory = synced
    assert Path(file).name.endswith(".tmp")
    assert Path(file).parent == tmp_path
    assert directory == str(tmp_path)
    assert target.read_bytes() == b"{}"


# Changing the passphrase (ADR 0022)

NEW = b"a new passphrase, long enough too"


def _with_keys(directory: Path, count: int = 2) -> list[tuple[KeyHandle, bytes]]:
    store = _create(directory)
    store.open(PASSPHRASE)
    keys = [store.generate_key(f"key-{n}", KeyAlgorithm.EC_P384) for n in range(count)]
    found = [(key, store.public_key(key)) for key in keys]
    store.close()
    return found


def test_a_new_passphrase_opens_the_same_keys(tmp_path: Path) -> None:
    keys = _with_keys(tmp_path / "store")
    store = SoftwareKeyStore("test-store", tmp_path / "store")
    salt = json.loads((tmp_path / "store" / "keystore.json").read_text())["kdf"]["salt"]
    assert store.change_passphrase(PASSPHRASE, NEW, kdf=FAST) == len(keys)
    assert json.loads((tmp_path / "store" / "keystore.json").read_text())["kdf"]["salt"] != salt
    assert not (tmp_path / "store" / "keystore.json.previous").exists()
    with pytest.raises(WrongSecretError):
        store.open(PASSPHRASE)
    store.open(NEW)
    assert [(key, store.public_key(key)) for key, _public in keys] == keys
    assert store.sign(keys[0][0], b"data", SignatureMechanism.ECDSA_SHA384)


@pytest.mark.parametrize(
    ("old", "new", "error"),
    [
        (b"a wrong passphrase, long enough", NEW, WrongSecretError),
        (PASSPHRASE, b"too short", WeakSecretError),
        (PASSPHRASE, PASSPHRASE, KeyStoreError),
    ],
)
def test_a_change_that_cannot_be_made_changes_nothing(
    tmp_path: Path, old: bytes, new: bytes, error: type[Exception]
) -> None:
    _with_keys(tmp_path / "store")
    before = {p.name: p.read_bytes() for p in (tmp_path / "store").iterdir()}
    with pytest.raises(error):
        SoftwareKeyStore("test-store", tmp_path / "store").change_passphrase(old, new, kdf=FAST)
    assert {p.name: p.read_bytes() for p in (tmp_path / "store").iterdir()} == before


def test_a_damaged_key_stops_the_change_before_it_starts(tmp_path: Path) -> None:
    keys = _with_keys(tmp_path / "store")
    path = tmp_path / "store" / f"{keys[1][0].key_id}.key"
    document = json.loads(path.read_text())
    document["label"] = "changed"
    path.write_text(json.dumps(document))
    before = (tmp_path / "store" / "keystore.json").read_bytes()
    with pytest.raises(CorruptKeyError):
        SoftwareKeyStore("test-store", tmp_path / "store").change_passphrase(
            PASSPHRASE, NEW, kdf=FAST
        )
    assert (tmp_path / "store" / "keystore.json").read_bytes() == before
    assert not (tmp_path / "store" / "keystore.json.previous").exists()


@pytest.mark.parametrize("stop_after", [0, 1])
def test_an_interrupted_change_is_finished_by_running_it_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stop_after: int
) -> None:
    keys = _with_keys(tmp_path / "store", 3)
    store = SoftwareKeyStore("test-store", tmp_path / "store")
    real = SoftwareKeyStore._write_key
    written = []

    def failing(self: SoftwareKeyStore, *args: object) -> None:
        if len(written) == stop_after:
            raise OSError("the machine stopped")
        written.append(args)
        real(self, *args)  # type: ignore[arg-type]

    monkeypatch.setattr(SoftwareKeyStore, "_write_key", failing)
    with pytest.raises(OSError, match="stopped"):
        store.change_passphrase(PASSPHRASE, NEW, kdf=FAST)
    monkeypatch.undo()
    for secret in (PASSPHRASE, NEW):
        with pytest.raises(KeyStoreError, match="interrupted"):
            store.open(secret)
    if stop_after:
        with pytest.raises(WrongSecretError, match="not the one of the interrupted change"):
            store.change_passphrase(PASSPHRASE, b"yet another passphrase, long", kdf=FAST)
    assert store.change_passphrase(PASSPHRASE, NEW, kdf=FAST) == len(keys)
    store.open(NEW)
    assert [(key, store.public_key(key)) for key, _public in keys] == keys


def test_an_interruption_before_the_new_metadata_starts_again(tmp_path: Path) -> None:
    keys = _with_keys(tmp_path / "store")
    directory = tmp_path / "store"
    (directory / "keystore.json.previous").write_bytes((directory / "keystore.json").read_bytes())
    (directory / "keystore.json.previous").chmod(0o600)
    store = SoftwareKeyStore("test-store", directory)
    assert store.change_passphrase(PASSPHRASE, NEW, kdf=FAST) == len(keys)
    store.open(NEW)
    assert len(store.list_keys()) == len(keys)


def test_a_store_opened_before_the_change_writes_no_key(tmp_path: Path) -> None:
    _with_keys(tmp_path / "store")
    opened = SoftwareKeyStore("test-store", tmp_path / "store")
    opened.open(PASSPHRASE)
    SoftwareKeyStore("test-store", tmp_path / "store").change_passphrase(PASSPHRASE, NEW, kdf=FAST)
    with pytest.raises(KeyStoreError, match="changed since it was opened"):
        opened.generate_key("late", KeyAlgorithm.EC_P384)
    with pytest.raises(KeyStoreError, match="close"):
        opened.change_passphrase(NEW, PASSPHRASE, kdf=FAST)
    opened.close()
    opened.open(NEW)
    assert len(opened.list_keys()) == 2


def test_a_demo_store_has_no_passphrase_to_change(tmp_path: Path) -> None:
    _create(tmp_path / "store", None, demo=True)
    store = SoftwareKeyStore("test-store", tmp_path / "store", demo=True)
    with pytest.raises(UnprotectedStoreError):
        store.change_passphrase(PASSPHRASE, NEW, kdf=FAST)


def test_copies_left_by_a_stopped_write_are_removed(tmp_path: Path) -> None:
    keys = _with_keys(tmp_path / "store")
    directory = tmp_path / "store"
    left = directory / f".{keys[0][0].key_id}.key.0123abcd.tmp"
    left.write_bytes((directory / f"{keys[0][0].key_id}.key").read_bytes())
    SoftwareKeyStore("test-store", directory).change_passphrase(PASSPHRASE, NEW, kdf=FAST)
    assert not left.exists()
    left.write_bytes(b"{}")
    store = SoftwareKeyStore("test-store", directory)
    store.open(NEW)
    store.destroy_key(keys[0][0], confirm=keys[0][0].key_id, reason="tests", audit=RecordingAudit())
    assert not left.exists()


@pytest.mark.parametrize("step", ["open", "generate", "change", "destroy"])
def test_the_store_waits_for_another_process(tmp_path: Path, step: str) -> None:
    keys = _with_keys(tmp_path / "store", 1)
    store = SoftwareKeyStore("test-store", tmp_path / "store")
    if step in {"generate", "destroy"}:
        store.open(PASSPHRASE)
    actions = {
        "open": lambda: store.open(PASSPHRASE),
        "generate": lambda: store.generate_key("late", KeyAlgorithm.EC_P384),
        "change": lambda: store.change_passphrase(PASSPHRASE, NEW, kdf=FAST),
        "destroy": lambda: store.destroy_key(
            keys[0][0], confirm=keys[0][0].key_id, reason="tests", audit=RecordingAudit()
        ),
    }
    descriptor = os.open(tmp_path / "store", os.O_RDONLY | os.O_DIRECTORY)
    fcntl.flock(descriptor, fcntl.LOCK_EX)
    done = threading.Event()

    def run() -> None:
        actions[step]()
        done.set()

    worker = threading.Thread(target=run)
    worker.start()
    try:
        assert not done.wait(0.5)
    finally:
        os.close(descriptor)
    worker.join(30)
    assert done.is_set()
