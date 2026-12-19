# SPDX-License-Identifier: GPL-3.0-or-later
"""The aineca-signer ceremonies, from the command line, on both backends."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import textwrap
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from aineca import revocation
from aineca.keystore.software import Argon2Parameters, SoftwareKeyStore
from aineca.logjson import JsonFormatter
from aineca.profiles import ca
from aineca.signer import certificates as certs
from aineca.signer import configs, service, stores
from aineca.signer import main as signer_main
from tests.softhsm import PIN, SoftHsm, softhsm

__all__ = ["softhsm"]  # the session fixture, imported for pytest

SECRET = "correct horse battery staple"

Run = Callable[..., tuple[int, str, str]]


@pytest.fixture(autouse=True)
def _fast_kdf(monkeypatch: pytest.MonkeyPatch) -> None:
    """Create stores with the cheapest Argon2id parameters the store accepts."""
    create = SoftwareKeyStore.create.__func__  # type: ignore[attr-defined]

    def fast(cls: type[SoftwareKeyStore], *args: object, **kwargs: object) -> object:
        kwargs.setdefault("kdf", Argon2Parameters(iterations=3, memory_kib=65536, lanes=1))
        return create(cls, *args, **kwargs)

    monkeypatch.setattr(SoftwareKeyStore, "create", classmethod(fast))
    change = SoftwareKeyStore.change_passphrase

    def fast_change(self: SoftwareKeyStore, old: bytes, new: bytes, **kwargs: object) -> int:
        kwargs.setdefault("kdf", Argon2Parameters(iterations=3, memory_kib=65536, lanes=1))
        return change(self, old, new, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(SoftwareKeyStore, "change_passphrase", fast_change)


def _setup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, tables: str, *, demo: bool = False
) -> Path:
    secret = tmp_path / "secret"
    secret.write_text(SECRET + "\n")
    config = tmp_path / "aineca.toml"
    config.write_text(
        f'demo_mode = {str(demo).lower()}\naudit_syslog = "off"\n'
        + tables.format(dir=tmp_path, secret=secret)
    )
    for name in list(os.environ):
        if name.startswith("AINECA_") or name == "CREDENTIALS_DIRECTORY":
            monkeypatch.delenv(name)
    monkeypatch.setenv("AINECA_CONFIG", str(config))
    return tmp_path / "events.jsonl"


@pytest.fixture
def run(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> Run:
    def run(*argv: str) -> tuple[int, str, str]:
        status = signer_main.main(["--audit-log", str(tmp_path / "events.jsonl"), *argv])
        out, err = capsys.readouterr()
        return status, out, err

    return run


def _ok(result: tuple[int, str, str]) -> str:
    status, out, err = result
    assert status == 0, err
    return out


def _printed(out: str, name: str) -> str:
    """Read one value from a ceremony record."""
    return next(line.split()[-1] for line in out.splitlines() if line.startswith(name + " "))


def _sha256(pem: Path) -> str:
    request = x509.load_pem_x509_csr(pem.read_bytes())
    return hashlib.sha256(request.public_bytes(serialization.Encoding.DER)).hexdigest()


def _events(path: Path) -> list[dict[str, str]]:
    return [json.loads(line) for line in path.read_text().splitlines()]


SOFTWARE_STORES = """
[keystores.root-p384]
backend = "software"
directory = "{dir}/root-p384"
secret_file = "{secret}"

[keystores.root-mldsa]
backend = "software"
directory = "{dir}/root-mldsa"
secret_file = "{secret}"

[keystores.issuing]
backend = "software"
directory = "{dir}/issuing"
secret_file = "{secret}"
"""


def test_parallel_hierarchies_ceremony(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run: Run
) -> None:
    """Offline roots in their own stores, both issuing CAs in the online store."""
    events = _setup(tmp_path, monkeypatch, SOFTWARE_STORES)
    for store in ("root-p384", "root-mldsa", "issuing"):
        _ok(run("init-store", store))
    for store, label, algorithm in (
        ("root-p384", "root-p384-2026", "ec-p384"),
        ("root-mldsa", "root-mldsa-2026", "ml-dsa-87"),
        ("issuing", "issuing-p384", "ec-p384"),
        ("issuing", "issuing-mldsa", "ml-dsa-87"),
    ):
        assert f"label              {label}" in _ok(run("generate-key", store, label, algorithm))
    for hierarchy in ("p384", "mldsa"):
        root, request, sub = (
            tmp_path / f"{part}-{hierarchy}.pem" for part in ("root", "req", "sub")
        )
        _ok(
            run(
                "create-root",
                f"root-{hierarchy}",
                f"root-{hierarchy}-2026",
                "--subject",
                f"CN=Root {hierarchy},O=AINECA,C=FR",
                "--out",
                str(root),
            )
        )
        made = _ok(
            run(
                "create-request",
                "issuing",
                f"issuing-{hierarchy}",
                "--subject",
                f"CN=Issuing {hierarchy},O=AINECA,C=FR",
                "--out",
                str(request),
            )
        )
        out = _ok(
            run(
                "sign-subordinate",
                f"root-{hierarchy}",
                f"root-{hierarchy}-2026",
                "--issuer",
                str(root),
                "--request",
                str(request),
                "--request-sha256",
                _printed(made, "request sha256"),
                "--out",
                str(sub),
            )
        )
        root_cert = x509.load_pem_x509_certificate(root.read_bytes())
        sub_cert = x509.load_pem_x509_certificate(sub.read_bytes())
        sub_cert.verify_directly_issued_by(root_cert)
        assert f"subject             CN=Issuing {hierarchy},O=AINECA,C=FR" in out
        assert oct(sub.stat().st_mode & 0o777) == "0o644"
    status, _, err = run(
        "sign-subordinate",
        "root-p384",
        "root-p384-2026",
        "--issuer",
        str(tmp_path / "root-p384.pem"),
        "--request",
        str(tmp_path / "req-mldsa.pem"),
        "--request-sha256",
        _sha256(tmp_path / "req-mldsa.pem"),
        "--out",
        str(tmp_path / "mixed.pem"),
    )
    assert status == 1
    assert "classical CA cannot certify a ml-dsa-87 key" in err
    assert not (tmp_path / "mixed.pem").exists()
    assert _events(events)[-1]["outcome"] == "failed"  # the refused certificate
    actions = [event["action"] for event in _events(events) if event["outcome"] == "done"]
    assert actions.count("keystore.create") == 3
    assert actions.count("key.generate") == 4
    assert actions.count("ca.create-root") == 2
    assert actions.count("ca.create-request") == 2
    assert actions.count("ca.sign-subordinate") == 2
    assert oct(events.stat().st_mode & 0o777) == "0o600"


ONE_STORE = """
[keystores.ca]
backend = "software"
directory = "{dir}/ca"
secret_file = "{secret}"
"""


@pytest.fixture
def one_store(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run: Run) -> Path:
    events = _setup(tmp_path, monkeypatch, ONE_STORE)
    _ok(run("init-store", "ca"))
    _ok(run("generate-key", "ca", "root", "ec-p384"))
    return events


def test_outputs_are_never_overwritten(tmp_path: Path, one_store: Path, run: Run) -> None:
    out = tmp_path / "root.pem"
    out.write_text("keep me")
    status, _, err = run("create-root", "ca", "root", "--subject", "CN=Root", "--out", str(out))
    assert status == 1
    assert "exists" in err
    assert out.read_text() == "keep me"
    # Nothing was signed for it, nor asked for in the key event log.
    assert not any(e["action"] == "ca.create-root" for e in _events(one_store))


def test_a_failed_step_leaves_no_output(
    tmp_path: Path, one_store: Path, monkeypatch: pytest.MonkeyPatch, run: Run
) -> None:
    def fail(*_args: object) -> None:
        raise certs.CertificateError("refused")

    monkeypatch.setattr(certs, "create_root", fail)
    out = tmp_path / "root.pem"
    status, _, err = run("create-root", "ca", "root", "--subject", "CN=Root", "--out", str(out))
    assert status == 1
    assert "refused" in err
    assert not out.exists()


def test_a_full_disk_is_recorded_as_the_step_failing(
    tmp_path: Path, one_store: Path, monkeypatch: pytest.MonkeyPatch, run: Run
) -> None:
    out = tmp_path / "root.pem"
    real_fsync = os.fsync

    def full(descriptor: int) -> None:
        # Only the certificate's file: the key event log is written as usual.
        if Path(f"/proc/self/fd/{descriptor}").readlink() == out:
            raise OSError(28, "No space left on device")
        real_fsync(descriptor)

    monkeypatch.setattr(os, "fsync", full)
    status, _, _err = run("create-root", "ca", "root", "--subject", "CN=Root", "--out", str(out))
    assert status != 0
    assert not out.exists()
    steps = [e["outcome"] for e in _events(one_store) if e["action"] == "ca.create-root"]
    assert steps == ["requested", "failed"]


def test_keys_are_found_by_id_or_unique_label(one_store: Path, run: Run) -> None:
    _ok(run("generate-key", "ca", "twin", "ec-p384"))
    _ok(run("generate-key", "ca", "twin", "ml-dsa-65"))
    listing = _ok(run("list-keys", "ca")).splitlines()
    assert len(listing) == 3
    status, _, err = run("destroy-key", "ca", "twin", "--reason", "test", "--confirm", "x")
    assert status == 1
    assert "2 keys are labelled 'twin'" in err
    status, _, err = run("destroy-key", "ca", "nothing", "--reason", "test", "--confirm", "x")
    assert "no key 'nothing'" in err


def test_destroy_key_asks_for_the_key_id(
    one_store: Path, run: Run, monkeypatch: pytest.MonkeyPatch
) -> None:
    key_id = _ok(run("list-keys", "ca")).split()[0]
    monkeypatch.setattr("builtins.input", lambda _prompt: "wrong")
    status, _, err = run("destroy-key", "ca", "root", "--reason", "rehearsal")
    assert status == 1
    assert "confirm" in err
    monkeypatch.setattr("builtins.input", lambda _prompt: key_id + "\n")
    assert f"key {key_id} destroyed" in _ok(
        run("destroy-key", "ca", "root", "--reason", "rehearsal")
    )
    assert _ok(run("list-keys", "ca")) == ""
    destroy = [e for e in _events(one_store) if e["action"].startswith("key.destroy")]
    assert [e["outcome"] for e in destroy] == ["requested", "done"]
    assert destroy[0]["details"]["reason"] == "rehearsal"
    assert destroy[0]["target"] == f"key:ca/{key_id}"


def test_passphrase_is_prompted_without_a_secret_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run: Run
) -> None:
    _setup(tmp_path, monkeypatch, '[keystores.ca]\nbackend = "software"\ndirectory = "{dir}/ca"\n')
    answers = iter([SECRET, SECRET + "!"])
    monkeypatch.setattr("getpass.getpass", lambda _prompt: next(answers))
    status, _, err = run("init-store", "ca")
    assert status == 1
    assert "differ" in err
    monkeypatch.setattr("getpass.getpass", lambda _prompt: SECRET)
    _ok(run("init-store", "ca"))
    _ok(run("generate-key", "ca", "root", "ec-p384"))
    monkeypatch.setattr("getpass.getpass", lambda _prompt: "wrong passphrase, long enough")
    status, _, err = run("list-keys", "ca")
    assert status == 1
    assert "wrong passphrase" in err


def test_systemd_credential_wins(
    tmp_path: Path, one_store: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    credentials = tmp_path / "credentials"
    credentials.mkdir()
    (credentials / stores.CREDENTIAL).write_bytes(b"from systemd")
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(credentials))
    config = stores.parse({"ca": {"backend": "software", "secret_file": str(tmp_path / "secret")}})[
        "ca"
    ]
    assert stores.read_secret(config) == b"from systemd"
    monkeypatch.delenv("CREDENTIALS_DIRECTORY")
    assert stores.read_secret(config) == SECRET.encode()
    missing = stores.parse({"ca": {"backend": "software", "secret_file": str(tmp_path / "none")}})[
        "ca"
    ]
    with pytest.raises(stores.StoreConfigError, match="does not exist"):
        stores.read_secret(missing)
    assert stores.read_secret(stores.parse({"ca": {"backend": "software"}})["ca"]) is None


@pytest.mark.parametrize(
    ("tables", "message"),
    [
        ({"Bad_Name": {"backend": "software"}}, "lower-case"),
        ({"ca": {"backend": "file"}}, "backend must be"),
        ({"ca": {"backend": "software", "pin": "1234"}}, "unknown keys"),
        ({"ca": {"backend": "pkcs11", "module": "/p11.so"}}, "token_label"),
        ({"ca": {"backend": "software", "directory": ""}}, "directory"),
    ],
)
def test_store_tables_are_checked(tables: dict[str, dict[str, str]], message: str) -> None:
    with pytest.raises(stores.StoreConfigError, match=message):
        stores.parse(tables)


def test_errors_follow_the_locale(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run: Run
) -> None:
    _setup(tmp_path, monkeypatch, ONE_STORE)
    monkeypatch.setenv("LANGUAGE", "fr")
    status, _, err = run("list-keys", "other")
    assert status == 1
    assert "pas de table [keystores.other] dans la configuration" in err
    missing = str(tmp_path / "none.pem")
    status, _, err = run(
        "sign-subordinate",
        "ca",
        "k",
        "--issuer",
        missing,
        "--request",
        missing,
        "--request-sha256",
        "0" * 64,
        "--out",
        str(tmp_path / "out.pem"),
    )
    assert status == 1
    assert "impossible de lire" in err
    monkeypatch.setenv("LANGUAGE", "en")
    status, _, err = run("list-keys", "other")
    assert "no [keystores.other] table in the configuration" in err


def test_software_store_defaults_to_the_state_directory() -> None:
    config = stores.parse({"ca": {"backend": "software"}})["ca"]
    assert config.directory == stores.STATE_DIRECTORY / "ca"


def test_unknown_store_and_bad_configuration(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run: Run
) -> None:
    _setup(tmp_path, monkeypatch, ONE_STORE)
    status, _, err = run("list-keys", "other")
    assert status == 1
    assert "no [keystores.other] table" in err
    _setup(tmp_path, monkeypatch, '[keystores.ca]\nbackend = "tape"\n')
    status, _, err = run("list-keys", "ca")
    assert "backend must be" in err


def test_no_passphrase_needs_demo_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run: Run
) -> None:
    tables = '[keystores.demo]\nbackend = "software"\ndirectory = "{dir}/demo"\n'
    _setup(tmp_path, monkeypatch, tables)
    status, _, err = run("init-store", "demo", "--no-passphrase")
    assert status == 1
    assert "demo mode" in err
    _setup(tmp_path, monkeypatch, tables, demo=True)
    _ok(run("init-store", "demo", "--no-passphrase"))
    _ok(run("generate-key", "demo", "root", "ml-dsa-87"))
    assert "ml-dsa-87" in _ok(run("list-keys", "demo"))


def test_serve_refuses_to_start_without_its_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run: Run
) -> None:
    _setup(tmp_path, monkeypatch, '[keystores.ca]\nbackend = "software"\ndirectory = "{dir}/ca"\n')
    monkeypatch.setenv("AINECA_SECRET_KEY", "a-test-secret-of-at-least-32-bytes")
    status, _, err = run("serve", "ca")
    assert status == 1
    assert "keystore-secret credential" in err


def test_serve_refuses_a_damaged_store(
    tmp_path: Path, one_store: Path, monkeypatch: pytest.MonkeyPatch, run: Run
) -> None:
    monkeypatch.setenv("AINECA_SECRET_KEY", "a-test-secret-of-at-least-32-bytes")
    monkeypatch.setattr(signer_main, "check_closed", lambda _url: None)
    key_file = next((tmp_path / "ca").glob("*.key"))
    document = json.loads(key_file.read_text())
    document["label"] = "renamed"
    key_file.write_text(json.dumps(document))
    status, _, err = run("serve", "ca")
    assert status == 1
    assert "key store ca" in err


def test_serve_refuses_an_open_valkey(
    tmp_path: Path, one_store: Path, monkeypatch: pytest.MonkeyPatch, run: Run
) -> None:
    from redis import Redis

    monkeypatch.setenv("AINECA_SECRET_KEY", "a-test-secret-of-at-least-32-bytes")
    monkeypatch.setattr(Redis, "ping", lambda self: True)
    # An open Valkey without depending on one running here.
    monkeypatch.setattr(Redis, "set", lambda self, *_a, **_k: True)
    monkeypatch.setattr(signer_main, "SignerWorker", lambda *_a, **_k: pytest.fail("started"))
    status, _, err = run("serve", "ca")
    assert status == 1
    assert "Valkey runs commands for anyone" in err
    # The service logs JSON lines; a ceremony, plain text for a person.
    formatters = [h.formatter for h in logging.getLogger().handlers]
    assert any(isinstance(f, JsonFormatter) and f.service == "aineca-signer@ca" for f in formatters)


def test_serve_attaches_the_open_store(
    tmp_path: Path, one_store: Path, monkeypatch: pytest.MonkeyPatch, run: Run
) -> None:
    monkeypatch.setenv("AINECA_SECRET_KEY", "a-test-secret-of-at-least-32-bytes")
    seen: list[str] = []

    class Worker:
        def __init__(self, queues: list[str], **_kwargs: object) -> None:
            seen.extend(queues)

        def work(self, **_kwargs: object) -> None:
            store = service.current_store()
            seen.append(store.list_keys()[0].label)

    monkeypatch.setattr(signer_main, "SignerWorker", Worker)
    monkeypatch.setattr("aineca.jobs.get_redis", lambda: None)
    monkeypatch.setattr(signer_main, "check_closed", lambda _url: None)
    _ok(run("serve", "ca"))
    assert seen == ["signer:ca", "root"]
    with pytest.raises(Exception, match="no open key store"):
        service.current_store()


def test_serve_closes_the_store_when_it_cannot_start(
    tmp_path: Path, one_store: Path, monkeypatch: pytest.MonkeyPatch, run: Run
) -> None:
    monkeypatch.setenv("AINECA_SECRET_KEY", "a-test-secret-of-at-least-32-bytes")
    monkeypatch.setattr(signer_main, "check_closed", lambda _url: None)
    built: list[Any] = []
    real_build = signer_main.build

    def keep(*args: Any, **kwargs: Any) -> Any:
        built.append(real_build(*args, **kwargs))
        return built[-1]

    def fail(*_args: object) -> None:
        raise RuntimeError("cannot start")

    monkeypatch.setattr(signer_main, "build", keep)
    monkeypatch.setattr(signer_main, "warn_about_roles", fail)
    with pytest.raises(RuntimeError, match="cannot start"):
        run("serve", "ca")
    assert not built[0].is_open


def test_serve_refuses_another_schema(
    tmp_path: Path, one_store: Path, monkeypatch: pytest.MonkeyPatch, run: Run
) -> None:
    """Before its keys are open: started at boot while migrations wait, it waits too."""
    from aineca import schema

    monkeypatch.setenv("AINECA_SECRET_KEY", "a-test-secret-of-at-least-32-bytes")
    monkeypatch.setenv("AINECA_DATABASE_URL", "postgresql+psycopg://aineca@/aineca")
    monkeypatch.setattr(signer_main, "check_closed", lambda _url: None)
    monkeypatch.setattr(signer_main, "SignerWorker", lambda *_a, **_k: pytest.fail("started"))
    monkeypatch.setattr(
        schema,
        "read",
        lambda _e: schema.Schema(frozenset({"0001"}), frozenset({"9999"}), frozenset()),
    )
    monkeypatch.setattr(
        "aineca.keystore.software.SoftwareKeyStore.open",
        lambda *_a: pytest.fail("the store was opened"),
    )
    status, _, err = run("serve", "ca")
    assert status == 1
    assert "key store ca: the database is at 0001; this version needs 9999" in err


@pytest.mark.parametrize(
    ("state", "audit", "warned"), [(False, "ca", 1), (True, "ca", 0), (False, "other", 0)]
)
def test_serve_says_when_the_audit_signer_has_no_state_directory(  # noqa: PLR0917
    tmp_path: Path,
    one_store: Path,
    monkeypatch: pytest.MonkeyPatch,
    run: Run,
    caplog: pytest.LogCaptureFixture,
    state: bool,
    audit: str,
    warned: int,
) -> None:
    monkeypatch.setenv("AINECA_SECRET_KEY", "a-test-secret-of-at-least-32-bytes")
    monkeypatch.setenv("AINECA_AUDIT_KEYSTORE", audit)
    if state:
        monkeypatch.setenv("STATE_DIRECTORY", str(tmp_path))
    else:
        monkeypatch.delenv("STATE_DIRECTORY", raising=False)

    class Worker:
        def __init__(self, queues: list[str], **_kwargs: object) -> None:
            pass

        def work(self, **_kwargs: object) -> None:
            pass

    monkeypatch.setattr(signer_main, "SignerWorker", Worker)
    monkeypatch.setattr("aineca.jobs.get_redis", lambda: None)
    monkeypatch.setattr(signer_main, "check_closed", lambda _url: None)
    with caplog.at_level("WARNING", logger="aineca.signer"):
        _ok(run("serve", "ca"))
    said = [r for r in caplog.records if "no state directory" in r.getMessage()]
    assert len(said) == warned


def test_a_command_reads_its_store_own_settings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run: Run
) -> None:
    """Without AINECA_CONFIG, a ceremony reads /etc/aineca-signer/<store>.toml."""
    _setup(tmp_path, monkeypatch, ONE_STORE)
    own = tmp_path / "signers"
    own.mkdir()
    (own / "ca.toml").write_text((tmp_path / "aineca.toml").read_text())
    (tmp_path / "aineca.toml").write_text("not = [toml")
    monkeypatch.setattr(configs, "SIGNER_DIRECTORY", own)
    # The default file is broken: only the store's own file can work.
    monkeypatch.setattr("aineca.config.DEFAULT_CONFIG_PATH", tmp_path / "aineca.toml")
    monkeypatch.delenv("AINECA_CONFIG")
    _ok(run("init-store", "ca"))
    assert os.environ["AINECA_CONFIG"] == str(own / "ca.toml")
    # A store without a file of its own reads the default file, as offline.
    monkeypatch.delenv("AINECA_CONFIG")
    status, _, err = run("list-keys", "other")
    assert status == 1
    assert "AINECA_CONFIG" not in os.environ
    assert f"cannot read {tmp_path / 'aineca.toml'}" in err
    assert f"write {own / 'other.toml'}" in err


def test_serve_needs_no_secret_key_of_the_web(
    one_store: Path, monkeypatch: pytest.MonkeyPatch, run: Run
) -> None:
    monkeypatch.delenv("AINECA_SECRET_KEY", raising=False)
    keys: list[str] = []

    class Worker:
        def __init__(self, queues: list[str], **_kwargs: object) -> None:
            pass

        def work(self, **_kwargs: object) -> None:
            from flask import current_app

            keys.append(current_app.config["SECRET_KEY"])

    monkeypatch.setattr(signer_main, "SignerWorker", Worker)
    monkeypatch.setattr("aineca.jobs.get_redis", lambda: None)
    monkeypatch.setattr(signer_main, "check_closed", lambda _url: None)
    _ok(run("serve", "ca"))
    # Its own, made for this run only.
    assert len(keys) == 1
    assert len(keys[0]) >= 32


PKCS11_STORE = """
[keystores.issuing-hsm]
backend = "pkcs11"
module = "{module}"
token_label = "ceremony"
secret_file = "{dir}/pin"

[keystores.root-p384]
backend = "software"
directory = "{dir}/root-p384"
secret_file = "{secret}"
"""


def test_sub_ca_key_on_a_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run: Run, softhsm: SoftHsm
) -> None:
    """The classical issuing CA's key on SoftHSMv2, certified by an offline root."""
    (tmp_path / "pin").write_bytes(PIN)
    _setup(tmp_path, monkeypatch, PKCS11_STORE.replace("{module}", softhsm.module))
    _ok(run("init-store", "root-p384"))
    _ok(run("generate-key", "root-p384", "root", "ec-p384"))
    _ok(run("generate-key", "issuing-hsm", "issuing", "ec-p384"))
    status, _, err = run("generate-key", "issuing-hsm", "pq", "ml-dsa-87")
    assert status == 1
    assert "cannot hold ml-dsa-87 keys" in err
    status, _, err = run("init-store", "issuing-hsm")
    assert "software key stores" in err
    root, request, sub = (tmp_path / name for name in ("root.pem", "req.pem", "sub.pem"))
    _ok(
        run(
            "create-root",
            "root-p384",
            "root",
            "--subject",
            "CN=Root,O=AINECA,C=FR",
            "--out",
            str(root),
        )
    )
    made = _ok(
        run(
            "create-request",
            "issuing-hsm",
            "issuing",
            "--subject",
            "CN=HSM Issuing,O=AINECA,C=FR",
            "--out",
            str(request),
        )
    )
    _ok(
        run(
            "sign-subordinate",
            "root-p384",
            "root",
            "--issuer",
            str(root),
            "--request",
            str(request),
            "--request-sha256",
            _printed(made, "request sha256"),
            "--out",
            str(sub),
        )
    )
    sub_cert = x509.load_pem_x509_certificate(sub.read_bytes())
    sub_cert.verify_directly_issued_by(x509.load_pem_x509_certificate(root.read_bytes()))


def _profile(path: Path, kind: str, **changes: object) -> list[str]:
    """Write a profile file, and return the options that name it."""
    fixed = {"rule": "fixed", "value": "Example"}
    content = {**ca.template(kind), "title": kind, **changes}
    content["subject"] = {"CN": {"rule": "required"}, "O": fixed}
    made = ca.ProfileFile(kind, 2, ca.parse(content))
    path.write_bytes(made.dump())
    return ["--profile", str(path), "--profile-sha256", made.sha256]


def test_ceremony_under_profiles(tmp_path: Path, one_store: Path, run: Run) -> None:
    """Root, intermediate and issuing CA, each as its profile says."""
    for label in ("middle", "low"):
        _ok(run("generate-key", "ca", label, "ec-p384"))
    files = {n: str(tmp_path / f"{n}.pem") for n in ("root", "middle", "low", "bad")}
    under = _profile(tmp_path / "root.json", "root", path_length=2, default_years=12)
    out = _ok(
        run("create-root", "ca", "root", "--subject", "CN=Root", *under, "--out", files["root"])
    )
    assert "profile             root version 2" in out
    assert f"profile sha256      {under[-1]}" in out
    root = x509.load_pem_x509_certificate(Path(files["root"]).read_bytes())
    assert root.subject.rfc4514_string() == "CN=Root,O=Example"
    assert root.not_valid_after_utc.year - root.not_valid_before_utc.year == 12
    urls = {
        "crl_url": "http://pki.example.org/root.crl",
        "issuer_url": "http://pki.example.org/root.crt",
    }

    def certify(issuer: str, name: str, options: list[str], out: str) -> tuple[int, str, str]:
        csr = tmp_path / f"{name}-{len(list(tmp_path.iterdir()))}.csr"
        command = ("create-request", "ca", name, "--subject", f"CN={name}", "--out", str(csr))
        made = _ok(run(*command, *options))
        return run(
            "sign-subordinate", "ca", issuer, "--issuer", files[issuer], "--request", str(csr),
            "--request-sha256", _printed(made, "request sha256"), *options, "--out", files[out],
        )  # fmt: skip

    middle = _profile(tmp_path / "middle.json", "subordinate", path_length=1, **urls)
    _ok(certify("root", "middle", middle, "middle"))
    low = _profile(tmp_path / "low.json", "subordinate", path_length=0, default_years=5)
    _ok(certify("middle", "low", low, "low"))
    found = x509.load_pem_x509_certificate(Path(files["middle"]).read_bytes()).extensions
    assert found.get_extension_for_class(x509.BasicConstraints).value.path_length == 1
    (point,) = found.get_extension_for_class(x509.CRLDistributionPoints).value
    assert [n.value for n in point.full_name or ()] == [urls["crl_url"]]
    (access,) = found.get_extension_for_class(x509.AuthorityInformationAccess).value
    assert access.access_location.value == urls["issuer_url"]

    # The intermediate allows one level below: not two.
    status, _, err = certify("middle", "low", middle, "bad")
    assert (status, "path length is 1" in err) == (1, True)
    event = next(
        e for e in _events(one_store) if e["action"] == "ca.create-root" and e["outcome"] == "done"
    )
    assert event["details"]["profile_sha256"] == under[-1]  # type: ignore[index]


def test_profile_refusals(tmp_path: Path, one_store: Path, run: Run) -> None:
    root = _profile(tmp_path / "root.json", "root", key_types=["ec-p384"], max_years=20)
    low = _profile(tmp_path / "low.json", "subordinate", key_types=["rsa-3072"])
    _ok(run("generate-key", "ca", "big", "ec-p521"))

    def create(*options: str, key: str = "root", subject: str = "CN=Root") -> str:
        out = str(tmp_path / "out.pem")
        command = ("create-root", "ca", key, "--subject", subject, "--out", out)
        status, _, err = run(*command, *options)
        assert status == 1
        assert not Path(out).exists()
        return err

    assert "give both --profile and --profile-sha256" in create(*root[:2])
    assert "not the one given" in create(*root[:3], "00" * 32)
    assert "for a subordinate CA, not a root CA" in create(*low)
    assert "1 to 20 years under this profile" in create(*root, "--years", "25")
    assert "does not allow ec-p521 keys" in create(*root, key="big")
    assert "wants O=Example" in create(*root, subject="CN=Root,O=Other")
    assert "cannot read" in create("--profile", str(tmp_path / "none"), "--profile-sha256", "0")
    (tmp_path / "huge").write_bytes(b" " * (ca.MAX_FILE + 1))
    assert "too large" in create("--profile", str(tmp_path / "huge"), "--profile-sha256", "0")
    command = ("create-request", "ca", "root", "--subject", "CN=Low")
    status, _, err = run(*command, *low, "--out", str(tmp_path / "low.csr"))
    assert (status, "does not allow ec-p384 keys" in err) == (1, True)
    # A request made without the profile lacks the fixed organisation.
    under = _profile(tmp_path / "ok.json", "subordinate")
    made = _ok(run(*command, "--out", str(tmp_path / "low.csr")))
    _ok(run("create-root", "ca", "root", "--subject", "CN=R", "--out", str(tmp_path / "r.pem")))
    status, _, err = run(
        "sign-subordinate", "ca", "root", "--issuer", str(tmp_path / "r.pem"),
        "--request", str(tmp_path / "low.csr"),
        "--request-sha256", _printed(made, "request sha256"), *under,
        "--out", str(tmp_path / "low.pem"),
    )  # fmt: skip
    assert (status, "requires O=Example" in err) == (1, True)


def test_a_swapped_request_is_refused(tmp_path: Path, one_store: Path, run: Run) -> None:
    root = tmp_path / "root.pem"
    _ok(run("create-root", "ca", "root", "--subject", "CN=Root", "--out", str(root)))
    _ok(run("generate-key", "ca", "sub", "ec-p384"))
    _ok(run("generate-key", "ca", "intruder", "ec-p384"))
    expected = _printed(
        _ok(
            run("create-request", "ca", "sub", "--subject", "CN=Sub", "--out", str(tmp_path / "a"))
        ),
        "request sha256",
    )
    _ok(
        run("create-request", "ca", "intruder", "--subject", "CN=Sub", "--out", str(tmp_path / "b"))
    )
    status, _, err = run(
        "sign-subordinate", "ca", "root", "--issuer", str(root), "--request", str(tmp_path / "b"),
        "--request-sha256", expected, "--out", str(tmp_path / "sub.pem"),
    )  # fmt: skip
    assert status == 1
    assert "not the request made on the subordinate's key store" in err
    assert not (tmp_path / "sub.pem").exists()
    status, _, err = run(
        "sign-subordinate", "ca", "root", "--issuer", str(tmp_path / "a"),
        "--request", str(tmp_path / "a"), "--request-sha256", expected,
        "--out", str(tmp_path / "sub.pem"),
    )  # fmt: skip
    assert "is not a PEM certificate" in err


def test_write_errors_name_the_user(
    tmp_path: Path, one_store: Path, run: Run, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failed write says who the command runs as, and whom to run it as."""
    me = signer_main._user_name(os.geteuid())
    target = tmp_path / "out" / "root.pem"
    target.parent.mkdir()

    really_open = os.open

    def refuse(path: str | Path, *args: int) -> int:
        if Path(path) == target:
            raise PermissionError(13, "Permission denied", str(target))
        return really_open(path, *args)

    monkeypatch.setattr(signer_main.os, "open", refuse)
    status, _, err = run("create-root", "ca", "root", "--subject", "CN=Root", "--out", str(target))
    assert status == 1
    assert f"cannot write {target}: Permission denied (running as {me})" in err
    assert "belongs to" not in err

    # Names are set here, so that the test does not depend on who runs it.
    monkeypatch.setattr(signer_main.os, "geteuid", lambda: 4242)
    owner = target.parent.stat().st_uid
    names = {owner: "alice", 4242: "aineca-signer"}
    monkeypatch.setattr(signer_main, "_user_name", lambda uid: names.get(uid, f"uid {uid}"))
    error = str(signer_main._file_error("write", target, PermissionError(13, "Permission denied")))
    assert f"(running as aineca-signer); {target.parent} belongs to alice" in error
    assert "sudo -u alice" in error

    # The packaged command runs as the signer's user, never as root.
    names[owner] = "root"
    advice = str(signer_main._file_error("write", target, PermissionError(13, "Denied")))
    assert "sudo -u root" not in advice
    assert f"{target.parent} belongs to root: work in a directory that aineca-signer" in advice
    assert "sudo install -d -o aineca-signer -g aineca-signer -m 0700 " in advice
    # Not for what the owner does not cause, nor for a user without a name.
    missing = str(signer_main._file_error("read", target, FileNotFoundError(2, "Missing")))
    assert "belongs to" not in missing
    names[4242] = "uid 4242"
    nameless = str(signer_main._file_error("write", target, PermissionError(13, "Denied")))
    assert "belongs to" not in nameless


def test_unwritable_key_event_log_is_reported(
    tmp_path: Path, one_store: Path, run: Run, monkeypatch: pytest.MonkeyPatch
) -> None:
    log = "/var/lib/aineca-signer/key-events.jsonl"

    def refuse(_self: object, *_args: object, **_kwargs: object) -> None:
        raise PermissionError(13, "Permission denied", log)

    monkeypatch.setattr("aineca.signer.audit.JsonLinesAudit.write", refuse)
    status, _, err = run("generate-key", "ca", "other", "ec-p384")
    assert status == 1
    assert f"cannot use {log}: Permission denied (running as " in err
    assert "Traceback" not in err


def test_store_of_another_user_is_named(
    tmp_path: Path, one_store: Path, run: Run, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aineca.keystore import software

    monkeypatch.setattr(software.os, "geteuid", lambda: 4242)
    status, _, err = run("list-keys", "ca")
    assert status == 1
    me = signer_main._user_name((tmp_path / "ca").stat().st_uid)
    assert f"belongs to {me}, not to {software._user_name(4242)}: run the command as {me}" in err


def test_create_crl_ceremony(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run: Run) -> None:
    """An offline root revokes an issuing CA; each CRL starts from the last."""
    events = _setup(tmp_path, monkeypatch, SOFTWARE_STORES)
    root, first, second = (tmp_path / name for name in ("root.pem", "1.crl", "2.crl"))
    _ok(run("init-store", "root-p384"))
    _ok(run("generate-key", "root-p384", "root", "ec-p384"))
    _ok(run("create-root", "root-p384", "root", "--subject", "CN=Root", "--out", str(root)))
    subordinates = []
    for name in ("a", "b"):
        _ok(run("generate-key", "root-p384", name, "ec-p384"))
        request, certificate = tmp_path / f"{name}.csr", tmp_path / f"{name}.pem"
        _ok(
            run(
                "create-request",
                "root-p384",
                name,
                "--subject",
                f"CN={name}",
                "--out",
                str(request),
            )
        )
        signed = ("--issuer", str(root), "--request", str(request))
        digest = ("--request-sha256", _sha256(request), "--out", str(certificate))
        _ok(run("sign-subordinate", "root-p384", "root", *signed, *digest))
        subordinates.append(certificate)

    def crl(*more: str, out: Path) -> tuple[int, str, str]:
        return run(
            "create-crl", "root-p384", "root", "--issuer", str(root), *more, "--out", str(out)
        )

    out = _ok(crl("--first", out=first))
    assert _printed(out, "crl number") == "1"
    again = ("--previous", str(first))
    out = _ok(
        crl(*again, "--revoke", str(subordinates[0]), "--reason", "ca_compromise", out=second)
    )
    assert (_printed(out, "crl number"), _printed(out, "revoked")) == ("2", "1")
    third = tmp_path / "3.crl"
    again = ("--previous", str(second))
    _ok(crl(*again, "--revoke", str(subordinates[1]), "--days", "30", out=third))
    issuer = x509.load_pem_x509_certificate(root.read_bytes())
    made, number = revocation.check_crl(third.read_bytes(), issuer)
    assert number == 3
    assert made.next_update_utc is not None
    assert (made.next_update_utc - made.last_update_utc).days == 30
    assert {(e.serial, e.reason) for e in revocation.read_entries(made)} == {
        (x509.load_pem_x509_certificate(path.read_bytes()).serial_number, reason)
        for path, reason in zip(subordinates, ("ca_compromise", "unspecified"), strict=True)
    }

    spare = tmp_path / "x.crl"
    for more, message in (
        ((*again, "--revoke", str(subordinates[0])), "is revoked already"),
        (("--first", "--days", "500"), "1 to 400 days"),
        (("--previous", str(root)), "not a CRL"),
        (("--previous", str(tmp_path / "none")), "cannot read"),
    ):
        status, _out, err = crl(*more, out=spare)
        assert status == 1
        assert message in err
    with pytest.raises(SystemExit):  # neither --first nor --previous: the list could be lost
        crl(out=spare)
    recorded = [(e["action"], e["outcome"]) for e in _events(events)]
    assert recorded.count(("ca.create-crl", "done")) == 3
    assert not spare.exists()


def test_change_passphrase_asks_twice_and_says_where_to_write_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run: Run
) -> None:
    events = _setup(tmp_path, monkeypatch, SOFTWARE_STORES)
    _ok(run("init-store", "issuing"))
    _ok(run("generate-key", "issuing", "issuing-key", "ec-p384"))
    new = "a new passphrase, long enough too"
    answers = iter([new, new + "!"])
    monkeypatch.setattr("getpass.getpass", lambda _prompt: next(answers))
    status, _, err = run("change-passphrase", "issuing")
    assert status == 1
    assert "differ" in err
    monkeypatch.setattr("getpass.getpass", lambda _prompt: new)
    out = _ok(run("change-passphrase", "issuing"))
    assert _printed(out, "keys sealed again") == "1"
    assert "write the new one there" in out
    status, _, err = run("list-keys", "issuing")
    assert status == 1
    assert "wrong passphrase" in err
    (tmp_path / "secret").write_text(new + "\n")
    assert "issuing-key" in _ok(run("list-keys", "issuing"))
    steps = [
        (e["action"], e["outcome"])
        for e in _events(events)
        if e["action"].startswith("keystore.passphrase")
    ]
    assert steps == [("keystore.passphrase", "requested"), ("keystore.passphrase", "done")]


def test_change_passphrase_types_the_current_one_when_asked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run: Run
) -> None:
    events = _setup(tmp_path, monkeypatch, SOFTWARE_STORES)
    _ok(run("init-store", "issuing"))
    new = "a new passphrase, long enough too"
    (tmp_path / "secret").write_text(new + "\n")
    monkeypatch.setattr("getpass.getpass", lambda _prompt: "too short")
    status, _, err = run("change-passphrase", "issuing", "--ask-current")
    assert status == 1
    assert "16 characters" in err
    assert not any(e["action"] == "keystore.passphrase" for e in _events(events))
    answers = iter([SECRET, new, new])
    monkeypatch.setattr("getpass.getpass", lambda _prompt: next(answers))
    _ok(run("change-passphrase", "issuing", "--ask-current"))
    _ok(run("list-keys", "issuing"))


def test_change_passphrase_refuses_a_demo_store_first(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run: Run
) -> None:
    _setup(
        tmp_path,
        monkeypatch,
        '[keystores.demo]\nbackend = "software"\ndirectory = "{dir}/demo"\n',
        demo=True,
    )
    _ok(run("init-store", "demo", "--no-passphrase"))
    monkeypatch.setattr("getpass.getpass", lambda _prompt: pytest.fail("asked"))
    status, _, err = run("change-passphrase", "demo")
    assert status == 1
    assert "has no passphrase" in err


def test_a_wrong_passphrase_in_a_ceremony_is_recorded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run: Run
) -> None:
    events = _setup(
        tmp_path, monkeypatch, '[keystores.ca]\nbackend = "software"\ndirectory = "{dir}/ca"\n'
    )
    monkeypatch.setattr("getpass.getpass", lambda _prompt: SECRET)
    _ok(run("init-store", "ca"))
    monkeypatch.setattr("getpass.getpass", lambda _prompt: "wrong passphrase, long enough")
    status, _, err = run("list-keys", "ca")
    assert status == 1
    assert "wrong passphrase" in err
    (entry,) = [e for e in _events(events) if e["action"] == "keystore.open"]
    assert (entry["target"], entry["outcome"]) == ("keystore:ca", "failed")


def test_the_documented_store_tables_are_valid() -> None:
    """The example in the module's docstring is what an operator copies."""
    assert stores.__doc__ is not None
    example = stores.__doc__.split(".. code-block:: toml", 1)[1].split("\n\nThe ", 1)[0]
    parsed = stores.parse(tomllib.loads(textwrap.dedent(example))["keystores"])
    assert set(parsed) == {"issuing-p384", "issuing-hsm"}
