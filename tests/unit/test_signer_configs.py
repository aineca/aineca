# SPDX-License-Identifier: GPL-3.0-or-later
"""One configuration file per signer, written out of the web tier's."""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest

from aineca.config import load_settings
from aineca.signer import configs

WEB = """
public_url = "https://pki.example.org"
validation_url = "http://pki.example.org"
database_url = "postgresql+psycopg://aineca@/aineca"
redis_url_file = "/etc/aineca/redis_url"
secret_key_file = "/etc/aineca/secret_key"
smtp_password_file = "/etc/aineca/smtp_password"
ocsp_keystore = "ocsp"
audit_keystore = "issuing"
mtls_bind = "[::]:8443"

[keystores.issuing]
backend = "software"

[keystores.ocsp]
backend = "software"
secret_file = "/etc/aineca/ocsp-pass"
"""


def test_each_signer_gets_what_it_reads_and_nothing_else() -> None:
    files = configs.split(tomllib.loads(WEB))
    assert set(files) == {"issuing", "ocsp"}
    issuing = files["issuing"]
    assert set(issuing) == {
        "public_url",
        "validation_url",
        "database_url",
        "redis_url_file",
        "ocsp_keystore",
        "audit_keystore",
        "keystores",
    }
    # A CA's signer certifies the OCSP store's keys: it names that store too.
    assert set(issuing["keystores"]) == {"issuing", "ocsp"}
    assert set(files["ocsp"]["keystores"]) == {"ocsp"}


def test_signer_files_read_back_as_written() -> None:
    for content in configs.split(tomllib.loads(WEB)).values():
        assert tomllib.loads(configs.dumps(content)) == content
    tricky = {"public_url": 'https://a.example/"\\', "demo_mode": True}
    assert tomllib.loads(configs.dumps(tricky)) == tricky


@pytest.mark.parametrize(
    "content",
    [
        {"public_url": "https://a.example\x7f"},
        {"public_url": "a\nb"},
        {"public_url": 1.5},
        {"public_url": ["a"]},
        {"a b": "x"},
        {"keystores": {"issuing": {"back end": "software"}}},
        {"keystores": {"issuing": {"backend": {"x": 1}}}},
        {"keystores": {"Up": {"backend": "software"}}},
    ],
)
def test_odd_values_are_refused_not_repaired(content: dict[str, object]) -> None:
    with pytest.raises(configs.SignerConfigError):
        configs.dumps(content)


@pytest.mark.parametrize(
    "web",
    [
        'keystores = "issuing"\n',
        "[keystores]\nissuing = 1\n",
        '[keystores."../x"]\nbackend = "software"\n',
    ],
)
def test_odd_tables_are_refused(web: str) -> None:
    with pytest.raises(configs.SignerConfigError):
        configs.split(tomllib.loads(web))


def test_a_store_finds_its_own_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(configs, "SIGNER_DIRECTORY", tmp_path)
    (tmp_path / "issuing.toml").write_text("")
    assert configs.environment("issuing", {})["AINECA_CONFIG"] == str(tmp_path / "issuing.toml")
    # The unit's setting wins; a store without a file keeps the default.
    assert configs.environment("issuing", {"AINECA_CONFIG": "/x"})["AINECA_CONFIG"] == "/x"
    assert "AINECA_CONFIG" not in configs.environment("other", {})
    assert "AINECA_CONFIG" not in configs.environment("../issuing", {})
    assert configs.stores_with_files() == ["issuing"]


@pytest.fixture
def etc(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A web directory with aineca.toml and its secrets, and a signer directory."""
    web, signer = tmp_path / "aineca", tmp_path / "aineca-signer"
    web.mkdir()
    signer.mkdir()
    for name in ("redis_url", "secret_key", "smtp_password", "ocsp-pass"):
        (web / name).write_text(f"{name} value")
    (web / "aineca.toml").write_text(WEB.replace("/etc/aineca/", f"{web}/"))
    monkeypatch.setattr(configs, "WEB_DIRECTORY", web)
    monkeypatch.setattr(configs, "SIGNER_DIRECTORY", signer)
    monkeypatch.setattr(configs, "SIGNER_GROUP", "-")
    monkeypatch.setattr(configs.grp, "getgrnam", lambda _name: type("G", (), {"gr_gid": -1}))
    return tmp_path


def test_migrate_writes_each_signer_file_once(etc: Path) -> None:
    web, signer = etc / "aineca", etc / "aineca-signer"
    done, refused = configs.migrate(web / "aineca.toml")
    assert refused == []
    assert sorted(Path(line).name for line in done) == [
        "issuing.toml",
        "ocsp-pass",
        "ocsp.toml",
        "redis_url",
    ]
    # Only the secrets a signer reads come along, never the web tier's.
    assert sorted(p.name for p in signer.iterdir()) == [
        "issuing.toml",
        "ocsp-pass",
        "ocsp.toml",
        "redis_url",
    ]
    for path in signer.iterdir():
        assert path.stat().st_mode & 0o777 == 0o640
    issuing = tomllib.loads((signer / "issuing.toml").read_text())
    assert issuing["redis_url_file"] == str(signer / "redis_url")
    assert issuing["keystores"]["ocsp"]["secret_file"] == str(signer / "ocsp-pass")
    # A file there is the administrator's: never written again.
    (signer / "issuing.toml").write_text("# mine\n")
    assert configs.migrate(web / "aineca.toml") == ([], [])
    assert (signer / "issuing.toml").read_text() == "# mine\n"


def test_a_signer_file_loads_as_settings(etc: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    web, signer = etc / "aineca", etc / "aineca-signer"
    configs.migrate(web / "aineca.toml")
    for name in ("secret_key", "smtp_password"):
        (web / name).chmod(0)  # out of the signer's reach
    settings = load_settings(
        environ={"AINECA_CONFIG": str(signer / "issuing.toml")}, require_secret_key=False
    )
    assert settings["SECRET_KEY"] == ""
    assert settings["SMTP_PASSWORD"] == ""
    assert settings["REDIS_URL"] == "redis_url value"
    assert set(settings["KEYSTORES"]) == {"issuing", "ocsp"}


def test_differences_name_the_shared_settings(etc: Path) -> None:
    web, signer = etc / "aineca", etc / "aineca-signer"
    configs.migrate(web / "aineca.toml")
    assert configs.differences(web / "aineca.toml") == []
    text = (signer / "ocsp.toml").read_text()
    (signer / "ocsp.toml").write_text(text.replace("https://pki.example.org", "https://x.org"))
    assert configs.differences(web / "aineca.toml") == ["ocsp public_url"]


def test_main_says_what_it_did(etc: Path, capsys: pytest.CaptureFixture[str]) -> None:
    web = etc / "aineca" / "aineca.toml"
    assert configs.main(["migrate"], web) == 0
    assert "issuing.toml" in capsys.readouterr().out
    assert configs.main(["check"], web) == 0
    assert capsys.readouterr().out == ""
    assert configs.main(["other"], web) == 1
    web.write_text("x = [")
    assert configs.main(["check"], web) == 1
    assert "cannot read" in capsys.readouterr().err


def _web(etc: Path, text: str) -> Path:
    path = etc / "aineca" / "aineca.toml"
    path.write_text(text.replace("/etc/aineca/", f"{etc / 'aineca'}/"))
    return path


def test_two_secrets_never_share_one_copy(etc: Path) -> None:
    web = etc / "aineca"
    for name in ("a", "b"):
        (web / name).mkdir()
        (web / name / "pin").write_text(f"pin of {name}")
    path = _web(
        etc,
        '[keystores.a]\nbackend = "software"\nsecret_file = "/etc/aineca/a/pin"\n'
        '[keystores.b]\nbackend = "software"\nsecret_file = "/etc/aineca/b/pin"\n',
    )
    done, refused = configs.migrate(path)
    signer = etc / "aineca-signer"
    assert sorted(Path(line).name for line in done) == ["a.toml", "pin"]
    assert [line.split(":")[0] for line in refused] == ["b"]
    assert not (signer / "b.toml").exists()
    assert (signer / "pin").read_text() == "pin of a"


def test_a_copy_already_there_is_never_replaced(etc: Path) -> None:
    signer = etc / "aineca-signer"
    (signer / "redis_url").write_text("the administrator's")
    done, refused = configs.migrate(etc / "aineca" / "aineca.toml")
    # Both stores name it: neither file is written, nothing is copied.
    assert sorted(line.split(":")[0] for line in refused) == ["issuing", "ocsp"]
    assert done == []
    assert (signer / "redis_url").read_text() == "the administrator's"
    # The same content is fine.
    (signer / "redis_url").write_text("redis_url value")
    assert configs.migrate(etc / "aineca" / "aineca.toml")[1] == []


def test_a_refused_store_copies_nothing_and_stops_no_other(etc: Path) -> None:
    path = _web(
        etc,
        '[keystores.a]\nbackend = "software"\nsecret_file = "/etc/aineca/ocsp-pass"\n'
        "directory = 1.5\n"
        '[keystores.b]\nbackend = "software"\n',
    )
    done, refused = configs.migrate(path)
    assert [Path(line).name for line in done] == ["b.toml"]
    assert [line.split(":")[0] for line in refused] == ["a"]
    assert not (etc / "aineca-signer" / "ocsp-pass").exists()


def test_secrets_elsewhere_stay_where_they_are(etc: Path) -> None:
    path = _web(
        etc,
        '[keystores.a]\nbackend = "software"\nsecret_file = "/srv/pin"\n'
        '[keystores.b]\nbackend = "software"\nsecret_file = "/etc/aineca/x/../ocsp-pass"\n',
    )
    refused = configs.migrate(path)[1]
    assert refused == []
    signer = etc / "aineca-signer"
    assert tomllib.loads((signer / "a.toml").read_text())["keystores"]["a"]["secret_file"] == (
        "/srv/pin"
    )
    b = tomllib.loads((signer / "b.toml").read_text())
    assert b["keystores"]["b"]["secret_file"] == str(signer / "ocsp-pass")
    assert (signer / "ocsp-pass").read_text() == "ocsp-pass value"


def test_logins_the_signer_does_not_use_lose_their_password(etc: Path) -> None:
    web = etc / "aineca"
    (web / "web-url").write_text("postgresql+psycopg://aineca:web-secret@db.example/aineca\n")
    path = _web(
        etc,
        'database_url_file = "/etc/aineca/web-url"\n'
        'signer_database_url_file = "/etc/aineca/signer-url"\n'
        'owner_database_url = "postgresql+psycopg://owner:owner-secret@db.example/aineca"\n'
        '[keystores.a]\nbackend = "software"\n',
    )
    (web / "signer-url").write_text("postgresql+psycopg://signer:s@db.example/aineca")
    assert configs.migrate(path)[1] == []
    signer = etc / "aineca-signer"
    text = (signer / "a.toml").read_text()
    assert "secret" not in text
    assert not (signer / "web-url").exists()
    found = tomllib.loads(text)
    assert found["database_url"] == "postgresql+psycopg://aineca@db.example/aineca"
    assert found["owner_database_url"] == "postgresql+psycopg://owner@db.example/aineca"
    assert found["signer_database_url_file"] == str(signer / "signer-url")
    assert configs.differences(path) == []


def test_the_owner_login_file_is_named_not_copied(etc: Path) -> None:
    web = etc / "aineca"
    (web / "owner-url").write_text("postgresql+psycopg://owner:o@db.example/aineca")
    path = _web(
        etc,
        'owner_database_url_file = "/etc/aineca/owner-url"\n[keystores.a]\nbackend = "software"\n',
    )
    assert configs.migrate(path)[1] == []
    found = tomllib.loads((etc / "aineca-signer" / "a.toml").read_text())
    assert found["owner_database_url_file"] == str(web / "owner-url")
    assert not (etc / "aineca-signer" / "owner-url").exists()


def test_two_secrets_of_one_store_never_share_one_copy(etc: Path) -> None:
    web = etc / "aineca"
    for name in ("a", "b"):
        (web / name).mkdir()
        (web / name / "x").write_text(f"x of {name}")
    path = _web(
        etc,
        'redis_url_file = "/etc/aineca/a/x"\n'
        '[keystores.s]\nbackend = "software"\nsecret_file = "/etc/aineca/b/x"\n',
    )
    done, refused = configs.migrate(path)
    assert (done, [line.split(":")[0] for line in refused]) == ([], ["s"])
    assert not (etc / "aineca-signer" / "x").exists()


def test_a_refused_store_leaves_the_ocsp_table_of_the_others_whole(etc: Path) -> None:
    path = _web(
        etc,
        'ocsp_keystore = "ocsp"\n'
        '[keystores.a]\nbackend = "software"\ndirectory = 1.5\n'
        '[keystores.ocsp]\nbackend = "software"\nsecret_file = "/etc/aineca/ocsp-pass"\n',
    )
    done, refused = configs.migrate(path)
    assert [line.split(":")[0] for line in refused] == ["a"]
    signer = etc / "aineca-signer"
    found = tomllib.loads((signer / "ocsp.toml").read_text())
    assert found["keystores"]["ocsp"]["secret_file"] == str(signer / "ocsp-pass")
    assert (signer / "ocsp-pass").read_text() == "ocsp-pass value"
    assert sorted(Path(line).name for line in done) == ["ocsp-pass", "ocsp.toml"]


@pytest.mark.parametrize("own", ['signer_database_url = ""', 'signer_database_url_file = ""'])
def test_an_empty_own_login_is_none(etc: Path, own: str) -> None:
    path = _web(
        etc,
        'database_url = "postgresql+psycopg://aineca:pw@db.example/aineca"\n'
        f'{own}\nowner_database_url = ""\n[keystores.a]\nbackend = "software"\n',
    )
    assert configs.migrate(path)[1] == []
    found = tomllib.loads((etc / "aineca-signer" / "a.toml").read_text())
    # The signer connects with it: it keeps its password.
    assert found["database_url"] == "postgresql+psycopg://aineca:pw@db.example/aineca"
    assert found["owner_database_url"] == ""


def test_an_odd_address_refuses_its_store_only(etc: Path) -> None:
    path = _web(
        etc,
        'database_url = "postgresql+psycopg://a:pw@db.example:port/aineca"\n'
        'signer_database_url = "postgresql+psycopg://s@db.example/aineca"\n'
        '[keystores.a]\nbackend = "software"\n',
    )
    done, refused = configs.migrate(path)
    assert (done, [line.split(":")[0] for line in refused]) == ([], ["a"])


def test_files_named_in_the_web_directory_are_listed(etc: Path) -> None:
    signer = etc / "aineca-signer"
    web = etc / "aineca"
    (signer / "a.toml").write_text(
        f'database_url = "postgresql+psycopg://s@h/d?sslrootcert={web}/ca.pem"\n'
        f'owner_database_url_file = "{web}/owner-url"\n'
        f'[keystores.a]\nbackend = "software"\nsecret_file = "{web}/pin"\n'
    )
    assert configs.out_of_reach() == ["a a.secret_file", "a database_url"]
