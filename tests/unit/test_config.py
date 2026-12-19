# SPDX-License-Identifier: GPL-3.0-or-later
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from aineca import config
from aineca.config import (
    ConfigError,
    describe,
    load_settings,
    owner_database_url,
    owner_role,
    shared_roles,
    signer_database_url,
    signer_role,
    web_role,
)


def test_secret_key_is_required() -> None:
    with pytest.raises(ConfigError, match="SECRET_KEY"):
        load_settings(environ={})


@pytest.mark.parametrize("secret", ["s", "x" * 31, "é" * 15 + "x"])
def test_short_secret_key_refused(secret: str) -> None:
    with pytest.raises(ConfigError, match="at least 32 bytes"):
        load_settings({"SECRET_KEY": secret}, environ={})


def test_short_secret_key_left_to_those_who_need_it() -> None:
    settings = load_settings({"SECRET_KEY": "s"}, environ={}, require_secret_key=False)
    assert settings["SECRET_KEY"] == "s"


def test_secret_key_of_32_bytes() -> None:
    assert load_settings({"SECRET_KEY": "é" * 16}, environ={})["SECRET_KEY"] == "é" * 16


def test_defaults_apply() -> None:
    settings = load_settings({"SECRET_KEY": "a-test-secret-of-at-least-32-bytes"}, environ={})
    assert settings["DEMO_MODE"] is False
    assert settings["HSTS_MAX_AGE"] == 63072000


def test_file_then_environment_then_overrides(tmp_path: Path) -> None:
    path = tmp_path / "aineca.toml"
    path.write_text(
        'secret_key = "from-file-a-test-secret-of-at-least-32-bytes"\n'
        'trusted_proxies = ["127.0.0.1"]\nhsts_max_age = 1\n'
        "demo_mode = true\n"
    )
    environ = {"AINECA_CONFIG": str(path), "AINECA_HSTS_MAX_AGE": "2"}
    settings = load_settings({"LOGO_PATH": "/logo.png"}, environ=environ)
    assert settings["SECRET_KEY"] == "from-file-a-test-secret-of-at-least-32-bytes"
    assert settings["DEMO_MODE"] is True
    assert settings["TRUSTED_PROXIES"] == ("127.0.0.1",)
    assert settings["HSTS_MAX_AGE"] == 2
    assert settings["LOGO_PATH"] == "/logo.png"


def test_trusted_proxies_from_the_environment() -> None:
    environ = {"AINECA_TRUSTED_PROXIES": "10.0.0.0/24, ::1 ,"}
    settings = load_settings({"SECRET_KEY": "a-test-secret-of-at-least-32-bytes"}, environ=environ)
    assert settings["TRUSTED_PROXIES"] == ("10.0.0.0/24", "::1")


@pytest.mark.parametrize("entry", ["10.0.0.1/24", "proxy.example.org", "*"])
def test_trusted_proxies_are_addresses(entry: str) -> None:
    with pytest.raises(ConfigError, match="TRUSTED_PROXIES"):
        load_settings(
            {"SECRET_KEY": "a-test-secret-of-at-least-32-bytes", "TRUSTED_PROXIES": (entry,)},
            environ={},
        )


def test_trusted_proxies_need_a_list(tmp_path: Path) -> None:
    path = tmp_path / "aineca.toml"
    path.write_text('secret_key = "a-test-secret-of-at-least-32-bytes"\ntrusted_proxies = 1\n')
    with pytest.raises(ConfigError, match="list of strings"):
        load_settings(environ={"AINECA_CONFIG": str(path)})


def test_retired_setting_says_what_replaces_it(tmp_path: Path) -> None:
    path = tmp_path / "aineca.toml"
    path.write_text('secret_key = "a-test-secret-of-at-least-32-bytes"\nproxy_fix_hops = 1\n')
    with pytest.raises(ConfigError, match="replaced by trusted_proxies"):
        load_settings(environ={"AINECA_CONFIG": str(path)})
    with pytest.raises(ConfigError, match="AINECA_PROXY_FIX_HOPS was replaced"):
        load_settings(
            {"SECRET_KEY": "a-test-secret-of-at-least-32-bytes"},
            environ={"AINECA_PROXY_FIX_HOPS": "1"},
        )


def test_secret_from_file_variable(tmp_path: Path) -> None:
    secret = tmp_path / "secret"
    secret.write_text("file-secret-a-test-secret-of-at-least-32-bytes\n")
    settings = load_settings(environ={"AINECA_SECRET_KEY_FILE": str(secret)})
    assert settings["SECRET_KEY"] == "file-secret-a-test-secret-of-at-least-32-bytes"


def test_secret_file_from_config_file(tmp_path: Path) -> None:
    secret = tmp_path / "secret"
    secret.write_text("toml-secret-a-test-secret-of-at-least-32-bytes\n")
    path = tmp_path / "aineca.toml"
    path.write_text(f'secret_key_file = "{secret}"\n')
    settings = load_settings(environ={"AINECA_CONFIG": str(path)})
    assert settings["SECRET_KEY"] == "toml-secret-a-test-secret-of-at-least-32-bytes"


def test_secret_file_in_config_must_be_a_name(tmp_path: Path) -> None:
    path = tmp_path / "aineca.toml"
    path.write_text("secret_key_file = 3\n")
    with pytest.raises(ConfigError, match="file name"):
        load_settings(environ={"AINECA_CONFIG": str(path)})


def test_unreadable_secret_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="AINECA_SECRET_KEY_FILE"):
        load_settings(environ={"AINECA_SECRET_KEY_FILE": str(tmp_path / "missing")})


@pytest.mark.parametrize(
    ("environ", "message"),
    [
        (
            {"AINECA_SECRET_KEY": "a-test-secret-of-at-least-32-bytes", "AINECA_TYPO": "1"},
            "AINECA_TYPO",
        ),
        (
            {
                "AINECA_SECRET_KEY": "a-test-secret-of-at-least-32-bytes",
                "AINECA_DEMO_MODE": "maybe",
            },
            "boolean",
        ),
        (
            {
                "AINECA_SECRET_KEY": "a-test-secret-of-at-least-32-bytes",
                "AINECA_HSTS_MAX_AGE": "long",
            },
            "integer",
        ),
    ],
)
def test_invalid_environment(environ: dict[str, str], message: str) -> None:
    with pytest.raises(ConfigError, match=message):
        load_settings(environ=environ)


@pytest.mark.parametrize("text", ["off", "0", "no", "false"])
def test_false_booleans(text: str) -> None:
    settings = load_settings(
        environ={
            "AINECA_SECRET_KEY": "a-test-secret-of-at-least-32-bytes",
            "AINECA_DEMO_MODE": text,
        }
    )
    assert settings["DEMO_MODE"] is False


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ('typo = "x"\n', "unknown setting"),
        ("testing = true\n", "unknown setting"),
        ("secret_key = 5\n", "string"),
        ("not toml", "cannot read"),
    ],
)
def test_invalid_file(tmp_path: Path, content: str, message: str) -> None:
    path = tmp_path / "aineca.toml"
    path.write_text(content)
    with pytest.raises(ConfigError, match=message):
        load_settings(environ={"AINECA_CONFIG": str(path)})


def test_gunicorn_variables_are_not_settings() -> None:
    settings = load_settings(
        environ={
            "AINECA_SECRET_KEY": "a-test-secret-of-at-least-32-bytes",
            "AINECA_GUNICORN_BIND": "127.0.0.1:9000",
        }
    )
    assert "GUNICORN_BIND" not in settings


def test_unknown_override() -> None:
    with pytest.raises(ConfigError, match="BOGUS"):
        load_settings({"SECRET_KEY": "a-test-secret-of-at-least-32-bytes", "BOGUS": 1}, environ={})


def test_default_config_path_used_when_present(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "aineca.toml"
    path.write_text('secret_key = "default-path-a-test-secret-of-at-least-32-bytes"\n')
    monkeypatch.setattr(config, "DEFAULT_CONFIG_PATH", path)
    assert (
        load_settings(environ={})["SECRET_KEY"] == "default-path-a-test-secret-of-at-least-32-bytes"
    )


def test_describe_masks_secrets() -> None:
    settings = load_settings(
        {
            "SECRET_KEY": "a-test-secret-of-at-least-32-bytes",
            "DATABASE_URL": "postgresql://u:p@h/d",
        },
        environ={},
    )
    described = describe(settings)
    assert described["SECRET_KEY"] == "***"
    assert described["DATABASE_URL"] == "***"
    assert described["LOGO_PATH"] == ""


def test_key_stores_come_from_tables_in_the_file(tmp_path: Path) -> None:
    path = tmp_path / "aineca.toml"
    path.write_text(
        '[keystores.root-p384]\nbackend = "software"\n\n'
        '[keystores.hsm]\nbackend = "pkcs11"\nmodule = "/lib/p11.so"\ntoken_label = "ca"\n'
    )
    settings = load_settings(environ={"AINECA_CONFIG": str(path)}, require_secret_key=False)
    assert settings["KEYSTORES"] == {
        "root-p384": {"backend": "software"},
        "hsm": {"backend": "pkcs11", "module": "/lib/p11.so", "token_label": "ca"},
    }


@pytest.mark.parametrize("text", ['keystores = "x"\n', "keystores = { a = 1 }\n"])
def test_key_stores_must_be_tables(tmp_path: Path, text: str) -> None:
    path = tmp_path / "aineca.toml"
    path.write_text(text)
    with pytest.raises(ConfigError, match=r"\[keystores.<name>\] tables"):
        load_settings(environ={"AINECA_CONFIG": str(path)}, require_secret_key=False)


def test_key_stores_cannot_come_from_the_environment() -> None:
    with pytest.raises(ConfigError, match="tables"):
        load_settings(
            environ={
                "AINECA_SECRET_KEY": "a-test-secret-of-at-least-32-bytes",
                "AINECA_KEYSTORES": "{}",
            }
        )


def test_ceremonies_need_no_secret_key() -> None:
    assert load_settings(environ={}, require_secret_key=False)["SECRET_KEY"] == ""


@pytest.mark.parametrize(
    ("web", "own", "url", "role", "peer"),
    [
        # The package's default: the local socket, so the signer's own role.
        (
            "postgresql+psycopg://aineca@/aineca",
            "",
            "postgresql+psycopg://aineca-signer@/aineca",
            "aineca-signer",
            True,
        ),
        (
            "postgresql+psycopg://aineca@/aineca?host=/run/pg",
            "",
            "postgresql+psycopg://aineca-signer@/aineca?host=%2Frun%2Fpg",
            "aineca-signer",
            True,
        ),
        # A password or a server: only what the administrator sets.
        ("postgresql+psycopg://a:b@db/x", "", "postgresql+psycopg://a:b@db/x", None, False),
        (
            "postgresql+psycopg://a:b@db/x",
            "postgresql+psycopg://s:c@db/x",
            "postgresql+psycopg://s:c@db/x",
            "s",
            False,
        ),
        ("", "", "", None, False),
    ],
)
def test_signer_database_login(web: str, own: str, url: str, role: str | None, peer: bool) -> None:
    settings = load_settings(
        {
            "SECRET_KEY": "a-test-secret-of-at-least-32-bytes",
            "DATABASE_URL": web,
            "SIGNER_DATABASE_URL": own,
        },
        environ={},
    )
    assert signer_database_url(settings) == url
    assert signer_role(settings) == role
    assert signer_role(settings, peer_only=True) == (role if peer else None)


def test_validation_url_is_plain_http() -> None:
    def load(**more: str) -> dict[str, Any]:
        return load_settings(
            {"SECRET_KEY": "a-test-secret-of-at-least-32-bytes", **more},
            {"AINECA_CONFIG": "/dev/null"},
        )

    assert load(VALIDATION_URL="http://pki.example.org")["VALIDATION_URL"]
    for url in (
        "https://pki.example.org",
        "pki.example.org",
        "http://",
        "http://pki.example.org/crl",
        "http://pki.example.org/?a",
        "http://user@pki.example.org",
        "http://pk\u00ef.example.org",
    ):
        with pytest.raises(ConfigError, match="VALIDATION_URL"):
            load(VALIDATION_URL=url)
    with pytest.raises(ConfigError, match="OCSP keys only"):
        load(OCSP_KEYSTORE="audit", AUDIT_KEYSTORE="audit")


@pytest.mark.parametrize(
    ("web", "web_name", "owner_name", "shared"),
    [
        ("postgresql+psycopg://aineca@/aineca", "aineca", "aineca-owner", []),
        # No user name: PostgreSQL takes the system user's, aineca for the web tier.
        ("postgresql+psycopg:///aineca", "aineca", "aineca-owner", []),
        ("postgresql+psycopg://a:b@db/x", "a", None, ["owner", "signer"]),
    ],
)
def test_owner_database_login(
    web: str, web_name: str, owner_name: str | None, shared: list[str]
) -> None:
    settings = load_settings(
        {"SECRET_KEY": "a-test-secret-of-at-least-32-bytes", "DATABASE_URL": web}, environ={}
    )
    assert web_role(settings) == web_name
    assert owner_role(settings) == owner_name
    assert shared_roles(settings) == shared


@pytest.mark.parametrize("where", ["file", "environment"])
def test_logins_are_read_only_by_who_uses_them(tmp_path: Path, where: str) -> None:
    """The web tier starts without reading the owner's and the signer's logins."""
    secret = tmp_path / "owner-url"
    secret.write_text("postgresql+psycopg://aineca-owner:pw@db/aineca\n")
    missing = tmp_path / "signer-url"  # unreadable here: not there at all
    base = {
        "SECRET_KEY": "a-test-secret-of-at-least-32-bytes",
        "DATABASE_URL": "postgresql+psycopg://aineca:pw@db/aineca",
    }
    if where == "file":
        toml = tmp_path / "aineca.toml"
        toml.write_text(
            f'owner_database_url_file = "{secret}"\nsigner_database_url_file = "{missing}"\n'
        )
        settings = load_settings(base, environ={"AINECA_CONFIG": str(toml)})
    else:
        settings = load_settings(
            base,
            environ={
                "AINECA_OWNER_DATABASE_URL_FILE": str(secret),
                "AINECA_SIGNER_DATABASE_URL_FILE": str(missing),
            },
        )
    assert "aineca-owner:pw" not in repr(dict(settings))
    assert owner_database_url(settings) == "postgresql+psycopg://aineca-owner:pw@db/aineca"
    assert owner_role(settings) == "aineca-owner"
    with pytest.raises(ConfigError, match="signer_database_url_file"):
        signer_database_url(settings)
    assert shared_roles(settings) == []  # the signer's is not known here


def test_hsts_subdomains_from_the_file_or_the_environment(tmp_path: Path) -> None:
    secret = {"SECRET_KEY": "a-test-secret-of-at-least-32-bytes"}
    assert load_settings(secret, environ={})["HSTS_SUBDOMAINS"] is True
    path = tmp_path / "aineca.toml"
    path.write_text("hsts_subdomains = false\n")
    assert load_settings(secret, environ={"AINECA_CONFIG": str(path)})["HSTS_SUBDOMAINS"] is False
    environ = {"AINECA_HSTS_SUBDOMAINS": "no"}
    assert load_settings(secret, environ=environ)["HSTS_SUBDOMAINS"] is False
    with pytest.raises(ConfigError):
        load_settings(secret, environ={"AINECA_HSTS_SUBDOMAINS": "maybe"})


def test_testing_comes_from_no_file_nor_environment(tmp_path: Path) -> None:
    path = tmp_path / "aineca.toml"
    path.write_text('secret_key = "a-test-secret-of-at-least-32-bytes"\ntesting = true\n')
    with pytest.raises(ConfigError, match="unknown setting 'testing'"):
        load_settings(environ={"AINECA_CONFIG": str(path)})
    with pytest.raises(ConfigError, match="AINECA_TESTING"):
        load_settings(
            {"SECRET_KEY": "a-test-secret-of-at-least-32-bytes"},
            environ={"AINECA_TESTING": "true"},
        )
    flag = tmp_path / "testing"
    flag.write_text("true\n")
    with pytest.raises(ConfigError, match="AINECA_TESTING_FILE"):
        load_settings(
            {"SECRET_KEY": "a-test-secret-of-at-least-32-bytes"},
            environ={"AINECA_TESTING_FILE": str(flag)},
        )
