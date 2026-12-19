# SPDX-License-Identifier: GPL-3.0-or-later
"""Application settings, read from a TOML file and the environment only.

Precedence, lowest first:

1. the defaults in :data:`DEFAULTS`;
2. the TOML file named by ``AINECA_CONFIG`` (default ``/etc/aineca/aineca.toml``
   when it exists), with lower-case keys; ``<key>_file`` names a file whose
   content is the value;
3. ``AINECA_<KEY>`` environment variables;
4. ``AINECA_<KEY>_FILE`` environment variables naming a file whose content is the
   value, which is how secrets should be passed (systemd credentials, Docker
   secrets, files readable only by the service user);
5. explicit overrides passed to :func:`aineca.create_app`, used by tests.

Unknown keys are rejected so that a typo cannot silently disable a setting.
"""

from __future__ import annotations

import ipaddress
import os
import tomllib
import urllib.parse
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

from sqlalchemy import URL, make_url

from aineca import inputs

DEFAULT_CONFIG_PATH: Final = Path("/etc/aineca/aineca.toml")
ENV_PREFIX: Final = "AINECA_"
# Variables read by other components, not by the application settings.
RESERVED_PREFIXES: Final = (f"{ENV_PREFIX}GUNICORN_",)
LANGUAGES: Final = ("en", "fr")

DEFAULTS: Final[Mapping[str, Any]] = {
    # Secrets: supply through AINECA_SECRET_KEY_FILE in production. Empty by
    # default (load_settings refuses to start without one); written as str() so
    # that bandit's hard-coded password check stays meaningful.
    "SECRET_KEY": str(),  # noqa: UP018
    "DATABASE_URL": "",
    "REDIS_URL": "redis://localhost:6379/0",
    # Addresses or networks of the reverse proxies whose X-Forwarded-For and
    # X-Forwarded-Proto headers are believed. Empty: none.
    "TRUSTED_PROXIES": (),
    # Strict-Transport-Security: how long browsers keep to HTTPS (0: no
    # header), and whether the names below the public one do too.
    "HSTS_MAX_AGE": 63072000,
    "HSTS_SUBDOMAINS": True,
    # Paths to operator-supplied logos (PNG, WebP or SVG) for the light and dark
    # themes. Empty: the built-in logos. LOGO_PATH alone serves both themes.
    "LOGO_PATH": "",
    "LOGO_DARK_PATH": "",
    # Directory holding docs/user/<lang>/*.md. Empty: the packaged copy.
    "HELP_DOCS_DIR": "",
    # Demo mode (ADR 0023): a permanent banner on every page, the demo job page,
    # and software key stores without a passphrase. Never in production.
    "DEMO_MODE": False,
    # Audit chain (ADR 0026). The key store and key that sign checkpoints: the
    # signer of that store (aineca-signer@<store>) makes them.
    "AUDIT_KEYSTORE": "",
    "AUDIT_KEY_ID": "",
    # A copy of every audit entry for syslog: journald, unix:/path,
    # udp:host:port, tcp:host:port or off; its facility; and the RFC 5424
    # structured data identifier (name@private-enterprise-number).
    "AUDIT_SYSLOG": "journald",
    "AUDIT_SYSLOG_FACILITY": "authpriv",
    "AUDIT_SYSLOG_SD_ID": "aineca@32473",
    # The signer's own database login. Empty: DATABASE_URL, as the aineca-signer
    # role when PostgreSQL is on the local socket (see signer_database_url).
    "SIGNER_DATABASE_URL": "",
    # The login that owns the tables and runs "aineca-manage db upgrade" (ADR
    # 0042). Empty: DATABASE_URL, as the aineca-owner role when PostgreSQL is on
    # the local socket (see owner_database_url).
    "OWNER_DATABASE_URL": "",
    # Files holding the two logins above. Unlike other <key>_file settings, they
    # are read only by the process that uses the login (the signer, or
    # "aineca-manage db"), so the web tier needs no access to them.
    "SIGNER_DATABASE_URL_FILE": "",
    "OWNER_DATABASE_URL_FILE": "",
    # The address users reach AINECA at, such as https://pki.example.org. It
    # binds WebAuthn security keys and builds the links in setup messages;
    # WebAuthn is off until it is set.
    "PUBLIC_URL": "",
    # Where clients that check certificates find the CRLs, the CAs' certificates
    # and the OCSP responder, such as http://pki.example.org: plain HTTP, since
    # what is there is signed (ADR 0033). Written in every certificate issued;
    # until it is set, certificates carry no such address.
    "VALIDATION_URL": "",
    # The key store that holds the OCSP keys, and nothing else. Empty: no OCSP.
    "OCSP_KEYSTORE": "",
    # Outgoing e-mail (ADR 0031): the SMTP server, how its connection is
    # encrypted (starttls, tls, or none for a relay on this machine only), an
    # optional login, and the sender's address. Nothing is sent until the
    # server, the sender and PUBLIC_URL are set. Without SMTP_HOST here,
    # administrators set the server from the web pages, except its password:
    # SMTP_PASSWORD_HOST then names the only server that may receive it
    # (ADR 0034).
    "SMTP_HOST": "",
    "SMTP_PORT": 587,
    "SMTP_SECURITY": "starttls",
    "SMTP_USERNAME": "",
    "SMTP_PASSWORD": str(),  # noqa: UP018
    "SMTP_PASSWORD_HOST": str(),  # noqa: UP018
    "MAIL_FROM": "",
    # Optional mTLS listener for the API and protocols (ADR 0027), run by
    # aineca-mtls: its address (host:port, empty: off), its server
    # certificate and key, and the CAs whose client certificates it accepts.
    "MTLS_BIND": "",
    "MTLS_CERT_PATH": "",
    "MTLS_KEY_PATH": "",
    "MTLS_CLIENT_CA_PATH": "",
    # Sessions end after this much inactivity, and in any case after this long.
    "AUTH_IDLE_MINUTES": 30,
    "AUTH_SESSION_HOURS": 12,
    # Key stores the signer may open, from [keystores.<name>] tables in the
    # configuration file only (see aineca.signer.stores). The web tier ignores it.
    "KEYSTORES": {},
    "TESTING": False,
}

# The shortest secret key accepted.
SECRET_KEY_BYTES: Final = 32
SECRET_KEYS: Final = frozenset(
    {
        "SECRET_KEY",
        "DATABASE_URL",
        "REDIS_URL",
        "SIGNER_DATABASE_URL",
        "OWNER_DATABASE_URL",
        "SMTP_PASSWORD",
    }
)
# Logins read from their file when used, never at start (see DEFAULTS).
DEFERRED_FILES: Final = frozenset({"SIGNER_DATABASE_URL", "OWNER_DATABASE_URL"})
SMTP_SECURITY: Final = ("starttls", "tls", "none")
LOCAL_HOSTS: Final = frozenset({"localhost", "127.0.0.1", "::1"})

# The signer's system user, and its PostgreSQL role.
SIGNER_ROLE: Final = "aineca-signer"
# The system user that runs migrations, and the role that owns the tables.
OWNER_ROLE: Final = "aineca-owner"
# The web tier's system user: PostgreSQL's user when DATABASE_URL names none.
WEB_ROLE: Final = "aineca"

# Settings of earlier versions, with what replaces them.
RETIRED: Final[Mapping[str, str]] = {
    "PROXY_FIX_HOPS": "replaced by trusted_proxies, the list of the reverse proxies' addresses",
}


class ConfigError(RuntimeError):
    """Raised when the configuration is invalid or incomplete."""


def _coerce(key: str, raw: Any) -> Any:
    """Convert a raw value to the type of the key's default.

    Args:
        key: The setting name.
        raw: The value from TOML or the environment.

    Returns:
        The value converted to the default's type.

    Raises:
        ConfigError: If the value cannot be converted.
    """
    default = DEFAULTS[key]
    if isinstance(default, tuple):
        return _coerce_list(key, raw)
    if isinstance(default, dict):
        if not isinstance(raw, dict) or not all(isinstance(v, dict) for v in raw.values()):
            raise ConfigError(f"{key} can only be set as [{key.lower()}.<name>] tables in the file")
        return raw
    if isinstance(default, bool):
        return _coerce_bool(key, raw)
    if isinstance(default, int):
        # A float or a boolean is not cut down to an integer.
        if isinstance(raw, bool | float):
            raise ConfigError(f"{key} must be an integer")
        try:
            return int(raw)
        except (TypeError, ValueError) as exc:
            raise ConfigError(f"{key} must be an integer") from exc
    if not isinstance(raw, str):
        raise ConfigError(f"{key} must be a string")
    return raw


def _coerce_bool(key: str, raw: Any) -> bool:
    """Read a boolean: a TOML boolean, or a word in the environment.

    Args:
        key: The setting name.
        raw: The value.

    Returns:
        The boolean.

    Raises:
        ConfigError: If it is not one.
    """
    if isinstance(raw, bool):
        return raw
    text = str(raw).strip().lower()
    if text in {"1", "true", "yes", "on"}:
        return True
    if text in {"0", "false", "no", "off"}:
        return False
    raise ConfigError(f"{key} must be a boolean")


def _coerce_list(key: str, raw: Any) -> tuple[str, ...]:
    """Read a list: a TOML array, or comma-separated in the environment.

    Args:
        key: The setting name.
        raw: The value.

    Returns:
        The items, stripped, without empty ones.

    Raises:
        ConfigError: If it is not a list of strings.
    """
    items = raw.split(",") if isinstance(raw, str) else raw
    if not isinstance(items, list | tuple) or not all(isinstance(i, str) for i in items):
        raise ConfigError(f"{key} must be a list of strings")
    return tuple(item.strip() for item in items if item.strip())


def _read_secret_file(origin: str, path: str) -> str:
    """Read a setting's value from a file.

    Args:
        origin: Where the file name came from, for error messages.
        path: The file to read.

    Returns:
        The file's content, without surrounding whitespace.

    Raises:
        ConfigError: If the file cannot be read.
    """
    try:
        return Path(path).read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise ConfigError(f"cannot read {origin}: {exc.strerror}") from exc
    except ValueError:
        raise ConfigError(
            f"cannot read {origin}: it is not UTF-8 text, or not a file name"
        ) from None


def _from_file(path: Path) -> dict[str, Any]:
    """Read settings from a TOML file.

    Args:
        path: The TOML file.

    Returns:
        The settings found, with upper-case keys.

    Raises:
        ConfigError: If the file cannot be parsed or has unknown keys.
    """
    try:
        with path.open("rb") as handle:
            data = tomllib.load(handle)
    except (OSError, ValueError, RecursionError) as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from exc
    settings: dict[str, Any] = {}
    for name, value in data.items():
        key = name.upper()
        if key.endswith("_FILE") and key.removesuffix("_FILE") in DEFERRED_FILES:
            pass  # the file's name; read when used
        elif key.endswith("_FILE") and key.removesuffix("_FILE") in DEFAULTS:
            key = key.removesuffix("_FILE")
            if not isinstance(value, str):
                raise ConfigError(f"{name} in {path} must be a file name")
            value = _read_secret_file(f"{name} in {path}", value)  # noqa: PLW2901
        if key in RETIRED:
            raise ConfigError(f"setting {name!r} in {path} was {RETIRED[key]}")
        if key not in DEFAULTS or key == "TESTING":
            raise ConfigError(f"unknown setting {name!r} in {path}")
        settings[key] = _coerce(key, value)
    return settings


def _from_environment(environ: Mapping[str, str]) -> dict[str, Any]:
    """Read settings from ``AINECA_*`` environment variables.

    Args:
        environ: The environment to read.

    Returns:
        The settings found.

    Raises:
        ConfigError: If a variable names an unknown setting or an unreadable file.
    """
    settings: dict[str, Any] = {}
    for name, value in environ.items():
        if not name.startswith(ENV_PREFIX) or name == f"{ENV_PREFIX}CONFIG":
            continue
        if name.startswith(RESERVED_PREFIXES):
            continue
        key = name.removeprefix(ENV_PREFIX)
        raw = value
        if key.endswith("_FILE") and key.removesuffix("_FILE") in DEFERRED_FILES:
            pass  # the file's name; read when used
        elif key.endswith("_FILE") and key.removesuffix("_FILE") in DEFAULTS:
            key = key.removesuffix("_FILE")
            if key == "TESTING":
                raise ConfigError(f"unknown setting in environment variable {name}")
            raw = _read_secret_file(name, value)
        elif key in RETIRED:
            raise ConfigError(f"environment variable {name} was {RETIRED[key]}")
        elif key not in DEFAULTS or key == "TESTING":
            raise ConfigError(f"unknown setting in environment variable {name}")
        settings[key] = _coerce(key, raw)
    return settings


def load_settings(
    overrides: Mapping[str, Any] | None = None,
    environ: Mapping[str, str] | None = None,
    *,
    require_secret_key: bool = True,
) -> dict[str, Any]:
    """Build the settings from defaults, the config file, the environment and overrides.

    Args:
        overrides: Values that win over every other source (tests).
        environ: The environment to read; defaults to ``os.environ``.
        require_secret_key: Whether a missing ``SECRET_KEY`` is an error; key
            ceremonies on an offline machine run without one.

    Returns:
        A mapping suitable for ``Flask.config.from_mapping``.

    Raises:
        ConfigError: If a source is invalid or a required setting is missing.
    """
    env = os.environ if environ is None else environ
    settings = dict(DEFAULTS)
    config_path = env.get(f"{ENV_PREFIX}CONFIG")
    if config_path:
        settings.update(_from_file(Path(config_path)))
    elif DEFAULT_CONFIG_PATH.is_file():
        settings.update(_from_file(DEFAULT_CONFIG_PATH))
    settings.update(_from_environment(env))
    if overrides:
        unknown = set(overrides) - set(DEFAULTS)
        if unknown:
            raise ConfigError(f"unknown settings: {', '.join(sorted(unknown))}")
        settings.update(overrides)
    if require_secret_key and not settings["SECRET_KEY"]:
        raise ConfigError("SECRET_KEY is required (set AINECA_SECRET_KEY_FILE)")
    if require_secret_key and len(str(settings["SECRET_KEY"]).encode()) < SECRET_KEY_BYTES:
        raise ConfigError(f"SECRET_KEY must have at least {SECRET_KEY_BYTES} bytes")
    _check_public_url(settings["PUBLIC_URL"])
    _check_validation(settings)
    _check_trusted_proxies(settings["TRUSTED_PROXIES"])
    _check_mail(settings)
    for key in ("AUTH_IDLE_MINUTES", "AUTH_SESSION_HOURS"):
        if settings[key] < 1:
            raise ConfigError(f"{key} must be at least 1")
    return settings


def _uses_peer(url: URL) -> bool:
    """Whether a database URL means the local socket, without a password.

    Args:
        url: The database URL.

    Returns:
        True when PostgreSQL would check the system user (peer authentication).
    """
    host = url.host or url.query.get("host", "")
    socket = not host or (isinstance(host, str) and host.startswith("/"))
    return url.get_backend_name() == "postgresql" and socket and url.password is None


def _login(settings: Mapping[str, Any], key: str) -> str:
    """A login given in the settings, or read from its file now.

    Args:
        settings: The application settings.
        key: ``SIGNER_DATABASE_URL`` or ``OWNER_DATABASE_URL``.

    Returns:
        The URL, or an empty string when none is set.

    Raises:
        ConfigError: If its file cannot be read by this process.
    """
    if settings[key]:
        return str(settings[key])
    path = settings[f"{key}_FILE"]
    return _read_secret_file(f"{key.lower()}_file", path) if path else ""


def signer_database_url(settings: Mapping[str, Any]) -> str:
    """The database URL of the signer.

    With peer authentication PostgreSQL lets a process in only under its own
    system user's name, so the signer cannot use the web tier's role: unless
    ``SIGNER_DATABASE_URL`` says otherwise, it connects as ``aineca-signer``,
    the system user and the role the Debian package creates.

    Args:
        settings: The application settings.

    Returns:
        The URL, or an empty string when no database is configured.

    Raises:
        ConfigError: If its file cannot be read by this process.
    """
    if login := _login(settings, "SIGNER_DATABASE_URL"):
        return login
    if not settings["DATABASE_URL"]:
        return ""
    url = make_url(settings["DATABASE_URL"])
    if _uses_peer(url):
        url = url.set(username=SIGNER_ROLE)
    return url.render_as_string(hide_password=False)


def owner_database_url(settings: Mapping[str, Any]) -> str:
    """The database URL of the tables' owner, for migrations and rights.

    The web tier must not own the tables, or it could turn off what keeps
    the audit chain append-only (ADR 0042). With peer authentication, unless
    ``OWNER_DATABASE_URL`` says otherwise, the owner is ``aineca-owner``, the
    system user and the role the Debian package creates.

    Args:
        settings: The application settings.

    Returns:
        The URL, or an empty string when no database is configured.

    Raises:
        ConfigError: If its file cannot be read by this process.
    """
    if login := _login(settings, "OWNER_DATABASE_URL"):
        return login
    if not settings["DATABASE_URL"]:
        return ""
    url = make_url(settings["DATABASE_URL"])
    if _uses_peer(url):
        url = url.set(username=OWNER_ROLE)
    return url.render_as_string(hide_password=False)


def web_role(settings: Mapping[str, Any]) -> str | None:
    """The web tier's database role.

    Args:
        settings: The application settings.

    Returns:
        The role named in ``DATABASE_URL``; when it names none, PostgreSQL
        takes the system user's name, ``aineca`` for the web tier. None when
        no database is configured.
    """
    if not settings["DATABASE_URL"]:
        return None
    return make_url(settings["DATABASE_URL"]).username or WEB_ROLE


def owner_role(settings: Mapping[str, Any], *, peer_only: bool = False) -> str | None:
    """The tables' owner, when it is not the web tier's role.

    Args:
        settings: The application settings.
        peer_only: Only a role that signs in by peer authentication, which the
            Debian package can create on this machine.

    Returns:
        The role, or None when the web tier's role owns the tables.

    Raises:
        ConfigError: If its login's file cannot be read by this process.
    """
    raw = owner_database_url(settings)
    if not raw:
        return None
    url = make_url(raw)
    role = url.username or OWNER_ROLE  # "aineca-manage db" runs as aineca-owner
    if role == web_role(settings):
        return None
    if peer_only and not _uses_peer(url):
        return None
    return role


def shared_roles(settings: Mapping[str, Any]) -> list[str]:
    """What shares the web tier's database role, when nothing should.

    Args:
        settings: The application settings.

    Returns:
        ``owner``, ``signer``, both or none.
    """
    if not settings["DATABASE_URL"]:
        return []
    shared = []
    for what, role in (("owner", owner_role), ("signer", signer_role)):
        try:
            if role(settings) is None:
                shared.append(what)
        except ConfigError:
            continue  # its login is in a file this process may not read
    return shared


def signer_role(settings: Mapping[str, Any], *, peer_only: bool = False) -> str | None:
    """The signer's database role, when it has one of its own.

    Args:
        settings: The application settings.
        peer_only: Only a role that signs in by peer authentication, which the
            Debian package can create on this machine.

    Returns:
        The role, or None when the signer shares the web tier's role.

    Raises:
        ConfigError: If its login's file cannot be read by this process.
    """
    raw = signer_database_url(settings)
    if not raw:
        return None
    url = make_url(raw)
    role = url.username or SIGNER_ROLE  # the signer runs as aineca-signer
    if role == web_role(settings):
        return None
    if peer_only and not _uses_peer(url):
        return None
    return role


def _split(url: str) -> urllib.parse.SplitResult | None:
    """Take an address apart.

    Args:
        url: The address.

    Returns:
        Its parts, or None if its host or its port is not one.
    """
    try:
        parts = urllib.parse.urlsplit(url)
        _ = parts.port  # read here, since it fails only when it is used
    except ValueError:
        return None
    return parts if inputs.is_host(parts.netloc) else None


def _check_public_url(url: str) -> None:
    """Accept an HTTPS origin, or HTTP on the local machine (for tests).

    Args:
        url: The ``PUBLIC_URL`` setting.

    Raises:
        ConfigError: For anything else.
    """
    if not url:
        return
    parts = _split(url)
    local = parts is not None and parts.hostname in LOCAL_HOSTS
    if (
        parts is None
        or parts.scheme not in {"https", "http"}
        or (parts.scheme == "http" and not local)
        or not parts.hostname
        or parts.path not in {"", "/"}
        or parts.query
        or parts.fragment
        or parts.username
    ):
        raise ConfigError("PUBLIC_URL must be https://host[:port], without a path")


def _check_validation(settings: Mapping[str, Any]) -> None:
    """Accept a plain HTTP origin, and an OCSP key store of its own.

    Args:
        settings: The settings.

    Raises:
        ConfigError: For anything else.
    """
    url, store = settings["VALIDATION_URL"], settings["OCSP_KEYSTORE"]
    if url:
        parts = _split(url)
        if (
            parts is None
            or parts.scheme != "http"
            or not parts.hostname
            or not url.isascii()
            or parts.path not in {"", "/"}
            or parts.query
            or parts.fragment
            or parts.username
        ):
            raise ConfigError(
                "VALIDATION_URL must be http://host[:port], without a path: clients "
                "check certificates over plain HTTP"
            )
    if store and store == settings["AUDIT_KEYSTORE"]:
        raise ConfigError("OCSP_KEYSTORE holds OCSP keys only: give it a key store of its own")


def _check_mail(settings: Mapping[str, Any]) -> None:
    """Refuse e-mail settings that would expose messages or never work.

    Args:
        settings: The settings.

    Raises:
        ConfigError: If they are inconsistent.
    """
    security, host = settings["SMTP_SECURITY"], settings["SMTP_HOST"]
    if security not in SMTP_SECURITY:
        raise ConfigError(f"SMTP_SECURITY must be one of {', '.join(SMTP_SECURITY)}")
    if not 0 < settings["SMTP_PORT"] < 65536:  # noqa: PLR2004
        raise ConfigError("SMTP_PORT must be a port number")
    if not (settings["SMTP_USERNAME"] + settings["SMTP_PASSWORD"]).isascii():
        raise ConfigError("SMTP_USERNAME and SMTP_PASSWORD must be ASCII")
    if not host:
        # Silence here would look like a working setup with a password.
        if bool(settings["SMTP_PASSWORD"]) != bool(settings["SMTP_PASSWORD_HOST"]):
            raise ConfigError(
                "SMTP_PASSWORD needs SMTP_HOST, or SMTP_PASSWORD_HOST when the server is "
                "set from the web pages"
            )
        return
    if settings["SMTP_PASSWORD_HOST"]:
        raise ConfigError(
            "SMTP_PASSWORD_HOST is for a server set from the web pages: "
            "it does not go with SMTP_HOST"
        )
    # Messages carry one-time links: they never cross a network in clear text.
    if security == "none" and host not in LOCAL_HOSTS:
        raise ConfigError("SMTP_SECURITY can only be none for a relay on this machine")
    if bool(settings["SMTP_USERNAME"]) != bool(settings["SMTP_PASSWORD"]):
        raise ConfigError("SMTP_USERNAME and SMTP_PASSWORD go together")
    if security == "none" and settings["SMTP_USERNAME"]:
        raise ConfigError("SMTP_USERNAME needs SMTP_SECURITY starttls or tls")
    if "@" not in settings["MAIL_FROM"] or not settings["MAIL_FROM"].isprintable():
        raise ConfigError("MAIL_FROM must be the sender's address when SMTP_HOST is set")


def _check_trusted_proxies(entries: tuple[str, ...]) -> None:
    """Accept IP addresses and networks only.

    Args:
        entries: The ``TRUSTED_PROXIES`` setting.

    Raises:
        ConfigError: For anything else.
    """
    for entry in entries:
        try:
            ipaddress.ip_network(entry, strict=True)
        except ValueError as exc:
            raise ConfigError(
                f"TRUSTED_PROXIES: {entry!r} is not an IP address or network"
            ) from exc


def describe(settings: Mapping[str, Any]) -> dict[str, Any]:
    """Return the settings with secrets masked, safe to log or display.

    Args:
        settings: The settings to describe.

    Returns:
        A copy in which secret values are replaced by ``"***"``.
    """
    return {k: ("***" if k in SECRET_KEYS and v else v) for k, v in settings.items()}
