# SPDX-License-Identifier: GPL-3.0-or-later
"""One configuration file per signer, out of the web tier's configuration.

Each ``aineca-signer@<store>`` service reads ``/etc/aineca-signer/<store>.toml``
(ADR 0014): what a signer needs and nothing else, so that it never reads the
web tier's secret key or the mail password. The ceremony commands read the
same file for the store they are given.

``python -m aineca.signer.configs migrate`` (run by the Debian package as
root) writes the file of every store that ``/etc/aineca/aineca.toml`` declares
and that has none yet. It copies the files of secrets that the signer needs
next to it. ``python -m aineca.signer.configs check`` names the shared
settings that differ between the two configurations.
"""

from __future__ import annotations

import copy
import grp
import os
import re
import sys
import tomllib
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any, Final

from sqlalchemy.engine import URL, make_url
from sqlalchemy.exc import ArgumentError

from aineca import inputs
from aineca.config import DEFAULT_CONFIG_PATH, ENV_PREFIX

SIGNER_DIRECTORY: Final = Path("/etc/aineca-signer")
SIGNER_GROUP: Final = "aineca-signer"
# The web tier's directory: what lies there is out of the signers' reach.
WEB_DIRECTORY: Final = Path("/etc/aineca")
# What a signer reads, as written in aineca.toml; "<key>_file" goes with "<key>".
SHARED: Final = (
    "database_url",
    "signer_database_url",
    "redis_url",
    "public_url",
    "validation_url",
    "ocsp_keystore",
    "audit_keystore",
    "audit_key_id",
    "audit_syslog",
    "audit_syslog_facility",
    "audit_syslog_sd_id",
    "demo_mode",
)
_STORE: Final = inputs.KEY_STORE
# TOML forbids these in a basic string; nothing AINECA reads holds them.
_CONTROL: Final = re.compile(r"[\x00-\x1f\x7f]")
# The keys a store's table may have, as aineca.signer.stores reads them.
_TABLE_KEY: Final = re.compile(r"[a-z][a-z_]{0,31}")


class SignerConfigError(ValueError):
    """A configuration cannot be split into signer files; the message says why."""


def path_of(store: str) -> Path:
    """The configuration file of a store's signer.

    Args:
        store: The store's name.

    Returns:
        ``/etc/aineca-signer/<store>.toml``.

    Raises:
        SignerConfigError: If the name is not a store name.
    """
    if not _STORE.fullmatch(store):
        raise SignerConfigError(f"{store!r} is not a key store name")
    return SIGNER_DIRECTORY / f"{store}.toml"


def environment(store: str, environ: Mapping[str, str]) -> dict[str, str]:
    """The environment to load a store's settings with.

    An ``AINECA_CONFIG`` already set wins (the systemd unit sets it); else the
    store's own file when there is one; else the default configuration, as on
    an offline machine.

    Args:
        store: The store's name.
        environ: The current environment.

    Returns:
        A copy of the environment, with ``AINECA_CONFIG`` where needed.
    """
    found = dict(environ)
    if f"{ENV_PREFIX}CONFIG" in found:
        return found
    try:
        own = path_of(store)
    except SignerConfigError:
        return found
    if own.is_file():
        found[f"{ENV_PREFIX}CONFIG"] = str(own)
    return found


def stores_with_files() -> list[str]:
    """The stores that have a signer file, for shell completion.

    Returns:
        Their names, sorted; none when the directory cannot be read.
    """
    try:
        names = [p.stem for p in SIGNER_DIRECTORY.glob("*.toml")]
    except OSError:
        return []
    return sorted(n for n in names if _STORE.fullmatch(n))


def split(config: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """The content of each store's signer file.

    Args:
        config: ``aineca.toml`` as ``tomllib`` reads it.

    Returns:
        For each ``[keystores.<name>]`` table: the shared settings, its own
        table, and the OCSP store's table, whose public keys a CA's signer
        reads.

    Raises:
        SignerConfigError: If the tables are not as the signer reads them.
    """
    tables = config.get("keystores", {})
    if not isinstance(tables, dict) or not all(isinstance(t, dict) for t in tables.values()):
        raise SignerConfigError("keystores must hold one table per store")
    shared = {
        key: config[key] for name in SHARED for key in (name, f"{name}_file") if key in config
    }
    ocsp = config.get("ocsp_keystore")
    files = {}
    for store, table in tables.items():
        path_of(store)
        # Copies: one store's file must not change another's (a refused one
        # would leave the OCSP table naming a copy never made).
        own = {store: copy.deepcopy(table)}
        if isinstance(ocsp, str) and ocsp in tables and ocsp != store:
            own[ocsp] = copy.deepcopy(tables[ocsp])
        files[store] = {**copy.deepcopy(shared), "keystores": own}
    return files


def _value(value: Any, where: str) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        if _CONTROL.search(value):
            raise SignerConfigError(f"{where} holds a control character")
        return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'
    raise SignerConfigError(f"{where} must be a string, a number or true/false")


def dumps(content: Mapping[str, Any]) -> str:
    """Write a signer file's content as TOML.

    Args:
        content: Settings, and the ``keystores`` tables.

    Returns:
        The TOML text, which reads back as the same content.

    Raises:
        SignerConfigError: If a value cannot be written.
    """
    lines = [
        "# Settings of one AINECA signer (ADR 0014), out of /etc/aineca/aineca.toml.",
        "# Keep the shared settings as in aineca.toml.",
        "",
    ]
    for key, v in content.items():
        if key == "keystores":
            continue
        if not _TABLE_KEY.fullmatch(key):
            raise SignerConfigError(f"{key!r} is not a setting")
        lines.append(f"{key} = {_value(v, key)}")
    for store, table in content.get("keystores", {}).items():
        path_of(store)
        lines += ["", f"[keystores.{store}]"]
        for key, v in table.items():
            if not _TABLE_KEY.fullmatch(key):
                raise SignerConfigError(f"keystores.{store}: {key!r} is not a setting")
            lines.append(f"{key} = {_value(v, f'{store}.{key}')}")
    text = "\n".join(lines) + "\n"
    try:
        same = tomllib.loads(text) == dict(content)
    except ValueError:
        same = False
    if not same:
        raise SignerConfigError("the signer file does not read back as written")
    return text


def _without_password(url: str, where: str) -> str:
    if not url:
        return url  # the setting's default, as written out
    try:
        parsed = make_url(url)
    except (ArgumentError, ValueError) as exc:  # a port that is not a number
        raise SignerConfigError(f"{where} is not a database URL") from exc
    if parsed.password is None:
        return url
    # set(password=None) would keep the password: build the address anew.
    bare = URL.create(
        parsed.drivername,
        username=parsed.username,
        host=parsed.host,
        port=parsed.port,
        database=parsed.database,
        query=parsed.query,
    )
    return bare.render_as_string(hide_password=False)


def _has_own_login(config: Mapping[str, Any]) -> bool:
    """Whether the signer has a login of its own: an empty one is none."""
    return bool(config.get("signer_database_url") or config.get("signer_database_url_file"))


def _logins(config: Mapping[str, Any], content: dict[str, Any]) -> None:
    """Keep only the role names of the logins a signer does not use.

    The signer compares them with its own to warn about shared roles; it
    never connects with them, so their passwords stay out of its reach. A
    login kept in a file is named, not copied: the signer cannot read it,
    and leaves the comparison out, as before.
    """
    if "owner_database_url" in config:
        content["owner_database_url"] = _without_password(
            config["owner_database_url"], "owner_database_url"
        )
    elif isinstance(config.get("owner_database_url_file"), str):
        content["owner_database_url_file"] = config["owner_database_url_file"]
    own = _has_own_login(content)
    if own and isinstance(content.get("database_url"), str):
        content["database_url"] = _without_password(content["database_url"], "database_url")


def _resolved(config: Mapping[str, Any]) -> dict[str, Any]:
    """The configuration, with the web tier's login read from its file.

    Only when the signer has a login of its own: then the web tier's role
    name goes to the signer, never its password (:func:`_logins`).
    """
    found = dict(config)
    if _has_own_login(found) and isinstance(found.get("database_url_file"), str):
        found["database_url"] = Path(found.pop("database_url_file")).read_text().strip()
    return found


def _in_web_directory(path: str) -> bool:
    return Path(os.path.normpath(path)).is_relative_to(WEB_DIRECTORY)


# Named in a signer file, never copied: the signer must not read them.
_NAMED_ONLY: Final = frozenset({"owner_database_url_file"})


def _bring_files(content: dict[str, Any], copies: dict[Path, Path]) -> None:
    """Point the files of secrets kept in the web tier's directory to copies."""

    def moved(path: str) -> str:
        if not _in_web_directory(path):
            return path
        source = Path(os.path.normpath(path))
        target = SIGNER_DIRECTORY / source.name
        copies[source] = target
        return str(target)

    for key in list(content):
        if key.endswith("_file") and key not in _NAMED_ONLY and isinstance(content[key], str):
            content[key] = moved(content[key])
    for table in content["keystores"].values():
        if isinstance(table.get("secret_file"), str):
            table["secret_file"] = moved(table["secret_file"])


def _write(path: Path, data: bytes, group: int) -> None:
    partial = path.with_name(f".{path.name}.tmp")
    partial.unlink(missing_ok=True)  # left by a run that stopped
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    descriptor = os.open(partial, flags, 0o640)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)
    os.chown(partial, -1, group)  # the owner is whoever writes: root
    partial.chmod(0o640)
    partial.replace(path)


def _load(path: Path) -> dict[str, Any]:
    with path.open("rb") as handle:
        try:
            return tomllib.load(handle)
        except (ValueError, RecursionError) as exc:  # TOMLDecodeError among them
            raise SignerConfigError(f"cannot read {path}: {exc}") from exc


def _plan(
    store: str, content: dict[str, Any], taken: dict[Path, Path]
) -> tuple[bytes, dict[Path, Path]]:
    """A store's file and the copies it needs, all checked before anything is written.

    Raises:
        SignerConfigError: If a copy would take another file's place, or a
            value cannot be written.
        OSError: If a file to copy cannot be read.
    """
    copies: dict[Path, Path] = {}
    _bring_files(content, copies)
    sources: dict[Path, Path] = {}
    for source, target in copies.items():
        if sources.setdefault(target, source) != source:
            raise SignerConfigError(
                f"{source} and {sources[target]} would both be copied to {target}"
            )
    for source, made in copies.items():
        other = taken.get(made)
        if other is not None and other != source:
            raise SignerConfigError(f"{source} and {other} would both be copied to {made}")
        if made.exists() and made.read_bytes() != source.read_bytes():
            raise SignerConfigError(f"{made} exists already, with another content than {source}")
    return dumps(content).encode(), copies


def migrate(config_path: Path = DEFAULT_CONFIG_PATH) -> tuple[list[str], list[str]]:
    """Write the signer file of every store that has none yet.

    Each store is checked in full before anything of it is written; one
    refused does not stop the others.

    Args:
        config_path: The web tier's configuration.

    Returns:
        The files written or copied, and one line per store refused.

    Raises:
        SignerConfigError: If the configuration cannot be split.
        OSError: If the configuration cannot be read.
    """
    config = _resolved(_load(config_path))
    group = grp.getgrnam(SIGNER_GROUP).gr_gid
    done: list[str] = []
    refused: list[str] = []
    taken: dict[Path, Path] = {}
    for store, content in split(config).items():
        target = path_of(store)
        if target.exists():
            continue
        try:
            _logins(config, content)
            text, copies = _plan(store, content, taken)
        except (SignerConfigError, OSError) as exc:
            refused.append(f"{store}: {exc}")
            continue
        try:
            for source, made in copies.items():
                taken[made] = source
                if not made.exists():
                    _write(made, source.read_bytes(), group)
                    done.append(str(made))
            _write(target, text, group)
        except OSError as exc:
            refused.append(f"{store}: {exc}")
            continue
        done.append(str(target))
    return done, refused


def _comparable(config: Mapping[str, Any], name: str) -> Any:
    value = config.get(name)
    if name == "database_url" and isinstance(value, str):
        try:
            return _without_password(value, name)
        except SignerConfigError:
            return value
    return value


def differences(config_path: Path = DEFAULT_CONFIG_PATH) -> list[str]:
    """The shared settings that a signer file gives otherwise.

    Args:
        config_path: The web tier's configuration.

    Returns:
        ``<store> <setting>`` for each difference. Settings given in a file
        (``<setting>_file``) are not compared, nor what the files hold;
        logins are compared without their password. A setting given inline
        on one side and in a file on the other counts as a difference.

    Raises:
        SignerConfigError: If a file cannot be parsed.
        OSError: If a file cannot be read.
    """
    web = _resolved(_load(config_path))
    found = []
    for store in stores_with_files():
        own = _load(path_of(store))
        found += [
            f"{store} {name}" for name in SHARED if _comparable(web, name) != _comparable(own, name)
        ]
    return sorted(found)


def _in_web_values(prefix: str, table: Mapping[str, Any]) -> Iterator[str]:
    for key, value in table.items():
        if key == "keystores" or key in _NAMED_ONLY:
            continue
        if isinstance(value, str) and str(WEB_DIRECTORY) + "/" in value:
            yield f"{prefix}{key}"


def out_of_reach(config_path: Path = DEFAULT_CONFIG_PATH) -> list[str]:
    """The settings of signer files that name something in the web tier's directory.

    Such as a certificate in a database address (``sslrootcert=``): the
    signer cannot read that directory.

    Args:
        config_path: Unused; the same arguments as the other commands.

    Returns:
        ``<store> <setting>`` for each one.

    Raises:
        SignerConfigError: If a file cannot be parsed.
        OSError: If a file cannot be read.
    """
    del config_path
    found = []
    for store in stores_with_files():
        own = _load(path_of(store))
        found += [f"{store} {name}" for name in _in_web_values("", own)]
        tables = own.get("keystores", {})
        for name, table in tables.items() if isinstance(tables, dict) else ():
            if isinstance(table, dict):
                found += [f"{store} {key}" for key in _in_web_values(f"{name}.", table)]
    return sorted(found)


def main(argv: Sequence[str] | None = None, config_path: Path = DEFAULT_CONFIG_PATH) -> int:
    """Run ``migrate``, ``check`` or ``out-of-reach`` and print one line per result.

    Args:
        argv: The arguments; defaults to the command line.
        config_path: The web tier's configuration.

    Returns:
        0, or 1 with the reason on standard error.
    """
    args = list(sys.argv[1:] if argv is None else argv)
    if args not in (["migrate"], ["check"], ["out-of-reach"]):
        sys.stderr.write("usage: python -m aineca.signer.configs migrate|check|out-of-reach\n")
        return 1
    try:
        if args == ["migrate"]:
            lines, refused = migrate(config_path)
        elif args == ["check"]:
            lines, refused = differences(config_path), []
        else:
            lines, refused = out_of_reach(config_path), []
    except (SignerConfigError, OSError, KeyError) as exc:
        sys.stderr.write(f"{exc}\n")
        return 1
    for line in lines:
        sys.stdout.write(f"{line}\n")
    for line in refused:
        sys.stderr.write(f"{line}\n")
    return 1 if refused else 0


if __name__ == "__main__":
    sys.exit(main())
