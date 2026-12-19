# SPDX-License-Identifier: GPL-3.0-or-later
"""Key stores the signer may open, from ``[keystores.<name>]`` tables.

Example of tables, each in the settings file of the signer that serves it,
``/etc/aineca-signer/<name>.toml``:

.. code-block:: toml

    [keystores.issuing-p384]
    backend = "software"
    directory = "/var/lib/aineca-signer/issuing-p384"  # this is the default

    [keystores.issuing-hsm]
    backend = "pkcs11"
    module = "/usr/lib/softhsm/libsofthsm2.so"
    token_label = "aineca-issuing"

The passphrase or PIN is never in this file (ADR 0023). The signer service
reads it from its systemd credential ``keystore-secret``
(``LoadCredentialEncrypted=`` in ``aineca-signer@.service``); a ceremony on an
offline machine prompts for it, or reads ``secret_file`` when the table names
one (for tests and demos).
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from aineca import inputs
from aineca.keystore import KeyStore

CREDENTIAL = "keystore-secret"
STATE_DIRECTORY = Path("/var/lib/aineca-signer")
_NAME = inputs.KEY_STORE
_SOFTWARE_KEYS = frozenset({"backend", "directory", "secret_file"})
_PKCS11_KEYS = frozenset({"backend", "module", "token_label", "secret_file"})


class StoreConfigError(ValueError):
    """A ``[keystores.<name>]`` table is invalid."""


@dataclass(frozen=True, slots=True)
class StoreConfig:
    """One key store's configuration.

    Attributes:
        name: The store's name (also the signer instance, ``aineca-signer@<name>``).
        backend: ``software`` or ``pkcs11``.
        directory: The software store's directory.
        module: The PKCS#11 library.
        token_label: The PKCS#11 token's label.
        secret_file: A file holding the passphrase or PIN, if any.
    """

    name: str
    backend: str
    directory: Path | None = None
    module: str | None = None
    token_label: str | None = None
    secret_file: Path | None = None


def _text(table: Mapping[str, Any], key: str, where: str) -> str:
    value = table.get(key)
    if not isinstance(value, str) or not value:
        raise StoreConfigError(f"{where}: {key} must be a non-empty string")
    return value


def parse(stores: Mapping[str, Any]) -> dict[str, StoreConfig]:
    """Validate the ``KEYSTORES`` setting.

    Args:
        stores: The tables, by store name.

    Returns:
        The configurations, by name.

    Raises:
        StoreConfigError: If a name or a table is invalid.
    """
    parsed: dict[str, StoreConfig] = {}
    for name, table in stores.items():
        where = f"[keystores.{name}]"
        if not _NAME.fullmatch(name):
            raise StoreConfigError(
                f"{where}: a store name has lower-case letters, digits and dashes"
            )
        backend = table.get("backend")
        allowed = {"software": _SOFTWARE_KEYS, "pkcs11": _PKCS11_KEYS}.get(str(backend))
        if allowed is None:
            raise StoreConfigError(f'{where}: backend must be "software" or "pkcs11"')
        unknown = set(table) - allowed
        if unknown:
            raise StoreConfigError(f"{where}: unknown keys {sorted(unknown)}")
        secret_file = Path(_text(table, "secret_file", where)) if "secret_file" in table else None
        if backend == "software":
            directory = (
                Path(_text(table, "directory", where))
                if "directory" in table
                else STATE_DIRECTORY / name
            )
            parsed[name] = StoreConfig(
                name, "software", directory=directory, secret_file=secret_file
            )
        else:
            parsed[name] = StoreConfig(
                name,
                "pkcs11",
                module=_text(table, "module", where),
                token_label=_text(table, "token_label", where),
                secret_file=secret_file,
            )
    return parsed


def build(config: StoreConfig, *, demo: bool) -> KeyStore:
    """Make the key store a configuration describes (closed).

    Args:
        config: The configuration.
        demo: Whether demo mode is on.

    Returns:
        The store.
    """
    if config.backend == "software":
        from aineca.keystore.software import SoftwareKeyStore  # noqa: PLC0415

        if config.directory is None:
            raise StoreConfigError(f"{config.name}: no directory")
        return SoftwareKeyStore(config.name, config.directory, demo=demo)
    from aineca.keystore.pkcs11 import Pkcs11KeyStore  # noqa: PLC0415

    if config.module is None or config.token_label is None:
        raise StoreConfigError(f"{config.name}: no module or token label")
    return Pkcs11KeyStore(config.name, config.module, config.token_label)


def _read(path: Path) -> bytes:
    data = path.read_bytes()
    # A trailing newline is the file's, not the secret's.
    return data.removesuffix(b"\n").removesuffix(b"\r")


def read_secret(config: StoreConfig, environ: Mapping[str, str] | None = None) -> bytes | None:
    """Find the store's passphrase or PIN without prompting.

    The systemd credential wins; then the table's ``secret_file``.

    Args:
        config: The store's configuration.
        environ: The environment; ``os.environ`` by default.

    Returns:
        The secret, or ``None`` when neither source has one.

    Raises:
        StoreConfigError: If a named source cannot be read.
    """
    env = os.environ if environ is None else environ
    credentials = env.get("CREDENTIALS_DIRECTORY")
    sources = [Path(credentials) / CREDENTIAL] if credentials else []
    if config.secret_file is not None:
        sources.append(config.secret_file)
    for source in sources:
        if source.is_file():
            try:
                return _read(source)
            except OSError as exc:
                raise StoreConfigError(
                    f"cannot read the secret of {config.name}: {exc.strerror}"
                ) from exc
    if config.secret_file is not None:
        raise StoreConfigError(f"secret_file of {config.name} does not exist: {config.secret_file}")
    return None
