# SPDX-License-Identifier: GPL-3.0-or-later
"""The key store a running signer serves, for the jobs on its allow-list.

``aineca-signer serve`` opens one store and attaches it here before taking
jobs; signer jobs reach it through :func:`current_store` and never open a
store themselves.
"""

from __future__ import annotations

import datetime
import hashlib
import logging
import os
from pathlib import Path

from sqlalchemy import delete
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from aineca.db import get_engine
from aineca.keystore import KeyStore, KeyStoreClosedError
from aineca.models.ra import SignerKey

log = logging.getLogger("aineca.signer")

_store: KeyStore | None = None

# The failures recorded last in the audit log, by action and CA, with their
# reason and when, until the action succeeds again: one that lasts is recorded
# again only now and then.
failures: dict[tuple[str, int], tuple[str, datetime.datetime]] = {}


def attach(store: KeyStore) -> None:
    """Make an open store the one this process serves.

    Args:
        store: The open store.
    """
    global _store  # noqa: PLW0603
    _store = store
    failures.clear()


def detach() -> None:
    """Forget the store, when the signer stops."""
    global _store  # noqa: PLW0603
    _store = None
    failures.clear()


def current_store() -> KeyStore:
    """Return the store this signer serves.

    Returns:
        The open store.

    Raises:
        KeyStoreClosedError: Outside a running signer, or once it stops.
    """
    if _store is None or not _store.is_open:
        raise KeyStoreClosedError("this process serves no open key store")
    return _store


# The keys each store listed last, by store name: what its sign of life repeats.
_LISTED: dict[str, list[tuple[bytes, str]]] = {}


def register_keys(store: KeyStore) -> bool:
    """List the keys this signer serves, so the web application can find it.

    A failure does not stop the signer, which may have other work, such as
    audit checkpoints: after an upgrade it starts before ``db upgrade`` has
    made the table.

    Args:
        store: The open store.

    Returns:
        Whether the keys are listed.
    """
    rows = [
        (hashlib.sha256(store.public_key(key)).digest(), key.key_id) for key in store.list_keys()
    ]
    _LISTED[store.name] = rows
    try:
        _write(store.name, rows)
    except SQLAlchemyError as exc:
        cause = str(getattr(exc, "orig", None) or exc).strip().splitlines()[0]
        log.error(
            "this signer's keys are not listed, so no certificate can be issued with them "
            "(%s): run 'aineca-manage db upgrade'; the signer tries again within minutes",
            cause,
        )
        return False
    return True


def still_here(name: str) -> bool:
    """List again the keys last listed, as a sign of life that needs no key store.

    Called from a thread of its own, so that the signer counts as serving its
    keys even while Valkey, which paces its maintenance, is out of reach.

    Args:
        name: The key store's name.

    Returns:
        Whether they are listed; false before :func:`register_keys` did it once.
    """
    rows = _LISTED.get(name)
    if rows is None:
        return False
    try:
        _write(name, rows)
    except SQLAlchemyError:
        log.warning("this signer's sign of life was not written", exc_info=True)
        return False
    return True


def _write(name: str, rows: list[tuple[bytes, str]]) -> None:
    with Session(get_engine()) as session:
        session.execute(delete(SignerKey).where(SignerKey.key_store == name))
        session.add_all(
            SignerKey(public_key_sha256=digest, key_store=name, key_id=key_id)
            for digest, key_id in rows
        )
        session.commit()


def state_dir() -> Path | None:
    """The directory where the signer keeps what must not live in the database.

    systemd gives it in ``STATE_DIRECTORY`` (``StateDirectory=`` of the
    aineca-signer@ unit, ``/var/lib/aineca-signer-state/<store>``); the first
    one is used.

    Returns:
        The directory, or None outside such a service.
    """
    found = os.environ.get("STATE_DIRECTORY", "").split(":")[0]
    return Path(found) if found else None


def keep(path: Path, data: bytes) -> None:
    """Write a file of the state directory whole, so that a power cut keeps it.

    Args:
        path: The file.
        data: What it holds.

    Raises:
        OSError: If it cannot be written.
    """
    partial = path.with_suffix(".tmp")
    with partial.open("wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    partial.replace(path)
    directory = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)
