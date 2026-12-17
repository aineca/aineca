# SPDX-License-Identifier: GPL-3.0-or-later
"""The key store a running signer serves, for the jobs on its allow-list.

``aineca-signer serve`` opens one store and attaches it here before taking
jobs; signer jobs reach it through :func:`current_store` and never open a
store themselves.
"""

from __future__ import annotations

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


def attach(store: KeyStore) -> None:
    """Make an open store the one this process serves.

    Args:
        store: The open store.
    """
    global _store  # noqa: PLW0603
    _store = store


def detach() -> None:
    """Forget the store, when the signer stops."""
    global _store  # noqa: PLW0603
    _store = None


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
    try:
        with Session(get_engine()) as session:
            session.execute(delete(SignerKey).where(SignerKey.key_store == store.name))
            session.add_all(
                SignerKey(
                    public_key_sha256=hashlib.sha256(store.public_key(key)).digest(),
                    key_store=store.name,
                    key_id=key.key_id,
                )
                for key in store.list_keys()
            )
            session.commit()
    except SQLAlchemyError as exc:
        cause = str(getattr(exc, "orig", None) or exc).strip().splitlines()[0]
        log.error(
            "this signer's keys are not listed, so no certificate can be issued with them "
            "(%s): run 'aineca-manage db upgrade'; the signer tries again within minutes",
            cause,
        )
        return False
    finally:
        # Each job runs in a forked process, which must open its own connection.
        get_engine().dispose()
    return True


def state_dir() -> Path | None:
    """The directory where the signer keeps what must not live in the database.

    systemd gives it in ``STATE_DIRECTORY`` (``StateDirectory=`` of the
    aineca-signer@ unit); the first one is used.

    Returns:
        The directory, or None outside such a service.
    """
    found = os.environ.get("STATE_DIRECTORY", "").split(":")[0]
    return Path(found) if found else None
