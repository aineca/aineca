# SPDX-License-Identifier: GPL-3.0-or-later
"""The key store a running signer serves, for the jobs on its allow-list.

``aineca-signer serve`` opens one store and attaches it here before taking
jobs; signer jobs reach it through :func:`current_store` and never open a
store themselves.
"""

from __future__ import annotations

from aineca.keystore import KeyStore, KeyStoreClosedError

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
