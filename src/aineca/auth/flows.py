# SPDX-License-Identifier: GPL-3.0-or-later
"""Helpers shared by the sign-in, setup and account pages."""

from __future__ import annotations

import base64
import io
import threading
import time
from collections import OrderedDict
from typing import Final

import segno
from flask import current_app, request, session, url_for
from markupsafe import Markup
from redis.exceptions import RedisError

from aineca.auth import totp
from aineca.jobs import get_redis
from aineca.proxies import limit_key

# A sign-in waiting for its second factor lasts this long.
PENDING_SECONDS: Final = 300
# Changes to an account's factors, password and tokens need a sign-in this
# recent.
FRESH_SECONDS: Final = 900
# Failed sign-ins from one address, per quarter of an hour.
ADDRESS_LIMIT: Final = 30
ADDRESS_WINDOW: Final = 900
# While Valkey cannot be reached, each process counts on its own, for this
# many addresses at most.
_LOCAL_ADDRESSES: Final = 10_000


class _LocalCounts:
    """Failed sign-ins per address in this process, while Valkey is away."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counts: OrderedDict[str, tuple[int, float]] = OrderedDict()

    def add(self, key: str) -> None:
        now = time.monotonic()
        with self._lock:
            count, start = self._counts.pop(key, (0, now))
            if now - start > ADDRESS_WINDOW:
                count, start = 0, now
            self._counts[key] = (count + 1, start)
            while len(self._counts) > _LOCAL_ADDRESSES:
                self._counts.popitem(last=False)

    def count(self, key: str) -> int:
        with self._lock:
            count, start = self._counts.get(key, (0, 0.0))
        return count if time.monotonic() - start <= ADDRESS_WINDOW else 0


_local = _LocalCounts()


def safe_next(target: str | None, default: str) -> str:
    """A local path to go to after signing in, never another site.

    Args:
        target: The ``next`` parameter.
        default: Where to go otherwise.

    Returns:
        The path.
    """
    if (
        target
        and target.startswith("/")
        and not target.startswith(("//", "/\\"))
        and "\\" not in target
        and target.isprintable()
    ):
        return target
    return default


def fresh() -> bool:
    """Whether the session's sign-in is recent enough for sensitive changes."""
    return int(time.time()) - int(session.get("auth", 0)) <= FRESH_SECONDS


def address_blocked() -> bool:
    """Whether the client's address made too many failed sign-ins lately.

    Valkey keeps the count; when it is unreachable, each process counts on
    its own, and both counts add up once it is back (the per-account lock
    still applies).

    Returns:
        True to refuse the attempt.
    """
    key = _address_key()
    try:
        count = get_redis().get(key)
    except RedisError:
        count = None
    return int(count or 0) + _local.count(key) >= ADDRESS_LIMIT


def address_failed() -> None:
    """Count a failed sign-in from the client's address."""
    key = _address_key()
    try:
        client = get_redis()
        client.incr(key)
        client.expire(key, ADDRESS_WINDOW, nx=True)
    except RedisError:
        _local.add(key)
        current_app.logger.warning("cannot count failed sign-ins in Valkey")


def _address_key() -> str:
    return f"aineca:auth:failed:{client_key()}"


def client_key() -> str:
    """Name the client in the counters and locks.

    Returns:
        Its address, or its /64 network for IPv6 (ADR 0031).
    """
    return limit_key(request.remote_addr)


def first_in_window(kind: str, *, key: str | None = None, unknown: bool = False) -> bool:
    """Whether this is the first failure of a kind in the window.

    So that repeated failures make one audit entry per window, not one each.

    Args:
        kind: What failed, such as ``token``.
        key: Whose failures: the client's key when not given.
        unknown: The answer when Valkey cannot tell. False where anyone can
            make failures fast, so that the audit log is not flooded.

    Returns:
        True for the first one.
    """
    try:
        return bool(
            get_redis().set(
                f"aineca:auth:noted:{kind}:{key or client_key()}", 1, nx=True, ex=ADDRESS_WINDOW
            )
        )
    except RedisError:
        return unknown


def keep_challenge(purpose: str, challenge: bytes) -> None:
    """Remember a WebAuthn challenge until the browser answers.

    Args:
        purpose: ``login``, ``setup`` or ``account``.
        challenge: The challenge.
    """
    session["webauthn"] = {
        "purpose": purpose,
        "challenge": base64.b64encode(challenge).decode(),
        "at": int(time.time()),
    }


def take_challenge(purpose: str) -> bytes | None:
    """The remembered challenge, used once.

    Args:
        purpose: What it must have been made for.

    Returns:
        The challenge, or None if missing, for another purpose or too old.
    """
    kept = session.pop("webauthn", None)
    if (
        not isinstance(kept, dict)
        or kept.get("purpose") != purpose
        or int(time.time()) - int(kept.get("at", 0)) > PENDING_SECONDS
    ):
        return None
    return base64.b64decode(str(kept["challenge"]))


def new_totp_seed(user_id: int) -> bytes:
    """Make a TOTP seed and keep it, sealed, until the first code confirms it.

    Args:
        user_id: The account.

    Returns:
        The seed.
    """
    seed = totp.new_seed()
    session["totp_seed"] = base64.b64encode(
        totp.seal(seed, current_app.config["SECRET_KEY"], user_id)
    ).decode()
    return seed


def kept_totp_seed(user_id: int) -> bytes | None:
    """The seed made by :func:`new_totp_seed`.

    Args:
        user_id: The account.

    Returns:
        The seed, or None.
    """
    kept = session.get("totp_seed")
    if not isinstance(kept, str):
        return None
    try:
        return totp.unseal(base64.b64decode(kept), current_app.config["SECRET_KEY"], user_id)
    except Exception:  # noqa: BLE001 (any failure means: no usable seed)
        return None


def totp_qr(uri: str, label: str) -> Markup:
    """The provisioning URI as an inline SVG QR code.

    Args:
        uri: The ``otpauth://`` URI.
        label: The image's accessible name.

    Returns:
        The SVG element.
    """
    out = io.BytesIO()
    segno.make(uri, error="m").save(
        out,
        kind="svg",
        xmldecl=False,
        svgns=True,
        nl=False,
        # A viewBox instead of a fixed size, so the code scales to the width
        # the style sheet gives it instead of being cut off.
        omitsize=True,
        scale=5,
        border=4,
        dark="#000000",
        light="#ffffff",
        svgclass="qr",
        lineclass=None,
        title=label,
    )
    svg = out.getvalue().decode()
    # segno writes the SVG itself and escapes the title; nothing else goes in.
    return Markup(svg.replace("<svg ", '<svg role="img" ', 1))  # noqa: S704  # nosec B704


def setup_link(secret: str) -> str:
    """The one-time setup link.

    Args:
        secret: The setup secret.

    Returns:
        The URL on ``PUBLIC_URL``; only the path when it is not set, since
        the request's ``Host`` header is never trusted to build it.
    """
    path = url_for("auth.setup", secret=secret)
    base = current_app.config["PUBLIC_URL"].rstrip("/")
    return f"{base}{path}"
