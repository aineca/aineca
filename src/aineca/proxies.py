# SPDX-License-Identifier: GPL-3.0-or-later
"""Which forwarded headers to believe, and on which listener a request came.

AINECA runs behind reverse proxies. Their ``X-Forwarded-For`` and
``X-Forwarded-Proto`` headers say who the client is and whether it used
HTTPS, but any client can send such headers too. They are believed only
when the request comes straight from an address listed in the
``TRUSTED_PROXIES`` setting, and the client address is found by walking
``X-Forwarded-For`` back through the trusted proxies only. Other forwarded
headers (host, port, prefix) are never used: AINECA's public address comes
from the ``PUBLIC_URL`` setting, never from a request.

The mTLS listener (``aineca-mtls``) terminates TLS itself, behind TCP
passthrough at most: no HTTP proxy stands between it and the client, so it
believes no forwarded header at all, whatever its peer.
"""

from __future__ import annotations

import ipaddress
import logging
from collections.abc import Iterable
from typing import TYPE_CHECKING, Any, Final

from aineca.inputs import visible

if TYPE_CHECKING:
    from _typeshed.wsgi import StartResponse, WSGIApplication, WSGIEnvironment

_log = logging.getLogger(__name__)

Network = ipaddress.IPv4Network | ipaddress.IPv6Network

# The WSGI keys of the forwarded headers, all removed once read.
FORWARDED_KEYS: Final = frozenset(
    {
        "HTTP_FORWARDED",
        "HTTP_X_FORWARDED_FOR",
        "HTTP_X_FORWARDED_PROTO",
        "HTTP_X_FORWARDED_HOST",
        "HTTP_X_FORWARDED_PORT",
        "HTTP_X_FORWARDED_PREFIX",
        "HTTP_X_FORWARDED_SERVER",
        "HTTP_X_REAL_IP",
    }
)
# Where the original peer address is kept, for logs.
PEER_KEY: Final = "aineca.peer_addr"
# The X-Forwarded-For header as received, for logs and for the settings page
# only: whoever sends a request can write anything in it.
CHAIN_KEY: Final = "aineca.forwarded_for"
# Set when that header names addresses nobody trusted vouches for, behind what
# is probably a proxy missing from the setting.
UNLISTED_KEY: Final = "aineca.unlisted_proxy"
_MAX_CHAIN: Final = 200
# Addresses already warned about, in each process.
_MAX_WARNED: Final = 100
# What one client of an IPv6 network holds: counting single addresses would
# let it change address for each attempt.
_IPV6_CLIENT: Final = 64


def tls_socket(environ: WSGIEnvironment) -> Any:
    """The client's TLS socket when gunicorn terminated TLS itself.

    Args:
        environ: The WSGI environment.

    Returns:
        The socket of the mTLS listener, or None on any other listener.
    """
    sock = environ.get("gunicorn.socket")
    return sock if callable(getattr(sock, "getpeercert", None)) else None


def on_mtls_listener(environ: WSGIEnvironment) -> bool:
    """Whether the request came through the mTLS listener.

    Args:
        environ: The WSGI environment.

    Returns:
        True when gunicorn terminated TLS for this request.
    """
    return tls_socket(environ) is not None


def parse_networks(entries: Iterable[str]) -> tuple[Network, ...]:
    """Parse the ``TRUSTED_PROXIES`` setting.

    Args:
        entries: Addresses or networks, already checked by the settings.

    Returns:
        The networks.
    """
    return tuple(ipaddress.ip_network(entry, strict=True) for entry in entries)


def _address(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    text = text.strip()
    if text.startswith("[") and "]" in text:  # [v6]:port
        text = text[1 : text.index("]")]
    elif text.count(":") == 1:  # v4:port
        text = text.partition(":")[0]
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return address.ipv4_mapped
    return address


def limit_key(address: str | None) -> str:
    """Name a client in the counters that limit attempts.

    Args:
        address: The client's address, once the forwarded headers are applied
            (``request.remote_addr``).

    Returns:
        The address, or its /64 network for IPv6.
    """
    found = _address(address or "")
    if found is None:
        return "unknown"
    if found.version == 6:  # noqa: PLR2004
        return str(ipaddress.ip_network((found, _IPV6_CLIENT), strict=False))
    return str(found)


class TrustedProxies:
    """WSGI middleware applying the forwarded headers of trusted proxies only."""

    def __init__(self, app: WSGIApplication, trusted: Iterable[str]) -> None:
        """Wrap the application.

        Args:
            app: The WSGI application.
            trusted: The ``TRUSTED_PROXIES`` setting.
        """
        self.app = app
        self.networks = parse_networks(trusted)
        self._warned: set[str] = set()

    def trusted(self, address: ipaddress.IPv4Address | ipaddress.IPv6Address | None) -> bool:
        """Whether an address belongs to a trusted proxy.

        Args:
            address: The address, or None when unreadable.

        Returns:
            True when one of the networks holds it.
        """
        return address is not None and any(
            address.version == network.version and address in network for network in self.networks
        )

    def __call__(self, environ: WSGIEnvironment, start_response: StartResponse) -> Iterable[bytes]:
        """Rewrite the client address and scheme, then call the application.

        Args:
            environ: The WSGI environment.
            start_response: The WSGI callback.

        Returns:
            The application's response.
        """
        headers = {key: environ.pop(key) for key in FORWARDED_KEYS if key in environ}
        peer = environ.get("REMOTE_ADDR", "")
        environ[PEER_KEY] = peer
        chain = headers.get("HTTP_X_FORWARDED_FOR", "")
        if chain:
            # The end is kept: proxies add to the right.
            environ[CHAIN_KEY] = visible(chain[-_MAX_CHAIN:])
        if not on_mtls_listener(environ):
            unread = [hop for hop in chain.split(",") if hop.strip()]
            if self.trusted(_address(peer)):
                unread = self._apply(environ, headers, unread)
            self._look_for_unlisted(environ, unread)
        return self.app(environ, start_response)

    def _look_for_unlisted(self, environ: WSGIEnvironment, unread: list[str]) -> None:
        """Notice a proxy missing from the setting, and say so once.

        Its address then passes for the client's: every client shares the same
        limits, and the logs name the proxy. Clients can send the header too, but
        they seldom have a private address, and the warning changes nothing else.

        Args:
            environ: The WSGI environment, with the client's address applied.
            unread: The addresses of the header that nobody trusted vouches for.
        """
        source = _address(environ.get("REMOTE_ADDR", ""))
        if source is None or source.is_global or self.trusted(source):
            return
        # A proxy may write the client's address twice.
        if all(_address(hop) == source for hop in unread):
            return
        name = str(source)
        environ[UNLISTED_KEY] = name
        if name not in self._warned and len(self._warned) < _MAX_WARNED:
            self._warned.add(name)
            _log.warning(
                "X-Forwarded-For from %s is not believed. If it is a reverse proxy, add "
                "its address to trusted_proxies: until then it passes for the client",
                name,
            )

    def _apply(
        self, environ: WSGIEnvironment, headers: dict[str, str], hops: list[str]
    ) -> list[str]:
        client = _address(environ.get("REMOTE_ADDR", ""))
        left = list(hops)
        # Each trusted hop vouches for the address before it, from the right.
        while left and self.trusted(client):
            address = _address(left[-1])
            if address is None:
                break
            client = address
            left.pop()
        if client is not None:
            environ["REMOTE_ADDR"] = str(client)
        # The scheme the nearest proxy saw: the last value it appended.
        proto = headers.get("HTTP_X_FORWARDED_PROTO", "").rpartition(",")[2].strip().lower()
        if proto in {"http", "https"}:
            environ["wsgi.url_scheme"] = proto
        return left
