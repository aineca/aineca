# SPDX-License-Identifier: GPL-3.0-or-later
"""Forwarded headers are believed from trusted proxies only."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest
from flask import Flask, request
from flask.testing import FlaskClient
from werkzeug.test import EnvironBuilder

from aineca import proxies
from aineca.auth import flows, public
from aineca.config import ConfigError
from tests.conftest import FakeTlsSocket, make_app


def _app(*trusted: str) -> Flask:
    app = make_app(TRUSTED_PROXIES=trusted)

    @app.get("/_peer")
    @app.get("/api/v1/_peer")
    @public
    def peer() -> dict[str, Any]:
        return {
            "addr": request.remote_addr,
            "scheme": request.scheme,
            "host": request.host,
            "forwarded": {k: v for k, v in request.headers.items() if "Forwarded" in k},
        }

    return app


def _get(app: Flask, peer: str, **headers: str) -> dict[str, Any]:
    # As gunicorn hands it over: plain HTTP from the proxy.
    environ = {"REMOTE_ADDR": peer}
    response = app.test_client().get(
        "/_peer",
        base_url="http://localhost",
        headers={k.replace("_", "-"): v for k, v in headers.items()},
        environ_base=environ,
    )
    data: dict[str, Any] = response.get_json()
    return data


FORWARDED = {
    "X_Forwarded_For": "203.0.113.9",
    "X_Forwarded_Proto": "https",
    "X_Forwarded_Host": "evil.example",
}


def test_nothing_trusted_by_default() -> None:
    seen = _get(_app(), "127.0.0.1", **FORWARDED)
    assert seen["addr"] == "127.0.0.1"
    assert seen["scheme"] == "http"
    # The headers are gone, so nothing further down can read them.
    assert seen["forwarded"] == {}


def test_trusted_proxy() -> None:
    seen = _get(_app("127.0.0.1", "::1"), "127.0.0.1", **FORWARDED)
    assert seen["addr"] == "203.0.113.9"
    assert seen["scheme"] == "https"
    # The host never comes from a forwarded header.
    assert seen["host"] == "localhost"


def test_untrusted_peer_cannot_forward() -> None:
    seen = _get(_app("10.0.0.0/24"), "198.51.100.7", **FORWARDED)
    assert seen["addr"] == "198.51.100.7"
    assert seen["scheme"] == "http"


@pytest.mark.parametrize(
    ("chain", "client"),
    [
        # A client cannot slip its own address in front: only trusted hops vouch.
        ("1.2.3.4, 203.0.113.9", "203.0.113.9"),
        ("1.2.3.4, 203.0.113.9, 10.0.0.2", "203.0.113.9"),
        ("10.0.0.3, 10.0.0.2", "10.0.0.3"),
        ("garbage, 203.0.113.9", "203.0.113.9"),
        ("203.0.113.9, garbage", "10.0.0.1"),
        ("203.0.113.9:4711", "203.0.113.9"),
        ("[2001:db8::1]:4711", "2001:db8::1"),
        ("", "10.0.0.1"),
    ],
)
def test_client_address_walks_back_trusted_hops(chain: str, client: str) -> None:
    seen = _get(_app("10.0.0.0/24"), "10.0.0.1", X_Forwarded_For=chain)
    assert seen["addr"] == client


def test_scheme_from_the_nearest_proxy() -> None:
    app = _app("10.0.0.0/24")
    assert _get(app, "10.0.0.1", X_Forwarded_Proto="http, https")["scheme"] == "https"
    assert _get(app, "10.0.0.1", X_Forwarded_Proto="gopher")["scheme"] == "http"


def test_ipv4_mapped_peer() -> None:
    seen = _get(_app("127.0.0.1"), "::ffff:127.0.0.1", X_Forwarded_For="203.0.113.9")
    assert seen["addr"] == "203.0.113.9"


def test_mtls_listener_believes_no_forwarded_header() -> None:
    """Behind TCP passthrough, the peer is a proxy that never saw the HTTP."""
    response = (
        _app("10.0.0.0/24")
        .test_client()
        .get(
            "/api/v1/_peer",
            headers={"X-Forwarded-For": "203.0.113.9", "X-Forwarded-Proto": "http"},
            environ_base={"REMOTE_ADDR": "10.0.0.1", "gunicorn.socket": FakeTlsSocket()},
        )
    )
    assert response.get_json()["addr"] == "10.0.0.1"


def test_gunicorn_believes_no_forwarded_header() -> None:
    from aineca import gunicorn_conf

    assert gunicorn_conf.forwarded_allow_ips == ""
    assert gunicorn_conf.secure_scheme_headers == {}
    assert gunicorn_conf.forwarder_headers == ""
    assert gunicorn_conf.control_socket_disable is True


def test_mtls_listener_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import importlib
    import ssl
    import sys

    config = tmp_path / "aineca.toml"
    config.write_text(
        'mtls_bind = "[::]:8443"\n'
        'mtls_cert_path = "/etc/aineca/mtls/cert.pem"\n'
        'mtls_client_ca_path = "/etc/aineca/mtls/client-ca.pem"\n'
    )
    monkeypatch.setenv("AINECA_CONFIG", str(config))
    monkeypatch.setenv("AINECA_MTLS_KEY_PATH", "/run/credentials/aineca-mtls.service/mtls-key")
    sys.modules.pop("aineca.gunicorn_mtls_conf", None)
    conf = importlib.import_module("aineca.gunicorn_mtls_conf")
    assert conf.bind == ["[::]:8443"]
    assert conf.keyfile == "/run/credentials/aineca-mtls.service/mtls-key"
    assert conf.cert_reqs == ssl.CERT_REQUIRED
    assert conf.secure_scheme_headers == {}
    context = conf.ssl_context(None, lambda: ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))
    assert context.minimum_version >= ssl.TLSVersion.TLSv1_2
    assert context.verify_flags & ssl.VERIFY_X509_STRICT

    monkeypatch.delenv("AINECA_MTLS_KEY_PATH")
    sys.modules.pop("aineca.gunicorn_mtls_conf", None)
    with pytest.raises(ConfigError, match="MTLS_KEY_PATH"):
        importlib.import_module("aineca.gunicorn_mtls_conf")
    sys.modules.pop("aineca.gunicorn_mtls_conf", None)


def _environ(*trusted: str, peer: str, chain: str) -> dict[str, Any]:
    """What the application receives."""
    environ: dict[str, Any] = {"REMOTE_ADDR": peer, "HTTP_X_FORWARDED_FOR": chain}
    proxies.TrustedProxies(lambda _environ, _start: [], trusted)(environ, lambda *_: lambda _: None)
    return environ


def test_the_header_is_kept_for_the_logs() -> None:
    seen = _environ("127.0.0.1", peer="127.0.0.1", chain="1.2.3.4, 203.0.113.9")
    assert seen["REMOTE_ADDR"] == "203.0.113.9"
    assert seen[proxies.PEER_KEY] == "127.0.0.1"
    assert seen[proxies.CHAIN_KEY] == "1.2.3.4, 203.0.113.9"
    # Also from someone who is not believed; on one line and not too long.
    seen = _environ(peer="198.51.100.7", chain="x" * 5000 + "\x1b\n203.0.113.9")
    assert seen["REMOTE_ADDR"] == "198.51.100.7"
    assert seen[proxies.CHAIN_KEY].endswith("xx\\u001b\\n203.0.113.9")
    assert len(seen[proxies.CHAIN_KEY]) < 220
    assert "HTTP_X_FORWARDED_FOR" not in seen


@pytest.mark.parametrize(
    ("peer", "chain", "unlisted"),
    [
        ("10.0.0.10", "203.0.113.9", "10.0.0.10"),  # straight from the unknown proxy
        ("127.0.0.1", "203.0.113.9, 100.64.0.1", "100.64.0.1"),  # behind Nginx, over NetBird
        ("127.0.0.1", "203.0.113.9", None),
        ("127.0.0.1", "10.0.0.5", None),
        ("127.0.0.1", "10.0.0.5, 10.0.0.5", None),
        ("127.0.0.1", "", None),
        ("127.0.0.1", "1.2.3.4, 8.8.8.8", None),  # a client lies about itself
    ],
)
def test_a_proxy_missing_from_the_setting(
    caplog: pytest.LogCaptureFixture, peer: str, chain: str, unlisted: str | None
) -> None:
    assert _environ("127.0.0.1", peer=peer, chain=chain).get(proxies.UNLISTED_KEY) == unlisted
    assert len(caplog.records) == (1 if unlisted else 0)


def test_the_warning_comes_once(caplog: pytest.LogCaptureFixture) -> None:
    app = _app("127.0.0.1")
    for _ in range(3):
        _get(app, "10.0.0.10", X_Forwarded_For="203.0.113.9")
    assert caplog.text.count("10.0.0.10") == 1


@pytest.mark.parametrize(
    ("address", "key"),
    [
        ("203.0.113.9", "203.0.113.9"),
        ("::ffff:203.0.113.9", "203.0.113.9"),
        ("2001:db8:1:2:3:4:5:6", "2001:db8:1:2::/64"),
        ("", "unknown"),
        (None, "unknown"),
    ],
)
def test_who_the_limits_count(address: str | None, key: str) -> None:
    assert proxies.limit_key(address) == key


@pytest.mark.services
def test_the_settings_page_shows_both_addresses(admin_client: FlaskClient) -> None:
    page = admin_client.get(
        "/admin/settings",
        headers={"X-Forwarded-For": "<b>203.0.113.9"},
        environ_base={"REMOTE_ADDR": "100.64.0.1"},
    ).get_data(as_text=True)
    assert "100.64.0.1 forwards the address of someone else" in page
    assert "&lt;b&gt;203.0.113.9" in page


@pytest.mark.services
def test_limits_follow_the_client_behind_the_proxy(service_app: Flask) -> None:
    """Too many failures from one client leave the others alone."""

    def blocked(client: str, *, fail: int = 0) -> bool:
        found: list[bool] = []

        def view(environ: Any, _start: Any) -> list[bytes]:
            with service_app.request_context(environ):
                for _ in range(fail):
                    flows.address_failed()
                found.append(flows.address_blocked())
            return []

        environ = EnvironBuilder(headers={"X-Forwarded-For": f"8.8.8.8, {client}"}).get_environ()
        environ["REMOTE_ADDR"] = "10.0.0.1"
        proxies.TrustedProxies(view, ["10.0.0.1"])(environ, lambda *_: lambda _: None)
        return found[0]

    assert blocked("203.0.113.9", fail=flows.ADDRESS_LIMIT)
    assert not blocked("203.0.113.10")
    assert blocked("2001:db8::1", fail=flows.ADDRESS_LIMIT)
    assert blocked("2001:db8::2")  # the same client, with another of its addresses


def test_the_access_log_names_the_proxy_and_the_header(tmp_path: Path) -> None:
    """With a real gunicorn: one line, whatever the header holds."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    (tmp_path / "small.py").write_text(
        "from aineca.proxies import TrustedProxies\n"
        "def small(environ, start_response):\n"
        "    start_response('200 OK', [('Content-Length', '0')])\n"
        "    return []\n"
        "app = TrustedProxies(small, ('127.0.0.1',))\n"
    )
    log = tmp_path / "log"
    with (
        log.open("wb") as out,
        subprocess.Popen(
            [sys.executable, "-m", "gunicorn", "-c", "python:aineca.gunicorn_conf", "small:app"],
            cwd=tmp_path,
            # One worker: another one, still starting, could miss the request to stop.
            env={
                **os.environ,
                "AINECA_GUNICORN_BIND": f"127.0.0.1:{port}",
                "AINECA_GUNICORN_WORKERS": "1",
            },
            stdout=out,
            stderr=out,
        ) as server,
    ):
        try:
            for _ in range(100):
                try:
                    link = socket.create_connection(("127.0.0.1", port), timeout=5)
                    break
                except OSError:
                    time.sleep(0.1)
            with link:
                link.sendall(
                    b"GET /x HTTP/1.1\r\nHost: a\r\nConnection: close\r\n"
                    b'X-Forwarded-For: "\x85evil, 203.0.113.9\r\n\r\n'
                )
                assert link.recv(100).startswith(b"HTTP/1.1 200")
        finally:
            server.terminate()
            server.wait(20)
    (text,) = [one for one in log.read_text().splitlines() if "/x" in one]
    line = json.loads(text)
    assert line["message"].startswith("203.0.113.9 ")
    assert line["message"].endswith(r'peer=127.0.0.1 forwarded-for="\"\u0085evil, 203.0.113.9"')
    assert line["request"]["client"] == "203.0.113.9"
    assert line["request"]["peer"] == "127.0.0.1"
    assert line["request"]["forwarded_for"] == r'"\u0085evil, 203.0.113.9'
    assert text.isascii()
