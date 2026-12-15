# SPDX-License-Identifier: GPL-3.0-or-later
"""Forwarded headers are believed from trusted proxies only."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from flask import Flask, request

from aineca.auth import public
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
