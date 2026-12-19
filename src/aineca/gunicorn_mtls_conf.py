# SPDX-License-Identifier: GPL-3.0-or-later
"""Gunicorn settings for the mTLS listener of the API and protocols (ADR 0027).

Use with ``gunicorn -c python:aineca.gunicorn_mtls_conf 'aineca:create_app()'``
(the ``aineca-mtls`` service). This gunicorn terminates TLS itself and
requires a client certificate signed by a CA of ``mtls_client_ca_path``:
it is reached directly, on a port of its own, or through a reverse proxy in
TCP passthrough, routed by name (SNI). The application reads the certificate
from the TLS connection, never from a header, and serves only the API and the
enrolment protocols there.

Its address, certificate and keys come from the AINECA settings
(``mtls_bind``, ``mtls_cert_path``, ``mtls_key_path``,
``mtls_client_ca_path``); the systemd unit passes the private key as a
credential.
"""

from __future__ import annotations

import ssl
from typing import Any

from aineca.config import ConfigError, load_settings
from aineca.gunicorn_conf import (
    _env,
    access_log_format,
    accesslog,
    control_socket_disable,
    errorlog,
    forwarded_allow_ips,
    forwarder_headers,
    graceful_timeout,
    keepalive,
    limit_request_field_size,
    limit_request_fields,
    limit_request_line,
    log_in_json,
    logger_class,
    loglevel,
    max_requests,
    max_requests_jitter,
    refuse_another_schema,
    refuse_open_valkey,
    secure_scheme_headers,
    timeout,
)

__all__ = [
    "access_log_format",
    "accesslog",
    "bind",
    "ca_certs",
    "cert_reqs",
    "certfile",
    "control_socket_disable",
    "errorlog",
    "forwarded_allow_ips",
    "forwarder_headers",
    "graceful_timeout",
    "keepalive",
    "keyfile",
    "limit_request_field_size",
    "limit_request_fields",
    "limit_request_line",
    "logger_class",
    "loglevel",
    "max_requests",
    "max_requests_jitter",
    "on_starting",
    "proc_name",
    "secure_scheme_headers",
    "ssl_context",
    "threads",
    "timeout",
    "worker_class",
    "workers",
]


def _required(settings: dict[str, Any], key: str) -> str:
    value: str = settings[key]
    if not value:
        raise ConfigError(f"{key} is required for the mTLS listener (aineca-mtls)")
    return value


_settings = load_settings(require_secret_key=False)
bind = [_required(_settings, "MTLS_BIND")]
certfile = _required(_settings, "MTLS_CERT_PATH")
keyfile = _required(_settings, "MTLS_KEY_PATH")
ca_certs = _required(_settings, "MTLS_CLIENT_CA_PATH")
# No certificate, no connection: the handshake fails before any HTTP.
cert_reqs = ssl.CERT_REQUIRED
# Threads, so that a slow TLS handshake holds a thread, not a whole worker.
worker_class = "gthread"
workers = int(_env("MTLS_WORKERS", "2"))
threads = int(_env("MTLS_THREADS", "8"))
proc_name = "aineca-mtls"


def on_starting(server: Any) -> None:
    """Log in JSON, and check Valkey and the schema before the listener serves.

    Args:
        server: The gunicorn arbiter.
    """
    log_in_json(proc_name, server)
    refuse_open_valkey(proc_name)
    refuse_another_schema(proc_name)


def ssl_context(_conf: Any, default_ssl_context_factory: Any) -> ssl.SSLContext:
    """TLS 1.2 at least, with strict X.509 checks of client certificates.

    Args:
        _conf: The gunicorn configuration.
        default_ssl_context_factory: Gunicorn's factory, which loads the
            certificate, key and client CAs.

    Returns:
        The context.
    """
    context: ssl.SSLContext = default_ssl_context_factory()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_flags |= ssl.VERIFY_X509_STRICT
    return context
