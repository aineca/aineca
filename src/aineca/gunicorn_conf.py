# SPDX-License-Identifier: GPL-3.0-or-later
"""Gunicorn settings for AINECA.

Use with ``gunicorn -c python:aineca.gunicorn_conf 'aineca:create_app()'``.
Each value can be overridden with an ``AINECA_GUNICORN_*`` variable, which
the systemd unit reads from ``/etc/default/aineca``.
"""

from __future__ import annotations

import logging
import os
import shutil
import traceback
from pathlib import Path
from typing import Any

from gunicorn.glogging import Logger
from prometheus_client import multiprocess

from aineca import logjson
from aineca.logjson import JsonFormatter
from aineca.logsecrets import HideSecrets, hide_secrets


def _env(name: str, default: str) -> str:
    """Read an AINECA_GUNICORN_* override.

    Args:
        name: The setting, without the prefix.
        default: The value when the variable is unset.

    Returns:
        The value.
    """
    return os.environ.get(f"AINECA_GUNICORN_{name}", default)


# Listen on loopback only: a reverse proxy terminates TLS in front.
bind = _env("BIND", "127.0.0.1:8000")
workers = int(_env("WORKERS", str(min(2 * (os.cpu_count() or 1) + 1, 9))))
worker_class = "sync"
timeout = int(_env("TIMEOUT", "30"))
graceful_timeout = 30
keepalive = 5
max_requests = 2000
max_requests_jitter = 200
# Requests: bounded size, matching MAX_CONTENT_LENGTH in the app.
limit_request_line = 8190
limit_request_fields = 100
limit_request_field_size = 8190
# Gunicorn believes no forwarded header: the application does, from the
# proxies listed in its trusted_proxies setting only (aineca.proxies).
forwarded_allow_ips = ""
secure_scheme_headers: dict[str, str] = {}
forwarder_headers = ""


def _request_fields(atoms: dict[str, Any], environ: Any) -> dict[str, Any]:
    """The fields of a request for the access log, as gunicorn's atoms give them.

    Args:
        atoms: The atoms, secrets hidden.
        environ: The WSGI environment, for the addresses the proxies left.

    Returns:
        The fields.
    """
    status = str(atoms.get("s", ""))
    return {
        "client": atoms.get("h"),
        "method": atoms.get("m"),
        "path": atoms.get("U"),
        "query": atoms.get("q") or None,
        "protocol": atoms.get("H"),
        "status": int(status) if status.isdigit() else None,
        "bytes": atoms.get("B"),
        "referrer": atoms.get("f"),
        "user_agent": atoms.get("a"),
        "duration_ms": round(int(atoms.get("D") or 0) / 1000, 1),
        "peer": environ.get("aineca.peer_addr"),
        "forwarded_for": environ.get("aineca.forwarded_for"),
    }


class AccessLogger(Logger):  # type: ignore[misc]
    """An access log that leaves out OCSP requests.

    They tell which certificates the clients of an address meet, and their
    number would drown the rest; the metrics count them.
    """

    def access(self, resp: Any, req: Any, environ: Any, request_time: Any) -> None:
        """Log a request, unless it is for the OCSP responder, with its fields apart.

        Args:
            resp: The response.
            req: The request.
            environ: The WSGI environment.
            request_time: How long it took.
        """
        if not self.access_log_enabled:
            return
        if str(environ.get("PATH_INFO", "")).startswith("/pki/ocsp"):
            return
        atoms = self.atoms(resp, req, environ, request_time)
        try:
            self.access_log.info(
                self.cfg.access_log_format,
                self.atoms_wrapper_class(atoms),
                extra={"request": _request_fields(atoms, environ)},
            )
        except Exception:  # noqa: BLE001 - as gunicorn does: a log line never fails a request
            self.error(traceback.format_exc())

    def setup(self, cfg: Any) -> None:
        """Set the logs up: JSON lines, the error log hiding the secrets of one-time links.

        Args:
            cfg: Gunicorn's settings.
        """
        super().setup(cfg)
        self.error_log.addFilter(HideSecrets())
        formatter = JsonFormatter(cfg.proc_name)
        for handler in (*self.error_log.handlers, *self.access_log.handlers):
            if getattr(handler, "_gunicorn", False):  # its own, not one added by others
                handler.setFormatter(formatter)

    def atoms(self, resp: Any, req: Any, environ: Any, request_time: Any) -> dict[str, Any]:
        """The values of a log line, with the secrets of one-time links hidden.

        Args:
            resp: The response.
            req: The request.
            environ: The WSGI environment.
            request_time: How long it took.

        Returns:
            The atoms, every text cleaned.
        """
        found: dict[str, Any] = super().atoms(resp, req, environ, request_time)
        # Every value, not only those of the format: the request line, the
        # path and the referrer are also there as headers and environment.
        return {k: hide_secrets(v) if isinstance(v, str) else v for k, v in found.items()}


logger_class = AccessLogger
# systemd runs the service: no runtime control socket in the home directory.
control_socket_disable = True
accesslog = "-"
# First the client's address, once the trusted proxies are applied; at the end
# who really connected, and the X-Forwarded-For header as it came.
access_log_format = (
    '%(h)s %(l)s %(u)s %(t)s "%(r)s" %(s)s %(b)s "%(f)s" "%(a)s" '
    'peer=%({aineca.peer_addr}e)s forwarded-for="%({aineca.forwarded_for}e)s"'
)
errorlog = "-"
loglevel = _env("LOG_LEVEL", "info")
proc_name = "aineca-web"


def refuse_open_valkey(name: str) -> None:
    """Stop before serving if Valkey runs commands for anyone.

    A Valkey out of reach is only logged: the pages that need it say so.

    Args:
        name: The service, for the message.

    Raises:
        SystemExit: If Valkey is open, or answers in a way that hides whether
            it is.
    """
    from redis.exceptions import RedisError  # noqa: PLC0415

    from aineca.config import load_settings  # noqa: PLC0415
    from aineca.jobs.guard import (  # noqa: PLC0415
        ValkeyOpenError,
        ValkeyUnreachableError,
        check_closed,
    )

    url = load_settings(require_secret_key=False)["REDIS_URL"]
    try:
        check_closed(url)
    except ValkeyOpenError as exc:
        raise SystemExit(f"{name}: {exc}") from None
    except ValkeyUnreachableError:
        logging.getLogger("gunicorn.error").warning("Valkey is out of reach", exc_info=True)
    except RedisError as exc:
        raise SystemExit(
            f"{name}: Valkey's answer does not tell whether it is open: {exc}"
        ) from None


def refuse_another_schema(name: str) -> None:
    """Stop before serving on a schema of another version.

    Args:
        name: The service, for the message.
    """
    from aineca import schema  # noqa: PLC0415
    from aineca.config import load_settings  # noqa: PLC0415

    schema.refuse_another_schema(name, load_settings(require_secret_key=False)["DATABASE_URL"])


def log_in_json(name: str, server: Any) -> None:
    """Send the logs of the service and its workers as JSON lines.

    Args:
        name: The service's name.
        server: The gunicorn arbiter, for the log level it was given.

    Raises:
        SystemExit: The log level is unknown.
    """
    level = str(server.cfg.loglevel).upper()
    if level not in logging.getLevelNamesMapping():
        known = "debug, info, warning, error, critical"
        msg = f"{name}: unknown log level {server.cfg.loglevel!r} ({known})"
        raise SystemExit(msg)
    logjson.setup(name, level)


def on_starting(server: Any) -> None:
    """Log in JSON, check Valkey and the schema, and empty the Prometheus directory.

    Args:
        server: The gunicorn arbiter.
    """
    log_in_json(proc_name, server)
    refuse_open_valkey(proc_name)
    refuse_another_schema(proc_name)
    directory = os.environ.get("PROMETHEUS_MULTIPROC_DIR")
    if directory:
        path = Path(directory)
        shutil.rmtree(path, ignore_errors=True)
        path.mkdir(parents=True, exist_ok=True)


def child_exit(_server: Any, worker: Any) -> None:
    """Drop a dead worker's live metrics.

    Args:
        _server: The gunicorn arbiter.
        worker: The worker that exited.
    """
    if os.environ.get("PROMETHEUS_MULTIPROC_DIR"):
        multiprocess.mark_process_dead(worker.pid)  # type: ignore[no-untyped-call]
