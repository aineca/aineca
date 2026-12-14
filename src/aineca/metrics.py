# SPDX-License-Identifier: GPL-3.0-or-later
"""Prometheus metrics.

Under gunicorn, set ``PROMETHEUS_MULTIPROC_DIR`` so every worker process
contributes to ``/metrics`` (the systemd unit and gunicorn config do this).
"""

from __future__ import annotations

import os
import time

from flask import Flask, Response, g, request
from prometheus_client import (
    CONTENT_TYPE_LATEST,
    CollectorRegistry,
    Counter,
    Histogram,
    generate_latest,
    multiprocess,
)

REQUESTS = Counter(
    "aineca_http_requests_total",
    "HTTP requests handled, by method, endpoint and status.",
    ["method", "endpoint", "status"],
)
LATENCY = Histogram(
    "aineca_http_request_duration_seconds",
    "Time spent handling HTTP requests, by endpoint.",
    ["endpoint"],
)


def _start_timer() -> None:
    """Note when the request started."""
    g.metrics_start = time.perf_counter()


def _record(response: Response) -> Response:
    """Count the request and observe its duration.

    Args:
        response: The outgoing response.

    Returns:
        The same response.
    """
    endpoint = request.endpoint or "unmatched"
    REQUESTS.labels(request.method, endpoint, str(response.status_code)).inc()
    start = g.get("metrics_start")
    if start is not None:
        LATENCY.labels(endpoint).observe(time.perf_counter() - start)
    return response


def render() -> Response:
    """Render all metrics in the Prometheus text format.

    Returns:
        The response for ``/metrics``.
    """
    if os.environ.get("PROMETHEUS_MULTIPROC_DIR"):
        registry = CollectorRegistry()
        multiprocess.MultiProcessCollector(registry)  # type: ignore[no-untyped-call]
        payload = generate_latest(registry)
    else:
        payload = generate_latest()
    return Response(payload, mimetype=CONTENT_TYPE_LATEST)


def init_app(app: Flask) -> None:
    """Install the request hooks that feed the metrics.

    Args:
        app: The application.
    """
    app.before_request(_start_timer)
    app.after_request(_record)
