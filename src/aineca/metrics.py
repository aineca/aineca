# SPDX-License-Identifier: GPL-3.0-or-later
"""Prometheus metrics.

Under gunicorn, set ``PROMETHEUS_MULTIPROC_DIR`` so every worker process
contributes to ``/metrics`` (the systemd unit and gunicorn config do this).
"""

from __future__ import annotations

import os
import time
from typing import Final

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


# The methods counted under their own name; the others count as "other".
METHODS: Final = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})


def method_label(method: str) -> str:
    """The method as counted: anyone chooses it, so an unknown one is "other".

    Args:
        method: The request's method.

    Returns:
        The method, or ``other``: each new label would make a new series.
    """
    return method if method in METHODS else "other"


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
    REQUESTS.labels(method_label(request.method), endpoint, str(response.status_code)).inc()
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
