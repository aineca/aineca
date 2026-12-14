# SPDX-License-Identifier: GPL-3.0-or-later
"""Entry point of the general job worker (``aineca-worker``).

It runs every queued job except signing, which only the signer runs.
"""

from __future__ import annotations

import logging

from rq import Worker

from aineca import create_app
from aineca.jobs import DEFAULT_QUEUE, SERIALIZER, get_redis


def main() -> None:
    """Run a worker on the default queue until stopped."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    app = create_app()
    with app.app_context():
        worker = Worker([DEFAULT_QUEUE], connection=get_redis(), serializer=SERIALIZER)
        worker.work(with_scheduler=False)
