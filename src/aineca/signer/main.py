# SPDX-License-Identifier: GPL-3.0-or-later
"""Entry point of the signer worker (``aineca-signer``), a stub in phase 0."""

from __future__ import annotations

import argparse
import logging
from typing import Any

from rq import Worker
from rq.job import Job

from aineca import create_app
from aineca.jobs import SERIALIZER, get_redis
from aineca.signer import ALLOWED_FUNCTIONS, queue_name

log = logging.getLogger("aineca.signer")


class SignerJob(Job):
    """A job that runs only if its function is on the signer's allow-list."""

    def perform(self) -> Any:
        """Run the job's function, after checking it is allowed.

        The check reads the function's dotted name from the job data and runs
        before anything is imported.

        Returns:
            The function's return value.

        Raises:
            PermissionError: If the function is not on the allow-list.
        """
        if self.func_name not in ALLOWED_FUNCTIONS:
            log.error("refusing job %s: %s is not a signer function", self.id, self.func_name)
            raise PermissionError(f"{self.func_name} is not a signer function")
        return super().perform()


def main(argv: list[str] | None = None) -> None:
    """Run the signer for one key store until stopped.

    Args:
        argv: Command-line arguments; defaults to ``sys.argv``.
    """
    parser = argparse.ArgumentParser(description="AINECA signer worker")
    parser.add_argument("store", nargs="?", default="default", help="key store name")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    app = create_app()
    with app.app_context():
        log.info("signer for key store %r starting; no key store backend in phase 0", args.store)
        worker = Worker(
            [queue_name(args.store)],
            connection=get_redis(),
            job_class=SignerJob,
            serializer=SERIALIZER,
        )
        worker.work(with_scheduler=False)
