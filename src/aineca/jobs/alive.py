# SPDX-License-Identifier: GPL-3.0-or-later
"""Workers that stay known to Valkey, for the general worker and the signers."""

from __future__ import annotations

from typing import Any

from rq import Worker, worker_registration
from rq.worker import BaseWorker


class StayRegistered(BaseWorker):
    """A worker that registers again if Valkey forgot it, at each sign of life.

    Valkey restarted without its data forgets the workers: the pages would
    then say the worker is stopped while it runs. Put it before RQ's worker
    class, whose way of running jobs it keeps.
    """

    def heartbeat(self, timeout: int | None = None, pipeline: Any = None) -> None:
        """Send a sign of life, and register again if Valkey lost the worker.

        Args:
            timeout: How long the sign of life lasts.
            pipeline: A Valkey pipeline, if the caller has one.
        """
        super().heartbeat(timeout, pipeline)
        if pipeline is None and not self.connection.sismember(self.redis_workers_keys, self.key):
            self.log.warning("Valkey forgot this worker: registering it again")
            with self.connection.pipeline() as again:
                again.hset(self.key, mapping=self.serialize())
                worker_registration.register(self, again)
                again.expire(self.key, timeout or self.worker_ttl + 60)
                again.execute()


class GeneralWorker(StayRegistered, Worker):
    """The general worker: RQ's, one process per job, staying known to Valkey."""
