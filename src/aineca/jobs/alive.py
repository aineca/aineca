# SPDX-License-Identifier: GPL-3.0-or-later
"""Workers that stay known to Valkey and stop promptly, for the general worker and the signers."""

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


# Longest wait, in seconds, of the thread that listens for commands sent to the
# worker, before it looks whether it must stop.
LISTEN_SECONDS = 1


class StopsPromptly(BaseWorker):
    """A worker whose listening thread ends about a second after it stops.

    RQ listens for the commands sent to a worker in a thread that reads for
    up to sixty seconds at a time, and waits for that thread without limit
    when the worker stops: a stop could then take a minute. Waiting for a
    message sends no request to Valkey: the thread only wakes once a second.
    """

    def subscribe(self) -> None:
        """Listen for the commands sent to this worker."""
        self.log.info("Worker %s: subscribing to channel %s", self.name, self.pubsub_channel_name)
        self.pubsub = self.connection.pubsub()
        self.pubsub.subscribe(**{self.pubsub_channel_name: self.handle_payload})
        # RQ declares the attribute with its first value, None.
        self.pubsub_thread = self.pubsub.run_in_thread(  # type: ignore[assignment]
            sleep_time=LISTEN_SECONDS,
            daemon=True,
            exception_handler=self._pubsub_exception_handler,
        )


class GeneralWorker(StayRegistered, StopsPromptly, Worker):
    """The general worker: RQ's, one process per job, staying known to Valkey."""

    def run_maintenance_tasks(self) -> None:
        """Clean RQ's registries, and ask for the purge of old messages once an hour.

        RQ runs this when the worker starts, then about every ten minutes.
        """
        super().run_maintenance_tasks()  # type: ignore[no-untyped-call]
        from aineca.jobs import retention  # noqa: PLC0415 (it loads the database models)

        retention.ask(self.connection)
