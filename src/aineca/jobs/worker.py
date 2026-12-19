# SPDX-License-Identifier: GPL-3.0-or-later
"""Entry point of the general job worker (``aineca-worker``).

It runs every queued job except signing, which only the signer runs.
"""

from __future__ import annotations

import argparse
from collections.abc import Sequence

from redis import Redis
from redis.exceptions import RedisError
from rq import Worker

from aineca import clitext, create_app, logjson, schema
from aineca.clitext import N_, _
from aineca.jobs import (
    DEFAULT_QUEUE,
    SERIALIZER,
    DemoWorkerJob,
    WorkerJob,
    get_redis,
    retention,
)
from aineca.jobs.alive import GeneralWorker
from aineca.jobs.guard import ValkeyOpenError, check_closed

PROG = "aineca-worker"
EXAMPLES: list[clitext.Example] = [
    (N_("Run the worker in the foreground, as the aineca-worker service does:"), PROG),
    (
        N_("Run it with another configuration file:"),
        f"AINECA_CONFIG=/etc/aineca/staging.toml {PROG}",
    ),
]


def parser() -> argparse.ArgumentParser:
    """The command line: no options besides --help.

    Returns:
        The parser.
    """
    top = argparse.ArgumentParser(
        prog=PROG,
        description=_(
            "Run AINECA's background jobs (everything except signing) until "
            "stopped. Settings come from /etc/aineca/aineca.toml and AINECA_* "
            "variables, as for the web service."
        ),
        formatter_class=clitext.HelpFormatter,
    )
    clitext.examples(top, EXAMPLES)
    return top


def build(
    connection: Redis, worker_class: type[Worker] = GeneralWorker, *, demo: bool = False
) -> Worker:
    """The general worker, on the default queue, with its allow-list.

    Args:
        connection: Valkey.
        worker_class: RQ's worker class; tests run jobs in their own process.
        demo: Also run the demo page's job (demo mode).

    Returns:
        The worker, not started.
    """
    return worker_class(
        [DEFAULT_QUEUE],
        connection=connection,
        serializer=SERIALIZER,
        job_class=DemoWorkerJob if demo else WorkerJob,
        # The description comes from Valkey: never copied into the log as it is.
        log_job_description=False,
    )


def main(argv: Sequence[str] | None = None) -> None:
    """Run a worker on the default queue until stopped.

    Args:
        argv: Command-line arguments; defaults to ``sys.argv``.

    Raises:
        SystemExit: If Valkey is open to anyone, or out of reach, or if the
            database's schema is not the one this version needs.
    """
    clitext.setup()
    parser().parse_args(argv)
    logjson.setup(PROG)
    app = create_app()
    try:
        check_closed(app.config["REDIS_URL"])
    except ValkeyOpenError as exc:
        raise SystemExit(f"{PROG}: {exc}") from None
    except RedisError as exc:
        raise SystemExit(
            f"{PROG}: " + _("Valkey is out of reach: {error}").format(error=exc)
        ) from None
    schema.refuse_another_schema(PROG, app.config["DATABASE_URL"])
    with app.app_context():
        worker = build(get_redis(), demo=app.config["DEMO_MODE"])
        # Messages past their time go at once, then every hour.
        retention.start()
        # The scheduler puts messages refused for now back in the queue later.
        worker.work(with_scheduler=True)
