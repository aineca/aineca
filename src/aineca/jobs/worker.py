# SPDX-License-Identifier: GPL-3.0-or-later
"""Entry point of the general job worker (``aineca-worker``).

It runs every queued job except signing, which only the signer runs.
"""

from __future__ import annotations

import argparse
import logging
from collections.abc import Sequence

from rq import Worker

from aineca import clitext, create_app
from aineca.clitext import N_, _
from aineca.jobs import DEFAULT_QUEUE, SERIALIZER, get_redis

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


def main(argv: Sequence[str] | None = None) -> None:
    """Run a worker on the default queue until stopped.

    Args:
        argv: Command-line arguments; defaults to ``sys.argv``.
    """
    clitext.setup()
    parser().parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    app = create_app()
    with app.app_context():
        worker = Worker([DEFAULT_QUEUE], connection=get_redis(), serializer=SERIALIZER)
        # The scheduler puts messages refused for now back in the queue later.
        worker.work(with_scheduler=True)
