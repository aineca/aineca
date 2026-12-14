# SPDX-License-Identifier: GPL-3.0-or-later
"""A demonstration job that reports its progress.

It shows the pattern every long job follows: write a percentage to the job's
metadata as work advances, and let the web page poll it.
"""

from __future__ import annotations

import time

from rq import get_current_job

PROGRESS = "progress"


def demo_progress(steps: int = 10, delay: float = 0.5) -> str:
    """Count to ``steps``, publishing progress after each step.

    Args:
        steps: How many steps to run; at least 1.
        delay: Seconds to wait per step.

    Returns:
        A short completion message.
    """
    steps = max(1, steps)
    job = get_current_job()
    for done in range(1, steps + 1):
        time.sleep(delay)
        if job is not None:
            job.meta[PROGRESS] = done * 100 // steps
            job.save_meta()  # type: ignore[no-untyped-call]
    return f"{steps} steps done"
