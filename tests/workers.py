# SPDX-License-Identifier: GPL-3.0-or-later
"""The job worker that tests run in their own process."""

from __future__ import annotations

from rq import SimpleWorker

from aineca.jobs.alive import StopsPromptly


class QuickWorker(StopsPromptly, SimpleWorker):
    """RQ's worker that runs the jobs in this process, and stops within a second."""
