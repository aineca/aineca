#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Regenerate the hash-pinned lock files from pyproject.toml. semgrep has its
# own, installed in a separate environment.
# Usage: scripts/lock.sh [--upgrade]
set -eu
cd "$(dirname "$0")/.."
common="--generate-hashes --python-version 3.13 --python-platform x86_64-manylinux_2_28 --quiet"
# shellcheck disable=SC2086
uv pip compile $common "$@" pyproject.toml -o requirements/runtime.txt
# shellcheck disable=SC2086
uv pip compile $common "$@" --extra dev pyproject.toml -o requirements/dev.txt
# shellcheck disable=SC2086
uv pip compile $common "$@" --group pyproject.toml:semgrep -o requirements/semgrep.txt
