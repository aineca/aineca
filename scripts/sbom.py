#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Write the CycloneDX SBOM of a built AINECA environment.

Usage: sbom.py <python-of-the-runtime-venv> <output.json>

The Python components come from cyclonedx-py, run on the virtual environment
the Debian package builds (so the SBOM lists exactly what is shipped). The
JavaScript files vendored into the source tree are added from vendor.json.
"""

from __future__ import annotations

import json

# Runs cyclonedx-py with fixed arguments, never with outside input.
import subprocess  # nosec B404
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
VENDORED = ROOT / "src" / "aineca" / "static" / "vendor" / "vendor.json"


def vendored_components() -> list[dict[str, Any]]:
    """Describe the vendored files as CycloneDX components.

    Returns:
        One component per vendored file.
    """
    entries = json.loads(VENDORED.read_text())["components"]
    return [
        {
            "type": "library",
            "bom-ref": entry["purl"],
            "name": entry["name"],
            "version": entry["version"],
            "purl": entry["purl"],
            "licenses": [{"license": {"id": entry["license"]}}],
            "hashes": [{"alg": "SHA-256", "content": entry["sha256"]}],
            "externalReferences": [{"type": "distribution", "url": entry["source"]}],
        }
        for entry in entries
    ]


def main(argv: list[str]) -> int:
    """Generate the SBOM.

    Args:
        argv: The interpreter of the environment and the output path.

    Returns:
        The exit status.
    """
    if len(argv) != 2:  # noqa: PLR2004
        print(__doc__, file=sys.stderr)
        return 2
    python, output = argv
    with tempfile.TemporaryDirectory() as tmp:
        raw = Path(tmp) / "sbom.json"
        # cyclonedx-py from PATH on purpose: the build's virtual environment.
        subprocess.run(  # noqa: S603  # nosec B603 B607
            [  # noqa: S607
                "cyclonedx-py", "environment", "--pyproject", str(ROOT / "pyproject.toml"),
                "--mc-type", "application", "--output-reproducible", "--of", "JSON",
                "-o", str(raw), python,
            ],
            check=True,
        )  # fmt: skip
        bom = json.loads(raw.read_text())
    bom.setdefault("components", []).extend(vendored_components())
    root_ref = bom["metadata"]["component"]["bom-ref"]
    for dependency in bom.setdefault("dependencies", []):
        if dependency["ref"] == root_ref:
            dependency.setdefault("dependsOn", []).extend(
                component["bom-ref"] for component in vendored_components()
            )
    Path(output).write_text(json.dumps(bom, indent=2) + "\n")
    print(f"{output}: {len(bom['components'])} components")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
