#!/usr/bin/env python3
"""Generate a minimal CycloneDX SBOM from pip freeze.

Fallback used when ``cyclonedx-bom`` is not installed. Outputs
$RUNNER_TEMP/sbom.json (or the first positional argument).
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path


def main() -> int:
    out_path = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    if out_path is None:
        import os

        out_path = Path(os.environ.get("RUNNER_TEMP", ".")) / "sbom.json"

    pkgs = subprocess.check_output([sys.executable, "-m", "pip", "freeze"]).decode().splitlines()
    components = [
        {"type": "library", "name": p.split("==")[0], "version": p.split("==")[1]}
        for p in pkgs
        if "==" in p
    ]
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.4",
        "version": 1,
        "components": components,
    }
    out_path.write_text(json.dumps(sbom, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
