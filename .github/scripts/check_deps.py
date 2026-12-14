#!/usr/bin/env python3
"""Fail if requirements.txt or requirements.lock drift from pyproject.toml.

* Every runtime dependency in ``[project.dependencies]`` must appear in
  ``requirements.txt`` (and nothing else may: it is a mirror, not a second source).
* Every runtime dependency and every dependency of the locked extras must be pinned
  (``==``) in ``requirements.lock``.

Before this check existed, ``cryptography`` (a runtime import) was missing from
``requirements.txt``, and ``flask-limiter`` and ``cryptography`` were missing from the
lock, so the dependency audit never saw them.
"""

from __future__ import annotations

import re
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LOCKED_EXTRAS = ("capture", "ml")  # what deploy/install.sh and the docs lock


def norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def req_name(spec: str) -> str:
    return norm(re.split(r"[\s<>=!~;\[]", spec.strip(), maxsplit=1)[0])


def lines(path: Path) -> list[str]:
    out = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if line:
            out.append(line)
    return out


def main() -> int:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    runtime = {req_name(d) for d in project["dependencies"]}
    extras = {req_name(d) for e in LOCKED_EXTRAS for d in project["optional-dependencies"][e]}

    mirror = {req_name(line) for line in lines(ROOT / "requirements.txt")}
    locked = {}
    for line in lines(ROOT / "requirements.lock"):
        if "==" in line:
            locked[req_name(line)] = line

    errors = []
    if missing := sorted(runtime - mirror):
        errors.append(f"requirements.txt is missing runtime dependencies: {missing}")
    if extra := sorted(mirror - runtime):
        errors.append(f"requirements.txt lists packages not in [project.dependencies]: {extra}")
    if unlocked := sorted((runtime | extras) - set(locked)):
        errors.append(f"requirements.lock does not pin: {unlocked}")

    for err in errors:
        print(f"::error::{err}")
    if not errors:
        print(f"dependencies consistent: {len(runtime)} runtime, {len(extras)} extra, "
              f"{len(locked)} pinned in the lock")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
