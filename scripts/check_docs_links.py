#!/usr/bin/env python3
"""Fail if a Markdown link in the repository points at a file that does not exist.

Checks relative ``[text](target)`` links in tracked ``*.md`` files (anchors and query
strings are stripped; external ``http(s)://``, ``mailto:`` and in-page ``#`` links are
skipped). ``archive/`` is excluded: it holds superseded material kept only for history.

Usage:  python scripts/check_docs_links.py            (exit 1 on any broken link)
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LINK = re.compile(r"(?<!!)\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
SKIP_PREFIXES = ("http://", "https://", "mailto:", "#", "data:")
EXCLUDE_DIRS = ("archive/",)


def tracked_markdown() -> list[Path]:
    out = subprocess.run(
        ["git", "ls-files", "*.md"], cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout.split()
    return [ROOT / p for p in out if not p.startswith(EXCLUDE_DIRS) and (ROOT / p).is_file()]


def broken_links(path: Path) -> list[tuple[int, str]]:
    problems = []
    in_fence = False
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if line.lstrip().startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        for target in LINK.findall(line):
            if target.startswith(SKIP_PREFIXES):
                continue
            clean = target.split("#", 1)[0].split("?", 1)[0]
            if not clean:
                continue
            resolved = (ROOT / clean.lstrip("/")) if clean.startswith("/") else (path.parent / clean)
            if not resolved.exists():
                problems.append((lineno, target))
    return problems


def main() -> int:
    failures = 0
    files = tracked_markdown()
    for md in files:
        for lineno, target in broken_links(md):
            failures += 1
            print(f"{md.relative_to(ROOT)}:{lineno}: broken link -> {target}")
    print(f"checked {len(files)} Markdown files: {failures} broken link(s)")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
