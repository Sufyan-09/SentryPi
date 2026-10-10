"""Summarise a pytest JUnit report and enforce this runner's skip budget.

Pass/fail is decided by pytest's own exit code in the previous step; this script only
reports, and fails when more tests were skipped than the platform is allowed to skip.
"""

from __future__ import annotations

import argparse
import os
import sys
import xml.etree.ElementTree as ET
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("junit", type=Path)
    parser.add_argument("--title", default="pytest")
    parser.add_argument("--max-skips", type=int, default=None)
    args = parser.parse_args()

    if not args.junit.exists():
        print(f"::error::{args.junit} was not written; pytest did not get far enough to report")
        return 1

    root = ET.parse(args.junit).getroot()
    passed: list[str] = []
    failed: list[str] = []
    skipped: list[tuple[str, str]] = []
    for case in root.iter("testcase"):
        name = f"{case.get('classname', '')}::{case.get('name', '')}"
        skip = case.find("skipped")
        if skip is not None:
            skipped.append((name, skip.get("message", "")))
        elif case.find("failure") is not None or case.find("error") is not None:
            failed.append(name)
        else:
            passed.append(name)

    lines = [
        f"### {args.title}",
        "",
        "| passed | failed/errored | skipped | total |",
        "|---:|---:|---:|---:|",
        f"| {len(passed)} | {len(failed)} | {len(skipped)} | {len(passed) + len(failed) + len(skipped)} |",
        "",
    ]
    if failed:
        lines += ["**Failed:**", ""] + [f"- `{n}`" for n in failed] + [""]
    if skipped:
        lines += ["**Skipped (with reason):**", ""]
        lines += [f"- `{n}`: {reason}" for n, reason in skipped] + [""]

    report = "\n".join(lines)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(report + "\n")
    print(report)

    if args.max_skips is not None and len(skipped) > args.max_skips:
        print(
            f"::error::{len(skipped)} test(s) skipped, but this runner may skip at most "
            f"{args.max_skips}. A skip here means a platform-gated test silently stopped running."
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
