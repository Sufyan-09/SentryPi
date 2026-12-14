"""Run ruff or mypy and fail if the finding count rises above the recorded baseline.

The codebase predates enforced linting, so a zero-findings gate would fail on day one.
The ratchet blocks regressions now; lower the baseline in ci.yml whenever findings are fixed.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

MYPY_LINE = re.compile(r"^(?P<file>[^:\n]+):(?P<line>\d+): error: (?P<msg>.*)$")


def _escape(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def run_ruff() -> list[tuple[str, int, str]]:
    proc = subprocess.run(
        [sys.executable, "-m", "ruff", "check", ".", "--output-format=json", "--exit-zero"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        print(proc.stderr)
        raise SystemExit("::error::ruff itself failed (configuration or crash), see above")
    cwd = Path.cwd()
    findings = []
    for item in json.loads(proc.stdout or "[]"):
        path = Path(item["filename"])
        rel = path.relative_to(cwd).as_posix() if path.is_absolute() else path.as_posix()
        findings.append((rel, item["location"]["row"], f"{item['code']} {item['message']}"))
    return findings


def run_mypy() -> list[tuple[str, int, str]]:
    proc = subprocess.run(
        [sys.executable, "-m", "mypy", "src"], capture_output=True, text=True, check=False
    )
    if proc.returncode not in (0, 1):
        print(proc.stdout, proc.stderr)
        raise SystemExit("::error::mypy itself failed (configuration or crash), see above")
    findings = []
    for line in proc.stdout.splitlines():
        match = MYPY_LINE.match(line)
        if match:
            findings.append((match["file"].replace("\\", "/"), int(match["line"]), match["msg"]))
    return findings


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("tool", choices=["ruff", "mypy"])
    parser.add_argument("--baseline", type=int, required=True)
    args = parser.parse_args()

    findings = run_ruff() if args.tool == "ruff" else run_mypy()
    for file, line, msg in findings:
        print(f"::warning file={file},line={line},title={args.tool}::{_escape(msg)}")
    count = len(findings)

    if count > args.baseline:
        verdict = f"FAIL: {count} findings, baseline is {args.baseline}; this change adds new ones"
        print(f"::error::{args.tool}: {verdict}")
        status = 1
    elif count < args.baseline:
        verdict = f"OK: {count} findings, below baseline {args.baseline}; lower it in ci.yml"
        print(f"::notice::{args.tool}: {verdict}")
        status = 0
    else:
        verdict = f"OK: {count} findings, equal to baseline"
        status = 0

    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(f"- **{args.tool}**: {verdict}\n")
    print(f"{args.tool}: {verdict}")
    return status


if __name__ == "__main__":
    sys.exit(main())
