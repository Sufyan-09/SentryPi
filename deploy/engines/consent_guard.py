#!/usr/bin/env python3
"""Let a detection engine run only while there is consent to monitor the network.

    consent_guard.py --notice FILE [--wait SECONDS] -- PROGRAM ARGUMENTS...

SentryPi writes FILE (SENTRYPI_CONSENT_FILE) whenever somebody gives or withdraws consent. This
program starts PROGRAM only while the file says yes, looks at it every second, and ends PROGRAM
when it stops saying so. A file that is missing, damaged or about another wording means no.

It has no rights of its own: it runs as whatever user the unit starts it, and signals only the
program that it started itself. It does not read SentryPi's database, does not start anything
again, and changes nothing. Its exit status says what happened, so that nobody has to guess:

    the program's own status, or 128 + the signal that ended it
    64  called wrongly
    69  the program could not be started
    75  consent has not been given            77  the notice cannot be read
    76  consent was withdrawn; the program was ended    78  the notice is damaged or too old

deploy/engines/suricata-consent.* show how systemd starts the engine again after new consent.
"""

from __future__ import annotations

import argparse
import json
import signal
import subprocess
import sys
import time
from pathlib import Path

#: The wording that counts. The same number as CONSENT_VERSION in SentryPi.
CONSENT_VERSION = 2
USAGE, NOT_STARTED, NOT_GIVEN, WITHDRAWN, UNREADABLE, INVALID = 64, 69, 75, 76, 77, 78


def say(text: str) -> None:
    print(f"consent_guard: {text}", file=sys.stderr, flush=True)


def look(notice: Path) -> tuple[int, str]:
    """0 while there is consent, or the exit status that says why not."""
    try:
        text = notice.read_text(encoding="utf-8")
    except FileNotFoundError:
        return NOT_GIVEN, f"{notice} is not there: SentryPi has not recorded consent"
    except (OSError, UnicodeDecodeError) as exc:
        return UNREADABLE, f"{notice} cannot be read: {exc}"
    try:
        answer = json.loads(text)
        given, version = answer["consent"], answer["consent_version"]
    except (ValueError, KeyError, TypeError):
        return INVALID, f"{notice} is not a consent notice"
    if given is not True:
        return NOT_GIVEN, "there is no consent to monitor this network"
    if version != CONSENT_VERSION:
        return INVALID, f"the consent is about wording {version}, and wording {CONSENT_VERSION} counts"
    return 0, ""


def end(engine: subprocess.Popen[bytes], patience: float) -> None:
    engine.terminate()
    try:
        engine.wait(patience)
    except subprocess.TimeoutExpired:
        say("it did not end by itself, so it is killed")
        engine.kill()
        engine.wait()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0], exit_on_error=False)
    parser.add_argument("--notice", type=Path, required=True)
    parser.add_argument("--wait", type=float, default=0.0, help="seconds to wait for consent before giving up")
    parser.add_argument("--stop-timeout", type=float, default=20.0, help="seconds until an engine is killed")
    parser.add_argument("program", nargs="+")
    try:
        args = parser.parse_args(argv)
    except argparse.ArgumentError as exc:
        say(str(exc))
        return USAGE
    until = time.monotonic() + args.wait
    status, why = look(args.notice)
    while status and time.monotonic() < until:
        time.sleep(min(1.0, args.wait))
        status, why = look(args.notice)
    if status:
        say(f"{why}. {args.program[0]} was not started")
        return status

    asked: list[int] = []
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, lambda received, _frame: asked.append(received))
    try:
        engine = subprocess.Popen(args.program)  # noqa: S603 - the unit's own command
    except OSError as exc:
        say(f"{args.program[0]} could not be started: {exc}")
        return NOT_STARTED
    signal.signal(signal.SIGHUP, lambda *_: engine.send_signal(signal.SIGHUP))
    signal.signal(signal.SIGUSR2, lambda *_: engine.send_signal(signal.SIGUSR2))  # Suricata: read the rules again
    say(f"there is consent; {args.program[0]} runs as process {engine.pid}")
    while engine.poll() is None:
        if asked:
            end(engine, args.stop_timeout)
            return 0
        status, why = look(args.notice)
        if status:
            say(f"{why}. {args.program[0]} is ended")
            end(engine, args.stop_timeout)
            return WITHDRAWN if status == NOT_GIVEN else status
        time.sleep(1.0)
    code = engine.returncode
    say(f"{args.program[0]} ended by itself with {'signal' if code < 0 else 'status'} {abs(code)}")
    return 128 - code if code < 0 else code


if __name__ == "__main__":
    sys.exit(main())
