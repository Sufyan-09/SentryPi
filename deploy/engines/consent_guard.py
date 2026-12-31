#!/usr/bin/env python3
"""Let a detection engine run only while there is consent to monitor the network.

    consent_guard.py --notice FILE [--wait SECONDS] [--max-age SECONDS] [--owner USER]
                     [--then-stop "PROGRAM ARGUMENTS"] -- PROGRAM ARGUMENTS...

SentryPi writes FILE (SENTRYPI_CONSENT_FILE) whenever somebody gives or withdraws consent. This
program starts PROGRAM only while the file says yes, looks at it every second, and ends PROGRAM
when it stops saying so. A file that is missing, damaged, about another wording, or that somebody
else could have written means no. So does one without a sign of life for --max-age: while there is
consent, SentryPi touches FILE.alive every minute, so an old one means that it is not there to hear a
withdrawal.

With --then-stop, PROGRAM is a command that starts an engine and returns (zeekctl start). The guard
stays, and runs the second command when the consent or the unit ends.

It has no rights of its own: it runs as whatever user the unit starts it, and signals only the
program that it started itself. It does not read SentryPi's database, does not start anything
again, and changes nothing. As root it refuses to run a program, or to be, a file that somebody other
than root can change. Its exit status says what happened, so that nobody has to guess:

    the program's own status, or 128 + the signal that ended it
    64  called wrongly
    69  the program could not be started    70  not safe to run as root
    75  consent has not been given            77  the notice cannot be read
    76  consent was withdrawn; the program was ended    78  the notice is damaged, or not to be trusted
    79  the notice is not renewed any more
    80  consent came back while the program was ending; systemd starts it again

The units in deploy/systemd use it. engine-consent.path starts an engine again after new consent.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

#: The wording that counts. The same number as CONSENT_VERSION in SentryPi.
CONSENT_VERSION = 3
USAGE, NOT_STARTED, UNSAFE, NOT_GIVEN, WITHDRAWN, UNREADABLE, INVALID, STALE, AGAIN = 64, 69, 70, 75, 76, 77, 78, 79, 80


def say(text: str) -> None:
    print(f"consent_guard: {text}", file=sys.stderr, flush=True)


def look(notice: Path, *, max_age: float = 0.0, owner: int | None = None) -> tuple[int, str]:
    """0 while there is consent, or the exit status that says why not."""
    try:
        # The file that is judged is the one that is read; a link could lead to any other.
        with open(os.open(notice, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), encoding="utf-8") as file:
            about = os.fstat(file.fileno())
            if not stat.S_ISREG(about.st_mode):
                return UNREADABLE, f"{notice} is not a file"
            text = file.read(10_000)
    except FileNotFoundError:
        return NOT_GIVEN, f"{notice} is not there: SentryPi has not recorded consent, or does not run"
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
    if about.st_mode & 0o022 or (owner is not None and about.st_uid not in (owner, 0)):
        return INVALID, f"{notice} could have been written by somebody else than SentryPi"
    if max_age and min(abs(time.time() - when) for when in signs(notice, about)) > max_age:
        return STALE, f"{notice} is not renewed any more: SentryPi does not run, or cannot write it"
    return 0, ""


def signs(notice: Path, about: os.stat_result) -> list[float]:
    """When SentryPi last wrote the notice, or touched the file next to it."""
    found = [about.st_mtime]
    try:
        alive = os.lstat(f"{notice}.alive")
    except OSError:
        return found
    if stat.S_ISREG(alive.st_mode) and alive.st_uid == about.st_uid and not alive.st_mode & 0o022:
        found.append(alive.st_mtime)
    return found


def unsafe(program: str) -> str:
    """Why root must not run this file, or ''."""
    path = Path(program)
    if not path.is_absolute():
        return f"{program} is not a full path"
    try:
        path = path.resolve(strict=True)
        file, folder = path.stat(), path.parent.stat()
    except FileNotFoundError:
        return ""  # nothing to run: that is said where it is tried
    except OSError as exc:
        return f"{program} cannot be checked: {exc}"
    if file.st_uid != 0 or file.st_mode & 0o022:
        return f"{path} can be changed by others than root"
    if folder.st_uid != 0 or folder.st_mode & 0o002:
        return f"the folder {path.parent} can be changed by others than root"
    return ""


def end(engine: subprocess.Popen[bytes], patience: float) -> None:
    engine.terminate()
    try:
        engine.wait(patience)
    except subprocess.TimeoutExpired:
        say("it did not end by itself, so it is killed")
        engine.kill()
        engine.wait()


def stopped(command: list[str], patience: float) -> int:
    """Run the command that ends an engine. 0 when there is none or it worked.

    When it fails, the unit ends all the same, and systemd ends what is left of it.
    """
    if not command:
        return 0
    try:
        code = subprocess.run(command, check=False, timeout=patience).returncode  # noqa: S603 - the unit's own command
    except (OSError, subprocess.TimeoutExpired) as exc:
        say(f"{command[0]} failed: {exc}")
        return 1
    if code:
        say(f"{command[0]} ended with status {code}")
    return 1 if code else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0], exit_on_error=False)
    parser.add_argument("--notice", type=Path, required=True)
    parser.add_argument("--wait", type=float, default=0.0, help="seconds to wait for consent before giving up")
    parser.add_argument("--stop-timeout", type=float, default=20.0, help="seconds until an engine is killed")
    parser.add_argument("--max-age", type=float, default=0.0, help="seconds after which a notice is too old")
    parser.add_argument("--owner", help="the user that SentryPi runs as; a notice of anybody else means no")
    parser.add_argument("--then-stop", type=shlex.split, default=[], help="what ends an engine that PROGRAM started")
    parser.add_argument("program", nargs="+")
    try:
        args = parser.parse_args(argv)
        owner = None
        if args.owner:
            import pwd  # noqa: PLC0415 - Linux only, like the units that use it

            owner = pwd.getpwnam(args.owner).pw_uid
    except (argparse.ArgumentError, KeyError, ValueError) as exc:
        say(str(exc))
        return USAGE
    if os.geteuid() == 0:
        for file in (str(Path(__file__).absolute()), args.program[0], *args.then_stop[:1]):
            danger = unsafe(file)
            if danger:
                say(f"{danger}. {args.program[0]} was not started")
                return UNSAFE

    def consent() -> tuple[int, str]:
        return look(args.notice, max_age=args.max_age, owner=owner)

    def over(status: int) -> int:
        """Nobody would start the engine for a yes that came while it was ending."""
        if not asked and consent()[0] == 0:
            say("there is consent again")
            return AGAIN
        return WITHDRAWN if status == NOT_GIVEN else status

    until = time.monotonic() + args.wait
    status, why = consent()
    while status and time.monotonic() < until:
        time.sleep(min(1.0, args.wait))
        status, why = consent()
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
            return stopped(args.then_stop, args.stop_timeout)
        status, why = consent()
        if status:
            say(f"{why}. {args.program[0]} is ended")
            end(engine, args.stop_timeout)
            stopped(args.then_stop, args.stop_timeout)
            return over(status)
        time.sleep(1.0)
    if asked:  # systemd tells the whole unit to stop, so the engine may be the first to go
        return stopped(args.then_stop, args.stop_timeout)
    code = engine.returncode
    if args.then_stop and code == 0:
        say(f"{args.program[0]} is done, and what it started runs while there is consent")
        while not asked:
            status, why = consent()
            if status:
                say(f"{why}. {args.then_stop[0]} ends it")
                break
            time.sleep(1.0)
        failed = stopped(args.then_stop, args.stop_timeout)
        return failed or (over(status) if status else 0)
    say(f"{args.program[0]} ended by itself with {'signal' if code < 0 else 'status'} {abs(code)}")
    return 128 - code if code < 0 else code


if __name__ == "__main__":
    sys.exit(main())
