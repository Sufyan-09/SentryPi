"""Stage 19B: deploy/engines/consent_guard.py lets a program run only while there is consent."""

from __future__ import annotations

import json
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

from sentrypi.services.onboarding.consent import CONSENT_VERSION, ConsentNotice

GUARD = Path(__file__).resolve().parents[2] / "deploy" / "engines" / "consent_guard.py"
ENGINE = "import pathlib, sys, time\npathlib.Path(sys.argv[1]).write_text('runs')\ntime.sleep(60)\n"


@pytest.fixture
def notice(tmp_path):
    made = ConsentNotice(tmp_path / "consent.json")
    made.say = lambda given: made.write(given=given, now=1.0)
    return made


@pytest.fixture
def guard(notice, tmp_path):
    running = []
    mark = tmp_path / "mark"

    def start(*words, code=ENGINE, options=()):
        process = subprocess.Popen(  # noqa: S603 - the test's own programs
            [sys.executable, str(GUARD), "--notice", str(notice.path), *options, "--",
             *(words or (sys.executable, "-c", code, str(mark)))], stderr=subprocess.PIPE, text=True)
        running.append(process)
        return process

    start.mark = mark
    yield start
    for process in running:
        process.terminate()  # and with it what it started
        process.communicate()


def until(condition, seconds=20):
    end = time.monotonic() + seconds
    while not condition() and time.monotonic() < end:
        time.sleep(0.05)
    assert condition()


def test_the_wording_is_the_one_of_the_application():
    assert f"CONSENT_VERSION = {CONSENT_VERSION}\n" in GUARD.read_text(encoding="utf-8")


@pytest.mark.parametrize(("content", "status"), [
    (None, 75), ('{"consent": false, "consent_version": 2}', 75), ("{", 78), ("[]", 78), ("null", 78),
    ('{"consent": true, "consent_version": 1}', 78), ('{"consent": "yes", "consent_version": 2}', 75)])
def test_without_consent_nothing_is_started(guard, notice, content, status):
    if content is not None:
        notice.path.write_text(content)
    process = guard()
    _, said = process.communicate(timeout=20)
    assert process.returncode == status and "was not started" in said and not guard.mark.exists()


def test_a_notice_that_cannot_be_read(guard, notice):
    notice.path.mkdir()
    process = guard()
    process.communicate(timeout=20)
    assert process.returncode == 77 and not guard.mark.exists()


def test_a_withdrawal_ends_the_program(guard, notice):
    notice.say(True)
    process = guard()
    until(guard.mark.exists)
    notice.say(False)
    _, said = process.communicate(timeout=20)
    assert process.returncode == 76 and "is ended" in said


def test_a_program_that_does_not_listen_is_killed(guard, notice):
    notice.say(True)
    process = guard(options=("--stop-timeout", "0.3"),
                    code="import signal\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\n" + ENGINE)
    until(guard.mark.exists)
    notice.say(False)
    _, said = process.communicate(timeout=20)
    assert process.returncode == 76 and "killed" in said


@pytest.mark.parametrize("code", [0, 3])
def test_the_programs_own_end_is_passed_on_and_it_is_not_started_again(guard, notice, code):
    notice.say(True)
    process = guard(code=f"raise SystemExit({code})")
    _, said = process.communicate(timeout=20)
    assert process.returncode == code and said.count("runs as process") == 1


def test_a_program_that_cannot_be_started(guard, notice):
    notice.say(True)
    process = guard("/no/such/program")
    process.communicate(timeout=20)
    assert process.returncode == 69


def test_waiting_for_consent_has_an_end(guard, notice):
    waits = guard(options=("--wait", "60"))
    gives_up = guard(options=("--wait", "0.5"))
    gives_up.communicate(timeout=20)
    assert gives_up.returncode == 75 and waits.poll() is None and not guard.mark.exists()
    notice.say(True)
    until(guard.mark.exists)


def test_a_stop_of_the_service_ends_both(guard, notice):
    notice.say(True)
    process = guard()
    until(guard.mark.exists)
    process.send_signal(signal.SIGTERM)
    process.communicate(timeout=20)
    assert process.returncode == 0


def test_called_wrongly():
    done = subprocess.run([sys.executable, str(GUARD), "--notice"], capture_output=True, check=False)  # noqa: S603
    assert done.returncode == 64


def test_the_notice_holds_nothing_about_people(notice):
    notice.say(True)
    assert set(json.loads(notice.path.read_text())) == {"consent", "consent_version", "since"}
