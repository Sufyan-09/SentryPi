"""Stage 19B: deploy/engines/consent_guard.py lets a program run only while there is consent."""

from __future__ import annotations

import importlib.util
import json
import os
import shlex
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
    (None, 75), ('{"consent": false, "consent_version": 3}', 75), ("{", 78), ("[]", 78), ("null", 78),
    ('{"consent": true, "consent_version": 2}', 78), ('{"consent": "yes", "consent_version": 3}', 75)])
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


# ── Stage 19C.1: who may be believed, and what root may run ──────────────────
def module():
    spec = importlib.util.spec_from_file_location("consent_guard", GUARD)
    made = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(made)
    return made


def test_a_notice_that_is_not_renewed_ends_the_program(guard, notice):
    """SentryPi was killed, or its disk is gone: nobody is there to hear a withdrawal."""
    notice.say(True)
    process = guard(options=("--max-age", "60"))
    until(guard.mark.exists)
    os.utime(notice.path, (time.time() - 3600,) * 2)
    time.sleep(1.2)
    assert process.poll() is None, "the sign of life next to it is new"
    os.utime(notice.alive, (time.time() - 3600,) * 2)
    _, said = process.communicate(timeout=20)
    assert process.returncode == 79 and "not renewed" in said
    later = guard(options=("--max-age", "60"))
    later.communicate(timeout=20)
    assert later.returncode == 79


def test_the_sign_of_life_is_renewed_while_there_is_consent_and_the_notice_is_left_alone(notice, monkeypatch):
    """A change of the notice starts an engine, also one that the administrator has just stopped."""
    monkeypatch.setattr(notice, "RENEW_S", 0.0)
    for given in (True, False):
        notice.say(given)
        for file in (notice.path, notice.alive):
            os.utime(file, (1000, 1000))
        notice.say(given)
        assert notice.path.stat().st_mtime == 1000
        assert (notice.alive.stat().st_mtime > 2000) is given


@pytest.mark.parametrize("trick", ["writable", "link"])
def test_a_sign_of_life_that_others_made_does_not_count(notice, tmp_path, trick):
    notice.say(True)
    os.utime(notice.path, (1000, 1000))
    look = module().look
    assert look(notice.path, max_age=60)[0] == 0
    if trick == "writable":
        notice.alive.chmod(0o666)
    else:
        notice.alive.unlink()
        (tmp_path / "x").touch()
        notice.alive.symlink_to(tmp_path / "x")
    assert look(notice.path, max_age=60)[0] == 79


def test_a_link_is_not_followed(guard, notice, tmp_path):
    real = tmp_path / "elsewhere.json"
    real.write_text(json.dumps({"consent": True, "consent_version": CONSENT_VERSION}))
    notice.path.symlink_to(real)
    process = guard()
    process.communicate(timeout=20)
    assert process.returncode == 77 and not guard.mark.exists()


def test_a_notice_that_others_can_write_is_not_believed(guard, notice):
    notice.say(True)
    notice.path.chmod(0o666)
    process = guard()
    _, said = process.communicate(timeout=20)
    assert process.returncode == 78 and "somebody else" in said and not guard.mark.exists()


def test_nor_is_one_of_another_user(notice):
    notice.say(True)
    look = module().look
    mine = notice.path.stat().st_uid
    assert look(notice.path, owner=mine)[0] == 0
    assert look(notice.path, owner=mine + 1)[0] == (0 if mine == 0 else 78)
    if os.geteuid() == 0:
        os.chown(notice.path, 1234, 0)
        assert look(notice.path, owner=0)[0] == 78


def test_an_unknown_owner_is_a_wrong_call(guard, notice):
    notice.say(True)
    process = guard(options=("--owner", "nobody-has-this-name"))
    process.communicate(timeout=20)
    assert process.returncode == 64 and not guard.mark.exists()


def test_root_runs_only_what_only_root_can_change(tmp_path, notice, monkeypatch):
    guard = module()
    assert guard.unsafe("/bin/sh") == "" and "full path" in guard.unsafe("sh")
    open_file, folder = tmp_path / "engine", tmp_path / "open"
    open_file.write_text("#!/bin/sh\n")
    open_file.chmod(0o777)
    assert "others than root" in guard.unsafe(str(open_file))
    folder.mkdir()
    (folder / "engine").write_text("#!/bin/sh\n")
    folder.chmod(0o777)
    (tmp_path / "link").symlink_to(open_file)
    assert guard.unsafe(str(folder / "engine")) and guard.unsafe(str(tmp_path / "link"))

    notice.say(True)
    monkeypatch.setattr(guard.os, "geteuid", lambda: 0)
    monkeypatch.setattr(guard, "__file__", "/bin/sh")  # the test's own copy may belong to anybody
    monkeypatch.setattr(guard.subprocess, "Popen", lambda *_a, **_k: pytest.fail("it was started"))
    assert guard.main(["--notice", str(notice.path), "--", str(open_file)]) == 70
    assert guard.main(["--notice", str(notice.path), "--then-stop", str(open_file), "--", "/bin/sh"]) == 70


STARTER = "import pathlib, sys\npathlib.Path(sys.argv[1]).write_text('runs')\n"


@pytest.mark.parametrize("ending", ["withdrawal", "stop"])
def test_an_engine_that_a_command_started_is_ended_by_the_other_command(guard, notice, tmp_path, ending):
    """zeekctl start returns while Zeek runs on."""
    notice.say(True)
    ended = tmp_path / "ended"
    stop = shlex.join([sys.executable, "-c", STARTER, str(ended)])
    process = guard(code=STARTER, options=("--then-stop", stop))
    until(guard.mark.exists)
    time.sleep(1.2)
    assert process.poll() is None and not ended.exists(), "it stays while there is consent"
    if ending == "withdrawal":
        notice.say(False)
    else:
        process.send_signal(signal.SIGTERM)
    process.communicate(timeout=20)
    assert ended.exists() and process.returncode == (76 if ending == "withdrawal" else 0)


def test_a_start_command_that_fails_is_not_taken_for_a_running_engine(guard, notice, tmp_path):
    notice.say(True)
    process = guard(code="raise SystemExit(3)", options=("--then-stop", f"{sys.executable} -c pass"))
    process.communicate(timeout=20)
    assert process.returncode == 3


@pytest.mark.parametrize("unit", ["suricata", "snort", "zeek", "zeek-cron"])
def test_every_engine_unit_uses_the_guard(unit):
    """D01: no unit of ours starts an engine without it, and none has more to say than its own command."""
    text = (GUARD.parents[1] / "systemd" / f"{unit}.service.example").read_text(encoding="utf-8")
    starts = [line for line in text.splitlines() if line.startswith("ExecStart=")]
    assert len(starts) == 1 and "/usr/local/lib/sentrypi/consent_guard.py" in starts[0]
    for option in ("--notice /run/sentrypi-consent/consent.json", "--owner sentrypi", "--max-age 600"):
        assert option in text


def test_consent_that_comes_back_while_the_engine_ends_is_not_missed(guard, notice, tmp_path):
    """Its notice changes once, while the unit is still active, so nobody else would start it."""
    notice.say(True)
    process = guard(options=("--stop-timeout", "2"),
                    code="import signal\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\n" + ENGINE)
    until(guard.mark.exists)
    notice.say(False)
    assert "is ended" in process.stderr.readline() + process.stderr.readline()
    notice.say(True)
    _, said = process.communicate(timeout=20)
    assert process.returncode == 80 and "consent again" in said


def test_a_stop_that_reaches_the_engine_first_is_no_failure(guard, notice):
    """systemd signals every process of the unit at once."""
    notice.say(True)
    process = guard()
    until(guard.mark.exists)
    child = int(Path(f"/proc/{process.pid}/task/{process.pid}/children").read_text().split()[0])
    os.kill(child, signal.SIGTERM)
    process.send_signal(signal.SIGTERM)
    process.communicate(timeout=20)
    assert process.returncode == 0


@pytest.mark.parametrize("number", [signal.SIGUSR2, signal.SIGHUP])
def test_a_reload_of_the_rules_reaches_the_engine(guard, notice, tmp_path, number):
    notice.say(True)
    told = tmp_path / "told"
    process = guard(code="import pathlib, signal\n"
                    f"signal.signal({int(number)}, lambda *_: pathlib.Path({str(told)!r}).touch())\n" + ENGINE)
    until(guard.mark.exists)
    process.send_signal(number)
    until(told.exists)
    assert process.poll() is None
