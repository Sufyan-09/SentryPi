"""Stage 19B: the state of an engine follows from what is seen, and says what is not seen."""

from __future__ import annotations

import subprocess
from types import SimpleNamespace as NS

import pytest

from sentrypi.hal.real import drivers
from sentrypi.services.soc.engine_state import (
    KINDS,
    LABELS,
    EngineWatch,
    Facts,
    assess,
    folder_access,
)

RUNS = {"enabled": True, "consent": True, "process": True, "version": "8.0.3", "version_known": True,
        "service": {"ActiveState": "active"}}


@pytest.mark.parametrize(("facts", "state", "said"), [
    ({"enabled": False}, "disabled", "itself is running"),
    ({"consent": False}, "awaiting_consent", "itself is running and captures until it is stopped"),
    ({"consent": False, "process": False, "service": None}, "awaiting_consent", "Suricata is not running"),
    ({"consent": False, "process": None, "service": None}, "awaiting_consent", "cannot see"),
    ({}, "running", "Suricata 8.0.3 runs"),
    ({"version": "7.0.10"}, "running", "7.0.10"),
    ({"version": ""}, "running", "Suricata runs"),
    ({"version": "6.0.1"}, "unsupported_version", "6.0.1"),
    ({"version": "9.0.0"}, "unsupported_version", "7, 8"),
    ({"process": False, "service": {"ActiveState": "failed", "Result": "exit-code", "ExecMainStatus": "3"}},
     "failed", "exit status 3 (journalctl -u suri)"),
    ({"process": False, "service": {"ActiveState": "failed", "Result": "oom-kill"}}, "failed", "oom-kill"),
    ({"process": False, "service": {"ActiveState": "failed", "PreStartFailed": "yes"}}, "configuration_invalid", "check before"),
    ({"service": {"ActiveState": "activating", "NRestarts": "1"}}, "starting", "is starting"),
    ({"service": {"ActiveState": "activating", "NRestarts": "7"}}, "failed", "started again 7 times"),
    ({"process": False, "service": None, "version": None}, "not_installed", "not found"),
    ({"process": False, "service": {"ActiveState": "inactive"}}, "failed", "is not running"),
    ({"log": "missing", "fresh_start": True}, "starting", "not opened"),
    ({"log": "missing"}, "log_inaccessible", "no log"),
    ({"log": "denied"}, "log_inaccessible", "group"),
    ({"log": "not a file"}, "configuration_invalid", "not a log file"),
    ({"malformed": 4}, "configuration_invalid", "SentryPi's settings"),
    ({"malformed": 4, "received": 9}, "running", ""),
    ({"stalled": True}, "ingestion_stalled", "grows"),
    ({"fault": "it broke"}, "failed", "it broke"),
    ({"troubles": ("old rules",)}, "degraded", "old rules"),
    ({"process": None, "service": None, "version": None, "version_known": False}, "externally_managed", "cannot see"),
])
def test_each_state_has_its_reason(facts, state, said):
    found, detail = assess(KINDS["suricata"], Facts(**{**RUNS, **facts}), service="suri", log_path="/log/eve.json")
    assert (found, said in detail) == (state, True), detail
    assert found in LABELS


def test_every_state_can_be_reached():
    reached = {case[1] for mark in test_each_state_has_its_reason.pytestmark for case in mark.args[1]}
    assert reached == set(LABELS)


class Health:
    def __init__(self, **answers):
        self.answers, self.asked = answers, []

    def __getattr__(self, name):
        def answer(*args):
            self.asked.append((name, *args))
            found = self.answers[name]
            return found(*args) if callable(found) else found
        return answer


def _settings(**changes):
    return NS(**{"suricata_service": "lab-suricata", "suricata_binary": "suricata", "snort_service": "snort",
                 "snort_binary": "snort", "zeek_service": "zeek", "zeek_binary": "zeek", **changes})


class TestWatch:
    def test_the_owners_names_are_asked_for_and_not_more_often_than_needed(self):
        now = [0.0]
        health = Health(process_running=lambda name: name == "Suricata-Main", service_state={"ActiveState": "active"},
                        program_version={"version": "8.0.3"})
        watch = EngineWatch(health, _settings(), clock=lambda: now[0])
        assert watch.look("suricata") == {"process": True, "service": {"ActiveState": "active"}, "version": "8.0.3",
                                          "version_known": True}
        assert ("service_state", "lab-suricata") in health.asked
        asked = len(health.asked)
        now[0] = 5.0
        watch.look("suricata")
        assert len(health.asked) == asked
        now[0] = 11.0
        watch.look("suricata")
        assert len(health.asked) == 2 * asked

    def test_a_hardware_layer_that_cannot_answer_is_not_an_error(self):
        def broken(*_args):
            raise OSError("no")

        for health in (NS(), Health(process_running=broken, service_state=broken, program_version=broken)):
            assert EngineWatch(health, _settings()).look("zeek") == {
                "process": None, "service": None, "version": None, "version_known": False}

    def test_a_folder_of_logs(self, tmp_path):
        (tmp_path / "file").touch()
        assert [folder_access(p) for p in (tmp_path, tmp_path / "none", tmp_path / "file")] == [
            "readable", "missing", "not a file"]


class TestSystemd:
    """What the real hardware layer makes of the answers of systemctl and of the programs."""

    @pytest.fixture
    def health(self, monkeypatch):
        made = drivers.PiHealth({}, data_dir=".")
        made.said, made.ran = {}, []

        def run(words, **_kwargs):
            made.ran.append(words)
            code, text = made.said.get(words[0], (1, ""))
            return subprocess.CompletedProcess(words, code, stdout=text, stderr="")

        monkeypatch.setattr(subprocess, "run", run)
        return made

    def test_a_failed_service(self, health):
        health.said["systemctl"] = (0, "LoadState=loaded\nActiveState=failed\nSubState=failed\nResult=exit-code\n"
                                       "ExecMainStatus=3\nNRestarts=0\nExecStartPre={ path=/x ; code=exited ; status=0 }")
        found = health.service_state("lab.service")
        assert found["ActiveState"] == "failed" and found["ExecMainStatus"] == "3" and found["PreStartFailed"] == "no"

    def test_a_check_that_failed(self, health):
        health.said["systemctl"] = (0, "LoadState=loaded\nActiveState=failed\n"
                                       "ExecStartPre={ path=/usr/bin/suricata ; argv[]=suricata -T ; status=1/FAILURE }")
        assert health.service_state("x")["PreStartFailed"] == "yes"

    @pytest.mark.parametrize("answer", [(0, "LoadState=not-found\nActiveState=inactive"), (1, "no bus"), (0, "")])
    def test_no_such_service_or_no_systemd(self, health, answer):
        health.said["systemctl"] = answer
        assert health.service_state("x") is None

    @pytest.mark.parametrize("name", ["", "--help", "a b", "a;b", "../x", "x\n"])
    def test_only_names_of_services_are_asked_for(self, health, name):
        assert health.service_state(name) is None and health.ran == []

    @pytest.mark.parametrize(("text", "version"), [
        ("This is Suricata version 8.0.3 RELEASE", "8.0.3"), ("  o\"  )~   Version 3.13.3.0 ", "3.13.3.0"),
        ("zeek version 8.0.1", "8.0.1"), ("hello", "")])
    def test_versions(self, health, tmp_path, monkeypatch, text, version):
        program = tmp_path / "engine"
        program.write_text("x")
        monkeypatch.setattr("shutil.which", lambda name: str(program))
        health.said[str(program)] = (0, text)
        for _ in range(3):
            assert health.program_version("engine", "-V") == {"version": version}
        assert len(health.ran) == 1

    def test_a_program_that_is_not_there(self, health):
        assert health.program_version("no-such-engine", "-V") == {"version": None} and health.ran == []


def test_the_supported_versions_are_those_that_ci_runs():
    assert {name: kind.majors for name, kind in KINDS.items()} == {
        "suricata": (7, 8), "snort": (3,), "zeek": (6, 7, 8, 9)}


def test_snort_3_is_seen_by_the_name_it_gives_itself():
    """The real one is "snort3" in /proc (CI, engine_guard_check.sh); it was looked for as "snort" only."""
    assert "snort3" in KINDS["snort"].processes
