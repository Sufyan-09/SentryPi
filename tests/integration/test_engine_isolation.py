"""Stage 19B: a failing engine stays alone, and nobody listens without an answer that can be read."""

from __future__ import annotations

import json
import os
import sqlite3

import pytest
from tests.integration.test_consent import IP, T0, boot, box, heard, sign_in  # noqa: F401

from sentrypi.services import engines as engines_module
from sentrypi.services.capture.aggregator import LineTailer, log_access
from sentrypi.services.engines import Engine


def line(sid):
    return json.dumps({"timestamp": "2023-11-14T22:13:20.000000+0000", "event_type": "alert", "flow_id": sid,
                       "src_ip": IP, "dest_ip": "203.0.113.9", "proto": "TCP",
                       "alert": {"signature_id": sid, "gid": 1, "signature": f"Test {sid}", "severity": 2,
                                 "category": "Misc", "rev": 1}}) + "\n"


def refuse(*_args, **_kwargs):
    raise PermissionError(13, "Permission denied", "/var/log/suricata/eve.json")


@pytest.fixture
def eve(tmp_path):
    path = tmp_path / "logs" / "eve.json"
    path.parent.mkdir()
    path.touch()
    return path


def titles(app):
    return {a.title for a in app.alerts.list(limit=50) if a.source == "suricata"}


class TestOneFailingEngine:
    def test_it_does_not_keep_sentrypi_from_starting_or_listening(self, boot, eve, monkeypatch):  # noqa: F811
        """The application did not start, and packet capture went on without anyone able to stop it."""
        app = boot(suricata_enabled=True, suricata_eve_log=str(eve))
        for name in ("start", "poll", "status"):
            monkeypatch.setattr(app.suricata, name, refuse)
        app.give_consent(actor="owner")
        assert heard(app, T0 + 1), "packets, rules and the database go on"
        assert "Permission denied" in app.engines[1].fault and app.engines[0].fault is None
        app.withdraw_consent(actor="owner")
        assert not app.hal.packet_source.running and not heard(app, T0 + 2)

    @pytest.mark.parametrize("engine", ["snort", "suricata", "zeek", "dns_security"])
    def test_the_others_are_still_polled(self, boot, monkeypatch, engine):  # noqa: F811
        app = boot()
        app.give_consent(actor="owner")
        polled = []
        for name in ("snort", "suricata", "zeek", "dns_security"):
            monkeypatch.setattr(getattr(app, name), "poll",
                                refuse if name == engine else lambda now, name=name: polled.append(name) or 0)
        app.tick(T0 + 1)
        assert sorted([*polled, engine]) == ["dns_security", "snort", "suricata", "zeek"]

    def test_the_same_failure_is_logged_once(self, boot, monkeypatch, caplog):  # noqa: F811
        app = boot()
        app.give_consent(actor="owner")
        monkeypatch.setattr(app.snort, "poll", refuse)
        for second in range(5):
            app.tick(T0 + second)
        assert len([r for r in caplog.records if "Snort: SentryPi could not read" in r.getMessage()]) == 1

    def test_it_is_tried_again_every_minute_and_not_more_often(self, tmp_path):
        tries = []

        class Adapter:
            settings = stats = None

            def start(self):
                tries.append(1)
                if len(tries) < 3:
                    raise OSError("not yet")
                return True

            def poll(self, now):
                return 7

        engine = Engine("X", Adapter(), lambda: True)
        engine.start(100.0)
        for now in range(100, 280, 10):
            engine.poll(float(now))
        assert len(tries) == 3 and engine.fault is None and engine.poll(300.0) == 7

    def test_what_does_not_stop_is_said_and_not_used(self, boot, monkeypatch):  # noqa: F811
        app = boot()
        app.give_consent(actor="owner")
        monkeypatch.setattr(app.suricata, "stop", refuse)
        monkeypatch.setattr(app.suricata, "poll", lambda now: pytest.fail("used"))
        monkeypatch.setattr(app.hal.packet_source, "stop", refuse)
        app.withdraw_consent(actor="owner")
        assert app.not_stopped == ["Packet capture", "Suricata"]
        app.tick(T0 + 1)
        assert not app.zeek._running and not app.snort._running
        monkeypatch.undo()
        app.clock._frozen = T0 + 120
        app.tick(T0 + 120)
        assert app.not_stopped == [] and not app.hal.packet_source.running

    def test_the_log_folder_of_zeek_and_the_dns_filter_may_appear_later(self, boot, tmp_path):  # noqa: F811
        """It needed a restart of SentryPi before."""
        logs, dns = tmp_path / "zeek", tmp_path / "pihole.log"
        app = boot(zeek_enabled=True, zeek_log_dir=str(logs), dns_security_enabled=True, dns_security_log_path=str(dns))
        app.give_consent(actor="owner")
        logs.mkdir()
        (logs / "notice.log").write_text(json.dumps({"ts": T0, "note": "A::One", "msg": "x"}) + "\n")
        dns.write_text("Nov 14 22:13:20 dnsmasq[1]: query[A] a.example from 192.168.1.50\n"
                       "Nov 14 22:13:20 dnsmasq[1]: gravity blocked a.example is 0.0.0.0\n")
        app.tick(T0 + 5)
        assert not app.zeek._running, "looked for once a minute"
        app.tick(T0 + 61)
        assert app.zeek._running and app.dns_security._running
        assert {"Zeek notice: A::One"} < {a.title for a in app.alerts.list(limit=9)}


class TestTheDatabaseCannotStore:
    @pytest.mark.parametrize("engine", ["suricata", "snort"])
    def test_alerts_wait_and_are_stored_once(self, boot, eve, monkeypatch, engine):  # noqa: F811
        app = boot(suricata_enabled=True, suricata_eve_log=str(eve), snort_enabled=True, snort_alert_log=str(eve))
        app.give_consent(actor="owner")
        adapter = getattr(app, engine)
        method = "handle_suricata" if engine == "suricata" else "submit"
        real, calls = getattr(app.pipeline, method), []

        def full(*args, **kwargs):
            calls.append(1)
            if len(calls) <= 2:
                raise sqlite3.OperationalError("database or disk is full")
            return real(*args, **kwargs)

        monkeypatch.setattr(app.pipeline, method, full)
        with eve.open("a") as fh:
            if engine == "suricata":
                fh.write(line(1) + line(2))
            else:
                fh.writelines(json.dumps({"seconds": T0, "sid": n, "gid": 1, "msg": f"Test {n}", "src_addr": IP,
                                          "dst_addr": "203.0.113.9"}) + "\n" for n in (1, 2))
        for second in (1, 2):
            assert adapter.poll(now=T0 + second) == 0
        assert "disk is full" in adapter.status().last_error
        assert adapter.poll(now=T0 + 3) == 2 and adapter.poll(now=T0 + 4) == 0
        assert adapter.status().received == 2

    def test_what_waits_is_forgotten_with_the_consent(self, boot, eve, monkeypatch):  # noqa: F811
        app = boot(suricata_enabled=True, suricata_eve_log=str(eve))
        app.give_consent(actor="owner")

        def full(*_args, **_kwargs):
            raise sqlite3.OperationalError("database or disk is full")

        with monkeypatch.context() as patch:
            patch.setattr(app.pipeline, "handle_suricata", full)
            eve.write_text(line(1))
            app.tick(T0 + 1)
            app.withdraw_consent(actor="owner")
        app.give_consent(actor="owner")
        app.tick(T0 + 2)
        assert titles(app) == set()


class TestAnswersThatCannotBeStoredOrRead:
    def test_a_withdrawal_counts_at_once_and_is_stored_later(self, boot, monkeypatch):  # noqa: F811
        app = boot()
        app.give_consent(actor="owner")

        def full(**_kwargs):
            raise sqlite3.OperationalError("database or disk is full")

        with monkeypatch.context() as patch:
            patch.setattr(app.consent, "withdraw", full)
            with pytest.raises(sqlite3.Error):
                app.withdraw_consent(actor="owner")
            assert not app.hal.packet_source.running and not app.monitoring_allowed()
            assert app.scan_blocked_reason() and not heard(app, T0 + 1)
            assert json.loads(app.consent_notice.path.read_text())["consent"] is False
            assert app.consent.snapshot()["consent"] is True, "the database still says yes"
            assert not app.consent.given(), "and that is not enough"
        app.tick(T0 + 120)
        assert not app.consent.given() and app.consent.describe()["consent_history"][-1]["by"] == "owner"
        assert not boot(T0 + 200).monitoring_allowed()

    def test_consent_given_after_that_counts(self, boot, monkeypatch):  # noqa: F811
        app = boot()
        app.give_consent(actor="owner")
        with monkeypatch.context() as patch:
            patch.setattr(app.consent, "withdraw", lambda **_k: (_ for _ in ()).throw(sqlite3.OperationalError("full")))
            with pytest.raises(sqlite3.Error):
                app.withdraw_consent(actor="owner")
        app.give_consent(actor="owner")
        app.tick(T0 + 120)
        assert app.monitoring_allowed() and app.hal.packet_source.running

    def test_an_answer_that_cannot_be_read_is_no_answer(self, boot, monkeypatch):  # noqa: F811
        app = boot()
        app.give_consent(actor="owner")

        def broken():
            raise sqlite3.DatabaseError("database disk image is malformed")

        with monkeypatch.context() as patch:
            patch.setattr(app.consent, "given", broken)
            app.tick(T0 + 1)
            assert not app.hal.packet_source.running and not app.monitoring_allowed()
            assert "malformed" in app.consent_problem and app.scan_blocked_reason()
        assert heard(app, T0 + 2) or heard(app, T0 + 3), "it goes on once the answer can be read again"

    def test_over_the_api_the_failure_is_said(self, box, monkeypatch):  # noqa: F811
        app, ctx = box
        ctx.give_consent(actor="admin")
        client, headers = sign_in(app)
        monkeypatch.setattr(ctx.consent, "withdraw", lambda **_k: (_ for _ in ()).throw(sqlite3.OperationalError("full")))
        answer = client.post("/api/v1/onboarding/consent/withdraw", json={}, headers=headers)
        assert answer.status_code == 500 and "has stopped monitoring" in answer.get_json()["error"]["message"]
        assert not ctx.monitoring_allowed()

    def test_over_the_api_engines_that_go_on_are_named(self, box, monkeypatch):  # noqa: F811
        app, ctx = box
        ctx.give_consent(actor="admin")
        monkeypatch.setattr(ctx, "sim_ids", None)
        monkeypatch.setattr(ctx.hal.health, "process_running", lambda name: name == "Suricata-Main")
        client, headers = sign_in(app)
        answer = client.post("/api/v1/onboarding/consent/withdraw", json={}, headers=headers).get_json()
        assert answer["still_capturing"] == ["Suricata"] and answer["not_stopped"] == []

    @pytest.mark.parametrize(("process", "title"), [("snort3", "Snort"), ("zeek", "Zeek")])
    def test_so_are_the_others(self, box, monkeypatch, process, title):  # noqa: F811
        _app, ctx = box
        monkeypatch.setattr(ctx, "sim_ids", None)
        monkeypatch.setattr(ctx.hal.health, "process_running", lambda name: name == process)
        assert ctx.engines_capturing() == [title]


class TestWhatTheConsolesShow:
    @pytest.fixture
    def rows(self, box, tmp_path, monkeypatch):  # noqa: F811
        """The Suricata row of both modes, for an engine that is in the state the test gives it."""
        app, ctx = box
        ctx.give_consent(actor="admin")
        monkeypatch.setattr(ctx, "sim_ids", None)
        log_file = tmp_path / "eve.json"
        log_file.touch()
        for name, value in (("suricata_enabled", True), ("suricata_eve_log", str(log_file))):
            monkeypatch.setattr(ctx.settings, name, value)
        client, headers = sign_in(app)

        def see(process, service=None, version="8.0.3"):
            health = ctx.hal.health
            monkeypatch.setattr(health, "process_running", lambda name: process and name == "Suricata-Main")
            monkeypatch.setattr(health, "service_state", lambda name: service)
            monkeypatch.setattr(health, "program_version", lambda *_a: {"version": version})
            ctx.engine_watch._seen.clear()
            shown = []
            for mode in ("pro", "layman"):
                client.post("/api/v1/settings/mode", json={"mode": mode}, headers=headers)
                answer = client.get("/api/v1/services").get_json()
                shown.append(next(r for r in answer["services"] if r["id"] == "suricata"))
            return shown
        see.ctx = ctx
        return see

    def test_a_failed_service_is_not_working_in_both(self, rows):
        pro, home = rows(False, {"ActiveState": "failed", "Result": "exit-code", "ExecMainStatus": "3"})
        assert pro["engine"]["state"] == "failed" and "exit status 3" in pro["engine"]["detail"]
        assert pro["state"] == home["state"] == "unavailable"
        assert "engine" not in home and "exit status" not in str(home) and "/" not in home["summary"]

    def test_an_engine_that_goes_on_without_consent_is_named_in_both(self, rows):
        rows.ctx.withdraw_consent(actor="admin")
        pro, home = rows(True, {"ActiveState": "active"})
        assert pro["engine"]["state"] == "awaiting_consent" and pro["engine"]["capturing"] is True
        assert "running" in home["summary"] or "runs" in home["summary"], home


class TestNotice:
    """What programs outside SentryPi are told (deploy/engines/consent_guard.py)."""

    def said(self, app):
        return json.loads(app.consent_notice.path.read_text())["consent"]

    def test_it_follows_the_answer(self, boot, tmp_path):  # noqa: F811
        app = boot(consent_file=tmp_path / "notice" / "consent.json")
        assert self.said(app) is False
        app.give_consent(actor="owner")
        assert self.said(app) is True and set(json.loads(app.consent_notice.path.read_text())) == {
            "consent", "consent_version", "since"}
        app.withdraw_consent(actor="owner")
        assert self.said(app) is False
        app.settings_repo.set("onboarding", {"consent": True, "consent_version": 1})
        app = boot(T0 + 10, consent_file=tmp_path / "notice" / "consent.json")
        assert self.said(app) is False, "an answer to an earlier wording"

    def test_where_it_cannot_say_no_it_stops_saying_yes(self, boot, monkeypatch, caplog):  # noqa: F811
        app = boot()
        app.give_consent(actor="owner")
        with monkeypatch.context() as patch:
            patch.setattr(os, "replace", refuse)
            app.withdraw_consent(actor="owner")
            assert not app.consent_notice.path.exists() and "cannot tell the detection engines" in caplog.text
        app.tick(T0 + 5)
        assert self.said(app) is False


class TestLogFiles:
    def test_what_was_in_a_locked_file_is_older_than_the_consent(self, eve, monkeypatch):
        """It was read from the top once it could be read."""
        eve.write_text("old\n")
        real = type(eve).stat
        with monkeypatch.context() as patch:
            patch.setattr(type(eve), "stat", lambda self, **k: refuse() if self.name == "eve.json" else real(self, **k))
            tailer = LineTailer(eve, from_start=False)
        assert tailer.poll_lines() == []
        with eve.open("a") as fh:
            fh.write("new\n")
        assert tailer.poll_lines() == ["new"]

    def test_the_end_of_a_rotated_file_is_not_lost_when_the_new_one_is_locked(self, eve, monkeypatch):
        tailer = LineTailer(eve)
        eve.write_text("one\n")
        assert tailer.poll_lines() == ["one"]
        with eve.open("a") as fh:
            fh.write("two\n")
        eve.rename(eve.with_name("eve.json.1"))
        eve.write_text("three\n")
        real = type(eve).open
        with monkeypatch.context() as patch:
            patch.setattr(type(eve), "open",
                          lambda self, *a, **k: refuse() if self.name == "eve.json" else real(self, *a, **k))
            assert tailer.poll_lines() == ["two"]
            with pytest.raises(PermissionError):
                tailer.poll_lines()
        assert tailer.poll_lines() == ["three"]

    def test_a_long_rotated_rest_is_read_in_parts(self, eve):
        tailer = LineTailer(eve)
        tailer.max_read = 20
        eve.write_text("first\n")
        assert tailer.poll_lines() == ["first"]
        more = [f"line {n}" for n in range(10)]
        with eve.open("a") as fh:
            fh.write("\n".join(more) + "\n")
        eve.rename(eve.with_name("eve.json.1"))
        eve.write_text("new\n")
        read = [text for _ in range(12) for text in tailer.poll_lines()]
        assert read == [*more, "new"]

    def test_what_can_be_said_about_a_log(self, eve, monkeypatch):
        assert log_access(eve) == "readable"
        assert log_access(eve.with_name("nothing")) == "missing"
        assert log_access(eve.parent) == "not a file"
        monkeypatch.setattr(type(eve), "stat", refuse)
        assert log_access(eve) == "denied"

    def test_a_reader_that_does_not_get_further_is_noticed(self, eve, monkeypatch):
        now = [0.0]
        monkeypatch.setattr(engines_module.time, "monotonic", lambda: now[0])

        class Stuck(LineTailer):
            def poll_lines(self):
                return []

        class Adapter:
            stats, tailer = None, Stuck(eve)

            def start(self):
                return True

            def poll(self, now):
                return 0

            def tailers(self):
                return [self.tailer]

        engine = Engine("X", Adapter(), lambda: True)
        engine.start(0.0)
        engine.poll(0.0)
        eve.write_text("something\n")
        engine.poll(1.0)
        assert not engine.stalled
        now[0] = 61.0
        engine.poll(61.0)
        assert engine.stalled
