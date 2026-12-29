"""DEV-16B-02: one unreadable record in a Zeek or Pi-hole/AdGuard log costs only itself."""

from __future__ import annotations

import json

import pytest

from sentrypi.clock import FrozenClock
from sentrypi.context import Application

T0 = 1_700_000_000.0
CLIENT, SERVER = "192.168.1.50", "93.184.216.34"

UNREADABLE = {
    "5000-digit number": '{"ts":' + "9" * 5000 + "}",
    "deep nesting": "[" * 200_000,
    "half a record": '{"ts": 1, "note":',
    "not JSON": "\x00\x01 garbage",
    "list": "[1, 2]",
    "text": '"text"',
    "null": "null",
}


@pytest.fixture
def boot(settings, tmp_path):
    """An appliance reading ``zeek/`` and ``pihole.log``; calling it again is a restart."""
    logs, dns = tmp_path / "zeek", tmp_path / "pihole.log"
    logs.mkdir()
    dns.touch()
    configured = settings.model_copy(update={
        "zeek_enabled": True, "zeek_log_dir": str(logs),
        "dns_security_enabled": True, "dns_security_log_path": str(dns),
    })
    running = []

    def start(ts=T0):
        if running:
            running.pop().stop()
        app = Application(configured, clock=FrozenClock(start=ts), notify=False)
        running.append(app)
        app.zeek.start()
        app.dns_security.start()
        app.logs, app.dns_log = logs, dns
        return app

    yield start
    for app in running:
        app.stop()


def append(path, *lines):
    with path.open("a", encoding="utf-8") as fh:
        fh.writelines((x if isinstance(x, str) else json.dumps(x)) + "\n" for x in lines)


def alerts(app, source):
    return [a for a in app.alerts.list(limit=50) if a.source == source]


def notice(name="Scan::Port_Scan", **changes):
    return {"ts": T0, "note": name, "msg": "m", "src": CLIENT, "dst": SERVER, **changes}


def conn(uid, **changes):
    return {"ts": T0, "uid": uid, "id.orig_h": CLIENT, "id.orig_p": 5, "id.resp_h": SERVER, "id.resp_p": 443,
            "proto": "tcp", "orig_bytes": 1, "resp_bytes": 2, **changes}


def blocked(domain, client=CLIENT):
    return [f"Aug  5 14:22:33 dnsmasq[1]: query[A] {domain} from {client}",
            f"Aug  5 14:22:33 dnsmasq[1]: gravity blocked {domain} is 0.0.0.0"]


def adguard(domain="ads.example", **changes):
    return {"T": "2026-08-05T14:22:33Z", "QH": domain, "QT": "A", "IP": CLIENT,
            "Result": {"IsFiltered": True, "Reason": 3}, **changes}


class TestZeek:
    @pytest.mark.parametrize("line", UNREADABLE.values(), ids=UNREADABLE)
    def test_records_around_an_unreadable_one_are_stored(self, boot, line):
        app = boot()
        append(app.logs / "notice.log", notice("A::One"), line, notice("A::Two"))
        append(app.logs / "conn.log", conn("C1"), line, conn("C2"))
        app.tick(T0)
        assert {a.evidence["note"] for a in alerts(app, "zeek")} == {"A::One", "A::Two"}
        assert {e["uid"] for e in app.network_events.search(kinds=["conn"])} == {"C1", "C2"}
        assert (app.zeek.status().malformed_lines, app.zeek.status().errors) == (2, 0)

    @pytest.mark.parametrize("bad", [
        {"uid": {"x": 1}}, {"id.orig_h": {"x": 1}}, {"id.orig_h": ["a"]}, {"orig_bytes": 2**70}, {"id.resp_p": 10**30},
        {"proto": ["tcp"]}, {"uid": "\ud800"},
    ], ids=repr)
    def test_a_value_the_database_cannot_hold_costs_only_that_record(self, boot, bad):
        app = boot()
        append(app.logs / "conn.log", conn("C1"), conn("C0", **bad) if "uid" not in bad else conn(**bad), conn("C2"))
        app.tick(T0)
        assert {e["uid"] for e in app.network_events.search(kinds=["conn"])} == {"C1", "C2"}
        status = app.zeek.status()
        assert (status.errors, status.network_events) == (1, 2) and status.last_error

    def test_a_batch_is_not_stored_twice_when_it_is_tried_again(self, boot):
        app = boot()
        append(app.logs / "conn.log", *(conn(f"C{n}") for n in range(20)), conn({"x": 1}))
        app.tick(T0)
        assert len(app.network_events.search(kinds=["conn"], limit=100)) == 20

    @pytest.mark.parametrize("ts", [float("nan"), float("inf"), 10**400, "nan", None, [1]])
    def test_an_impossible_time_does_not_lose_the_notice(self, boot, ts):
        app = boot()
        append(app.logs / "notice.log", notice(ts=ts))
        app.tick(T0)
        (alert,) = alerts(app, "zeek")
        assert alert.evidence["ts_source"] == "ingest_time" and 0 < alert.ts < 1e11

    def test_duplicates_are_still_suppressed(self, boot):
        app = boot()
        append(app.logs / "notice.log", notice(), UNREADABLE["5000-digit number"], notice(), notice("Other::Note"))
        app.tick(T0)
        assert len(alerts(app, "zeek")) == 2 and app.zeek.status().submitted == 2


class TestDns:
    @pytest.mark.parametrize("line", UNREADABLE.values(), ids=UNREADABLE)
    def test_records_around_an_unreadable_one_are_stored(self, boot, line):
        app = boot()
        append(app.dns_log, *blocked("one.example"), line, *blocked("two.example"), adguard("three.example"))
        app.tick(T0)
        assert {a.evidence["domain"] for a in alerts(app, "dns_security")} == {
            "one.example", "two.example", "three.example"}
        assert (app.dns_security.status().malformed_lines, app.dns_security.status().errors) == (1, 0)

    @pytest.mark.parametrize("bad", [{"QH": ["a"]}, {"QH": {"x": 1}}, {"QH": 5}, {"IP": {"x": 1}}, {"IP": 7}], ids=repr)
    def test_a_record_with_unusable_fields_makes_no_alert(self, boot, bad):
        app = boot()
        append(app.dns_log, adguard(**bad), adguard("good.example"))
        app.tick(T0)
        assert [a.evidence["domain"] for a in alerts(app, "dns_security")] == ["good.example"]
        assert app.dns_security.status().errors == 1

    def test_a_block_between_garbage_keeps_its_client(self, boot):
        query, verdict = blocked("evil.example")
        app = boot()
        append(app.dns_log, query, UNREADABLE["deep nesting"], verdict)
        app.tick(T0)
        assert [a.evidence["client_ip"] for a in alerts(app, "dns_security")] == [CLIENT]

    def test_ordinary_log_lines_are_not_called_malformed(self, boot):
        app = boot()
        append(app.dns_log, "Aug  5 14:22:33 dnsmasq[1]: forwarded a.example to 9.9.9.9",
               "Aug  5 14:22:33: reply a.example is 1.2.3.4", "", adguard(Result={}))
        app.tick(T0)
        assert app.dns_security.status().malformed_lines == 0 and not alerts(app, "dns_security")

    def test_duplicates_are_still_suppressed(self, boot):
        app = boot()
        append(app.dns_log, *blocked("evil.example"), "{broken", *blocked("evil.example"))
        app.tick(T0)
        assert len(alerts(app, "dns_security")) == 1


def test_a_restart_neither_repeats_nor_loses_anything(boot):
    bad = UNREADABLE["5000-digit number"]
    app = boot()
    append(app.logs / "conn.log", conn("C1"), bad)
    append(app.dns_log, *blocked("one.example"), bad)
    app.tick(T0)
    append(app.logs / "conn.log", bad, conn("C2"))
    append(app.dns_log, bad, *blocked("two.example"))
    app = boot(T0 + 60)
    app.tick(T0 + 60)
    assert sorted(e["uid"] for e in app.network_events.search(kinds=["conn"])) == ["C1", "C2"]
    assert sorted(a.evidence["domain"] for a in alerts(app, "dns_security")) == ["one.example", "two.example"]
