"""Service states: a part is called working only when something shows that it works."""

from __future__ import annotations

from types import SimpleNamespace as NS

import pytest

from sentrypi.services import overview
from sentrypi.services.overview import ProblemWatch, for_home, services

NOW = 1_000_000.0
OK = {"enabled": True, "running": True, "received": 5, "submitted": 1, "deduplicated": 0, "skipped": 0,
      "malformed_lines": 0, "errors": 0, "last_error": None}


def _ctx(tmp_path, *, capture=None, tick=NOW, models=(), learning=True, zeek=None, dns=None, suricata=None, snort=None, dns_on=False, zeek_on=False,
         consent=True):
    log = tmp_path / "pihole.log"
    log.touch()

    def adapter(status, **settings):
        return NS(status=lambda: NS(**{**OK, "enabled": False, **(status or {})}), settings=NS(**settings))

    return NS(
        monitoring_allowed=lambda: consent,
        capture_status=lambda: {"simulated": False, "state": "capturing", "visibility": {}, **(capture or {})},
        last_tick=tick, problems=ProblemWatch(), anomaly=NS(enabled=learning, summary=lambda: [{"ready": r} for r in models]),
        suricata=adapter({"rejected": 0, "eve_present": True, **(suricata or {})}),
        snort=adapter({"alert_log_present": True, **(snort or {})}),
        zeek=adapter({"network_events": 0, **(zeek or {})}, zeek_enabled=zeek_on, zeek_log_dir="/logs/zeek"),
        dns_security=adapter(dns, dns_security_enabled=dns_on, dns_security_log_path=str(log)))


def _sensor(name, state="ok", **more):
    return {"id": name, "name": name, "state": state, "detail": "detail", "last_alert_ts": None, **more}


def _row(ctx, sensor=None, name=None, now=NOW):
    rows = services(ctx, [sensor] if sensor else [], now)
    return next(r for r in rows if r["id"] == (name or sensor["id"]))


@pytest.mark.parametrize(("sensor", "status", "state"), [
    ({"state": "off"}, {"enabled": False}, "disabled"),
    ({"running": True}, {"enabled": True}, "operational"),
    ({"running": None}, {"enabled": True}, "unverified"),
    ({"state": "crit", "running": False}, {"enabled": True}, "unavailable"),
    ({"state": "warn", "running": True}, {"enabled": True}, "degraded"),
    ({"state": "warn", "running": True}, {"enabled": True, "eve_present": False}, "unavailable"),
    ({"running": None, "simulated": True}, {"enabled": True}, "simulated"),
])
def test_suricata_states(tmp_path, sensor, status, state):
    row = _row(_ctx(tmp_path, suricata=status), _sensor("suricata", **sensor))
    assert row["state"] == state


@pytest.mark.parametrize(("sensor", "status", "on", "state"), [
    ({"state": "off"}, {"enabled": False, "running": False}, False, "disabled"),
    ({"state": "off"}, {"enabled": False, "running": False}, True, "unavailable"),
    ({"events_5m": 3}, {"enabled": True}, True, "operational"),
    ({"state": "warn", "events_5m": 0}, {"enabled": True}, True, "unverified"),
    ({"state": "warn", "events_5m": 3}, {"enabled": True, "errors": 1}, True, "degraded"),
])
def test_zeek_states(tmp_path, sensor, status, on, state):
    row = _row(_ctx(tmp_path, zeek=status, zeek_on=on), _sensor("zeek", **sensor))
    assert row["state"] == state


def test_dns_states(tmp_path):
    def state(**status):
        return _row(_ctx(tmp_path, dns={"enabled": True, **status}, dns_on=True), name="dns")["state"]

    assert _row(_ctx(tmp_path), name="dns")["state"] == "disabled"
    assert state() == "operational"
    assert state(received=0) == "unverified"
    assert state(running=False) == "unavailable"
    ctx = _ctx(tmp_path, dns={"enabled": False}, dns_on=True)
    (tmp_path / "pihole.log").unlink()
    row = _row(ctx, name="dns")
    assert row["state"] == "unavailable", "switched on without its log is not 'off'"
    assert "no query log" in row["detail"]


@pytest.mark.parametrize(("capture", "state"), [
    ({}, "operational"), ({"visibility": {"state": "limited"}}, "degraded"), ({"state": "quiet"}, "degraded"),
    ({"state": "stopped", "error": "no such interface"}, "unavailable"), ({"simulated": True}, "simulated"),
])
def test_capture_states(tmp_path, capture, state):
    assert _row(_ctx(tmp_path, capture=capture), name="capture")["state"] == state


def test_rules_need_the_processing_rounds(tmp_path):
    rules = _sensor("rules")
    assert _row(_ctx(tmp_path), rules)["state"] == "operational"
    assert _row(_ctx(tmp_path, tick=None), rules)["state"] == "unverified"
    assert _row(_ctx(tmp_path, tick=NOW - overview.STALLED_S), rules)["state"] == "operational"
    assert _row(_ctx(tmp_path, tick=NOW - overview.STALLED_S - 1), rules)["state"] == "unavailable"


def test_learning_is_not_working(tmp_path):
    assert _row(_ctx(tmp_path), _sensor("anomaly"))["state"] == "learning"
    assert _row(_ctx(tmp_path, models=[False]), _sensor("anomaly"))["state"] == "learning"
    assert _row(_ctx(tmp_path, models=[False, True]), _sensor("anomaly"))["state"] == "operational"


def test_switched_off_learning_is_said_in_both_modes(tmp_path):
    ctx = _ctx(tmp_path, learning=False)
    rows = services(ctx, [_sensor("anomaly", "off"), _sensor("rules")], NOW)
    assert {r["id"]: r["state"] for r in rows if r["id"] in ("anomaly", "rules")} == {"anomaly": "disabled", "rules": "operational"}
    assert next(r for r in for_home(rows) if r["id"] == "anomaly")["state"] == "disabled"


@pytest.mark.parametrize("counter", ["rejected", "malformed_lines", "errors"])
def test_records_that_could_not_be_used_show_for_an_hour(tmp_path, counter):
    ctx = _ctx(tmp_path, suricata={"enabled": True, counter: 2, "last_error": "no address"})
    sensor = _sensor("suricata", running=True)
    ctx.problems.note("suricata", ctx.suricata.status(), NOW)
    row = _row(ctx, sensor, now=NOW + 10)
    assert row["state"] == "degraded"
    assert {"id": counter, "label": overview._COUNTERS[counter], "value": 2} in row["counters"]
    assert row["last_error"] == "no address"
    ctx.problems.note("suricata", ctx.suricata.status(), NOW + 3000)  # no new ones: the hour is not renewed
    later = NOW + overview.PROBLEM_WINDOW_S
    ctx.last_tick = later
    assert _row(ctx, sensor, now=later - 1)["state"] == "degraded"
    row = _row(ctx, sensor, now=later)
    assert row["state"] == "operational"
    assert any(c["value"] == 2 for c in row["counters"]), "the counter itself stays"


def test_home_gets_a_state_and_a_sentence_only(tmp_path):
    ctx = _ctx(tmp_path, suricata={"enabled": True, "rejected": 3, "last_error": "/var/log/x"})
    rows = for_home(services(ctx, [_sensor("suricata", running=True), _sensor("rules")], NOW))
    assert [r["id"] for r in rows] == ["capture", "suricata", "rules", "dns"]
    for row in rows:
        assert set(row) == {"id", "name", "state", "summary"}
        assert row["summary"]
        assert not any(word in str(row["name"]) + row["summary"] for word in ("Suricata", "/var", "3"))


def test_without_consent_nothing_is_called_working(tmp_path):
    ctx = _ctx(tmp_path, consent=False)
    rows = services(ctx, [_sensor("rules"), _sensor("suricata", running=True), _sensor("snort", "off")], NOW)
    assert {r["id"]: r["state"] for r in rows} == {
        "capture": "unavailable", "rules": "unavailable", "suricata": "unavailable", "snort": "disabled", "dns": "disabled"}
    assert "nobody has confirmed" in for_home(rows)[0]["summary"]
