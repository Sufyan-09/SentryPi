"""DEF-14A1-01: an EVE alert must say which signature matched and whose traffic it was.

The records follow what Suricata 7.0 and 8.0 write (``output-json-alert.c``). They are
hand-written: no Suricata runs here.
"""

from __future__ import annotations

import json

import pytest
from tests.unit.test_suricata_adapter import (  # noqa: F401 - fixture reuse
    eve,
    eve_alert,
    pipeline,
    suricata_settings,
    write,
)

from sentrypi.services.suricata import SuricataAdapter

DROP = object()


def record(**changes):
    """A whole record with fields replaced or dropped; ``alert__x`` is ``alert.x``."""
    out = eve_alert()
    for name, value in changes.items():
        target, key = (out["alert"], name[7:]) if name.startswith("alert__") else (out, name)
        if value is DROP:
            del target[key]
        else:
            target[key] = value
    return out


@pytest.fixture
def read(suricata_settings, eve, pipeline, repos):  # noqa: F811
    """Write lines to eve.json, poll once: (stored alerts, adapter status)."""
    adapter = SuricataAdapter(suricata_settings, pipeline, from_start=True)
    adapter.start()

    def go(*lines):
        eve.write_text("".join((x if isinstance(x, str) else json.dumps(x)) + "\n" for x in lines),
                       encoding="utf-8")
        adapter.poll(now=100.0)
        return repos.alerts.list(limit=50), adapter.status()

    return go


INCOMPLETE = {
    "empty alert": {"alert": {}},
    "no alert": {"alert": DROP},
    "null alert": {"alert": None},
    "text alert": {"alert": "ET MALWARE"},
    "list alert": {"alert": [1]},
    "no signature_id": {"alert__signature_id": DROP},
    "null signature_id": {"alert__signature_id": None},
    "zero signature_id": {"alert__signature_id": 0},
    "negative signature_id": {"alert__signature_id": -5},
    "text signature_id": {"alert__signature_id": "abc"},
    "fractional signature_id": {"alert__signature_id": 1.5},
    "true signature_id": {"alert__signature_id": True},
    "object signature_id": {"alert__signature_id": {}},
    "object signature": {"alert__signature": {"a": 1}},
    "text severity": {"alert__severity": "high"},
    "true severity": {"alert__severity": True},
    "text gid": {"alert__gid": "x"},
    "no source": {"src_ip": DROP},
    "no destination": {"dest_ip": DROP},
    "empty source": {"src_ip": ""},
    "no addresses": {"src_ip": DROP, "dest_ip": DROP},
    "malformed source": {"src_ip": "10.10.10.999"},
    "malformed destination": {"dest_ip": "router"},
    "numeric source": {"src_ip": 168430091},
    "list source": {"src_ip": ["10.10.10.11"]},
}


class TestRefused:
    @pytest.mark.parametrize("changes", INCOMPLETE.values(), ids=INCOMPLETE)
    def test_an_incomplete_record_is_counted_and_the_next_one_stored(self, read, changes):
        alerts, status = read(record(**changes), eve_alert(sid=99, flow=2, sev=1))
        assert [(a.rule_id, a.severity.value) for a in alerts] == [("1:99", "critical")]
        assert (status.received, status.rejected, status.submitted) == (2, 1, 1)
        assert (status.errors, status.deduplicated) == (0, 0)
        assert "incomplete Suricata alert" in status.last_error

    @pytest.mark.parametrize("line", [
        '{"event_type":"alert","flow_id":' + "9" * 5000 + "}", "[" * 200_000, "{not json}", "[1,2]", '"text"', "null",
    ], ids=["5000-digit number", "deep nesting", "not JSON", "list", "text", "null"])
    def test_an_unreadable_line_does_not_cost_the_lines_around_it(self, read, line):
        alerts, status = read(eve_alert(sid=1), line, eve_alert(sid=2))
        assert {a.rule_id for a in alerts} == {"1:1", "1:2"}
        assert status.malformed_lines == 1

    def test_the_application_keeps_running(self, suricata_settings, eve, clock):  # noqa: F811
        from sentrypi.context import Application

        write(eve, [])
        app = Application(suricata_settings, clock=clock, notify=False)
        app.start()
        try:
            write(eve, [record(alert={}), eve_alert(sid=5)])
            app.tick(clock.now())
            assert [a.rule_id for a in app.alerts.list(limit=50) if a.source == "suricata"] == ["1:5"]
            assert app.status()["suricata"].rejected == 1
        finally:
            app.stop()


class TestAccepted:
    @pytest.mark.parametrize(("severity", "expected"), [
        (1, "critical"), (2, "high"), (3, "medium"), (4, "low"), (255, "low"), ("2", "high"), (DROP, "medium"),
    ])
    def test_severity_mapping(self, read, severity, expected):
        alerts, _ = read(record(alert__severity=severity))
        assert [a.severity.value for a in alerts] == [expected]

    @pytest.mark.parametrize("text", ["", None, DROP])
    def test_a_rule_without_a_message_is_named_by_its_id(self, read, text):
        alerts, _ = read(record(alert__signature=text))
        assert [a.title for a in alerts] == ["Suricata signature 1:2019401"]

    @pytest.mark.parametrize("nothing", [DROP, ""], ids=["8.0", "7.0"])
    def test_a_packet_that_is_not_ip_has_no_addresses(self, read, nothing):
        alerts, status = read(record(src_ip=nothing, dest_ip=nothing, proto=nothing, alert__signature_id=2200000))
        assert [(a.rule_id, a.device_id) for a in alerts] == [("1:2200000", None)] and not status.rejected

    def test_icmp_and_ipv6_records(self, read):
        alerts, _ = read(record(proto="ICMP", src_port=DROP, dest_port=DROP),
                         record(src_ip="fe80::1", dest_ip="2606:4700::1", alert__signature_id=2))
        assert len(alerts) == 2

    @pytest.mark.parametrize("timestamp", [float("nan"), float("inf")])
    def test_an_impossible_time_falls_back_to_now(self, read, timestamp):
        alerts, _ = read(record(timestamp=timestamp))
        assert [a.ts for a in alerts] == [100.0]

    def test_attribution_to_source_then_destination(self, read, repos):
        camera = repos.devices.ensure("AA:00:00:00:00:01", ip="192.168.1.50", ts=1.0)
        alerts, _ = read(record(), record(src_ip="203.0.113.7", dest_ip="192.168.1.50", alert__signature_id=2))
        assert {a.device_id for a in alerts} == {camera.device_id}

    def test_duplicates_are_still_suppressed(self, read):
        alerts, status = read(eve_alert(flow=1), eve_alert(flow=2))
        assert len(alerts) == 1 and (status.deduplicated, status.rejected) == (1, 0)
