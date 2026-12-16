"""Suricata eve.json ingestion (services/suricata).

Fixtures use the real EVE schema: records are keyed by ``event_type``. The previous
adapter filtered on ``event`` and would have dropped every one of these lines; it was
also never called by the application. These tests drive it through the real
``AlertPipeline`` and, at the end, through ``Application.tick``.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sentrypi.services.suricata import SuricataAdapter


def eve_alert(sid: int = 2_019_401, flow: int = 1001, src: str = "192.168.1.50", sev: int = 2) -> dict:
    return {
        "timestamp": "2026-12-12T10:00:00.000000+0000",
        "flow_id": flow,
        "in_iface": "br0",
        "event_type": "alert",
        "src_ip": src,
        "src_port": 51515,
        "dest_ip": "203.0.113.7",
        "dest_port": 4444,
        "proto": "TCP",
        "alert": {
            "action": "allowed",
            "gid": 1,
            "signature_id": sid,
            "rev": 3,
            "signature": "ET POLICY Suspicious outbound connection",
            "category": "Potentially Bad Traffic",
            "severity": sev,
        },
    }


BENIGN = [
    {"event_type": "dns", "src_ip": "192.168.1.50", "dns": {"type": "query", "rrname": "example.com"}},
    {"event_type": "http", "src_ip": "192.168.1.50", "http": {"hostname": "example.com"}},
    {"event_type": "tls", "src_ip": "192.168.1.50", "tls": {"sni": "example.com"}},
    {"event_type": "flow", "src_ip": "192.168.1.50", "flow": {"pkts_toserver": 4}},
    {"event_type": "stats", "stats": {"uptime": 10}},
]


def write(path: Path, records: list[dict], *, partial: str = "") -> None:
    with path.open("a", encoding="utf-8") as fh:
        for record in records:
            fh.write(json.dumps(record) + "\n")
        fh.write(partial)


@pytest.fixture
def eve(tmp_path: Path) -> Path:
    return tmp_path / "eve.json"


@pytest.fixture
def suricata_settings(settings, eve):
    return settings.model_copy(update={"suricata_enabled": True, "suricata_eve_log": str(eve)})


@pytest.fixture
def pipeline(repos, settings):
    from sentrypi.core.events import EventBus
    from sentrypi.services.alerts.pipeline import AlertPipeline

    return AlertPipeline(alerts=repos.alerts, devices=repos.devices, bus=EventBus())


class TestLifecycle:
    def test_disabled_by_default_and_inert(self, settings, eve):
        write(eve, [eve_alert()])
        adapter = SuricataAdapter(settings.model_copy(update={"suricata_eve_log": str(eve)}))
        assert adapter.enabled is False
        assert adapter.start() is False
        assert adapter.poll() == 0
        assert adapter.status().running is False

    def test_enabled_without_the_file_waits_for_it(self, suricata_settings, eve, pipeline):
        adapter = SuricataAdapter(suricata_settings, pipeline, from_start=True)
        assert adapter.start() is True
        assert adapter.status().eve_present is False
        assert adapter.poll(now=1.0) == 0
        write(eve, [eve_alert()])
        assert adapter.poll(now=2.0) == 1

    def test_start_is_idempotent_and_stop_halts_reading(self, suricata_settings, eve, pipeline):
        adapter = SuricataAdapter(suricata_settings, pipeline, from_start=True)
        assert adapter.start() and adapter.start()
        adapter.stop()
        write(eve, [eve_alert()])
        assert adapter.poll() == 0

    def test_does_not_replay_history_on_restart_by_default(self, suricata_settings, eve, pipeline):
        write(eve, [eve_alert(flow=1), eve_alert(flow=2)])
        adapter = SuricataAdapter(suricata_settings, pipeline)
        adapter.start()
        assert adapter.poll(now=1.0) == 0  # pre-existing lines are history
        write(eve, [eve_alert(flow=3)])
        assert adapter.poll(now=2.0) == 1


class TestIngestion:
    def test_real_eve_alerts_become_pipeline_alerts(self, suricata_settings, eve, pipeline, repos):
        adapter = SuricataAdapter(suricata_settings, pipeline, from_start=True)
        adapter.start()
        write(eve, [eve_alert(sid=1, flow=10), eve_alert(sid=2, flow=10)])
        assert adapter.poll(now=100.0) == 2
        alerts = repos.alerts.list(limit=10)
        assert {a.source for a in alerts} == {"suricata"}
        assert {a.alert_id.rsplit("-", 1)[0] for a in alerts} == {"suri-1-10", "suri-2-10"}
        assert alerts[0].evidence["dest_port"] == 4444
        status = adapter.status()
        assert (status.received, status.submitted, status.errors) == (2, 2, 0)

    def test_benign_protocol_records_are_not_alerts(self, suricata_settings, eve, pipeline, repos):
        adapter = SuricataAdapter(suricata_settings, pipeline, from_start=True)
        adapter.start()
        write(eve, BENIGN)
        assert adapter.poll(now=1.0) == 0
        assert repos.alerts.list(limit=10) == []
        assert adapter.status().received == 0

    def test_partial_and_malformed_lines_are_tolerated(self, suricata_settings, eve, pipeline):
        adapter = SuricataAdapter(suricata_settings, pipeline, from_start=True)
        adapter.start()
        alert = json.dumps(eve_alert(sid=9, flow=77))  # distinct signature: not a dedup
        write(eve, [eve_alert(flow=76)], partial="{not json}\n" + alert[:20])
        assert adapter.poll(now=1.0) == 1
        assert adapter.status().malformed_lines == 1
        with eve.open("a", encoding="utf-8") as fh:
            fh.write(alert[20:] + "\n")  # Suricata finishes writing the line
        assert adapter.poll(now=2.0) == 1

    def test_duplicates_are_counted_not_stored_twice(self, suricata_settings, eve, pipeline):
        adapter = SuricataAdapter(suricata_settings, pipeline, from_start=True)
        adapter.start()
        write(eve, [eve_alert(flow=5)])
        assert adapter.poll(now=1.0) == 1
        write(eve, [eve_alert(flow=6)])  # same signature + source inside the cooldown
        adapter.poll(now=2.0)
        assert adapter.status().deduplicated == 1

    def test_one_bad_record_does_not_stop_the_rest(self, suricata_settings, eve):
        class Exploding:
            calls = 0

            def handle_suricata(self, record, *, now):
                self.calls += 1
                if self.calls == 1:
                    raise RuntimeError("boom")
                return type("A", (), {"ts": now})()

        adapter = SuricataAdapter(suricata_settings, Exploding(), from_start=True)
        adapter.start()
        write(eve, [eve_alert(flow=1), eve_alert(flow=2)])
        assert adapter.poll(now=1.0) == 1
        assert adapter.status().errors == 1 and "boom" in adapter.status().last_error


    def test_refire_on_the_same_flow_after_cooldown_does_not_overwrite(
        self, suricata_settings, eve, pipeline, repos
    ):
        """Regression: alert_id was signature + flow only, and alerts are stored with
        INSERT OR REPLACE, so a re-fire after the cooldown replaced the first alert."""
        adapter = SuricataAdapter(suricata_settings, pipeline, from_start=True)
        adapter.start()
        first = eve_alert(flow=77)
        later = dict(eve_alert(flow=77), timestamp="2026-12-12T11:00:00.000000+0000")
        write(eve, [first])
        assert adapter.poll(now=100.0) == 1
        stored = repos.alerts.list(limit=10)[0]
        repos.alerts.acknowledge(stored.alert_id)
        write(eve, [later])
        assert adapter.poll(now=4000.0) == 1
        alerts = repos.alerts.list(limit=10)
        assert len(alerts) == 2
        assert len({a.alert_id for a in alerts}) == 2
        kept = repos.alerts.get(stored.alert_id)
        assert kept is not None and kept.acknowledged

    def test_alerts_without_a_flow_id_never_collide(self, suricata_settings, eve, pipeline, repos):
        adapter = SuricataAdapter(suricata_settings, pipeline, from_start=True)
        adapter.start()
        records = [dict(eve_alert(src=f"192.168.1.{n}"), flow_id=None) for n in (10, 11)]
        write(eve, records)
        assert adapter.poll(now=100.0) == 2
        assert len(repos.alerts.list(limit=10)) == 2


def test_application_polls_suricata_on_tick(suricata_settings, eve, clock):
    """End to end: enabled Suricata alerts reach the alert store through Application.tick."""
    from sentrypi.context import Application

    write(eve, [])  # exists and is empty at start, so nothing is treated as history
    app = Application(suricata_settings, clock=clock, notify=False)
    app.start()
    try:
        write(eve, [eve_alert(flow=4242)])
        app.tick(clock.now())
        assert any(a.alert_id.startswith("suri-2019401-4242-") for a in app.alerts.list(limit=50))
        assert app.status()["suricata"].submitted == 1
    finally:
        app.stop()


class TestEveTimestamp:
    """Regression: EVE's ISO timestamp used to be ignored in favour of ingest time."""

    def test_alert_keeps_suricata_event_time(self, pipeline):
        from datetime import UTC, datetime

        alert = pipeline.handle_suricata(eve_alert(), now=9_999_999_999.0)
        assert alert is not None
        assert alert.ts == datetime(2026, 12, 12, 10, 0, tzinfo=UTC).timestamp()

    @pytest.mark.parametrize("value", ["", "garbage", "2026-12-12T10:00:00", None, True])
    def test_unreadable_time_falls_back_to_ingest_time(self, pipeline, value):
        alert = pipeline.handle_suricata(dict(eve_alert(), timestamp=value), now=1234.0)
        assert alert is not None
        assert alert.ts == 1234.0
