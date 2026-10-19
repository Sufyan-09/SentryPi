"""End-to-end detection pipeline (M09 / M10 / M20).

Scenario → capture → discovery → rules → alerts → MITRE mapping → plain-English
translation, using the same ``Application`` the appliance ships with. The two
extremes matter equally: the quiet scenario must produce nothing, and the exfil
scenario must produce a mapped, translated alert.
"""

from __future__ import annotations

import time

import pytest

from sentrypi.services.llm.worker import FORBIDDEN_WORDS

START = 1_700_000_000.0


@pytest.fixture
def run_scenario(settings):
    """Build an appliance per scenario, replay it, and shut them all down afterwards."""
    from sentrypi.clock import FrozenClock
    from sentrypi.context import Application
    from sentrypi.sim.scenarios import load_scenario

    apps = []

    def _run(name: str, step_s: int = 60):
        scenario = load_scenario(name)
        clock = FrozenClock(start=START)
        app = Application(settings, clock=clock, scenario=scenario, notify=False)
        app.start()
        apps.append(app)
        for offset in range(0, scenario.duration_s + 1, step_s):
            clock._frozen = START + offset  # noqa: SLF001 - the test owns the clock
            app.tick(clock.now())
        return app, scenario

    yield _run

    for app in apps:
        app.stop()


class TestScenarioReplay:
    def test_quiet_home_produces_no_alerts(self, run_scenario):
        app, _scenario = run_scenario("quiet_home")
        alerts = app.alerts.list(limit=200)
        assert alerts == [], f"a quiet home must stay quiet: {[a.rule_id for a in alerts]}"

    def test_bulb_exfil_alerts_maps_and_translates(self, run_scenario):
        app, _scenario = run_scenario("bulb_exfil")
        alerts = app.alerts.list(limit=200)
        assert alerts, "the exfil scenario must produce at least one alert"
        rule_ids = {a.rule_id for a in alerts}
        assert "SR-01" in rule_ids, f"expected the upload rule, got {rule_ids}"

        # M09: the alert carries at least one MITRE technique.
        assert any(a.mitre for a in alerts), "alerts must be mapped for the Pro view"

        # M10 / NFR-08: the template worker fills every alert with validated prose.
        deadline = time.time() + 5.0
        while time.time() < deadline:
            alerts = app.alerts.list(limit=200)
            if all(a.translation_status in {"done", "disabled"} for a in alerts):
                break
            time.sleep(0.1)
        statuses = {a.alert_id: a.translation_status for a in alerts}
        assert set(statuses.values()) <= {"done"}, f"translations pending/failed: {statuses}"

        for alert in alerts:
            text = (alert.translation or "").lower()
            assert alert.translation, f"{alert.alert_id} has no translation"
            for word in FORBIDDEN_WORDS:
                assert word not in text, f"{alert.alert_id} translation uses {word!r}"
            assert "what happened:" in text
            assert "what to do:" in text

    def test_the_mac_lookup_is_cached_and_never_caches_a_miss(self, application):
        """The tick resolves a device for every frame; that must not be a query each time."""
        device = application.devices.ensure("AA:BB:CC:DD:EE:02")
        assert application._device_id_for_mac("AA:BB:CC:DD:EE:02") == device.device_id
        assert application._device_id_for_mac("AA:BB:CC:DD:EE:02") == device.device_id
        assert application._mac_cache["AA:BB:CC:DD:EE:02"] == device.device_id

        assert application._device_id_for_mac("00:00:00:00:00:99") is None
        assert "00:00:00:00:00:99" not in application._mac_cache, (
            "a device seen later must still be discovered"
        )

    def test_two_signatures_on_one_flow_stay_two_alerts(self, repos):
        """FR-11: ``flow_id`` identifies a conversation, not a detection.

        Using it as the alert id let the second signature on a flow overwrite the
        first, so a brute-force attempt could hide behind a benign scan.
        """
        pipeline = self._pipeline(repos)
        base = {
            "flow_id": 4242, "src_ip": "192.168.50.41", "dest_ip": "8.8.8.8",
            "dest_port": 443, "proto": "TCP", "timestamp": START,
        }
        for signature_id, signature in ((2010935, "ET POLICY outbound"), (2027757, "ET MALWARE c2")):
            pipeline.handle_suricata(
                {**base, "alert": {"signature_id": signature_id, "signature": signature,
                                  "severity": 2, "category": "A Network Trojan was detected"}},
                now=START,
            )

        stored = repos.alerts.list(limit=10)
        assert len(stored) == 2, "the second signature overwrote the first"
        assert len({a.alert_id for a in stored}) == 2

    def test_a_suricata_record_without_a_flow_id_is_still_unique(self, repos):
        pipeline = self._pipeline(repos)
        for signature_id in (2010935, 2027757):
            pipeline.handle_suricata(
                {"src_ip": "192.168.50.41", "dest_ip": "8.8.8.8", "dest_port": 443,
                 "proto": "TCP", "timestamp": START,
                 "alert": {"signature_id": signature_id, "signature": "sig",
                           "severity": 3, "category": "Misc activity"}},
                now=START,
            )
        stored = repos.alerts.list(limit=10)
        assert len({a.alert_id for a in stored}) == len(stored) == 2

    @staticmethod
    def _pipeline(repos):
        from sentrypi.core.events import EventBus
        from sentrypi.services.alerts.pipeline import AlertPipeline

        return AlertPipeline(alerts=repos.alerts, devices=repos.devices, bus=EventBus())

    def test_rule_hits_contaminate_the_training_window(self, run_scenario):
        """FR-14 end to end: a fired rule marks the rows it could have poisoned."""
        app, _scenario = run_scenario("bulb_exfil")
        fired = [a for a in app.alerts.list(limit=200) if a.source == "rules"]
        if not fired:
            pytest.skip("scenario produced no static-rule alerts")
        rows = app.db.query(
            "SELECT COUNT(*) AS n FROM metric_snapshots WHERE is_contaminated = 1"
        )
        assert rows[0]["n"] > 0, (
            f"{len(fired)} rule alert(s) fired but no training row was excluded "
            "(FR-14: the window must be marked before anything else runs)"
        )
