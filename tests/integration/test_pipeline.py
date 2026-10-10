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
