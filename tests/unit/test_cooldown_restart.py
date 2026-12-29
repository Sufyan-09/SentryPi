"""DEV-16B-03: a rule's own cooldown outlasts a restart, and never on the word of a wrong clock."""

from __future__ import annotations

import dataclasses
import sqlite3
from datetime import UTC

import pytest
from tests.unit.test_alert_cooldown import CASES, COOLDOWNS, NIGHT, Baseline
from tests.unit.test_rules import DEV, SR_IDS

from sentrypi.clock import FrozenClock
from sentrypi.context import Application
from sentrypi.core.events import EventBus
from sentrypi.core.models import Alert, Observation, Severity
from sentrypi.services.alerts.pipeline import AlertPipeline
from sentrypi.services.rules.engine import RuleEngine, load_rules

DAY = 86400


@pytest.fixture
def start(config_dir, repos):
    """The engine and pipeline on one database; calling it again is a restart."""
    specs = load_rules(config_dir / "static_rules.yaml")

    def build(last_alert=None):
        engine = RuleEngine(
            specs, metric_repo=Baseline(), tz=UTC,
            blocklists={"tor_exit": {"203.0.113.5"}, "firehol_level1": {"203.0.113.9"},
                        "domain_blocklist": {"evil.example.net"}},
            trust_lookup=lambda _d: "new", profile_lookup=lambda _d: frozenset({"iot", "bulb_or_sensor"}),
            last_alert=last_alert or (lambda key, after, until: repos.alerts.last_ts(key, after=after, until=until)),
        )
        pipeline = AlertPipeline(alerts=repos.alerts, devices=repos.devices, bus=EventBus())

        def happens(rule_id, ts, device=DEV) -> bool:
            """The rule's condition is met at ``ts``. Whether it was raised; raised means stored."""
            for obs in CASES[rule_id]:
                engine.observe(dataclasses.replace(obs, ts=ts, device_id=device))
            raised = [d for d in engine.evaluate(ts) if d.alert.rule_id == rule_id and d.alert.device_id == device]
            assert all(pipeline.submit(d, now=ts) is not None for d in raised)
            return bool(raised)

        happens.engine = engine
        return happens

    return build


@pytest.mark.parametrize("rule_id", SR_IDS)
class TestEveryRule:
    @pytest.mark.parametrize("early", [1, 0.001])
    def test_before_expiry_a_restart_changes_nothing(self, start, rule_id, early):
        assert start()(rule_id, NIGHT)
        assert not start()(rule_id, NIGHT + COOLDOWNS[rule_id] - early)

    @pytest.mark.parametrize("late", [0, 0.001, 1])
    def test_from_expiry_on_it_alerts_again(self, start, rule_id, late):
        assert start()(rule_id, NIGHT)
        assert start()(rule_id, NIGHT + COOLDOWNS[rule_id] + late)

    def test_a_restart_in_between_does_not_extend_it(self, start, rule_id):
        assert start()(rule_id, NIGHT)
        happens = start()
        assert not happens(rule_id, NIGHT + COOLDOWNS[rule_id] - 2)
        assert happens(rule_id, NIGHT + COOLDOWNS[rule_id])


class TestOnlyWhatItShould:
    def test_another_device_and_another_rule_are_not_held_back(self, start):
        assert start()("SR-01", NIGHT)
        happens = start()
        assert happens("SR-01", NIGHT + 10, device="dev-other")
        assert happens("SR-14", NIGHT + 10)

    def test_another_sources_alert_is_not_the_rules(self, start, repos):
        repos.alerts.insert(Alert(alert_id="x", ts=NIGHT, severity=Severity.LOW, title="t", description="",
                                  source="suricata", device_id=DEV, rule_id="SR-01", dedup_key="suricata|1|x"))
        assert start()("SR-01", NIGHT + 10)

    def test_the_period_still_stays_out_of_the_baseline(self, start):
        """What the engine holds back is still abnormal traffic (FR-14)."""
        assert start()("SR-01", NIGHT)
        happens = start()
        assert not happens("SR-01", NIGHT + 1000)
        assert (DEV, "SR-01") in happens.engine.ongoing

    def test_a_database_that_cannot_answer_does_not_silence_the_rule(self, start):
        def broken(*_args):
            raise sqlite3.OperationalError("disk I/O error")

        assert start(broken)("SR-04", NIGHT)

    def test_the_database_is_asked_once_not_every_second(self, start, repos):
        assert start()("SR-01", NIGHT)
        asked = []
        happens = start(lambda key, after, until: (asked.append(key), repos.alerts.last_ts(key, after=after, until=until))[1])
        for second in range(1, 20):
            assert not happens("SR-01", NIGHT + second)
        assert asked.count(f"rules|SR-01|{DEV}") == 1


class TestClock:
    @pytest.mark.parametrize("ahead", [1000, DAY, 30 * DAY])
    def test_an_alert_from_the_future_does_not_silence_the_rule(self, start, ahead):
        """The clock was ahead, and is right after the restart."""
        assert start()("SR-01", NIGHT + ahead)
        assert start()("SR-01", NIGHT)

    def test_a_clock_that_starts_wrong_and_is_corrected(self, start):
        """No battery: the machine starts in the past, then the time is set."""
        assert start()("SR-01", NIGHT)
        happens = start()
        assert happens("SR-01", NIGHT - DAY)
        happens.engine.forget_windows()  # what the application does when the clock goes back
        assert not happens("SR-01", NIGHT + 1000)
        assert happens("SR-01", NIGHT + 1800)

    def test_a_clock_set_back_while_running(self, start):
        """Alerts from before the wrong time still count; the engine forgot, the database did not."""
        happens = start()
        assert happens("SR-01", NIGHT)
        assert happens("SR-01", NIGHT + DAY)
        happens.engine.forget_windows()
        assert not happens("SR-01", NIGHT + 1000)
        assert happens("SR-01", NIGHT + 1800)


def test_the_application_connects_the_two(settings):
    """SR-01, 30 minutes, through ``Application.tick`` and a real restart."""
    burst = [Observation(kind="metric", device_id=DEV, ts=0, metric="bytes_out", value=600e6)]

    def run(ts):
        app = Application(settings, clock=FrozenClock(start=ts), notify=False)
        try:
            app.rules.observe(dataclasses.replace(burst[0], ts=ts))
            app.tick(ts)
            return [a.ts - NIGHT for a in app.alerts.list(limit=50) if a.rule_id == "SR-01"]
        finally:
            app.stop()

    assert run(NIGHT) == [0]
    assert run(NIGHT + 901) == [0]
    assert run(NIGHT + 1800) == [1800, 0]
