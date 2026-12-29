"""OBS-12B3A-01: a rule's own cooldown decides at every stage when its alert may repeat.

Three stages can hold an alert back: the engine does not raise it, the pipeline submits it, the
database declines to store it. An alert that is raised must be stored, for all 32 rules.
"""

from __future__ import annotations

import dataclasses
import random
from datetime import UTC

import pytest
from tests.unit.test_rules import BOUNDARY_CASES, DEV, SR_IDS

from sentrypi.core.events import EventBus
from sentrypi.core.models import Alert, Detection, Observation, Severity
from sentrypi.services.alerts.pipeline import STORE_COOLDOWN_S, AlertPipeline
from sentrypi.services.rules.engine import RuleEngine, load_rules

NIGHT = 1_699_927_200.0 + 0.25  # 02:00:00 UTC, when the night rules are awake too
COOLDOWNS = {
    "SR-01": 1800, "SR-02": 3600, "SR-03": 1800, "SR-04": 900, "SR-05": 600, "SR-06": 1800,
    "SR-07": 900, "SR-08": 1800, "SR-09": 1800, "SR-10": 3600, "SR-11": 1800, "SR-12": 1800,
    "SR-13": 900, "SR-14": 3600, "SR-15": 1800, "SR-16": 86400, "SR-17": 3600, "SR-18": 900,
    "SR-19": 900, "SR-20": 1800, "SR-21": 600, "SR-22": 3600, "SR-23": 3600, "SR-24": 900,
    "SR-25": 1800, "SR-26": 1800, "SR-27": 1800, "SR-28": 900, "SR-29": 1800, "SR-30": 1800,
    "SR-31": 3600, "SR-32": 1800,
}


def _metric(name, value):
    return Observation(kind="metric", device_id=DEV, ts=0, metric=name, value=value)


CASES = {rule: above for rule, (_below, above) in BOUNDARY_CASES.items()} | {
    "SR-03": [_metric("bytes_out", 5_000)],
    "SR-08": [Observation(kind="external_connection", device_id=DEV, ts=0, fields={"dst_ip": "8.8.8.8"})] * 51,
    "SR-17": [_metric("bytes_out", 104_857_601)],
    "SR-19": [_metric("connections", 500)],
    "SR-21": [Observation(kind="device_new", device_id=DEV, ts=0, fields={"detail": "x"})],
}


class Baseline:
    """Every device normally sends 100 bytes and opens 100 connections."""

    def baseline_median(self, *_args):
        return 100.0

    def clean_count(self, _device_id):
        return 1_000


@pytest.fixture
def start(config_dir, repos):
    """The engine and pipeline on one database; calling it again is a restart."""
    specs = load_rules(config_dir / "static_rules.yaml")

    def build():
        engine = RuleEngine(
            specs, metric_repo=Baseline(), tz=UTC,
            blocklists={"tor_exit": {"203.0.113.5"}, "firehol_level1": {"203.0.113.9"},
                        "domain_blocklist": {"evil.example.net"}},
            trust_lookup=lambda _d: "new", profile_lookup=lambda _d: frozenset({"iot", "bulb_or_sensor"}),
        )
        pipeline = AlertPipeline(alerts=repos.alerts, devices=repos.devices, bus=EventBus())

        def happens(rule_id, ts) -> tuple[bool, bool]:
            """The rule's condition is met at ``ts``: (raised by the engine, stored)."""
            for obs in CASES[rule_id]:
                engine.observe(dataclasses.replace(obs, ts=ts))
            raised = [d for d in engine.evaluate(ts) if d.alert.rule_id == rule_id]
            stored = [pipeline.submit(d, now=ts) for d in raised]
            return bool(raised), any(a is not None for a in stored)

        return happens

    return build


def rows(repos, rule_id):
    return [a.ts for a in repos.alerts.list(limit=100) if a.rule_id == rule_id]


def test_the_rules_own_durations_are_unchanged(config_dir):
    assert {s.id: s.cooldown_s for s in load_rules(config_dir / "static_rules.yaml")} == COOLDOWNS


@pytest.mark.parametrize("rule_id", SR_IDS)
class TestEveryRule:
    @pytest.mark.parametrize("early", [1, 0.001])
    def test_before_expiry_nothing_is_raised_or_stored(self, start, repos, rule_id, early):
        happens = start()
        assert happens(rule_id, NIGHT) == (True, True)
        assert happens(rule_id, NIGHT + 1) == (False, False)
        assert happens(rule_id, NIGHT + COOLDOWNS[rule_id] - early) == (False, False)
        assert rows(repos, rule_id) == [NIGHT]

    @pytest.mark.parametrize("late", [0, 0.001, 1])
    def test_from_expiry_on_it_is_raised_and_stored(self, start, repos, rule_id, late):
        happens = start()
        again = NIGHT + COOLDOWNS[rule_id] + late
        assert happens(rule_id, NIGHT) == (True, True)
        assert happens(rule_id, again) == (True, True)
        assert rows(repos, rule_id) == [again, NIGHT]


class TestAfterARestart:
    """The engine has forgotten; the database still prevents an immediate duplicate."""

    @pytest.mark.parametrize(("rule_id", "hold"), [("SR-05", 600), ("SR-04", 900), ("SR-01", 900), ("SR-16", 900)])
    def test_storage_holds_a_repeat_back(self, start, repos, rule_id, hold):
        assert start()(rule_id, NIGHT) == (True, True)
        assert start()(rule_id, NIGHT + hold - 1) == (True, False)
        assert start()(rule_id, NIGHT + hold) == (True, True)
        assert rows(repos, rule_id) == [NIGHT + hold, NIGHT]


class TestStorage:
    @staticmethod
    def alert(alert_id, ts, key="k"):
        return Alert(alert_id=alert_id, ts=ts, severity=Severity.LOW, title="t", description="", source="s",
                     dedup_key=key)

    @pytest.mark.parametrize(("apart", "stored"), [(899.999, False), (900, True), (900.001, True)])
    @pytest.mark.parametrize("direction", [1, -1])
    def test_the_boundary_is_the_same_both_ways_in_time(self, repos, apart, stored, direction):
        assert repos.alerts.insert(self.alert("a", NIGHT), cooldown_s=900)
        assert repos.alerts.insert(self.alert("b", NIGHT + direction * apart), cooldown_s=900) is stored

    def test_it_never_disagrees_with_the_engine_about_rounding(self, repos):
        rng = random.Random(16)
        for n in range(500):
            first = NIGHT + rng.random() * 1e6
            second = first + 900 + rng.choice([-1, 0, 1]) * rng.random() * 1e-6
            repos.alerts.insert(self.alert(f"a{n}", first, f"k{n}"), cooldown_s=900)
            over = not (second - first) < 900  # RuleEngine._fire
            assert repos.alerts.insert(self.alert(f"b{n}", second, f"k{n}"), cooldown_s=900) is over

    @pytest.mark.parametrize(("own", "waits"), [(None, 900), (600, 600), (900, 900), (1800, 900)])
    def test_the_pipeline_uses_the_detectors_cooldown_up_to_its_own(self, repos, own, waits):
        pipeline = AlertPipeline(alerts=repos.alerts, devices=repos.devices, bus=EventBus())

        def submit(alert_id, ts):
            detection = Detection(alert=self.alert(alert_id, ts), dedup_key="k", cooldown_s=own)
            return pipeline.submit(detection, now=ts) is not None

        assert STORE_COOLDOWN_S == 900
        assert submit("a", NIGHT) and not submit("b", NIGHT + waits - 1) and submit("c", NIGHT + waits)
