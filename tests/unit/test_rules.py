"""M07 — the static rules: the report's 21 (T-SR-01…T-SR-21) and SentryPi's own.

Two levels of test:

* **Structural** — every rule is well-formed, has a severity, and has either a MITRE
  technique or an explicit "not a technique" marker.
* **Behavioural** — for each rule, an observation set *just below* the threshold
  produces nothing, and one *at* the threshold produces exactly one alert with the
  severity the report specifies. Then a second qualifying tick produces nothing, which
  is the cooldown.

This is the parametrised table the blueprint asks for (T-SR-01…21), written as data
rather than as near-identical functions.
"""

from __future__ import annotations

import pytest

from sentrypi.core.models import Observation, Severity
from sentrypi.services.rules.engine import RuleEngine, load_rules

SR_IDS = [f"SR-{i:02d}" for i in range(1, 33)]

# Blueprint section 8.2: the report's rule number -> severity.
REPORT_SEVERITIES = {
    1: "high", 2: "medium", 3: "medium", 4: "critical", 5: "info", 6: "high", 7: "critical",
    8: "high", 9: "high", 10: "medium", 11: "high", 12: "critical", 13: "high", 14: "high",
    15: "critical", 16: "medium", 17: "medium", 18: "high", 19: "info", 20: "high", 21: "medium",
}
# Report rule -> (window, threshold) where the report gives a number.
REPORT_THRESHOLDS = {
    1: (3600, 500 * 1024 * 1024), 2: (3600, 5), 3: (600, 200), 8: (300, 20), 10: (60, 100),
    12: (3600, 500), 14: (60, 10), 16: (60, 10), 17: (60, 50), 20: (600, 30),
}


@pytest.fixture(scope="module")
def specs(config_dir):
    return load_rules(config_dir / "static_rules.yaml")


@pytest.fixture
def engine(specs, repos):
    return RuleEngine(
        specs,
        metric_repo=repos.metrics,
        blocklists={"tor_exit": {"203.0.113.5"}, "firehol_level1": {"203.0.113.9"},
                    "domain_blocklist": {"evil.example.net"}},
        trust_lookup=lambda device_id: "verified",
        device_name_lookup=lambda device_id: "test-device",
        profile_lookup=lambda device_id: frozenset({"iot", "bulb_or_sensor"}),
    )


def fire(engine, observations, now):
    for obs in observations:
        engine.observe(obs)
    return engine.evaluate(now)


NOW = 1_700_000_000.0
DEV = "dev-test"


class TestRuleSetIsComplete:
    def test_all_rules_are_loaded(self, specs):
        assert [s.id for s in specs] == SR_IDS

    def test_every_report_rule_is_implemented_once_with_its_severity(self, specs):
        implemented = [(s.report_rule, s.severity.value) for s in specs if s.report_rule]
        assert sorted(implemented) == sorted(REPORT_SEVERITIES.items())

    def test_report_thresholds_are_not_silently_changed(self, specs):
        actual = {s.report_rule: (s.window_s, s.distinct_threshold or s.threshold)
                  for s in specs if s.report_rule in REPORT_THRESHOLDS}
        assert actual == REPORT_THRESHOLDS

    def test_every_rule_has_a_boundary_case_or_its_own_tests(self, specs):
        elsewhere = {"SR-03", "SR-08", "SR-17", "SR-19", "SR-21"}
        assert set(BOUNDARY_CASES) | elsewhere == {s.id for s in specs}

    def test_every_rule_has_a_description_and_severity(self, specs):
        for spec in specs:
            assert spec.description, f"{spec.id} has no description"
            assert isinstance(spec.severity, Severity)

    def test_every_rule_is_mapped_or_explicitly_unmapped(self, specs, config_dir):
        """T-MT-01: no rule may ship without a deliberate MITRE decision."""
        from sentrypi.services.alerts.mitre import MitreMapper

        mapper = MitreMapper(config_dir / "mitre_map.yaml")
        declared = {s.id: list(s.mitre) for s in specs}
        mapper.verify_coverage(SR_IDS, declared)  # raises if any rule is unaccounted for

    def test_declared_techniques_all_exist_in_the_map(self, specs, config_dir):
        from sentrypi.services.alerts.mitre import MitreMapper

        mapper = MitreMapper(config_dir / "mitre_map.yaml")
        unknown = sorted({t for s in specs for t in s.mitre if t not in mapper.techniques})
        assert unknown == [], f"rules reference techniques not present in mitre_map.yaml: {unknown}"

    def test_rule_ids_are_unique(self, specs):
        assert len({s.id for s in specs}) == len(specs)


# rule id -> (observations that are just below, observations that are at/over)
def _metric(name, value, ts=NOW):
    return Observation(kind="metric", device_id=DEV, ts=ts, metric=name, value=value)


def _contact(dport, dst_ip, *, external=False, lan=False):
    return Observation(kind="port_contact", device_id=DEV, ts=NOW,
                       fields={"dport": dport, "dst_ip": dst_ip, "external": external, "lan": lan})


def _resumed(silence_s, burst_bytes):
    return Observation(kind="traffic_resumed", device_id=DEV, ts=NOW,
                       fields={"silence_s": silence_s, "burst_bytes": burst_bytes})


BOUNDARY_CASES = {
    # SR-01 500 MB/hour
    "SR-01": ([_metric("bytes_out", 524_287_000)], [_metric("bytes_out", 524_288_001)]),
    # SR-02 2 GB/hour
    "SR-02": ([_metric("bytes_in", 2_147_483_000)], [_metric("bytes_in", 2_147_483_649)]),
    # SR-04 any contact to 23/4444/6667/31337
    "SR-04": (
        [Observation(kind="port_contact", device_id=DEV, ts=NOW, fields={"dport": 22})],
        [Observation(kind="port_contact", device_id=DEV, ts=NOW, fields={"dport": 23})],
    ),
    # SR-05 any new device after the grace period
    "SR-05": (
        [],
        [Observation(kind="device_new", device_id=DEV, ts=NOW, fields={"detail": "x"})],
    ),
    # SR-06 contact with a Tor exit node
    "SR-06": (
        [Observation(kind="external_contact", device_id=DEV, ts=NOW, fields={"dst_ip": "203.0.113.6"})],
        [Observation(kind="external_contact", device_id=DEV, ts=NOW, fields={"dst_ip": "203.0.113.5"})],
    ),
    # SR-07 contact with a blocklisted host
    "SR-07": (
        [Observation(kind="external_contact", device_id=DEV, ts=NOW, fields={"dst_ip": "198.51.100.1"})],
        [Observation(kind="external_contact", device_id=DEV, ts=NOW, fields={"dst_ip": "203.0.113.9"})],
    ),
    # SR-09 more than 20 distinct destinations, however many attempts
    "SR-09": (
        [Observation(kind="port_contact", device_id=DEV, ts=NOW, fields={"dst_ip": f"203.0.113.{i % 20 + 1}"})
         for i in range(99)],
        [Observation(kind="port_contact", device_id=DEV, ts=NOW, fields={"dst_ip": f"203.0.113.{i + 1}"})
         for i in range(21)],
    ),
    # SR-10 200 DNS queries in ten minutes
    "SR-10": ([_metric("dns_queries", 200)], [_metric("dns_queries", 201)]),
    # SR-11 more than five long DNS labels (threshold 5, comparator >)
    "SR-11": (
        [Observation(kind="dns_query", device_id=DEV, ts=NOW, fields={"dns_name": "a" * 10 + ".example.net"})
         for _ in range(20)],
        [Observation(kind="dns_query", device_id=DEV, ts=NOW, fields={"dns_name": "a" * 60 + ".example.net"})
         for _ in range(6)],
    ),
    # SR-12 500 distinct contacts/hour
    "SR-12": ([_metric("distinct_contacts", 500)], [_metric("distinct_contacts", 501)]),
    # SR-13 20 inbound probes/minute
    "SR-13": (
        [Observation(kind="inbound_probe", device_id=DEV, ts=NOW, fields={"dport": 1000 + i})
         for i in range(20)],
        [Observation(kind="inbound_probe", device_id=DEV, ts=NOW, fields={"dport": 1000 + i})
         for i in range(21)],
    ),
    # SR-14 cleartext protocol use
    "SR-14": (
        [Observation(kind="port_contact", device_id=DEV, ts=NOW, fields={"dport": 443})],
        [Observation(kind="port_contact", device_id=DEV, ts=NOW, fields={"dport": 21})],
    ),
    # SR-15 DNS lookup of a blocklisted domain
    "SR-15": (
        [Observation(kind="dns_query", device_id=DEV, ts=NOW, fields={"dns_name": "good.example.net"})],
        [Observation(kind="dns_query", device_id=DEV, ts=NOW, fields={"dns_name": "evil.example.net"})],
    ),
    # SR-16 a verified device goes quiet
    "SR-16": (
        [],
        [Observation(kind="device_silent", device_id=DEV, ts=NOW, fields={"detail": "quiet"})],
    ),
    # SR-18 10 refused connections in a minute
    "SR-18": (
        [Observation(kind="connection_refused", device_id=DEV, ts=NOW, fields={"dport": 80})
         for _ in range(10)],
        [Observation(kind="connection_refused", device_id=DEV, ts=NOW, fields={"dport": 80})
         for _ in range(11)],
    ),
    # SR-20 an ARP identity conflict
    "SR-20": (
        [],
        [Observation(kind="arp_conflict", device_id=DEV, ts=NOW,
                     fields={"ip": "192.168.50.1", "mac_a": "AA:BB:CC:DD:EE:01",
                             "mac_b": "AA:BB:CC:DD:EE:02", "contested": True})],
    ),
    # SR-22 bulb or sensor, more than 5 addresses in an hour
    "SR-22": ([_metric("distinct_contacts", 5)], [_metric("distinct_contacts", 6)]),
    # SR-23 file sharing with another home device; the same port on the internet is not it
    "SR-23": ([_contact(445, "8.8.8.8", external=True)], [_contact(445, "192.168.1.9", lan=True)]),
    # SR-24 100 pings a minute
    "SR-24": ([_metric("icmp_packets", 100)], [_metric("icmp_packets", 101)]),
    # SR-25 mail to an outside server; a mail server at home is fine
    "SR-25": ([_contact(25, "192.168.1.9", lan=True)], [_contact(25, "8.8.8.8", external=True)]),
    # SR-26 the same address over 500 times; 600 connections to two addresses are not that
    "SR-26": (
        [_contact(443, f"8.8.8.{i % 2}", external=True) for i in range(600)],
        [_contact(443, "8.8.8.8", external=True) for _ in range(501)],
    ),
    # SR-27 SSH from a smart-home device
    "SR-27": ([_contact(443, "8.8.8.8", external=True)], [_contact(22, "8.8.8.8", external=True)]),
    # SR-28 large UDP packets to more than 10 addresses
    "SR-28": (
        [Observation(kind="udp_large", device_id=DEV, ts=NOW, fields={"dst_ip": f"8.8.8.{i % 10}"})
         for i in range(50)],
        [Observation(kind="udp_large", device_id=DEV, ts=NOW, fields={"dst_ip": f"8.8.8.{i}"})
         for i in range(11)],
    ),
    # SR-29 50 open connections: a level, so samples are not added up
    "SR-29": ([_metric("open_connections", 50)] * 3, [_metric("open_connections", 51)]),
    # SR-30 UPnP to the internet
    "SR-30": (
        [Observation(kind="external_contact", device_id=DEV, ts=NOW, fields={"dst_ip": "8.8.8.8", "dport": 443})],
        [Observation(kind="external_contact", device_id=DEV, ts=NOW, fields={"dst_ip": "8.8.8.8", "dport": 1900})],
    ),
    # SR-31 six quiet hours, then a burst: both parts are needed
    "SR-31": (
        [_resumed(21_599, 50_000_000), _resumed(90_000, 4_999_999)],
        [_resumed(21_600, 5_000_000)],
    ),
    # SR-32 more than 30 different names; repeats do not count
    "SR-32": (
        [Observation(kind="dns_query", device_id=DEV, ts=NOW, fields={"dns_name": f"n{i % 30}.example.net"})
         for i in range(90)],
        [Observation(kind="dns_query", device_id=DEV, ts=NOW, fields={"dns_name": f"n{i}.example.net"})
         for i in range(31)],
    ),
}


class TestRuleBoundaries:
    @pytest.mark.parametrize("rule_id", sorted(BOUNDARY_CASES))
    def test_just_below_threshold_is_silent(self, engine, rule_id, frozen_time):
        below, _above = BOUNDARY_CASES[rule_id]
        detections = fire(engine, below, frozen_time)
        assert [d for d in detections if d.alert.rule_id == rule_id] == []

    @pytest.mark.parametrize("rule_id", sorted(BOUNDARY_CASES))
    def test_at_or_over_threshold_fires_once_with_the_right_severity(
        self, engine, specs, rule_id, frozen_time
    ):
        _below, above = BOUNDARY_CASES[rule_id]
        detections = fire(engine, above, frozen_time)
        hits = [d for d in detections if d.alert.rule_id == rule_id]
        assert len(hits) == 1, f"{rule_id} should fire exactly once, fired {len(hits)}"
        expected = next(s.severity for s in specs if s.id == rule_id)
        assert hits[0].alert.severity is expected

    @pytest.mark.parametrize("rule_id", sorted(BOUNDARY_CASES))
    def test_cooldown_suppresses_an_immediate_second_alert(self, engine, rule_id, frozen_time):
        _below, above = BOUNDARY_CASES[rule_id]
        first = [d for d in fire(engine, above, frozen_time) if d.alert.rule_id == rule_id]
        assert len(first) == 1
        second = [d for d in fire(engine, [], frozen_time + 1) if d.alert.rule_id == rule_id]
        assert second == [], f"{rule_id} fired again inside its cooldown"


class TestRuleClassification:
    def test_sr04_is_critical(self, specs):
        assert next(s for s in specs if s.id == "SR-04").severity is Severity.CRITICAL

    def test_sr01_is_high(self, specs):
        assert next(s for s in specs if s.id == "SR-01").severity is Severity.HIGH

    def test_sr21_is_medium_and_time_boxed(self, specs):
        sr21 = next(s for s in specs if s.id == "SR-21")
        assert sr21.severity is Severity.MEDIUM
        assert sr21.hours == (0, 1, 2, 3, 4)

    def test_only_quiet_period_rules_have_no_technique(self, specs):
        unmapped = sorted(s.id for s in specs if not s.mitre)
        assert unmapped == ["SR-16", "SR-31"]


class TestInertRulesAreVisible:
    def test_a_rule_missing_its_blocklist_reports_skipped_not_silent(self, specs, repos):
        """A security control that is quietly off is worse than one that is visibly off."""
        engine = RuleEngine(specs, metric_repo=repos.metrics, blocklists={}, trust_lookup=lambda _d: "verified")
        engine.observe(
            Observation(kind="external_contact", device_id=DEV, ts=NOW, fields={"dst_ip": "203.0.113.5"})
        )
        engine.evaluate(NOW)
        assert "SR-06" in engine.skipped
        assert "tor_exit" in engine.skipped["SR-06"]
        described = {item["id"]: item for item in engine.describe()}
        assert described["SR-06"]["status"] == "inert"

    def test_supplying_the_blocklist_activates_the_rule(self, specs, repos):
        engine = RuleEngine(specs, metric_repo=repos.metrics, blocklists={}, trust_lookup=lambda _d: "verified")
        engine.evaluate(NOW)
        assert "SR-06" in engine.skipped
        engine.set_blocklist("tor_exit", {"203.0.113.5"})
        engine.observe(
            Observation(kind="external_contact", device_id=DEV, ts=NOW, fields={"dst_ip": "203.0.113.5"})
        )
        fired = [d for d in engine.evaluate(NOW) if d.alert.rule_id == "SR-06"]
        assert len(fired) == 1


class TestTimeBoxedRules:
    def test_sr17_only_fires_overnight(self, engine, frozen_time):
        from datetime import datetime

        night = datetime(2023, 11, 15, 2, 30).timestamp()
        day = datetime(2023, 11, 15, 14, 30).timestamp()
        obs = [_metric("bytes_out", 200_000_000, ts=night)]
        assert [d for d in fire(engine, obs, night) if d.alert.rule_id == "SR-17"]

        engine._last_fired.clear()  # noqa: SLF001 - testing the gate, not the cooldown
        day_obs = [_metric("bytes_out", 200_000_000, ts=day)]
        assert [d for d in fire(engine, day_obs, day) if d.alert.rule_id == "SR-17"] == []


    def test_sr21_only_fires_between_midnight_and_five(self, engine, frozen_time):
        from datetime import datetime

        for hour, expected in ((3, ["SR-21"]), (14, [])):
            at = datetime(2023, 11, 15, hour, 30).timestamp()
            engine._last_fired.clear()  # noqa: SLF001 - testing the gate, not the cooldown
            obs = [Observation(kind="device_new", device_id=DEV, ts=at, fields={})]
            assert [d.alert.rule_id for d in fire(engine, obs, at) if d.alert.rule_id == "SR-21"] == expected


class TestDeviceScopedRules:
    @pytest.mark.parametrize("rule_id", ["SR-22", "SR-27"])
    def test_report_iot_rules_leave_other_devices_alone(self, specs, rule_id, frozen_time):
        engine = RuleEngine(specs, profile_lookup=lambda _d: frozenset())
        hits = fire(engine, BOUNDARY_CASES[rule_id][1], frozen_time)
        assert rule_id not in {d.alert.rule_id for d in hits}

    def test_sr08_needs_an_unreviewed_device_and_many_contacts(self, specs, frozen_time):
        contacts = [Observation(kind="external_connection", device_id=DEV, ts=NOW,
                                fields={"dst_ip": "8.8.8.8"})
                    for _ in range(51)]
        for trust, count, expected in (("unknown", 51, True), ("unknown", 50, False), ("verified", 51, False)):
            engine = RuleEngine(specs, trust_lookup=lambda _d, t=trust: t)
            hits = {d.alert.rule_id for d in fire(engine, contacts[:count], frozen_time)}
            assert ("SR-08" in hits) is expected, (trust, count)


class TestBaselineRules:
    def _seed_baseline(self, repos, value=1_000.0):
        """A real device row plus 30 clean hourly snapshots above the minimum sample count."""
        from sentrypi.core.models import MetricSnapshot

        device = repos.devices.ensure("B8:27:EB:11:22:33")
        for i in range(30):
            repos.metrics.upsert(MetricSnapshot(device.device_id, NOW - 86400 + i * 60, bytes_out=value))
        return device

    def test_sr03_needs_a_real_baseline_before_it_fires(self, specs, repos, frozen_time):
        engine = RuleEngine(specs, metric_repo=repos.metrics, trust_lookup=lambda _d: "verified")
        # 10x trigger with no history: nothing to compare against, so nothing fires.
        hits = [d for d in fire(engine, [_metric("bytes_out", 50_000)], frozen_time)
                if d.alert.rule_id == "SR-03"]
        assert hits == []

    def test_sr03_fires_against_a_learned_baseline(self, specs, repos, frozen_time):
        device = self._seed_baseline(repos)
        engine = RuleEngine(specs, metric_repo=repos.metrics, trust_lookup=lambda _d: "verified")
        observe = Observation(
            kind="metric", device_id=device.device_id, ts=frozen_time,
            metric="bytes_out", value=100_000,
        )
        hits = [d for d in fire(engine, [observe], frozen_time) if d.alert.rule_id == "SR-03"]
        assert len(hits) == 1
        assert hits[0].alert.evidence["baseline"] == 1_000.0
        assert hits[0].alert.device_id == device.device_id

    def test_sr03_stays_quiet_on_normal_volume(self, specs, repos, frozen_time):
        device = self._seed_baseline(repos)
        engine = RuleEngine(specs, metric_repo=repos.metrics, trust_lookup=lambda _d: "verified")
        observe = Observation(
            kind="metric", device_id=device.device_id, ts=frozen_time,
            metric="bytes_out", value=2_000,
        )
        hits = [d for d in fire(engine, [observe], frozen_time) if d.alert.rule_id == "SR-03"]
        assert hits == []


    def test_sr19_fires_on_three_times_the_usual_connection_rate(self, specs, repos, frozen_time):
        from sentrypi.core.models import MetricSnapshot

        device = repos.devices.ensure("B8:27:EB:11:22:33")
        for i in range(30):
            repos.metrics.upsert(MetricSnapshot(device.device_id, NOW - 86400 + i * 60, connections=25))
        for count, expected in ((75, []), (76, ["SR-19"])):
            engine = RuleEngine(specs, metric_repo=repos.metrics)
            obs = Observation(kind="metric", device_id=device.device_id, ts=frozen_time,
                              metric="connections", value=count)
            hits = [d.alert.rule_id for d in fire(engine, [obs], frozen_time)]
            assert [h for h in hits if h == "SR-19"] == expected


class TestBlocklistMatching:
    """M15 feeds are a mix of single addresses and CIDR networks.

    Regression: matching was a set-membership test on the raw string, so the
    FireHOL network list (SR-07) could never match a real destination.
    """

    @staticmethod
    def _spec():
        from sentrypi.services.rules.engine import RuleSpec

        return RuleSpec(
            id="SR-07", name="blocklisted", type="event", severity=Severity.CRITICAL,
            match={"kind": "external_contact", "dst_ip_in": "$firehol_level1"},
            window_s=3600, threshold=0, requires=("firehol_level1",),
        )

    @staticmethod
    def _contact(ip: str):
        return Observation(
            kind="external_contact", device_id=DEV, ts=NOW,
            fields={"dst_ip": ip, "dport": 443},
        )

    def test_a_cidr_entry_matches_an_address_inside_it(self):
        engine = RuleEngine([self._spec()], blocklists={"firehol_level1": {"1.2.3.0/24"}})
        engine.observe(self._contact("1.2.3.4"))
        assert [d.alert.rule_id for d in engine.evaluate(NOW + 1)] == ["SR-07"]

    def test_a_cidr_entry_does_not_match_an_address_outside_it(self):
        engine = RuleEngine([self._spec()], blocklists={"firehol_level1": {"1.2.3.0/24"}})
        engine.observe(self._contact("1.2.4.4"))
        assert engine.evaluate(NOW + 1) == []

    def test_an_exact_address_still_matches(self):
        engine = RuleEngine([self._spec()], blocklists={"firehol_level1": {"203.0.113.9"}})
        engine.observe(self._contact("203.0.113.9"))
        assert [d.alert.rule_id for d in engine.evaluate(NOW + 1)] == ["SR-07"]

    def test_a_refreshed_blocklist_reindexes_its_networks(self):
        engine = RuleEngine([self._spec()], blocklists={"firehol_level1": {"203.0.113.9"}})
        engine.set_blocklist("firehol_level1", {"198.51.100.0/24"})
        engine.observe(self._contact("198.51.100.7"))
        assert [d.alert.rule_id for d in engine.evaluate(NOW + 1)] == ["SR-07"]


class TestWindowBounds:
    """The engine must not accumulate an unbounded history in RAM."""

    def test_metric_observations_stay_out_of_the_event_windows(self, specs):
        engine = RuleEngine(specs)
        for i in range(50):
            engine.observe(
                Observation(kind="metric", device_id=DEV, ts=NOW + i,
                            metric="bytes_out", value=1.0)
            )
        assert not any(key[0] == "metric" for key in engine._event_windows)

    def test_volume_rules_count_every_packet_of_a_busy_hour(self, specs):
        """One entry per packet hit the cap after 30 MB, so 500 MB was never reached."""
        engine = RuleEngine(specs)
        packets = 360_000  # 100 a second for an hour, 540 MB
        for i in range(packets):
            engine.observe(
                Observation(kind="metric", device_id=DEV, ts=NOW + i / 100,
                            metric="bytes_out", value=1500.0)
            )
        assert engine.recent_values(DEV, "bytes_out", NOW + 3600, 3600) == packets * 1500
        assert "SR-01" in {d.alert.rule_id for d in engine.evaluate(NOW + 3600)}

    def test_merged_events_keep_their_count(self, specs):
        """SR-08 needs more than 50 connections; identical ones share an entry."""
        def fired(contacts):
            engine = RuleEngine(specs, trust_lookup=lambda _d: "unknown")
            for i in range(contacts):
                engine.observe(Observation(kind="external_connection", device_id=DEV, ts=NOW + i / 100,
                                           fields={"dst_ip": "198.51.100.7", "dport": 443}))
            assert all(len(w) == 1 for w in engine._event_windows.values())
            return "SR-08" in {d.alert.rule_id for d in engine.evaluate(NOW + 1)}

        assert not fired(50)
        assert fired(51)

    def test_every_window_is_capped(self, specs):
        from sentrypi.services.rules import engine as engine_module

        engine = RuleEngine(specs)
        for i in range(engine_module.MAX_WINDOW_ITEMS + 25):
            engine.observe(
                Observation(kind="device_silent", device_id=DEV, ts=NOW, fields={"n": i})
            )
        assert engine._event_windows
        assert all(
            len(window) <= engine_module.MAX_WINDOW_ITEMS
            for window in engine._event_windows.values()
        )
