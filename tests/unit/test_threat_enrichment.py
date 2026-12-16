"""Threat-intel enrichment of alerts (M15 wired into the application).

No test here reaches the network: providers are replaced by a stub manager, and the
one provider-parsing test stubs ``requests.get``.
"""

from __future__ import annotations

import time

import pytest

from sentrypi.core.events import EV_ALERT_NEW, EV_ALERT_UPDATED, EventBus
from sentrypi.core.models import Alert, Severity
from sentrypi.services.threatintel import (
    AlienVaultOTXClient,
    ReputationResult,
    ThreatIntelClient,
    ThreatIntelEnricher,
    is_public_ip,
    public_ips_in,
    summarise,
)
from sentrypi.storage.cache import MemoryCache

BAD = "45.155.205.233"
GOOD = "8.8.8.8"


def _result(ip: str, score: int, provider: str = "abuseipdb") -> ReputationResult:
    return ReputationResult(
        provider=provider, ip=ip, score=score, severity="critical" if score >= 80 else "low",
        categories=[14, "scanner"], tags=[], confidence=score, source=provider,
        first_seen=None, last_seen=None, raw={"secret": "not stored"},
    )


class _Connector:
    def is_available(self) -> bool:
        return True


class StubManager:
    """Answers like ThreatIntelManager and counts calls."""

    def __init__(self, scores: dict[str, int] | None = None, available: bool = True) -> None:
        self.scores = scores or {}
        self.calls: list[str] = []
        self.connectors = [_Connector()] if available else []

    def lookup_ip(self, ip: str) -> list[ReputationResult]:
        self.calls.append(ip)
        return [_result(ip, self.scores[ip])] if ip in self.scores else []

    def status(self) -> dict:
        return {"abuseipdb": {"enabled": True}}


def _alert(repos, alert_id="al-ti", **evidence) -> Alert:
    alert = Alert(alert_id=alert_id, ts=1000.0, severity=Severity.MEDIUM, title="Outbound to blocklisted address",
                  source="rules", device_id="dev-1", rule_id="SR-07", evidence=dict(evidence),
                  dedup_key=f"k-{alert_id}")
    repos.alerts.insert(alert)
    return alert


@pytest.fixture
def bus():
    return EventBus()


def _enricher(repos, bus, manager, **kwargs) -> ThreatIntelEnricher:
    return ThreatIntelEnricher(manager, repos.alerts, bus, cache=MemoryCache(), clock=lambda: 1000.0, **kwargs)


# --------------------------------------------------------------------------- addresses
class TestWhichAddressesAreLookedUp:
    @pytest.mark.parametrize("ip", [GOOD, BAD, "2606:4700:4700::1111"])
    def test_public_addresses(self, ip):
        assert is_public_ip(ip)

    @pytest.mark.parametrize("ip", [
        "10.0.0.5", "192.168.1.20", "172.16.4.4", "100.64.1.1",  # LAN and CGNAT
        "127.0.0.1", "169.254.1.1", "224.0.0.251", "255.255.255.255",
        "192.0.2.10", "198.51.100.1",  # documentation ranges
        "::ffff:192.168.1.20", "fd00::1", "fe80::1", "not-an-ip", "",
    ])
    def test_everything_else_is_never_sent_out(self, ip):
        assert not is_public_ip(ip)

    def test_client_refuses_cgnat_which_the_old_check_let_through(self):
        class Counting(ThreatIntelClient):
            fetched: list[str] = []

            def _fetch(self, ip):
                self.fetched.append(ip)
                return None

        client = Counting("x", api_key="k", api_url="https://example.invalid", enabled=True)
        assert client.lookup_ip("100.64.0.9") is None
        assert client.lookup_ip("::ffff:10.0.0.1") is None
        assert client.fetched == []

    def test_public_ips_in_evidence_in_order_without_duplicates(self):
        evidence = {"src_ip": "192.168.1.5", "dst_ip": BAD, "dest_ip": BAD, "remote_ip": GOOD}
        assert public_ips_in(evidence) == [BAD, GOOD]
        assert public_ips_in({}) == [] and public_ips_in(None) == []


class TestProviderParsing:
    def test_otx_tags_are_flattened_and_no_pulses_is_not_an_error(self, monkeypatch):
        import sentrypi.services.threatintel as module

        class Resp:
            status_code = 200

            def __init__(self, payload):
                self._payload = payload

            def json(self):
                return self._payload

        payloads = [
            {"pulse_info": {"count": 2, "pulses": [{"name": "Botnet C2", "tags": ["mirai", "c2"]},
                                                   {"name": "Scanner", "tags": []}]}},
            {"pulse_info": {"count": 0, "pulses": []}},
        ]
        monkeypatch.setattr(module.requests, "get", lambda *a, **k: Resp(payloads.pop(0)))
        client = AlienVaultOTXClient(api_key="k", enabled=True)
        first = client.lookup_ip(BAD)
        assert first is not None and first.tags == ["Botnet C2", "mirai", "c2", "Scanner"]
        second = client.lookup_ip(GOOD)
        assert second is not None and second.tags == [] and second.score == 0

    def test_summary_keeps_the_worst_score_and_drops_raw_responses(self):
        summary = summarise(BAD, [_result(BAD, 30, "otx"), _result(BAD, 92)])
        assert summary["score"] == 92 and summary["severity"] == "critical" and summary["malicious"]
        assert "raw" not in str(summary) and summary["providers"][1]["categories"] == ["14", "scanner"]


# --------------------------------------------------------------------------- enrichment
class TestEnrichment:
    def test_a_known_bad_address_is_attached_to_the_alert(self, repos, bus):
        events = []
        bus.subscribe(EV_ALERT_UPDATED, lambda e, p: events.append(p))
        _alert(repos, src_ip="192.168.1.5", dst_ip=BAD)
        enricher = _enricher(repos, bus, StubManager({BAD: 95}))

        reports = enricher.enrich("al-ti", [BAD])

        stored = repos.alerts.get("al-ti")
        assert stored.evidence["threat_intel"] == reports
        assert stored.evidence["dst_ip"] == BAD  # the rest of the evidence is kept
        assert stored.to_dict()["known_bad_address"] is True
        assert events and events[0]["known_bad_address"] is True
        history = repos.alerts.history("al-ti")
        assert history[0]["action"] == "enriched" and "95/100" in history[0]["detail"]
        assert enricher.stats["malicious"] == 1

    def test_a_low_score_is_recorded_but_not_flagged(self, repos, bus):
        _alert(repos, dst_ip=GOOD)
        _enricher(repos, bus, StubManager({GOOD: 10})).enrich("al-ti", [GOOD])
        stored = repos.alerts.get("al-ti")
        assert stored.evidence["threat_intel"][0]["score"] == 10
        assert stored.to_dict()["known_bad_address"] is False

    def test_nothing_known_leaves_the_alert_alone(self, repos, bus):
        _alert(repos, dst_ip=GOOD)
        assert _enricher(repos, bus, StubManager()).enrich("al-ti", [GOOD]) == []
        assert "threat_intel" not in repos.alerts.get("al-ti").evidence
        assert repos.alerts.history("al-ti") == []

    def test_answers_are_cached_including_no_data(self, repos, bus):
        manager = StubManager({BAD: 90})
        enricher = _enricher(repos, bus, manager)
        for _ in range(3):
            enricher.lookup(BAD)
            enricher.lookup(GOOD)
        assert manager.calls == [BAD, GOOD]
        assert enricher.stats["cache_hits"] == 4

    def test_the_daily_budget_caps_provider_lookups(self, repos, bus):
        manager = StubManager({BAD: 90, GOOD: 5})
        enricher = _enricher(repos, bus, manager, daily_limit=1)
        assert enricher.lookup(BAD) is not None
        assert enricher.lookup(GOOD) is None
        assert manager.calls == [BAD] and enricher.stats["over_limit"] == 1
        enricher.clock = lambda: 1000.0 + 86_400  # next UTC day
        assert enricher.lookup(GOOD) is not None

    def test_alerts_with_only_lan_addresses_are_not_queued(self, repos, bus):
        enricher = _enricher(repos, bus, StubManager({BAD: 90}))
        enricher.on_alert(EV_ALERT_NEW, {"alert_id": "a", "evidence": {"src_ip": "192.168.1.9"}})
        enricher.on_alert(EV_ALERT_NEW, {"alert_id": "b", "evidence": {"dst_ip": BAD}})
        assert enricher.stats["queued"] == 1

    def test_a_full_queue_drops_instead_of_blocking(self, repos, bus, monkeypatch):
        import sentrypi.services.threatintel as module

        monkeypatch.setattr(module, "QUEUE_MAX", 1)
        enricher = _enricher(repos, bus, StubManager({BAD: 90}))
        for n in range(3):
            enricher.on_alert(EV_ALERT_NEW, {"alert_id": f"a{n}", "evidence": {"dst_ip": BAD}})
        assert enricher.stats == {**enricher.stats, "queued": 1, "dropped": 2}

    def test_the_worker_enriches_alerts_published_on_the_bus(self, repos, bus):
        alert = _alert(repos, dst_ip=BAD)
        enricher = _enricher(repos, bus, StubManager({BAD: 88}))
        enricher.start()
        try:
            bus.publish(EV_ALERT_NEW, alert.to_dict())
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline and enricher.stats["enriched"] == 0:
                time.sleep(0.02)
        finally:
            enricher.stop()
        assert repos.alerts.get("al-ti").evidence["threat_intel"][0]["ip"] == BAD
        assert enricher.status()["running"] is False

    def test_without_a_provider_nothing_starts(self, repos, bus):
        enricher = _enricher(repos, bus, StubManager(available=False))
        enricher.start()
        assert not enricher.enabled and enricher.status()["running"] is False
        enricher.stop()
