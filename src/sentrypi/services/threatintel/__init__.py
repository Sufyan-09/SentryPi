"""M15 — threat intelligence enrichment (optional sidecars).

SentryPi can enrich alerts with reputation data from external providers:

* CrowdSec — community IP reputation and local scenarios
* AlienVault OTX — threat indicator and reputation lookup
* AbuseIPDB — IP reputation confidence scores

Each connector is **opt-in** and requires an API key. Private/LAN addresses are
**never** sent to external services (NFR-02) — only public IPs observed from
the WAN side of the bridge are queried.

All connectors implement a common interface:

* ``is_enabled()`` — whether the connector is configured
* ``lookup_ip(ip)`` — returns a ReputationResult or None
* ``status()`` — read-only status for the dashboard

Failures are handled gracefully: a down or slow threat-intel provider never
blocks alert processing.
"""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass, field
from typing import Any

import requests

from sentrypi.core.ids import new_id
from sentrypi.core.models import Alert, Detection, Severity

log = logging.getLogger(__name__)

DEFAULT_TIMEOUT_S = 5.0
MAX_RETRIES = 2
RETRY_BACKOFF_S = 1.0


@dataclass(slots=True)
class ReputationResult:
    """Normalized threat-intel result from any provider."""

    provider: str
    ip: str
    score: int              # 0-100, higher = more malicious
    severity: str           # "low", "medium", "high", "critical"
    categories: list[str]   # e.g. ["scanner", "botnet", "malware"]
    tags: list[str]         # raw tags from the provider
    confidence: int         # 0-100
    source: str             # provider name for audit
    first_seen: str | None  # ISO timestamp if available
    last_seen: str | None   # ISO timestamp if available
    raw: dict[str, Any]     # raw provider response for audit

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "ip": self.ip,
            "score": self.score,
            "severity": self.severity,
            "categories": self.categories,
            "tags": self.tags,
            "confidence": self.confidence,
            "source": self.source,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "raw": self.raw,
        }


@dataclass(slots=True)
class ThreatIntelStatus:
    """Read-only status of all threat-intel connectors."""

    crowdsec: Any = field(default_factory=lambda: ThreatIntelConnectorStatus())
    otx: Any = field(default_factory=lambda: ThreatIntelConnectorStatus())
    abuseipdb: Any = field(default_factory=lambda: ThreatIntelConnectorStatus())


@dataclass(slots=True)
class ThreatIntelConnectorStatus:
    enabled: bool = False
    configured: bool = False
    reachable: bool = False
    queries: int = 0
    hits: int = 0
    errors: int = 0
    last_error: str | None = None


class ThreatIntelClient:
    """Base class for threat-intelligence connectors.

    Subclasses implement ``_fetch(ip)`` which returns a ReputationResult or None.
    All connectors share retry, timeout, and error handling.
    """

    def __init__(
        self,
        name: str,
        api_key: str,
        api_url: str,
        enabled: bool = False,
        timeout_s: float = DEFAULT_TIMEOUT_S,
    ) -> None:
        self.name = name
        self.api_key = api_key
        self.api_url = api_url
        self.enabled = enabled
        self.timeout_s = timeout_s
        self.stats = ThreatIntelConnectorStatus()
        self.stats.enabled = enabled
        self.stats.configured = bool(api_key)

    def is_available(self) -> bool:
        return self.enabled and bool(self.api_key)

    def lookup_ip(self, ip: str) -> ReputationResult | None:
        """Look up an IP address. Returns None on any failure."""
        if not self.is_available():
            return None
        # NFR-02: never send private/LAN addresses to external services.
        import ipaddress

        try:
            addr = ipaddress.ip_address(ip)
            if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast:
                return None
        except ValueError:
            return None

        for attempt in range(MAX_RETRIES + 1):
            try:
                result = self._fetch(ip)
                if result is not None:
                    self.stats.queries += 1
                    self.stats.reachable = True
                    self.stats.hits += 1
                    return result
                self.stats.queries += 1
                return None
            except requests.RequestException as exc:
                self.stats.errors += 1
                self.stats.last_error = str(exc)
                if attempt < MAX_RETRIES:
                    time.sleep(RETRY_BACKOFF_S * (attempt + 1))
                continue
            except Exception as exc:  # noqa: BLE001
                self.stats.errors += 1
                self.stats.last_error = str(exc)
                log.warning("threat-intel %s lookup failed for %s: %s", self.name, ip, exc)
                return None
        return None

    def status(self) -> ThreatIntelConnectorStatus:
        return self.stats

    # ------------------------------------------------------------------
    # subclasses implement this
    # ------------------------------------------------------------------
    def _fetch(self, ip: str) -> ReputationResult | None:
        raise NotImplementedError


class CrowdSecClient(ThreatIntelClient):
    """CrowdSec community IP reputation API."""

    def __init__(
        self,
        api_key: str = "",
        api_url: str = "https://api.crowdsec.net/v1",
        enabled: bool = False,
    ) -> None:
        super().__init__("crowdsec", api_key, api_url, enabled)

    def _fetch(self, ip: str) -> ReputationResult | None:
        headers = {"X-Api-Key": self.api_key}
        url = f"{self.api_url}/smoke/{ip}"
        try:
            resp = requests.get(url, headers=headers, timeout=self.timeout_s)
        except requests.RequestException as exc:
            raise exc  # handled by caller retry loop
        if resp.status_code == 404:
            return None  # not in CrowdSec DB
        if resp.status_code != 200:
            raise requests.RequestException(f"HTTP {resp.status_code}")
        data = resp.json()
        score = int(data.get("score", 0))
        severity = self._severity_from_score(score)
        return ReputationResult(
            provider="crowdsec",
            ip=ip,
            score=score,
            severity=severity,
            categories=data.get("categories", []),
            tags=data.get("labels", []),
            confidence=min(score * 2, 100),
            source="crowdsec",
            first_seen=data.get("first_seen"),
            last_seen=data.get("last_seen"),
            raw=data,
        )

    @staticmethod
    def _severity_from_score(score: int) -> str:
        if score >= 80:
            return "critical"
        if score >= 60:
            return "high"
        if score >= 40:
            return "medium"
        if score >= 20:
            return "low"
        return "low"


class AlienVaultOTXClient(ThreatIntelClient):
    """AlienVault OTX API v1 IP reputation lookup."""

    def __init__(
        self,
        api_key: str = "",
        api_url: str = "https://otx.alienvault.com/api/v1",
        enabled: bool = False,
    ) -> None:
        super().__init__("otx", api_key, api_url, enabled)

    def _fetch(self, ip: str) -> ReputationResult | None:
        headers = {"X-OTX-API-KEY": self.api_key}
        url = f"{self.api_url}/indicators/IPv4/{ip}/general"
        try:
            resp = requests.get(url, headers=headers, timeout=self.timeout_s)
        except requests.RequestException as exc:
            raise exc
        if resp.status_code == 404:
            return None
        if resp.status_code != 200:
            raise requests.RequestException(f"HTTP {resp.status_code}")
        data = resp.json()
        pulse_info = data.get("pulse_info", {})
        count = pulse_info.get("count", 0)
        score = min(count * 25, 100)
        severity = (
            "critical" if score >= 80
            else "high" if score >= 60
            else "medium" if score >= 40
            else "low"
        )
        tags = []
        for pulse in pulse_info.get("pulses", []):
            tags.append(pulse.get("name", ""))
        tags.append(pulse.get("tags", []))
        return ReputationResult(
            provider="otx",
            ip=ip,
            score=score,
            severity=severity,
            categories=pulse_info.get("tags", []),
            tags=tags,
            confidence=min(count * 20, 100),
            source="otx",
            first_seen=None,
            last_seen=data.get("modification_date"),
            raw=data,
        )


class AbuseIPDBClient(ThreatIntelClient):
    """AbuseIPDB IP reputation lookup."""

    def __init__(
        self,
        api_key: str = "",
        api_url: str = "https://api.abuseipdb.com/api/v2",
        enabled: bool = False,
    ) -> None:
        super().__init__("abuseipdb", api_key, api_url, enabled)

    def _fetch(self, ip: str) -> ReputationResult | None:
        headers = {
            "Key": self.api_key,
            "Accept": "application/json",
        }
        params = {"ipAddress": ip, "maxAgeInDays": 90}
        try:
            resp = requests.get(f"{self.api_url}/check", headers=headers, params=params, timeout=self.timeout_s)
        except requests.RequestException as exc:
            raise exc
        if resp.status_code == 404:
            return None
        if resp.status_code != 200:
            raise requests.RequestException(f"HTTP {resp.status_code}")
        data = resp.json().get("data", {})
        score = int(data.get("abuseConfidenceScore", 0))
        severity = (
            "critical" if score >= 90
            else "high" if score >= 70
            else "medium" if score >= 40
            else "low" if score >= 10
            else "low"
        )
        return ReputationResult(
            provider="abuseipdb",
            ip=ip,
            score=score,
            severity=severity,
            categories=data.get("categories", []),
            tags=data.get("usageType", "") and [data.get("usageType", "")],
            confidence=score,
            source="abuseipdb",
            first_seen=data.get("lastReportedAt"),
            last_seen=data.get("lastReportedAt"),
            raw=data,
        )


# ---------------------------------------------------------------------------
# Threat intel manager — orchestrates all connectors
# ---------------------------------------------------------------------------


class ThreatIntelManager:
    """Manages all threat-intelligence connectors.

    Provides a single entry point for looking up an IP across all enabled
    providers, with deduplication and severity aggregation.
    """

    def __init__(self, settings: Any, pipeline: Any = None) -> None:
        self.settings = settings
        self.pipeline = pipeline
        self.connectors: list[ThreatIntelClient] = []
        self._build_connectors()

    def _build_connectors(self) -> None:
        s = self.settings
        if getattr(s, "crowdsec_enabled", False):
            self.connectors.append(CrowdSecClient(
                api_key=getattr(s, "crowdsec_api_key", ""),
                api_url=getattr(s, "crowdsec_api_url", "https://api.crowdsec.net/v1"),
                enabled=True,
            ))
        if getattr(s, "otx_enabled", False):
            self.connectors.append(AlienVaultOTXClient(
                api_key=getattr(s, "otx_api_key", ""),
                api_url=getattr(s, "otx_api_url", "https://otx.alienvault.com/api/v1"),
                enabled=True,
            ))
        if getattr(s, "abuseipdb_enabled", False):
            self.connectors.append(AbuseIPDBClient(
                api_key=getattr(s, "abuseipdb_api_key", ""),
                api_url=getattr(s, "abuseipdb_api_url", "https://api.abuseipdb.com/api/v2"),
                enabled=True,
            ))

    def lookup_ip(self, ip: str) -> list[ReputationResult]:
        """Look up an IP across all enabled connectors.

        Returns a list of results (one per connector that has data).
        """
        results: list[ReputationResult] = []
        for connector in self.connectors:
            try:
                result = connector.lookup_ip(ip)
                if result is not None:
                    results.append(result)
            except Exception:  # noqa: BLE001
                log.exception("threat-intel %s lookup failed for %s", connector.name, ip)
        return results

    def status(self) -> dict[str, Any]:
        return {
            "crowdsec": self._status_for("crowdsec"),
            "otx": self._status_for("otx"),
            "abuseipdb": self._status_for("abuseipdb"),
        }

    def _status_for(self, name: str) -> dict[str, Any]:
        for connector in self.connectors:
            if connector.name == name:
                s = connector.status()
                return {
                    "enabled": s.enabled,
                    "configured": s.configured,
                    "reachable": s.reachable,
                    "queries": s.queries,
                    "hits": s.hits,
                    "errors": s.errors,
                    "last_error": s.last_error,
                }
        return {"enabled": False, "configured": False, "reachable": False, "queries": 0, "hits": 0, "errors": 0, "last_error": None}
