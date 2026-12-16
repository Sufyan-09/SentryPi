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

:class:`ThreatIntelEnricher` is how the application uses these connectors: it listens
for new alerts, looks up the public addresses in their evidence on a background
thread (cached for a day, with a daily lookup budget), and attaches a short
reputation summary to the alert. Nothing is looked up unless a provider is enabled
and has an API key.
"""

from __future__ import annotations

import contextlib
import ipaddress
import logging
import queue
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import requests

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


def is_public_ip(ip: Any) -> bool:
    """True only for globally routable unicast addresses (the ones safe to look up)."""
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return addr.is_global and not addr.is_multicast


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
        # NFR-02: never send private/LAN addresses to external services. An allow-list
        # (globally routable unicast only): the old deny-list let CGNAT (100.64/10),
        # reserved and IPv4-mapped LAN addresses through.
        if not is_public_ip(ip):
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
        # Pulse names, then each pulse's own tags. (This used to append the last
        # pulse's tag *list* as one element, and raised NameError with no pulses.)
        tags: list[str] = []
        for pulse in pulse_info.get("pulses", []):
            tags.append(str(pulse.get("name", "")))
            tags.extend(str(t) for t in pulse.get("tags", []) or [])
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
        params: dict[str, str | int] = {"ipAddress": ip, "maxAgeInDays": 90}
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
            tags=[str(data["usageType"])] if data.get("usageType") else [],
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


# ---------------------------------------------------------------------------
# Alert enrichment
# ---------------------------------------------------------------------------

# Evidence keys that hold the other end of a connection. Detectors use different
# spellings (Snort and Zeek ``dst_ip``, Suricata ``dest_ip``).
EVIDENCE_IP_KEYS: tuple[str, ...] = ("src_ip", "dst_ip", "dest_ip", "remote_ip")
CACHE_TTL_S = 86_400
QUEUE_MAX = 256
MALICIOUS_SCORE = 75  # a provider score at or above this marks the address known-bad
_SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def public_ips_in(evidence: dict[str, Any] | None) -> list[str]:
    """Public addresses named in an alert's evidence, in order, without duplicates."""
    found: list[str] = []
    for key in EVIDENCE_IP_KEYS:
        value = (evidence or {}).get(key)
        if value and is_public_ip(value) and str(value) not in found:
            found.append(str(value).strip())
    return found


def summarise(ip: str, results: list[ReputationResult]) -> dict[str, Any]:
    """A compact, storable summary of every provider's answer for one address.

    Raw provider responses are left out: they are large and can carry text the
    dashboard should not render.
    """
    providers: list[dict[str, Any]] = [
        {
            "provider": r.provider,
            "score": int(r.score),
            "severity": r.severity,
            "confidence": int(r.confidence),
            "categories": [str(c) for c in (r.categories or [])][:10],
        }
        for r in results
    ]
    score = max((int(p["score"]) for p in providers), default=0)
    severity = max(
        (str(p["severity"]) for p in providers),
        key=lambda s: _SEVERITY_ORDER.get(s, 0),
        default="low",
    )
    return {
        "ip": ip,
        "score": score,
        "severity": severity,
        "malicious": score >= MALICIOUS_SCORE,
        "providers": providers,
    }


class ThreatIntelEnricher:
    """Attach reputation data to new alerts without ever slowing the pipeline.

    The pipeline publishes ``alert.new``; :meth:`on_alert` only queues the alert's
    public addresses. A worker thread does the lookups (each answer, including "no
    data", is cached for a day) and writes the summary into the alert's evidence
    under ``threat_intel``, records it in the alert's history and publishes
    ``alert.updated`` so open dashboards refresh.

    ``daily_limit`` caps provider lookups per UTC day so a noisy network cannot burn
    through a free API quota (AbuseIPDB allows 1,000 a day).
    """

    def __init__(
        self,
        manager: ThreatIntelManager,
        alerts: Any,
        bus: Any,
        *,
        cache: Any = None,
        daily_limit: int = 500,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.manager = manager
        self.alerts = alerts
        self.bus = bus
        self.cache = cache
        self.daily_limit = daily_limit
        self.clock = clock
        self._queue: queue.Queue[tuple[str, list[str]] | None] = queue.Queue(maxsize=QUEUE_MAX)
        self._thread: threading.Thread | None = None
        self._unsubscribe: Callable[[], None] | None = None
        self._quota_day = ""
        self._quota_used = 0
        self._lock = threading.Lock()
        self.stats = {
            "queued": 0, "enriched": 0, "lookups": 0, "cache_hits": 0,
            "dropped": 0, "over_limit": 0, "malicious": 0,
        }

    @property
    def enabled(self) -> bool:
        return any(c.is_available() for c in self.manager.connectors)

    # ------------------------------------------------------------------ lifecycle
    def start(self) -> None:
        """Subscribe to new alerts and start the worker. Does nothing when disabled."""
        if not self.enabled or self._thread is not None:
            return
        from sentrypi.core.events import EV_ALERT_NEW

        self._unsubscribe = self.bus.subscribe(EV_ALERT_NEW, self.on_alert)
        self._thread = threading.Thread(target=self._run, name="sentrypi-threat-intel", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        if self._unsubscribe is not None:
            self._unsubscribe()
            self._unsubscribe = None
        thread = self._thread
        if thread is not None:
            # Drop pending work: a lookup must not touch a database that is closing.
            with contextlib.suppress(queue.Empty):
                while True:
                    self._queue.get_nowait()
            with contextlib.suppress(queue.Full):
                self._queue.put_nowait(None)
            thread.join(timeout)
            self._thread = None

    # ------------------------------------------------------------------ intake
    def on_alert(self, _event: str, payload: dict[str, Any]) -> None:
        """Bus handler: queue the alert's public addresses. Never blocks."""
        alert_id = payload.get("alert_id")
        ips = public_ips_in(payload.get("evidence"))
        if not alert_id or not ips:
            return
        try:
            self._queue.put_nowait((str(alert_id), ips))
            self.stats["queued"] += 1
        except queue.Full:
            self.stats["dropped"] += 1

    def _run(self) -> None:
        while True:
            item = self._queue.get()
            if item is None:
                return
            try:
                self.enrich(*item)
            except Exception:  # noqa: BLE001 - the worker must outlive one bad alert
                log.exception("threat-intel enrichment failed for alert %s", item[0])

    # ------------------------------------------------------------------ work
    def enrich(self, alert_id: str, ips: list[str]) -> list[dict[str, Any]]:
        """Look up ``ips`` and attach what was found to the alert. Returns the summaries."""
        reports = [r for r in (self.lookup(ip) for ip in ips) if r]
        if not reports or self.alerts.get(alert_id) is None:
            return reports
        self.alerts.merge_evidence(alert_id, {"threat_intel": reports})
        worst = max(reports, key=lambda r: r["score"])
        if worst["malicious"]:
            self.stats["malicious"] += 1
        names = ", ".join(sorted({p["provider"] for r in reports for p in r["providers"]}))
        self.alerts.add_history(
            alert_id, action="enriched", actor="threat-intel", ts=self.clock(),
            detail=f"{worst['ip']} scored {worst['score']}/100 ({names})",
        )
        self.stats["enriched"] += 1
        updated = self.alerts.get(alert_id)
        if updated is not None:
            from sentrypi.core.events import EV_ALERT_UPDATED

            self.bus.publish(EV_ALERT_UPDATED, updated.to_dict())
        return reports

    def lookup(self, ip: str) -> dict[str, Any] | None:
        """Cached reputation summary for one public address, or None if nobody knows it."""
        if not is_public_ip(ip):
            return None
        key = f"threatintel:{ip}"
        if self.cache is not None:
            cached = self.cache.get(key)
            if cached is not None:
                self.stats["cache_hits"] += 1
                return cached or None  # {} caches "no provider has data"
        if not self._spend_quota():
            self.stats["over_limit"] += 1
            return None
        self.stats["lookups"] += 1
        results = self.manager.lookup_ip(ip)
        summary = summarise(ip, results) if results else {}
        if self.cache is not None:
            self.cache.set(key, summary, ttl_s=CACHE_TTL_S)
        return summary or None

    def _spend_quota(self) -> bool:
        day = time.strftime("%Y-%m-%d", time.gmtime(self.clock()))
        with self._lock:
            if day != self._quota_day:
                self._quota_day, self._quota_used = day, 0
            if self._quota_used >= self.daily_limit:
                return False
            self._quota_used += 1
            return True

    def status(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "running": self._thread is not None and self._thread.is_alive(),
            "daily_limit": self.daily_limit,
            "used_today": self._quota_used,
            "pending": self._queue.qsize(),
            **self.stats,
            "providers": self.manager.status(),
        }
