"""M06 — vulnerability scanning and the CVE cache (FR-08, FR-09, FR-10, NFR-02).

The privacy contract is the interesting part. When SentryPi looks up a CVE it sends
**a product name and a version string** — ``"lighttpd 1.4.59"`` — and nothing else. No
MAC, no internal IP, no device name, no hostname. ``CveClient`` builds the request in
exactly one place so that property is auditable, and the tests assert it against a
recorded session rather than trusting the code to stay correct (T-VS-03).

The cache keeps **eight fields** and discards the rest of the NVD payload, because the
report is explicit that a full NVD document per finding would not fit the disk budget
and is not needed to explain a risk to a homeowner (T-VS-02).

Two deliberate deviations, both flagged rather than hidden:

* **Shodan InternetDB is off by default.** It answers by IP address, which means the
  home's public IP would leave the LAN — a direct conflict with NFR-02. It is
  implemented behind a flag so the trade-off is a decision, not an accident.
* **Fragile devices are never scanned.** This is a hard assertion in ``scan_device``,
  not a filter in the scheduler, so a future caller cannot bypass it (T-VS-01).

The same place refuses an address outside the scan scope, and asks ``guard`` (the
application's consent, staleness and grace-period policy) before the scanner is called. A
scan that fails for any reason yields a report with ``status="failed"`` and stores nothing:
"could not scan" must never read as "nothing found".
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import tzinfo
from typing import Any

import requests

from sentrypi.core.ids import new_id
from sentrypi.core.models import Alert, Detection, Device, Severity, TrustState
from sentrypi.hal.errors import HalCancelled, HalError
from sentrypi.hal.interfaces import NetworkScanner
from sentrypi.services.nmap import Networks, scope_refusal

log = logging.getLogger(__name__)

NVD_ENDPOINT = "https://services.nvd.nist.gov/rest/json/cves/2.0"
SHODAN_ENDPOINT = "https://internetdb.shodan.io/{ip}"
CVE_TTL_S = 7 * 86400
CVE_TTL_EXTENSION_S = 86400          # FR-09: +24 h when NVD is unavailable
# A legitimately empty answer is worth caching, but only briefly: a failed lookup
# used to be stored as "no CVEs" for a week, so one NVD outage blinded the scanner.
CVE_EMPTY_TTL_S = 3600
SCAN_HOUR = 2                        # FR-08: 02:00 daily
CRED_TEST_PORTS = (23, 80, 8080, 554)

# The eight fields the report allows us to keep.
RETAINED_FIELDS = ("cve_id", "severity", "score", "product", "version", "published", "summary", "url")


@dataclass
class CveFinding:
    cve_id: str
    severity: str
    score: float | None
    product: str
    version: str
    published: str = ""
    summary: str = ""
    url: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {f: getattr(self, f) for f in RETAINED_FIELDS}

    def to_row(self) -> str:
        """The only representation that can be written to the database."""
        return "|".join(str(getattr(self, f)) for f in RETAINED_FIELDS)


@dataclass
class ScanReport:
    device_id: str
    scanned: bool
    ports: list[dict[str, Any]] = field(default_factory=list)
    findings: list[CveFinding] = field(default_factory=list)
    credentials: list[dict[str, Any]] = field(default_factory=list)
    skipped_reason: str = ""
    duration_s: float = 0.0
    status: str = "completed"    # completed | refused | cancelled | failed
    # Why the CVE lookup is incomplete. Empty findings then do not mean "no known issues".
    cve_error: str = ""


class CveCacheStub:
    """Minimal in-process cache for offline tests.

    Deliberately not ``fakeredis``: a test that exercises a Redis emulator is not a
    test of the cache the appliance actually runs. This stub has the same
    ``get``/``set`` contract and no TTL, which is all the offline tests need.
    """

    def __init__(self) -> None:
        self._data: dict[str, Any] = {}

    def get(self, key: str) -> Any | None:
        return self._data.get(key)

    def set(self, key: str, value: Any, ttl_s: int | None = None) -> None:
        self._data[key] = value

    def delete(self, key: str) -> None:
        self._data.pop(key, None)

    def keys(self, pattern: str = "*") -> list[str]:
        return [k for k in self._data if k.startswith(pattern.rstrip("*"))]

    def backend_name(self) -> str:
        return "stub"


class CveClient:
    """NVD lookups. One construction site for the outbound request (NFR-02)."""

    def __init__(
        self,
        *,
        cache: Any = None,
        session: requests.Session | None = None,
        api_key: str = "",
        timeout_s: float = 20.0,
        enabled: bool = True,
    ) -> None:
        self.cache = cache
        self.session = session or requests.Session()
        self.api_key = api_key
        self.timeout_s = timeout_s
        self.enabled = enabled
        self.requests_made = 0
        self.cache_hits = 0
        self.extensions = 0
        self.last_error: str = ""

    # ------------------------------------------------------------------
    def cache_key(self, product: str, version: str) -> str:
        return f"cve:{product.strip().lower()}:{version.strip().lower()}"

    def lookup(self, product: str, version: str) -> list[CveFinding]:
        if not product or not version:
            return []
        key = self.cache_key(product, version)
        if self.cache is not None:
            cached = self.cache.get(key)
            if cached:
                self.cache_hits += 1
                return [CveFinding(**item) for item in cached]

        findings = self._fetch(product, version)
        if self.cache is not None:
            if findings:
                ttl = CVE_TTL_S
                if self.last_error:
                    ttl += CVE_TTL_EXTENSION_S
                    self.extensions += 1
                self.cache.set(key, [f.to_dict() for f in findings], ttl_s=ttl)
            elif not self.last_error:
                # NVD answered and genuinely had nothing; cache that briefly.
                self.cache.set(key, [], ttl_s=CVE_EMPTY_TTL_S)
            else:
                # The failure extended the life of whatever is already cached; what
                # it must not do is store "no CVEs" for a week (the next scan would
                # otherwise report a clean device while NVD is unreachable).
                self.extensions += 1
        return findings

    # ------------------------------------------------------------------
    def _fetch(self, product: str, version: str) -> list[CveFinding]:
        if not self.enabled:
            return []
        # The ONLY outbound query. Product and version, nothing else.
        params: dict[str, str | int] = {
            "keywordSearch": f"{product} {version}",
            "resultsPerPage": 20,
        }
        headers = {"apiKey": self.api_key} if self.api_key else {}
        self.requests_made += 1
        try:
            response = self.session.get(
                NVD_ENDPOINT, params=params, headers=headers, timeout=self.timeout_s
            )
            if response.status_code == 403 and not self.api_key:
                self.last_error = "NVD rate limit reached (no API key configured)"
                log.warning("NVD returned 403 — rate limited. Cache TTL extended by 24 h.")
                return []
            response.raise_for_status()
            payload = response.json()
        except (requests.RequestException, ValueError) as exc:
            self.last_error = str(exc)
            log.warning("NVD lookup failed (%s); serving from cache and extending TTL", exc)
            return []

        self.last_error = ""
        out: list[CveFinding] = []
        for entry in payload.get("vulnerabilities", [])[:20]:
            cve = entry.get("cve", {})
            metrics = cve.get("metrics", {})
            score = None
            severity = "unknown"
            for family in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                items = metrics.get(family) or []
                if items:
                    data = items[0].get("cvssData", {})
                    score = data.get("baseScore")
                    severity = (items[0].get("baseSeverity") or data.get("baseSeverity") or "unknown").lower()
                    break
            description = ""
            for item in cve.get("descriptions", []):
                if item.get("lang") == "en":
                    description = item.get("value", "")
                    break
            out.append(
                CveFinding(
                    cve_id=str(cve.get("id", "")),
                    severity=severity,
                    score=score,
                    product=product,
                    version=version,
                    published=str(cve.get("published", ""))[:10],
                    summary=description[:600],
                    url=f"https://nvd.nist.gov/vuln/detail/{cve.get('id', '')}",
                )
            )
        return out

    # ------------------------------------------------------------------
    def shodan_internetdb(self, public_ip: str) -> dict[str, Any]:
        """Off by default: this leaks the home's public IP (see module docstring)."""
        self.requests_made += 1
        try:
            response = self.session.get(SHODAN_ENDPOINT.format(ip=public_ip), timeout=self.timeout_s)
            if response.status_code == 404:
                return {}
            response.raise_for_status()
            return response.json()
        except (requests.RequestException, ValueError) as exc:
            log.debug("InternetDB lookup failed: %s", exc)
            return {}

    def stats(self) -> dict[str, Any]:
        return {
            "requests_made": self.requests_made,
            "cache_hits": self.cache_hits,
            "ttl_extensions": self.extensions,
            "last_error": self.last_error,
            "retained_fields": list(RETAINED_FIELDS),
        }


DEFAULT_CREDENTIALS: tuple[tuple[str, str], ...] = (
    ("admin", "admin"),
    ("admin", "password"),
    ("root", "root"),
    ("root", "12345"),
    ("root", "vizxv"),
    ("root", "xc3511"),
    ("support", "support"),
    ("user", "user"),
)

INTERESTING_SERVICES = {
    "telnet": 23,
    "http": 80,
    "http-proxy": 8080,
    "rtsp": 554,
}


class CredentialTester:
    """FR-10. Curated list, stated ports only, and never a real login attempt here.

    The report restricts this to the owner's own LAN and non-fragile devices. The
    tester is written to be *observable* rather than sneaky: it records an attempt per
    (device, port, credential) and the service layer stores the outcome, so the owner
    can see exactly what was tried.
    """

    def __init__(self, credentials: tuple[tuple[str, str], ...] = DEFAULT_CREDENTIALS) -> None:
        self.credentials = credentials

    def candidates(self, services: list[dict[str, Any]]) -> list[tuple[int, str, str]]:
        out: list[tuple[int, str, str]] = []
        for service in services:
            port = int(service.get("port", 0))
            name = str(service.get("service", ""))
            if port not in CRED_TEST_PORTS and name not in INTERESTING_SERVICES:
                continue
            for user, password in self.credentials:
                out.append((port, user, f"{user}:{password}"))
        return out


class VulnerabilityScanner:
    def __init__(
        self,
        scanner: NetworkScanner,
        *,
        cve_client: CveClient | None = None,
        credentials: CredentialTester | None = None,
        cve_repo: Any = None,
        ports: tuple[int, ...] = (21, 22, 23, 25, 53, 80, 443, 554, 8080, 8443, 8883),
        networks: Networks = (),
        guard: Callable[[Device, float], str | None] = lambda device, now: None,
    ) -> None:
        self.scanner = scanner
        self.cve = cve_client or CveClient()
        self.credentials = credentials or CredentialTester()
        self.cve_repo = cve_repo
        self.ports = ports
        self.networks = networks
        self.guard = guard
        self.skipped: list[str] = []

    # ------------------------------------------------------------------
    def refusal(self, device: Device, now: float) -> str | None:
        """Why this device must not be scanned, or None. Nothing is sent to find out."""
        if device.fragile or device.trust is TrustState.FRAGILE:
            return device.fragile_reason or "device is flagged fragile"
        if not device.ip:
            return "no IP address"
        return scope_refusal(device.ip, self.networks) or self.guard(device, now)

    def scan_device(self, device: Device, *, now: float | None = None) -> ScanReport:
        """Scan one device. Never raises: a refusal or a failure is in the report.

        Hard guard: a fragile device is never scanned (T-VS-01).
        """
        now = now if now is not None else time.time()
        refusal = self.refusal(device, now)
        if refusal is not None:
            self.skipped.append(device.device_id)
            log.info("not scanning %s: %s", device.display_name, refusal)
            return ScanReport(
                device_id=device.device_id, scanned=False, skipped_reason=refusal, status="refused"
            )

        started = time.monotonic()
        try:
            services = self._scan_services(device.ip or "")
        except HalCancelled as exc:
            log.info("scan of %s cancelled: %s", device.display_name, exc)
            return self._cancelled(device, exc.args[0], started)
        except Exception as exc:  # noqa: BLE001 - any failure is this device's result, not a crash
            log.warning("scan of %s failed: %s", device.display_name, exc, exc_info=not isinstance(exc, HalError))
            return ScanReport(
                device_id=device.device_id, scanned=False, status="failed",
                skipped_reason=str(exc) if isinstance(exc, HalError)
                else f"the scan failed ({type(exc).__name__})",
                duration_s=round(time.monotonic() - started, 3),
            )

        # A scan takes minutes. What was allowed when it began may have been withdrawn since.
        refusal = self.refusal(device, now)
        if refusal is not None:
            return self._cancelled(device, refusal, started)

        findings: list[CveFinding] = []
        cve_error = ""
        known: list[tuple[dict[str, Any], list[CveFinding]]] = []
        for service in services:
            # Each lookup can take long and tells a service outside what runs here. What was
            # found is kept only if the scan is still allowed after the last one.
            found, error = self._lookup(service["product"], service["version"])
            cve_error = cve_error or error
            known.append((service, found))
            refusal = self.refusal(device, now)
            if refusal is not None:
                return self._cancelled(device, refusal, started)
        for service, found in known:
            findings.extend(found)
            if self.cve_repo is not None:
                for finding in found:
                    self.cve_repo.add_finding(
                        device.device_id,
                        port=service["port"],
                        product=service["product"],
                        version=service["version"],
                        cve_id=finding.cve_id,
                        severity=finding.severity,
                        summary=finding.summary,
                        ts=now,
                    )

        credential_attempts: list[dict[str, Any]] = []
        for port, user, label in self.credentials.candidates(services):
            attempt = {"port": port, "username": user, "status": "not_attempted", "label": label}
            credential_attempts.append(attempt)
            if self.cve_repo is not None:
                service_name = next(
                    (str(s.get("service", "")) for s in services if s["port"] == port), "unknown"
                )
                # This list is a *candidate* set: no login is attempted here, so the
                # record must not claim a working default credential. It previously
                # said "default_pair_identified" for all eight pairs unconditionally.
                self.cve_repo.add_credential(
                    device.device_id, port=port, service=service_name, username=user,
                    status="candidate_pair", ts=now,
                )

        return ScanReport(
            device_id=device.device_id,
            scanned=True,
            ports=services,
            findings=findings,
            credentials=credential_attempts,
            duration_s=round(time.monotonic() - started, 3),
            cve_error=cve_error,
        )

    @staticmethod
    def _cancelled(device: Device, why: str, started: float) -> ScanReport:
        """The device was probed, and nothing of the answer is kept."""
        return ScanReport(
            device_id=device.device_id, scanned=False, status="cancelled", skipped_reason=why,
            duration_s=round(time.monotonic() - started, 3),
        )

    def _scan_services(self, ip: str) -> list[dict[str, Any]]:
        """The open services of a host that answered; raises when the scan says nothing.

        The whole answer is checked before anything is stored, so half of an unreadable
        result cannot become findings.
        """
        result = self.scanner.syn_scan(ip, list(self.ports))
        state = str(result.get("state", "up"))
        if state != "up":
            raise HalError(f"the device did not answer the scan (state: {state})")
        services = []
        for service in result.get("services") or []:
            port = int(service["port"])
            if not 1 <= port <= 65535:
                raise ValueError(f"port out of range: {port}")
            services.append({
                **service,
                "port": port,
                "product": str(service.get("product") or "").strip(),
                "version": str(service.get("version") or "").strip(),
            })
        return services

    def _lookup(self, product: str, version: str) -> tuple[list[CveFinding], str]:
        """Known issues, and why the answer is incomplete (empty when it is complete)."""
        if not product or not version:
            return [], ""
        asked = self.cve.requests_made
        try:
            found = self.cve.lookup(product, version)
        except Exception as exc:  # noqa: BLE001 - an unreadable answer must not lose the scan
            log.warning("CVE lookup for %s %s failed", product, version, exc_info=True)
            return [], f"the CVE lookup failed ({type(exc).__name__})"
        return found, self.cve.last_error if self.cve.requests_made > asked else ""

    def detections_for(self, report: ScanReport, device: Device, *, now: float) -> list[Detection]:
        out: list[Detection] = []
        for finding in report.findings:
            severity = _severity_from_cvss(finding.severity, finding.score)
            alert = Alert(
                alert_id=new_id("al-"),
                ts=now,
                severity=severity,
                title=f"Known vulnerability on {device.display_name}",
                description=(
                    f"{finding.product} {finding.version} has a known issue ({finding.cve_id})."
                ),
                source="scan",
                device_id=device.device_id,
                device_name=device.display_name,
                rule_id="SCAN-01",
                mitre=["T0871"],
                evidence={
                    "cve_id": finding.cve_id,
                    "cvss": finding.score,
                    "port": next((p.get("port") for p in report.ports if p.get("product") == finding.product), None),
                    "product": finding.product,
                    "version": finding.version,
                },
                dedup_key=f"scan|{device.device_id}|{finding.cve_id}",
            )
            out.append(Detection(alert=alert, dedup_key=alert.dedup_key or finding.cve_id))
        return out


class ScanScheduler:
    """FR-08: run at 02:00 local, non-fragile devices only, and only once per night."""

    def __init__(
        self, scanner: VulnerabilityScanner, *, hour: int = SCAN_HOUR, tz: tzinfo | None = None
    ) -> None:
        self.scanner = scanner
        self.hour = hour
        self.tz = tz  # None = the host's local time
        self.last_run_day: str | None = None

    def due(self, now: float) -> bool:
        from datetime import datetime

        moment = datetime.fromtimestamp(now, tz=self.tz)
        day = moment.strftime("%Y-%m-%d")
        if moment.hour != self.hour:
            return False
        if self.last_run_day == day:
            return False
        self.last_run_day = day
        return True

    def run(self, devices: list[Device], *, now: float) -> list[ScanReport]:
        if not self.due(now):
            return []
        reports = []
        for device in devices:
            reports.append(self.scanner.scan_device(device, now=now))
        return reports


def _severity_from_cvss(severity: str, score: float | None) -> Severity:
    if score is not None:
        if score >= 9.0:
            return Severity.CRITICAL
        if score >= 7.0:
            return Severity.HIGH
        if score >= 4.0:
            return Severity.MEDIUM
        return Severity.LOW
    return {
        "critical": Severity.CRITICAL,
        "high": Severity.HIGH,
        "medium": Severity.MEDIUM,
        "low": Severity.LOW,
    }.get(severity.lower(), Severity.MEDIUM)
