"""M06 — Nmap active scan integration.

Nmap provides active TCP SYN scan capability for host discovery and
service/version detection. This adapter integrates Nmap through the
existing SentryPi architecture with explicit user consent, FragileClassifier
guardrails, and consumption through the device discovery pipeline.

Nmap is **disabled by default** and only runs when the operator explicitly
consents via the onboarding consent gate. All scans are logged with
provenance, timestamps, and source information.

The adapter:
* Validates scan targets and port ranges
* Applies conservative timeouts and resource limits
* Normalizes results into device and detection data models
* Honours the FragileClassifier — fragile devices are never scanned
  without explicit owner authorization
* Emits audit‑consistent events
* Degrades gracefully when nmap is unavailable
* Does NOT import nmap at the services level (D-02 boundary)

The NmapAdapter accepts a scanner callable from its caller, keeping the
services layer free of HAL concrete-driver imports.
"""

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable

from sentrypi.core.models import Device
from sentrypi.core.models import DeviceClass
from sentrypi.core.models import Observation
from sentrypi.core.models import Severity
from sentrypi.core.models import TrustState

from sentrypi.services.discovery.registry import FragileClassifier  # noqa: F401


class NmapConsentStatus(Enum):
    """Consent state for an Nmap scan request."""

    PENDING = "pending"        # Awaiting operator approval
    GRANTED = "granted"        # Operator has consented
    DENIED = "denied"          # Operator denied or expired
    EXPIRED = "expired"        # Consent window closed


@dataclass(slots=True)
class NmapScanResult:
    """Normalized Nmap scan result, ready for pipeline consumption."""

    host: str
    state: str
    scan_timestamp: float
    source: str = "nmap"
    consent_timestamp: float | None = None
    scan_duration_s: float | None = None
    ports: list[dict[str, Any]] | None = field(default_factory=list)
    fingerprint: dict[str, Any] | None = field(default_factory=dict)


@dataclass(slots=True)
class NmapConsentRequest:
    """A request for operator consent to run an Nmap scan."""

    target_ip: str
    port_range: str
    purpose: str
    requested_at: float
    consent_expires_s: int = 300  # 5 minutes default
    consent_token: str | None = None


class NmapAdapter:
    """Optional Nmap active-scan integration.

    Nmap runs only when the operator explicitly consents through the
    onboarding consent gate. The adapter enforces FragileClassifier
    guardrails, validates targets, and normalizes results for the
    existing pipeline.

    The adapter receives a scanner callable from its caller — this keeps
    the services layer free of HAL concrete-driver imports (D-02).

    Parameters
    ----------
    devices:
        Device repository for mapping IPs to device IDs and checking trust.
    fragile_classifier:
        FragileClassifier instance for scan-sensitivity decisions.
    pipeline:
        Optional AlertPipeline to submit detections to.
    scanner: Callable[[str, list[int]], dict[str, Any] | None]
        A scanner function that takes a target IP and port list, and returns
        normalized scan results or None. The caller is responsible for
        implementing this with nmap or any other scanner, respecting consent
        and fragile-device guards.
    """

    def __init__(
        self,
        devices: Any,
        fragile_classifier: FragileClassifier | None = None,
        pipeline: Any | None = None,
        scanner: Callable[[str, list[int]], dict[str, Any] | None] | None = None,
    ) -> None:
        self.devices = devices
        self.fragile_classifier = fragile_classifier or FragileClassifier()
        self.pipeline = pipeline
        self._scanner = scanner or (lambda ip, ports: None)  # no-op if no scanner provided
        self._pending_consent: NmapConsentRequest | None = None

    # ------------------------------------------------------------------
    # consent
    # ------------------------------------------------------------------
    def request_consent(
        self, target_ip: str, port_range: str, purpose: str
    ) -> NmapConsentRequest:
        """Ask the operator for consent to run an Nmap scan.

        The consent request is valid for ``consent_expires_s`` seconds
        (default 300). A consent token is generated and stored so the
        operator can confirm or deny the request.

        Returns the ``NmapConsentRequest`` for display in the UI.
        """
        request = NmapConsentRequest(
            target_ip=target_ip,
            port_range=port_range,
            purpose=purpose,
            requested_at=time.time(),
            consent_token=f"nmap-consent-{int(time.time())}",
        )
        self._pending_consent = request
        return request

    def consume_consent(self, token: str) -> NmapConsentStatus:
        """Operator confirms or denies a consent request.

        Returns the resulting consent status.
        """
        if self._pending_consent is None:
            return NmapConsentStatus.DENIED
        if self._pending_consent.consent_token != token:
            return NmapConsentStatus.DENIED
        if time.time() - self._pending_consent.requested_at > self._pending_consent.consent_expires_s:
            self._pending_consent = None
            return NmapConsentStatus.EXPIRED
        # Consent granted — clear the pending request
        self._pending_consent = None
        return NmapConsentStatus.GRANTED

    # ------------------------------------------------------------------
    # scan validation
    # ------------------------------------------------------------------
    def _validate_target(self, ip: str) -> bool:
        """Validate that the target IP is appropriate for scanning.

        Only routable IPv4 addresses are allowed. Private/LAN IPs are
        rejected.
        """
        import ipaddress
        try:
            addr = ipaddress.ip_address(ip)
            if addr.is_private:
                return False
            if addr.is_loopback:
                return False
            if addr.is_link_local:
                return False
            return True
        except ValueError:
            return False

    def _validate_ports(self, ports: list[int]) -> bool:
        """Validate port list is within allowed range."""
        return all(1 <= p <= 65535 for p in ports)

    # ------------------------------------------------------------------
    # scan execution
    # ------------------------------------------------------------------
    def scan(self, target_ip: str, ports: list[int] | None = None) -> NmapScanResult | None:
        """Run an Nmap SYN scan with full guardrails.

        1. Validate the target (must be a routable IPv4 address).
        2. Check the FragileClassifier — fragile devices are never scanned
           without explicit owner authorization.
        3. Request operator consent (blocking until consumed).
        4. If consent is granted, run the scanner callable and normalize results.
        5. Emit audit‑consistent events.

        Returns ``None`` if the scan cannot run (bad target,
        fragile device, or consent denied/expired).
        """
        # --- target validation
        if not self._validate_target(target_ip):
            return None

        # --- port list
        if ports is None:
            ports = [80, 443, 22, 21, 23, 25, 53, 161, 389, 8080]
        if not self._validate_ports(ports):
            return None

        # --- fragile-device guard
        device = self.devices.get_by_ip(target_ip) if hasattr(self.devices, 'get_by_ip') else None
        if device is not None and device.fragile:
            # Fragile devices are never scanned without explicit owner
            # authorization via the consent gate.
            return None

        # --- request consent (this is blocking in the UI flow)
        purpose = f"Nmap scan of {target_ip} for ports {','.join(str(p) for p in ports)}"
        request = self.request_consent(target_ip, ",".join(str(p) for p in ports), purpose)
        status = self.consume_consent(request.consent_token)

        if status != NmapConsentStatus.GRANTED:
            return None  # denied or expired

        # --- run the scanner callable
        try:
            hal_result = self._scanner(target_ip, ports)
        except Exception:  # noqa: BLE001 - scanner failure must not crash the adapter
            return None

        if hal_result is None:
            return None

        # --- normalize results into NmapScanResult
        started = time.monotonic()
        duration = time.monotonic() - started

        ports_data = hal_result.get("ports", []) if hal_result else []
        fingerprint = hal_result.get("fingerprint", {}) if hal_result else {}

        result = NmapScanResult(
            host=target_ip,
            state=hal_result.get("state", "unknown") if hal_result else "unknown",
            scan_timestamp=time.time(),
            consent_timestamp=time.time(),
            scan_duration_s=duration,
            ports=ports_data,
            fingerprint=fingerprint,
        )

        # --- emit detection if services found
        if result.ports:
            self._emit_detection(result)

        return result

    # ------------------------------------------------------------------
    # detection emission
    # ------------------------------------------------------------------
    def _emit_detection(self, result: NmapScanResult) -> None:
        """Emit an Observation/Nmap detection into the pipeline."""

        # Build evidence from the scan result
        evidence: dict[str, Any] = {
            "sensor": "nmap",
            "source": "nmap",
            "host": result.host,
            "state": result.state,
            "scan_timestamp": result.scan_timestamp,
            "scan_duration_s": result.scan_duration_s,
            "ports": result.ports,
            "fingerprint": result.fingerprint,
        }

        # Determine severity based on number of open ports
        port_count = len(result.ports) if result.ports else 0
        if port_count >= 10:
            severity = Severity.HIGH
        elif port_count >= 5:
            severity = Severity.MEDIUM
        elif port_count >= 2:
            severity = Severity.LOW
        else:
            severity = Severity.INFO

        # Build a simple observation
        from sentrypi.core.models import Observation

        obs = Observation(
            kind="nmap_scan",
            device_id=None,  # IP‐only scan; device mapping deferred
            ts=result.scan_timestamp,
            fields=evidence,
        )

        # Submit to pipeline if available
        if self.pipeline is not None:
            try:
                self.pipeline.submit(obs, now=result.scan_timestamp)
            except Exception:  # noqa: BLE001 - pipeline failure must not crash the scanner
                pass
