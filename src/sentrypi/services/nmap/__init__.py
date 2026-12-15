"""M06 — Operator-approved Nmap scans of LAN devices.

This adapter wraps an Nmap-style scanner callable with the guardrails a home network
appliance needs:

* **LAN only.** Targets must be private addresses: RFC 1918, RFC 6598 CGNAT, or IPv6
  ULA. Public, loopback, link-local, multicast and unspecified addresses are refused,
  so the appliance can never be pointed at hosts on the internet.
* **Real operator consent.** :meth:`NmapAdapter.request_consent` records a request and
  returns an unguessable token. Only an operator approving it
  (:meth:`grant_consent`, alias :meth:`consume_consent`) makes it usable, and
  :meth:`scan` runs only with an approved, unexpired, single-use token issued for
  that exact target and port list. Nothing in this module approves its own requests.
* **Fragile devices are never scanned.** A device flagged ``fragile`` or with
  ``TrustState.FRAGILE`` is refused even with consent (FR-08 hard guard).
* **No platform imports.** The scanner callable is injected by the caller (D-02), so
  this module never imports ``nmap`` or ``subprocess``.

Results are submitted to the alert pipeline as an informational ``scan`` detection.

History: the version added in ``31b3bb8`` requested and then immediately consumed its
own consent token inside :meth:`scan`, so no operator was ever involved. It refused
private addresses and accepted only public ones, which is the opposite of what a LAN
tool should do. It looked fragile devices up through a ``get_by_ip`` method the real
``DeviceRepo`` does not have, and it submitted an ``Observation`` where the pipeline
expects a ``Detection``. It was not wired into the application, so none of this was
reachable.
"""

from __future__ import annotations

import ipaddress
import logging
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from sentrypi.core.models import Alert, Detection, Device, Severity, TrustState
from sentrypi.services.discovery.registry import FragileClassifier

log = logging.getLogger(__name__)

DEFAULT_PORTS: tuple[int, ...] = (21, 22, 23, 25, 53, 80, 161, 389, 443, 8080)
MAX_PORTS = 1024
CGNAT = ipaddress.ip_network("100.64.0.0/10")

Scanner = Callable[[str, list[int]], "dict[str, Any] | None"]


class NmapConsentStatus(Enum):
    """Consent state for an Nmap scan request."""

    PENDING = "pending"        # awaiting operator decision
    GRANTED = "granted"        # operator approved; usable once
    DENIED = "denied"          # operator refused, or unknown token
    EXPIRED = "expired"        # consent window closed
    USED = "used"              # already spent on a scan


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
    """A request for operator consent to run one Nmap scan."""

    target_ip: str
    port_range: str
    purpose: str
    requested_at: float
    consent_expires_s: int = 300  # 5 minutes default
    consent_token: str | None = None
    status: NmapConsentStatus = NmapConsentStatus.PENDING
    granted_at: float | None = None


def _port_key(ports: list[int]) -> str:
    return ",".join(str(p) for p in sorted(set(ports)))


def is_lan_address(ip: str) -> bool:
    """True for private LAN addresses this appliance may scan."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified:
        return False
    if addr.version == 4 and addr in CGNAT:
        return True
    # is_private covers RFC 1918 and IPv6 ULA (fc00::/7); exclude documentation and
    # benchmarking ranges that Python also marks private but are never real LAN hosts.
    if addr.version == 4 and any(
        addr in ipaddress.ip_network(net)
        for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "198.18.0.0/15")
    ):
        return False
    return addr.is_private


class NmapAdapter:
    """Operator-approved, LAN-only active scanning.

    Parameters
    ----------
    devices:
        Device repository, used to map IPs to devices and enforce the fragile guard.
    fragile_classifier:
        FragileClassifier instance for scan-sensitivity decisions.
    pipeline:
        Optional AlertPipeline that scan results are submitted to.
    scanner:
        ``(target_ip, ports) -> dict | None``, implemented by the caller (typically
        over the HAL scanner). Never called without approved consent.
    """

    def __init__(
        self,
        devices: Any,
        fragile_classifier: FragileClassifier | None = None,
        pipeline: Any | None = None,
        scanner: Scanner | None = None,
        *,
        consent_ttl_s: int = 300,
    ) -> None:
        self.devices = devices
        self.fragile_classifier = fragile_classifier or FragileClassifier()
        self.pipeline = pipeline
        self._scanner: Scanner = scanner or (lambda ip, ports: None)
        self.consent_ttl_s = consent_ttl_s
        self._requests: dict[str, NmapConsentRequest] = {}
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ consent
    def request_consent(self, target_ip: str, port_range: str, purpose: str) -> NmapConsentRequest:
        """Record a scan request for the operator to approve; returns it for display."""
        request = NmapConsentRequest(
            target_ip=target_ip,
            port_range=port_range,
            purpose=purpose,
            requested_at=time.time(),
            consent_expires_s=self.consent_ttl_s,
            consent_token=secrets.token_urlsafe(24),
        )
        with self._lock:
            self._requests[request.consent_token or ""] = request
        log.info("nmap consent requested for %s ports %s (%s)", target_ip, port_range, purpose)
        return request

    def _expired(self, request: NmapConsentRequest, now: float) -> bool:
        return now - request.requested_at > request.consent_expires_s

    def grant_consent(self, token: str | None) -> NmapConsentStatus:
        """Operator approves a pending request. Returns the resulting status."""
        now = time.time()
        with self._lock:
            request = self._requests.get(token or "")
            if request is None:
                return NmapConsentStatus.DENIED
            if request.status is not NmapConsentStatus.PENDING:
                return request.status
            if self._expired(request, now):
                request.status = NmapConsentStatus.EXPIRED
                return request.status
            request.status = NmapConsentStatus.GRANTED
            request.granted_at = now
        log.info("nmap consent granted for %s", request.target_ip)
        return NmapConsentStatus.GRANTED

    # Backward-compatible name: "consume" was the operator's decision step.
    consume_consent = grant_consent

    def deny_consent(self, token: str | None) -> NmapConsentStatus:
        """Operator refuses a request."""
        with self._lock:
            request = self._requests.get(token or "")
            if request is None:
                return NmapConsentStatus.DENIED
            request.status = NmapConsentStatus.DENIED
        return NmapConsentStatus.DENIED

    def _spend_consent(self, token: str | None, target_ip: str, ports: list[int]) -> NmapConsentRequest | None:
        """Atomically check and use up an approved token for this exact scan."""
        now = time.time()
        with self._lock:
            request = self._requests.get(token or "")
            if request is None or request.status is not NmapConsentStatus.GRANTED:
                return None
            if self._expired(request, now):
                request.status = NmapConsentStatus.EXPIRED
                return None
            if request.target_ip != target_ip or request.port_range != _port_key(ports):
                return None  # consent was given for a different scan
            request.status = NmapConsentStatus.USED
            return request

    # ------------------------------------------------------------------ validation
    def _validate_target(self, ip: str) -> bool:
        """Only private LAN addresses may be scanned."""
        return is_lan_address(ip)

    def _validate_ports(self, ports: list[int]) -> bool:
        """Non-empty, within 1..65535, and bounded in count."""
        return 0 < len(ports) <= MAX_PORTS and all(
            isinstance(p, int) and 1 <= p <= 65535 for p in ports
        )

    def _device_for(self, ip: str) -> Device | None:
        lookup = getattr(self.devices, "get_by_ip", None)
        if callable(lookup):
            found = lookup(ip)
            return found if isinstance(found, Device) else None
        # The real DeviceRepo has no IP index; a home network is small enough to scan.
        for device in self.devices.list(limit=5000):
            if device.ip == ip:
                return device
        return None

    @staticmethod
    def _is_fragile(device: Device | None) -> bool:
        return device is not None and (device.fragile or device.trust == TrustState.FRAGILE)

    def scan_request(self, target_ip: str, ports: list[int] | None = None, purpose: str = "") -> NmapConsentRequest | None:
        """Validate a scan and record a consent request for it, or return None if refused."""
        ports = list(ports) if ports is not None else list(DEFAULT_PORTS)
        if not self._validate_target(target_ip) or not self._validate_ports(ports):
            return None
        if self._is_fragile(self._device_for(target_ip)):
            return None
        purpose = purpose or f"Nmap scan of {target_ip} for ports {_port_key(ports)}"
        return self.request_consent(target_ip, _port_key(ports), purpose)

    # ------------------------------------------------------------------ scan
    def scan(
        self, target_ip: str, ports: list[int] | None = None, *, consent_token: str | None = None
    ) -> NmapScanResult | None:
        """Run one approved scan.

        Returns ``None`` without touching the network when the target is not a LAN
        address, the port list is invalid, the device is fragile, or ``consent_token``
        is not an approved, unexpired, unused token for exactly this target and ports.
        """
        ports = list(ports) if ports is not None else list(DEFAULT_PORTS)
        if not self._validate_target(target_ip):
            log.warning("nmap refused: %s is not a private LAN address", target_ip)
            return None
        if not self._validate_ports(ports):
            return None
        device = self._device_for(target_ip)
        if self._is_fragile(device):
            log.info("nmap refused: %s is a fragile device", target_ip)
            return None
        consent = self._spend_consent(consent_token, target_ip, ports)
        if consent is None:
            log.warning("nmap refused: no approved consent for %s ports %s", target_ip, _port_key(ports))
            return None

        started = time.monotonic()
        try:
            hal_result = self._scanner(target_ip, ports)
        except Exception:  # noqa: BLE001 - scanner failure must not crash the adapter
            log.exception("nmap scanner failed for %s", target_ip)
            return None
        duration = time.monotonic() - started
        if hal_result is None:
            return None

        result = NmapScanResult(
            host=target_ip,
            state=str(hal_result.get("state", "unknown")),
            scan_timestamp=time.time(),
            consent_timestamp=consent.granted_at,
            scan_duration_s=duration,
            ports=list(hal_result.get("ports", []) or []),
            fingerprint=dict(hal_result.get("fingerprint", {}) or {}),
        )
        if result.ports:
            self._emit_detection(result, device)
        return result

    # ------------------------------------------------------------------ emission
    @staticmethod
    def _severity_for(port_count: int) -> Severity:
        if port_count >= 10:
            return Severity.HIGH
        if port_count >= 5:
            return Severity.MEDIUM
        if port_count >= 2:
            return Severity.LOW
        return Severity.INFO

    def _emit_detection(self, result: NmapScanResult, device: Device | None = None) -> Detection:
        """Submit an informational scan detection to the pipeline (if any) and return it."""
        ports = result.ports or []
        dedup = f"nmap|{result.host}|{','.join(sorted(str(p.get('port')) for p in ports))}"
        alert = Alert(
            alert_id=f"nmap-{int(result.scan_timestamp)}-{secrets.token_hex(4)}",
            ts=result.scan_timestamp,
            severity=self._severity_for(len(ports)),
            title=f"{len(ports)} open service(s) found on {device.display_name if device else result.host}",
            source="scan",
            device_id=device.device_id if device else None,
            device_name=device.display_name if device else None,
            description="Operator-approved Nmap scan found services listening on this device.",
            evidence={
                "sensor": "nmap",
                "host": result.host,
                "state": result.state,
                "scan_duration_s": result.scan_duration_s,
                "consent_timestamp": result.consent_timestamp,
                "ports": ports,
                "fingerprint": result.fingerprint,
            },
            dedup_key=dedup,
        )
        detection = Detection(alert=alert, dedup_key=dedup)
        if self.pipeline is not None:
            try:
                self.pipeline.submit(detection, now=result.scan_timestamp)
            except Exception:  # noqa: BLE001 - pipeline failure must not crash the scanner
                log.exception("pipeline rejected nmap result for %s", result.host)
        return detection
