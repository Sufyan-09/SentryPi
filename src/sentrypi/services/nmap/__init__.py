"""M06 — Operator-approved Nmap scans of LAN devices.

This adapter wraps an Nmap-style scanner callable with the guardrails a home network
appliance needs:

* **LAN only.** Targets must be unicast addresses in an explicit allow-list: RFC 1918,
  RFC 6598 CGNAT, or IPv6 ULA. Everything else (public, loopback, link-local, multicast,
  broadcast, reserved, documentation, and NAT64 prefixes that translate to the internet)
  is refused, so the appliance can never be pointed at hosts on the internet.
* **Real operator consent.** :meth:`NmapAdapter.request_consent` records a request and
  returns an unguessable token. Only an operator approving it
  (:meth:`grant_consent`, alias :meth:`consume_consent`) makes it usable, and
  :meth:`scan` runs only with an approved, unexpired, single-use token issued for
  that exact target and port list. Nothing in this module approves its own requests.
* **Fragile devices are never scanned.** A device flagged ``fragile``, with
  ``TrustState.FRAGILE``, or that :class:`FragileClassifier` judges scan-sensitive from
  its vendor, hostname, model, class or services is refused even with consent (FR-08
  hard guard). An address the appliance has not discovered as a device is refused too,
  because its fragility cannot be judged.
* **No platform imports.** The scanner callable is injected by the caller (D-02), so
  this module never imports ``nmap`` or ``subprocess``.

Results are submitted to the alert pipeline as an informational ``scan`` detection.

:class:`PortScanRuns` is the dashboard's way in: the owner asks for a scan of one
device, sees what it will do, confirms, and the scan runs on a background thread.
Each run is written to the audit log.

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
from sentrypi.hal.errors import HalCancelled
from sentrypi.services.discovery.registry import FragileClassifier
from sentrypi.services.jobs import OneAtATime

log = logging.getLogger(__name__)

DEFAULT_PORTS: tuple[int, ...] = (21, 22, 23, 25, 53, 80, 161, 389, 443, 8080)
MAX_PORTS = 1024
# Unicast ranges a home LAN uses. An allow-list, not ``is_private``: Python also calls
# broadcast, 240.0.0.0/4, 0.0.0.0/8, 192.0.0.0/24, documentation and NAT64 local-use
# (64:ff9b:1::/48, which a NAT64 gateway translates to internet hosts) "private".
LAN_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),  # RFC 6598 CGNAT
    ipaddress.ip_network("fc00::/7"),       # IPv6 unique local addresses
)
CGNAT = LAN_NETWORKS[3]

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
    """True for private LAN unicast addresses this appliance may scan."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped  # ::ffff:a.b.c.d is judged as a.b.c.d
    return any(addr in net for net in LAN_NETWORKS if net.version == addr.version)


Networks = tuple["ipaddress.IPv4Network | ipaddress.IPv6Network", ...]


def parse_scan_networks(value: str) -> Networks:
    """``"10.10.10.0/24, 192.168.1.0/24"`` as networks. Raises ``ValueError``.

    The list can only narrow what may be scanned: a network outside the private LAN ranges
    is refused, so no configuration can point the scanner at the internet.
    """
    networks = []
    for item in filter(None, (part.strip() for part in value.split(","))):
        network = ipaddress.ip_network(item)
        if not any(
            network.version == lan.version and network.subnet_of(lan)  # type: ignore[arg-type]
            for lan in LAN_NETWORKS
        ):
            raise ValueError(f"{item} is not a private LAN network")
        networks.append(network)
    return tuple(networks)


def scope_refusal(ip: str, networks: Networks = ()) -> str | None:
    """Why ``ip`` is outside the scope that may be scanned, or None when it is inside.

    Every active scan passes through this: the nightly run, ``POST /scan/run`` and the
    confirmed port scan. ``networks`` is the owner's own list; empty means every private range.
    """
    if not is_lan_address(ip):
        return f"{ip} is not a private LAN address"
    if networks:
        addr = ipaddress.ip_address(ip)
        if not any(addr in net for net in networks if net.version == addr.version):
            return f"{ip} is outside the networks set in SENTRYPI_SCAN_NETWORKS"
    return None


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
        networks: Networks = (),
    ) -> None:
        self.networks = networks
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
            self._purge(request.requested_at)
            self._requests[request.consent_token or ""] = request
        log.info("nmap consent requested for %s ports %s (%s)", target_ip, port_range, purpose)
        return request

    def _purge(self, now: float) -> None:
        """Forget requests whose consent window closed. Caller holds the lock."""
        stale = [t for t, r in self._requests.items() if self._expired(r, now)]
        for token in stale:
            del self._requests[token]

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
        """Only addresses inside the scan scope may be scanned."""
        return scope_refusal(ip, self.networks) is None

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

    def _refusal(self, device: Device | None, ip: str) -> str | None:
        """Why this target must not be scanned (FR-08), or None when it may be."""
        if device is None:
            return f"{ip} is not a discovered device, so its fragility cannot be judged"
        if device.fragile or device.trust == TrustState.FRAGILE:
            return device.fragile_reason or "flagged fragile"
        fragile, reason = self.fragile_classifier.classify(
            vendor=device.vendor,
            hostname=device.hostname,
            model=device.model,
            device_class=device.device_class,
            services=list(device.services or []),
            trust=device.trust,
        )
        return reason if fragile else None

    def refusal_reason(self, target_ip: str, ports: list[int]) -> str | None:
        """Why a scan of ``target_ip`` on ``ports`` would be refused, or None if allowed."""
        out_of_scope = scope_refusal(target_ip, self.networks)
        if out_of_scope is not None:
            return out_of_scope
        if not self._validate_ports(ports):
            return f"ports must be 1 to {MAX_PORTS} values between 1 and 65535"
        return self._refusal(self._device_for(target_ip), target_ip)

    def scan_request(self, target_ip: str, ports: list[int] | None = None, purpose: str = "") -> NmapConsentRequest | None:
        """Validate a scan and record a consent request for it, or return None if refused."""
        ports = list(ports) if ports is not None else list(DEFAULT_PORTS)
        refusal = self.refusal_reason(target_ip, ports)
        if refusal is not None:
            log.info("nmap scan request refused: %s", refusal)
            return None
        purpose = purpose or f"Nmap scan of {target_ip} for ports {_port_key(ports)}"
        return self.request_consent(target_ip, _port_key(ports), purpose)

    # ------------------------------------------------------------------ scan
    def scan(
        self, target_ip: str, ports: list[int] | None = None, *, consent_token: str | None = None,
        emit: bool = True,
    ) -> NmapScanResult | None:
        """Run one approved scan.

        Returns ``None`` without touching the network when the target is not a LAN
        address, the port list is invalid, the device is fragile, or ``consent_token``
        is not an approved, unexpired, unused token for exactly this target and ports.
        """
        ports = list(ports) if ports is not None else list(DEFAULT_PORTS)
        if not self._validate_target(target_ip):
            log.warning("nmap refused: %s", scope_refusal(target_ip, self.networks))
            return None
        if not self._validate_ports(ports):
            return None
        device = self._device_for(target_ip)
        refusal = self._refusal(device, target_ip)
        if refusal is not None:
            log.info("nmap refused for %s: %s", target_ip, refusal)
            return None
        consent = self._spend_consent(consent_token, target_ip, ports)
        if consent is None:
            log.warning("nmap refused: no approved consent for %s ports %s", target_ip, _port_key(ports))
            return None

        started = time.monotonic()
        try:
            hal_result = self._scanner(target_ip, ports)
        except HalCancelled:
            raise  # its permission ended: whoever asked must be able to say so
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
        if result.ports and emit:
            self._emit_detection(result, device)
        return result

    def report(self, result: NmapScanResult) -> None:
        """Raise the alert of a scan that was run with ``emit=False``."""
        if result.ports:
            self._emit_detection(result, self._device_for(result.host))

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


# ---------------------------------------------------------------------------
# On-demand scans from the dashboard
# ---------------------------------------------------------------------------


class PortScanRefused(Exception):
    """A port scan was refused; the message says why, in words for the owner."""


def hal_scanner(scanner: Any) -> Scanner:
    """Adapt a HAL ``NetworkScanner`` to the ``(ip, ports) -> dict`` shape used here.

    The HAL reports open services under ``services``; the adapter expects ``ports``.
    Only the ports that were asked about are kept (the mock HAL answers with a fixed
    list whatever was asked).
    """

    def scan(ip: str, ports: list[int]) -> dict[str, Any]:
        result = scanner.syn_scan(ip, list(ports))
        wanted = set(ports)
        found = [
            dict(service) for service in result.get("services", []) or []
            if int(service.get("port", 0) or 0) in wanted
        ]
        return {"state": result.get("state", "unknown"), "ports": found, "fingerprint": {}}

    return scan


class PortScanRuns:
    """Request, confirm and run operator-approved scans of one device at a time.

    ``request`` validates the target and returns a single-use confirmation token;
    ``confirm`` approves it and starts the scan in the background; ``get`` reports
    progress and the result. ``ready`` is consulted before every request so scans
    can be refused until the owner has recorded that this is their network (FR-16).
    ``authorize`` judges the device itself, before the request and again on confirmation:
    in the five minutes between, its address may have passed to another device.
    """

    def __init__(
        self,
        adapter: NmapAdapter,
        *,
        audit: Any = None,
        ready: Callable[[], str | None] = lambda: None,
        authorize: Callable[[str, str], str | None] = lambda device_id, ip: None,
        clock: Callable[[], float] = time.time,
        keep: int = 20,
        slot: OneAtATime | None = None,
    ) -> None:
        self.adapter = adapter
        self.audit = audit
        self.ready = ready
        self.authorize = authorize
        self.clock = clock
        self.keep = keep
        self.slot = slot or OneAtATime()
        self._runs: dict[str, dict[str, Any]] = {}
        self._tokens: dict[str, str] = {}  # scan_id -> consent token (never returned by get)
        self._asked: dict[str, tuple[str, str]] = {}  # scan_id -> (user, login session)
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None

    @property
    def running(self) -> bool:
        thread = self._thread
        return thread is not None and thread.is_alive()

    def request(
        self, device: Device, ports: list[int] | None, *, actor: str, session: str = ""
    ) -> dict[str, Any]:
        """Validate a scan of ``device`` and return what the owner must confirm."""
        blocked = self.ready()
        if blocked:
            self._record("refused", scan_id=f"ps-{secrets.token_hex(6)}", device_id=device.device_id,
                         ip=device.ip or "", ports=ports or [], actor=actor, error=blocked)
            raise PortScanRefused(blocked)
        if not device.ip:
            raise PortScanRefused("This device has no IP address yet, so it cannot be scanned")
        ports = sorted(set(ports)) if ports else list(DEFAULT_PORTS)
        refusal = self.adapter.refusal_reason(device.ip, ports) or self.authorize(
            device.device_id, device.ip
        )
        if refusal is not None:
            self._record("refused", scan_id=f"ps-{secrets.token_hex(6)}", device_id=device.device_id,
                         ip=device.ip, ports=ports, actor=actor, error=refusal)
            raise PortScanRefused(f"This device will not be scanned: {refusal}")
        consent = self.adapter.request_consent(
            device.ip, _port_key(ports), f"Port scan of {device.display_name} requested by {actor}"
        )
        scan_id = f"ps-{secrets.token_hex(6)}"
        now = self.clock()
        run = {
            "scan_id": scan_id,
            "device_id": device.device_id,
            "device_name": device.display_name,
            "ip": device.ip,
            "ports": ports,
            "status": "awaiting_confirmation",
            "requested_by": actor,
            "requested_ts": now,
            "expires_ts": now + consent.consent_expires_s,
            "started_ts": None,
            "finished_ts": None,
            "open_ports": [],
            "error": None,
        }
        with self._lock:
            self._runs[scan_id] = run
            self._tokens[scan_id] = consent.consent_token or ""
            self._asked[scan_id] = (actor, session)
            self._trim()
        self._record("requested", scan_id=scan_id, device_id=device.device_id, ip=device.ip, ports=ports,
                     actor=actor)
        return {**run, "confirm_token": consent.consent_token}

    def confirm(self, scan_id: str, token: str, *, actor: str, session: str = "") -> dict[str, Any]:
        """Approve a requested scan and start it in the background."""
        with self._lock:
            run = self._runs.get(scan_id)
            expected = self._tokens.get(scan_id)
            if run is None or not expected or not secrets.compare_digest(
                expected.encode(), (token or "").encode("utf-8", "replace")  # as bytes: text must be ASCII
            ):
                if run is not None and expected:
                    self._record("rejected", scan_id=scan_id, device_id=run["device_id"], ip=run["ip"],
                                 ports=run["ports"], actor=actor, error="confirmation token mismatch")
                raise PortScanRefused("Unknown or already used scan request")
            if self._asked.get(scan_id) != (actor, session):
                self._record("rejected", scan_id=scan_id, device_id=run["device_id"], ip=run["ip"],
                             ports=run["ports"], actor=actor, error="another user or session")
                raise PortScanRefused("Confirm the scan in the session that asked for it")
            if self.running or not self.slot.take("port scan"):
                raise PortScanRefused("Another scan is still running; try again when it finishes")
            self.slot.target = (run["device_id"], run["ip"], False)
            started = False
            try:
                # The token is spent here, under the lock, so two confirmations cannot both start.
                self._tokens.pop(scan_id, None)
                refusal = self.ready() or self.authorize(run["device_id"], run["ip"])
                if refusal:
                    run.update(status="refused", error=refusal)
                    self._record("refused", scan_id=scan_id, device_id=run["device_id"], ip=run["ip"],
                                 ports=run["ports"], actor=actor, error=refusal)
                    raise PortScanRefused(f"This device will not be scanned: {refusal}")
                status = self.adapter.grant_consent(token)
                if status is not NmapConsentStatus.GRANTED:
                    run["status"] = status.value
                    raise PortScanRefused(f"This scan request is {status.value}; request a new one")
                run.update(status="running", started_ts=self.clock(), confirmed_by=actor)
                snapshot = dict(run)  # taken before the thread can finish and change it
                self._thread = threading.Thread(
                    target=self._run_and_give_back, args=(run, token, actor), name="sentrypi-port-scan",
                    daemon=True,
                )
                self._thread.start()
                started = True
                return snapshot
            finally:
                if not started:
                    self.slot.give_back()

    def _run_and_give_back(self, run: dict[str, Any], token: str, actor: str) -> None:
        try:
            self._run(run, token, actor)
        finally:
            self.slot.give_back()

    def _record(self, status: str, *, scan_id: str, device_id: str, ip: str, ports: list[int], actor: str,
                error: str | None = None) -> None:
        if self.audit is not None:
            self.audit.append(action_id=scan_id, action="port_scan", target=ip, actor=actor, status=status,
                              device_id=device_id, params={"ports": ports}, error=error, ts=self.clock())

    def _run(self, run: dict[str, Any], token: str, actor: str) -> None:
        cancelled = None
        try:
            result = self.adapter.scan(run["ip"], run["ports"], consent_token=token, emit=False)
        except HalCancelled as exc:
            result, cancelled = None, str(exc.args[0])
        except Exception as exc:  # noqa: BLE001 - recorded on the run, never raised
            result = None
            run["error"] = f"{type(exc).__name__}: {exc}"
        run["finished_ts"] = self.clock()
        # While it ran, consent can have ended or the address can have passed to another device.
        # What was found is then neither kept nor turned into an alert.
        cancelled = cancelled or self.ready() or self.authorize(run["device_id"], run["ip"])
        if cancelled:
            run["status"], run["error"] = "cancelled", cancelled
        elif result is None:
            run["status"] = "failed"
            run["error"] = run["error"] or "the scanner did not return a result (see the log)"
        else:
            self.adapter.report(result)
            run["state"] = result.state
            run["duration_s"] = result.scan_duration_s
            run["open_ports"] = [
                {k: p.get(k) for k in ("port", "proto", "service", "product", "version")}
                for p in result.ports or []
            ]
            run["status"] = "done"  # last: whoever asks meanwhile must not read an empty result
        if self.audit is not None:
            try:
                self.audit.append(
                    action_id=run["scan_id"],
                    action="port_scan",
                    target=run["ip"],
                    actor=actor,
                    status={"done": "completed"}.get(run["status"], run["status"]),
                    device_id=run["device_id"],
                    params={"ports": run["ports"]},
                    ts=run["finished_ts"],
                    result=(
                        f"{len(run['open_ports'])} open port(s)" if run["status"] == "done"
                        else str(run["error"])
                    ),
                )
            except Exception:  # noqa: BLE001
                log.exception("could not write port scan %s to the audit log", run["scan_id"])

    def get(self, scan_id: str) -> dict[str, Any] | None:
        with self._lock:
            run = self._runs.get(scan_id)
            if run is not None and run["status"] == "awaiting_confirmation" and self.clock() > run["expires_ts"]:
                run["status"] = "expired"
                self._tokens.pop(scan_id, None)
            return dict(run) if run is not None else None

    def recent(self) -> list[dict[str, Any]]:
        with self._lock:
            runs = sorted(self._runs.values(), key=lambda r: r["requested_ts"], reverse=True)
            return [dict(r) for r in runs]

    def join(self, timeout: float | None = None) -> None:
        thread = self._thread
        if thread is not None:
            thread.join(timeout)

    def _trim(self) -> None:
        """Keep the newest ``keep`` runs. Caller holds the lock."""
        if len(self._runs) <= self.keep:
            return
        ordered = sorted(self._runs.values(), key=lambda r: r["requested_ts"])
        for run in ordered[: len(self._runs) - self.keep]:
            if run["status"] == "running":
                continue
            self._runs.pop(run["scan_id"], None)
            self._tokens.pop(run["scan_id"], None)
            self._asked.pop(run["scan_id"], None)
