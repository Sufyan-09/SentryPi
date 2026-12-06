"""M35 — Suricata IDS alert adapter.

Reads Suricata's ``EVE`` JSON output and normalizes each alert into a
:sentrypi:`~sentrypi.core.models.Detection`, handed to the
:sentrypi:`~sentrypi.services.alerts.pipeline.AlertPipeline`.

Suricata runs as an **independent process** (operator-managed, e.g. via systemd).
SentryPi never launches or controls Suricata — it only ingests Suricata's EVE JSON
output. This keeps privileged packet capture (CAP_NET_RAW) isolated from the
Flask application and respects the architectural boundary (D-02): no
``subprocess``/``shutil`` imports in service code.

Suricata is **disabled by default** and only ingests alerts when explicitly
enabled and its EVE log is present. SentryPi functions normally without Suricata.

Suricata alerts are detection-only: they flow through the existing
REQUEST → CONFIRM → EXECUTE → AUDIT remediation workflow. SentryPi never
performs automatic blocking based on a Suricata alert.
"""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sentrypi.core.ids import new_id
from sentrypi.core.models import Alert, Detection, Severity

log = logging.getLogger(__name__)

# Suricata event types we care about for alert normalization.
SURICATA_EVENT_TYPES = {
    "alert",
    "dns",
    "http",
    "tls",
    "flow",
    "detection",
}

# Suricata event source -> SentryPi severity mapping.
_SURICATA_SEVERITY_MAP: dict[str, Severity] = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.LOW,
}


@dataclass(slots=True)
class SuricataAlert:
    """A normalized Suricata alert before it becomes a SentryPi Detection."""

    alert_id: str
    ts: float
    severity: Severity
    title: str
    source: str = "suricata"
    device_id: str | None = None
    device_name: str | None = None
    description: str = ""
    rule_id: str | None = None
    mitre: list[str] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)
    dedup_key: str = ""


@dataclass(slots=True)
class SuricataStatus:
    """Read-only status of the Suricata adapter."""

    enabled: bool = False
    running: bool = False
    binary: str = ""
    config: str = ""
    interface: str | None = None
    eve_log: str = ""
    eve_format: str = "json"
    pid: int | None = None
    received: int = 0
    normalized: int = 0
    submitted: int = 0
    skipped: int = 0
    errors: int = 0
    last_error: str | None = None


class SuricataAdapter:
    """Optional Suricata integration.

    Suricata is expected to run as a separate process (e.g. systemd unit) writing
    ``eve_json`` output to ``suricata_eve_log``. This adapter tails that file
    on each tick and submits normalized detections to the pipeline.

    Parameters
    ----------
    settings:
        Application settings (must expose ``suricata_*`` fields).
    pipeline:
        Optional :class:`AlertPipeline` to submit detections to.
    devices:
        Optional :class:`~sentrypi.storage.repos.DeviceRepo` to map IPs to
        device IDs.
    """

    def __init__(
        self,
        settings: Any,
        pipeline: Any = None,
        devices: Any = None,
    ) -> None:
        self.settings = settings
        self.pipeline = pipeline
        self.devices = devices
        self._running = False
        self._log_position = 0
        self._log_inode: int | None = None
        self.stats = SuricataStatus()

    # ------------------------------------------------------------------ lifecycle

    @property
    def enabled(self) -> bool:
        """True when Suricata ingestion is configured and the binary exists."""
        return bool(
            getattr(self.settings, "suricata_enabled", False)
            and Path(getattr(self.settings, "suricata_binary", "suricata")).exists()
        )

    def build_argv(self) -> list[str]:
        """Build the Suricata command-line argument list (documentation only).

        SentryPi does not launch Suricata; this is the argv an operator would use
        in the systemd unit (``deploy/systemd/suricata.service.example``).
        """
        argv: list[str] = [
            self.settings.suricata_binary,
            "-c",
            self.settings.suricata_config,
        ]
        if self.settings.suricata_interface:
            argv.extend(["-i", self.settings.suricata_interface])
        if self.settings.suricata_outputs:
            # Enable EVE JSON output; operator configures the output format.
            argv.extend(["-o", self.settings.suricata_outputs])
        return argv

    def start(self) -> bool:
        """Mark the adapter as ready to ingest.

        Does not launch Suricata (Suricata is operator-managed). Validates that
        the EVE log directory exists so polling can read it.
        """
        if not self.enabled:
            log.info(
                "Suricata adapter disabled (suricata_enabled=False or binary missing at %s)",
                getattr(self.settings, "suricata_binary", "suricata"),
            )
            return False
        if self._running:
            return True

        eve_log = Path(self.settings.suricata_eve_log)
        try:
            eve_log.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            log.warning("cannot create Suricata EVE log directory: %s", exc)
            self.stats.last_error = str(exc)
            return False

        self._running = True
        self._log_position = 0
        self._log_inode = None
        self.stats.enabled = True
        self.stats.running = True
        self.stats.binary = self.settings.suricata_binary
        self.stats.config = self.settings.suricata_config
        self.stats.interface = self.settings.suricata_interface
        self.stats.eve_log = self.settings.suricata_eve_log
        log.info("Suricata adapter ready (EVE log=%s)", self.settings.suricata_eve_log)
        return True

    def stop(self) -> None:
        """Stop ingesting. Does not stop an externally-managed Suricata process."""
        self._running = False
        self.stats.running = False
        self.stats.pid = None
        log.info("Suricata adapter stopped ingesting")

    # ------------------------------------------------------------------ polling

    def poll(self, now: float | None = None) -> int:
        """Read new Suricata EVE events and submit them to the pipeline.

        Returns the number of detections submitted.
        """
        if not self._running:
            return 0
        now = now if now is not None else time.time()
        submitted = 0
        for event in self._read_events():
            self.stats.received += 1
            try:
                detection = self._normalize(event)
            except Exception:  # noqa: BLE001 - one bad event must not stop the rest
                log.exception("failed to normalize Suricata event")
                self.stats.errors += 1
                continue
            if detection is None:
                self.stats.skipped += 1
                continue
            self.stats.normalized += 1
            if self.pipeline is not None:
                try:
                    stored = self.pipeline.submit(detection, now=now)
                except Exception:  # noqa: BLE001 - pipeline failure must not crash the adapter
                    log.exception(
                        "pipeline rejected Suricata alert %s", detection.alert.alert_id
                    )
                    self.stats.errors += 1
                    continue
                if stored is not None:
                    self.stats.submitted += 1
                    submitted += 1
                else:
                    self.stats.skipped += 1  # deduplicated
            else:
                submitted += 1
        return submitted

    def status(self) -> SuricataStatus:
        """Return a read-only snapshot of adapter status."""
        self.stats.enabled = self.enabled
        self.stats.running = self._running
        self.stats.binary = self.settings.suricata_binary
        self.stats.config = self.settings.suricata_config
        self.stats.interface = self.settings.suricata_interface
        self.stats.eve_log = self.settings.suricata_eve_log
        return self.stats

    # ------------------------------------------------------------------ event reading

    def _read_events(self) -> list[dict[str, Any]]:
        """Read new complete JSON lines from Suricata's EVE event log.

        Tracks file position and inode so log rotation is handled. Returns a
        list of parsed JSON objects (malformed lines are skipped).
        """
        eve_log = self.settings.suricata_eve_log
        path = Path(eve_log)
        if not path.exists():
            return []

        try:
            stat = path.stat()
        except OSError:
            return []

        # Detect log rotation: new inode or smaller size means restart reading.
        if self._log_inode is not None and (
            stat.st_ino != self._log_inode or stat.st_size < self._log_position
        ):
            self._log_position = 0
        self._log_inode = stat.st_ino

        events: list[dict[str, Any]] = []
        try:
            with path.open("r", encoding="utf-8", errors="replace") as fh:
                fh.seek(self._log_position)
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                    except json.JSONDecodeError:
                        # Truncated or malformed line: skip, don't crash.
                        continue
                    if isinstance(obj, dict) and obj.get("event") in SURICATA_EVENT_TYPES:
                        events.append(obj)
                self._log_position = fh.tell()
        except OSError as exc:
            log.warning("cannot read Suricata EVE log: %s", exc)
            self.stats.last_error = str(exc)
        return events

    # ------------------------------------------------------------------ normalization

    def _normalize(self, raw: dict[str, Any]) -> Detection | None:
        """Convert one Suricata EVE event into a Detection.

        Suricata EVE events have a rich schema; we extract the fields most
        relevant to threat detection and normalize them into a Detection.
        Returns None when the event lacks the minimum fields needed to be
        meaningful.
        """
        event_type = raw.get("event", "")
        if event_type not in SURICATA_EVENT_TYPES:
            return None

        # --- Alert events contain rule/metadata ---
        if event_type == "alert":
            return self._normalize_alert(raw)
        # --- DNS events ---
        if event_type == "dns":
            return self._normalize_dns(raw)
        # --- HTTP events ---
        if event_type == "http":
            return self._normalize_http(raw)
        # --- TLS events ---
        if event_type == "tls":
            return self._normalize_tls(raw)
        # --- Flow events ---
        if event_type == "flow":
            return self._normalize_flow(raw)
        # --- Detection events ---
        if event_type == "detection":
            return self._normalize_detection(raw)

        return None

    def _normalize_alert(self, raw: dict[str, Any]) -> Detection | None:
        """Normalize a Suricata ``alert`` EVE event."""

        rule = raw.get("rule", "")
        gid, sid, rev = self._parse_rule(rule)
        rule_id = f"{gid}:{sid}" if gid is not None else str(sid) if sid is not None else None

        # Suricata alert JSON uses a structured rule record.
        event = raw.get("alert", {})
        msg = event.get("message", "")

        # Timestamp: Suricata uses epoch seconds in the EVE event.
        ts = raw.get("timestamp")
        if ts is None:
            ts = time.time()
        else:
            try:
                ts = float(ts)
            except (ValueError, TypeError):
                ts = time.time()

        # Severity from Suricata event.
        severity = self._severity_from_suricata(raw.get("severity"))

        # Source/destination addresses and ports.
        src_ip = raw.get("src_ip") or ""
        dst_ip = raw.get("dest_ip") or raw.get("src_ip", "")
        src_port = raw.get("src_port")
        dst_port = raw.get("dest_port")

        # Map IPs to known devices.
        device_id = self._device_id_for_ip(src_ip) or self._device_id_for_ip(dst_ip)

        # Evidence: everything Suricata tells us, nothing we fabricate.
        evidence: dict[str, Any] = {
            "sensor": "suricata",
            "event_type": raw.get("event", "alert"),
            "gid": gid,
            "sid": sid,
            "rev": rev,
            "signature": msg,
            "severity": raw.get("severity"),
            "timestamp": raw.get("timestamp"),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "payload": raw.get("payload"),
            "length": raw.get("length"),
            "proto": raw.get("proto"),
            "src_mac": raw.get("src_mac"),
            "dst_mac": raw.get("dst_mac"),
        }

        title = msg or f"Suricata alert {rule_id or 'unknown'}"
        description = msg or ""
        if rule_id:
            description = f"{description} (Suricata rule {rule_id})".strip()

        dedup_key = f"suricata|{gid or 0}:{sid or 0}|{src_ip or 'any'}|{dst_ip or 'any'}"

        alert = Alert(
            alert_id=new_id("al-"),
            ts=ts,
            severity=severity,
            title=title,
            source="suricata",
            device_id=device_id,
            device_name=None,
            description=description,
            rule_id=rule_id,
            mitre=[],  # Suricata rules may carry MITRE; operator maps later
            evidence=evidence,
            dedup_key=dedup_key,
        )
        return Detection(alert=alert, dedup_key=dedup_key)

    def _normalize_dns(self, raw: dict[str, Any]) -> Detection | None:
        """Normalize a Suricata ``dns`` EVE event."""
        dns = raw.get("dns", {})
        name = dns.get("qry_name", "")
        query_type = dns.get("qry_type", "")
        src_ip = raw.get("src_ip", "")
        dst_ip = raw.get("dest_ip", "")

        device_id = self._device_id_for_ip(src_ip) or self._device_id_for_ip(dst_ip)

        evidence: dict[str, Any] = {
            "sensor": "suricata",
            "event_type": "dns",
            "query_name": name,
            "query_type": query_type,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
        }

        if not name:
            return None

        title = f"DNS query from {src_ip}" if src_ip else "DNS query"
        description = f"DNS query for {name} (type {query_type})"

        alert = Alert(
            alert_id=new_id("al-"),
            ts=time.time(),
            severity=Severity.LOW,
            title=title,
            source="suricata",
            device_id=device_id,
            device_name=None,
            description=description,
            rule_id=None,
            mitre=[],
            evidence=evidence,
            dedup_key=f"suricata|dns|{src_ip}|{name}",
        )
        return Detection(alert=alert, dedup_key=alert.dedup_key or "suricata-dns")

    def _normalize_http(self, raw: dict[str, Any]) -> Detection | None:
        """Normalize a Suricata ``http`` EVE event."""
        http = raw.get("http", {})
        method = http.get("method", "")
        uri = http.get("uri", "")
        src_ip = raw.get("src_ip", "")
        dst_ip = raw.get("dest_ip", "")

        device_id = self._device_id_for_ip(src_ip) or self._device_id_for_ip(dst_ip)

        evidence: dict[str, Any] = {
            "sensor": "suricata",
            "event_type": "http",
            "method": method,
            "uri": uri,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
        }

        if not method or not uri:
            return None

        title = f"HTTP {method} from {src_ip}" if src_ip else "HTTP request"
        description = f"HTTP {method} {uri}"

        alert = Alert(
            alert_id=new_id("al-"),
            ts=time.time(),
            severity=Severity.MEDIUM,
            title=title,
            source="suricata",
            device_id=device_id,
            device_name=None,
            description=description,
            rule_id=None,
            mitre=[],
            evidence=evidence,
            dedup_key=f"suricata|http|{src_ip}|{uri}",
        )
        return Detection(alert=alert, dedup_key=alert.dedup_key or "suricata-http")

    def _normalize_tls(self, raw: dict[str, Any]) -> Detection | None:
        """Normalize a Suricata ``tls`` EVE event."""
        tls = raw.get("tls", {})
        src_ip = raw.get("src_ip", "")
        dst_ip = raw.get("dest_ip", "")
        subject = tls.get("server_subject", "")
        san = tls.get("server_san", "")

        device_id = self._device_id_for_ip(src_ip) or self._device_id_for_ip(dst_ip)

        evidence: dict[str, Any] = {
            "sensor": "suricata",
            "event_type": "tls",
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "subject": subject,
            "san": san,
        }

        title = f"TLS connection from {src_ip}" if src_ip else "TLS connection"
        description = f"TLS connection"

        alert = Alert(
            alert_id=new_id("al-"),
            ts=time.time(),
            severity=Severity.LOW,
            title=title,
            source="suricata",
            device_id=device_id,
            device_name=None,
            description=description,
            rule_id=None,
            mitre=[],
            evidence=evidence,
            dedup_key=f"suricata|tls|{src_ip}",
        )
        return Detection(alert=alert, dedup_key=alert.dedup_key or "suricata-tls")

    def _normalize_flow(self, raw: dict[str, Any]) -> Detection | None:
        """Normalize a Suricata ``flow`` EVE event."""
        fl = raw.get("flow", {})
        src_ip = raw.get("src_ip", "")
        dst_ip = raw.get("dest_ip", "")
        proto = fl.get("proto", "")
        src_port = fl.get("src_port")
        dst_port = fl.get("dst_port")
        flags = fl.get("tcplist", "")

        device_id = self._device_id_for_ip(src_ip) or self._device_id_for_ip(dst_ip)

        evidence: dict[str, Any] = {
            "sensor": "suricata",
            "event_type": "flow",
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "proto": proto,
            "src_port": src_port,
            "dst_port": dst_port,
            "flags": flags,
        }

        title = f"Flow from {src_ip}" if src_ip else "Flow event"
        description = f"Flow {proto} from {src_ip} to {dst_ip}"

        alert = Alert(
            alert_id=new_id("al-"),
            ts=time.time(),
            severity=Severity.LOW,
            title=title,
            source="suricata",
            device_id=device_id,
            device_name=None,
            description=description,
            rule_id=None,
            mitre=[],
            evidence=evidence,
            dedup_key=f"suricata|flow|{src_ip}|{dst_ip}",
        )
        return Detection(alert=alert, dedup_key=alert.dedup_key or "suricata-flow")

    def _normalize_detection(self, raw: dict[str, Any]) -> Detection | None:
        """Normalize a Suricata ``detection`` EVE event."""
        rule = raw.get("rule", "")
        gid, sid, rev = self._parse_rule(rule)
        rule_id = f"{gid}:{sid}" if gid is not None else str(sid) if sid is not None else None

        categories = raw.get("categories", [])
        event = raw.get("event", {})

        src_ip = raw.get("src_ip", "")
        dst_ip = raw.get("dest_ip", "")

        device_id = self._device_id_for_ip(src_ip) or self._device_id_for_ip(dst_ip)

        evidence: dict[str, Any] = {
            "sensor": "suricata",
            "event_type": "detection",
            "gid": gid,
            "sid": sid,
            "rev": rev,
            "rule": rule,
            "categories": categories,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
        }

        title = f"Suricata detection from {src_ip}" if src_ip else "Suricata detection"
        description = raw.get("event", {}).get("name", "") or "Suricata detection"

        alert = Alert(
            alert_id=new_id("al-"),
            ts=time.time(),
            severity=Severity.MEDIUM,
            title=title,
            source="suricata",
            device_id=device_id,
            device_name=None,
            description=description,
            rule_id=rule_id,
            mitre=[],
            evidence=evidence,
            dedup_key=f"suricata|detection|{src_ip}|{dst_ip}",
        )
        return Detection(alert=alert, dedup_key=alert.dedup_key or "suricata-detection")

    # ------------------------------------------------------------------ helpers

    @staticmethod
    def _parse_rule(rule: Any) -> tuple[int | None, int | None, int | None]:
        """Parse Suricata's composite ``rule`` field ``gid:sid:rev``.

        A lone number is treated as ``sid`` (gen-1 implicit). A malformed field
        with extra colons falls back to the last integer component for ``rev``.
        """
        if not rule:
            return None, None, None
        parts = str(rule).split(":")
        if len(parts) == 1:
            try:
                return None, int(parts[0]), None
            except ValueError:
                return None, None, None

        def _try(part: str) -> int | None:
            try:
                return int(part)
            except ValueError:
                return None

        gid = _try(parts[0]) if len(parts) > 0 else None
        sid = _try(parts[1]) if len(parts) > 1 else None
        rev = _try(parts[2]) if len(parts) > 2 else None
        # Malformed field with extra colons: try the last component as rev.
        if rev is None and len(parts) > 3:
            rev = _try(parts[-1])
        return gid, sid, rev

    @staticmethod
    def _severity_from_suricata(severity: Any) -> Severity:
        """Map Suricata severity string to SentryPi Severity."""
        if isinstance(severity, str):
            sev = _SURICATA_SEVERITY_MAP.get(severity.lower())
            if sev is not None:
                return sev
        # Fall back to medium.
        return Severity.MEDIUM

    @staticmethod
    def _split_ap(ap: str) -> tuple[str | None, int | None]:
        """Split ``host:port`` into (host, port)."""
        if not ap:
            return None, None
        if ":" in ap:
            host, _, port = ap.rpartition(":")
            try:
                port_int = int(port)
            except ValueError:
                return host or None, None
            return host or None, port_int
        return ap, None

    def _device_id_for_ip(self, ip: str | None) -> str | None:
        """Map an IP to a known device ID, if devices repo is available."""
        if not ip or self.devices is None:
            return None
        try:
            for candidate in self.devices.list(limit=1000):
                if candidate.ip == ip:
                    return candidate.device_id
        except Exception:  # noqa: BLE001 - device lookup must not crash the adapter
            log.exception("device lookup failed for %s", ip)
        return None


# ------------------------------------------------------------------ module helpers

def _kinds_for(spec: dict[str, Any]) -> set[str]:
    """Minimal kind lookup for Suricata event type filtering."""
    kind = spec.get("kind")
    return {kind} if kind else set()