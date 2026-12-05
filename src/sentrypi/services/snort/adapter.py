"""M34 — Snort 3 IDS alert adapter.

Reads Snort 3's ``alert_json`` output and normalizes each alert into a
:class:`~sentrypi.core.models.Detection`, handed to the
:class:`~sentrypi.services.alerts.pipeline.AlertPipeline`.

Snort runs as an **independent process** (operator-managed, e.g. via systemd).
SentryPi never launches or controls Snort — it only ingests Snort's JSON alert
output. This keeps privileged packet capture (CAP_NET_RAW) isolated from the
Flask application and respects the architectural boundary (D-02): no
``subprocess``/``shutil`` imports in service code.

Snort is **disabled by default** and only ingests alerts when explicitly
enabled and its alert log is present. SentryPi functions normally without Snort.

Snort alerts are detection-only: they flow through the existing
REQUEST → CONFIRM → EXECUTE → AUDIT remediation workflow. SentryPi never
performs automatic blocking based on a Snort alert.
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

# Snort priority -> Severity mapping. Snort priority 1 is highest.
_SNORT_PRIORITY_TO_SEVERITY: dict[int, Severity] = {
    1: Severity.CRITICAL,
    2: Severity.HIGH,
    3: Severity.MEDIUM,
    4: Severity.LOW,
}


@dataclass(slots=True)
class SnortAlert:
    """A normalized Snort alert before it becomes a SentryPi Detection."""

    alert_id: str
    ts: float
    severity: Severity
    title: str
    source: str = "snort"
    device_id: str | None = None
    device_name: str | None = None
    description: str = ""
    rule_id: str | None = None
    mitre: list[str] = field(default_factory=list)
    evidence: dict[str, Any] = field(default_factory=dict)
    dedup_key: str = ""


@dataclass(slots=True)
class SnortStatus:
    """Read-only status of the Snort adapter."""

    enabled: bool = False
    running: bool = False
    binary: str = ""
    config: str = ""
    interface: str | None = None
    alert_log: str = ""
    pid: int | None = None
    received: int = 0
    normalized: int = 0
    submitted: int = 0
    skipped: int = 0
    errors: int = 0
    last_error: str | None = None


class SnortAdapter:
    """Optional Snort 3 integration.

    Snort is expected to run as a separate process (e.g. systemd unit) writing
    ``alert_json`` output to ``snort_alert_log``. This adapter tails that file
    on each tick and submits normalized detections to the pipeline.

    Parameters
    ----------
    settings:
        Application settings (must expose ``snort_*`` fields).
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
        self.stats = SnortStatus()

    # ------------------------------------------------------------------ lifecycle
    @property
    def enabled(self) -> bool:
        """True when Snort ingestion is configured and the binary exists."""
        return bool(
            getattr(self.settings, "snort_enabled", False)
            and Path(getattr(self.settings, "snort_binary", "snort")).exists()
        )

    def build_argv(self) -> list[str]:
        """Build the Snort command-line argument list (documentation only).

        SentryPi does not launch Snort; this is the argv an operator would use
        in the systemd unit (``deploy/systemd/snort.service.example``).
        """
        argv: list[str] = [
            self.settings.snort_binary,
            "-c",
            self.settings.snort_config,
            "-A",
            "alert_json",
        ]
        if self.settings.snort_interface:
            argv.extend(["-i", self.settings.snort_interface])
        if self.settings.snort_daq:
            argv.extend(["--daq", self.settings.snort_daq])
        if self.settings.snort_daq_dir:
            argv.extend(["--daq-dir", self.settings.snort_daq_dir])
        argv.extend(["-l", str(Path(self.settings.snort_alert_log).parent)])
        return argv

    def start(self) -> bool:
        """Mark the adapter as ready to ingest.

        Does not launch Snort (Snort is operator-managed). Validates that the
        alert log directory exists so polling can read it.
        """
        if not self.enabled:
            log.info(
                "Snort adapter disabled (snort_enabled=False or binary missing at %s)",
                getattr(self.settings, "snort_binary", "snort"),
            )
            return False
        if self._running:
            return True

        alert_log = Path(self.settings.snort_alert_log)
        try:
            alert_log.parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            log.warning("cannot create Snort alert log directory: %s", exc)
            self.stats.last_error = str(exc)
            return False

        self._running = True
        self._log_position = 0
        self._log_inode = None
        self.stats.enabled = True
        self.stats.running = True
        self.stats.binary = self.settings.snort_binary
        self.stats.config = self.settings.snort_config
        self.stats.interface = self.settings.snort_interface
        self.stats.alert_log = self.settings.snort_alert_log
        log.info("Snort adapter ready (alert log=%s)", self.settings.snort_alert_log)
        return True

    def stop(self) -> None:
        """Stop ingesting. Does not stop an externally-managed Snort process."""
        self._running = False
        self.stats.running = False
        self.stats.pid = None
        log.info("Snort adapter stopped ingesting")

    # ------------------------------------------------------------------ polling
    def poll(self, now: float | None = None) -> int:
        """Read new Snort alerts and submit them to the pipeline.

        Returns the number of detections submitted.
        """
        if not self._running:
            return 0
        now = now if now is not None else time.time()
        submitted = 0
        for alert in self._read_alerts():
            self.stats.received += 1
            try:
                detection = self._normalize(alert)
            except Exception:  # noqa: BLE001 - one bad alert must not stop the rest
                log.exception("failed to normalize Snort alert")
                self.stats.errors += 1
                continue
            if detection is None:
                self.stats.skipped += 1
                continue
            self.stats.normalized += 1
            if self.pipeline is not None:
                try:
                    stored = self.pipeline.submit(detection, now=now)
                except Exception:  # noqa: BLE001 - pipeline failure must not crash Snort
                    log.exception(
                        "pipeline rejected Snort alert %s", detection.alert.alert_id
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

    def status(self) -> SnortStatus:
        """Return a read-only snapshot of adapter status."""
        self.stats.enabled = self.enabled
        self.stats.running = self._running
        self.stats.binary = self.settings.snort_binary
        self.stats.config = self.settings.snort_config
        self.stats.interface = self.settings.snort_interface
        self.stats.alert_log = self.settings.snort_alert_log
        return self.stats

    # ------------------------------------------------------------------ alert reading
    def _read_alerts(self) -> list[dict[str, Any]]:
        """Read new complete JSON lines from Snort's alert log file.

        Tracks file position and inode so log rotation is handled. Returns a
        list of parsed JSON objects (malformed lines are skipped).
        """
        alert_log = self.settings.snort_alert_log
        path = Path(alert_log)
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

        alerts: list[dict[str, Any]] = []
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
                    if isinstance(obj, dict):
                        alerts.append(obj)
                self._log_position = fh.tell()
        except OSError as exc:
            log.warning("cannot read Snort alert log: %s", exc)
            self.stats.last_error = str(exc)
        return alerts

    # ------------------------------------------------------------------ normalization
    def _normalize(self, raw: dict[str, Any]) -> Detection | None:
        """Convert one Snort alert_json object into a Detection.

        Returns None when the alert lacks the minimum fields needed to be
        meaningful (no rule/SID and no message).
        """
        rule = raw.get("rule", "")
        msg = raw.get("msg", "")

        # Parse the composite rule field "gid:sid:rev" when present.
        gid, sid, rev = self._parse_rule(rule)
        if sid is None and gid is None and not msg:
            return None  # not a meaningful alert

        rule_id = f"{gid}:{sid}" if gid is not None else str(sid) if sid is not None else None

        # Timestamp: Snort alert_json uses "MM-DD-HH:MM:SS.mmmmmm" (no year).
        ts = self._parse_timestamp(raw.get("timestamp", ""))
        if ts is None:
            ts = time.time()

        # Severity from priority (1=highest) or classification.
        severity = self._severity_from_snort(
            raw.get("priority"), raw.get("class"), raw.get("action")
        )

        # Source/destination addresses and ports.
        src_ap = raw.get("src_ap", "") or ""
        dst_ap = raw.get("dst_ap", "") or ""
        src_ip, src_port = self._split_ap(src_ap)
        dst_ip, dst_port = self._split_ap(dst_ap)

        # Map IPs to known devices.
        device_id = self._device_id_for_ip(src_ip) or self._device_id_for_ip(dst_ip)

        # Evidence: everything Snort tells us, nothing we fabricate.
        evidence: dict[str, Any] = {
            "sensor": "snort",
            "gid": gid,
            "sid": sid,
            "rev": rev,
            "priority": raw.get("priority"),
            "classification": raw.get("class"),
            "action": raw.get("action"),
            "protocol": raw.get("proto"),
            "packet_gen": raw.get("pkt_gen"),
            "packet_len": raw.get("pkt_len"),
            "direction": raw.get("dir"),
            "src_ap": src_ap,
            "dst_ap": dst_ap,
            "src_ip": src_ip,
            "src_port": src_port,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "engine": {
                k: v
                for k, v in raw.items()
                if k
                in {
                    "timestamp",
                    "pkt_num",
                    "proto",
                    "pkt_gen",
                    "pkt_len",
                    "dir",
                    "src_ap",
                    "dst_ap",
                    "rule",
                    "action",
                    "msg",
                    "class",
                    "gid",
                    "sid",
                    "rev",
                    "priority",
                    "src_addr",
                    "dst_addr",
                    "src_port",
                    "dst_port",
                    "target",
                    "tcp_flags",
                    "tcp_ack",
                    "tcp_seq",
                    "tcp_win",
                    "udp_len",
                    "icmp_type",
                    "icmp_code",
                    "icmp_id",
                    "icmp_seq",
                }
                and v is not None
            },
        }

        title = msg or f"Snort rule {rule_id or 'unknown'}"
        description = msg or ""
        if rule_id:
            description = f"{description} (Snort rule {rule_id})".strip()

        dedup_key = f"snort|{gid or 0}:{sid or 0}|{src_ip or 'any'}|{dst_ip or 'any'}"

        alert = Alert(
            alert_id=new_id("al-"),
            ts=ts,
            severity=severity,
            title=title,
            source="snort",
            device_id=device_id,
            device_name=None,
            description=description,
            rule_id=rule_id,
            mitre=[],  # Snort rules don't carry MITRE by default; operator maps
            evidence=evidence,
            dedup_key=dedup_key,
        )
        return Detection(alert=alert, dedup_key=dedup_key)

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _parse_rule(rule: Any) -> tuple[int | None, int | None, int | None]:
        """Parse Snort's composite ``rule`` field ``gid:sid:rev``.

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
    def _parse_timestamp(value: str) -> float | None:
        """Parse Snort's ``MM-DD-HH:MM:SS.mmmmmm`` timestamp into epoch seconds.

        Snort omits the year, so we assume the current year and adjust if the
        result is in the future (assume it happened last year).
        """
        if not value:
            return None
        try:
            dt = datetime.strptime(value, "%m-%d-%H:%M:%S.%f")
        except ValueError:
            try:
                dt = datetime.strptime(value, "%m-%d-%H:%M:%S")
            except ValueError:
                return None
        now = datetime.now(UTC)
        dt = dt.replace(year=now.year, tzinfo=UTC)
        if dt > now:
            dt = dt.replace(year=now.year - 1)
        return dt.timestamp()

    @staticmethod
    def _severity_from_snort(
        priority: Any, classification: Any, action: Any
    ) -> Severity:
        """Map Snort priority/classification/action to a SentryPi Severity."""
        if isinstance(priority, int):
            sev = _SNORT_PRIORITY_TO_SEVERITY.get(priority)
            if sev is not None:
                return sev
        # Fall back to classification-based severity.
        cls = str(classification or "").lower()
        if "attempted admin" in cls or "successful admin" in cls:
            return Severity.HIGH
        if "attempted user" in cls or "successful user" in cls:
            return Severity.MEDIUM
        if "recon" in cls or "scan" in cls:
            return Severity.MEDIUM
        if "trojan" in cls or "malware" in cls:
            return Severity.HIGH
        if "policy" in cls:
            return Severity.LOW
        # Fall back to action.
        act = str(action or "").lower()
        if act in {"would_drop", "dropped", "blocked"}:
            return Severity.HIGH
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
