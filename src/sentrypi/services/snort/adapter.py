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

Snort 3's default ``alert_json`` fields (``timestamp pkt_num proto pkt_gen pkt_len
dir src_ap dst_ap rule action``) carry no message, priority or classification, and
a timestamp without a year in Snort's local time. ``config/snort/sentrypi.lua``
therefore selects the fields this adapter needs, including ``seconds`` (epoch time).
The adapter still accepts the default fields and Snort's two timestamp layouts
(``MM/DD-HH:MM:SS.uuuuuu`` and, with ``output.show_year``, ``YY/MM/DD-...``).

History: the first version expected ``MM-DD-...`` timestamps (so every alert got the
ingest time), re-read the whole log from the top on every start (so a restart
re-alerted everything), and stayed disabled unless the Snort binary existed on the
SentryPi host, although SentryPi only reads the log.
"""

from __future__ import annotations

import logging
import sqlite3
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from sentrypi.core.ids import new_id
from sentrypi.core.models import Alert, Detection, Severity
from sentrypi.services.capture.aggregator import JsonLineTailer, is_there

log = logging.getLogger(__name__)

#: Alerts kept in memory while the database cannot store them.
MAX_HELD = 10_000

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
    malformed_lines: int = 0
    alert_log_present: bool = False
    last_alert_ts: float | None = None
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
        *,
        checkpoints: Any = None,
    ) -> None:
        self.settings = settings
        self.checkpoints = checkpoints
        self.pipeline = pipeline
        self.devices = devices
        self._running = False
        self._tailer: JsonLineTailer | None = None
        self._held: list[dict[str, Any]] = []
        self.stats = SnortStatus()

    # ------------------------------------------------------------------ lifecycle
    @property
    def enabled(self) -> bool:
        """True when Snort ingestion is switched on (``SENTRYPI_SNORT_ENABLED=1``).

        Snort may run in its own namespace or container, so its binary need not be
        visible from SentryPi; only the alert log matters.
        """
        return bool(getattr(self.settings, "snort_enabled", False))

    @property
    def alert_log(self) -> Path:
        return Path(getattr(self.settings, "snort_alert_log", "/var/log/snort/alert_json.txt"))

    def start(self) -> bool:
        """Begin following Snort's ``alert_json`` file. Does not launch Snort.

        Reading starts at the current end of the file, so a restart does not replay
        (and re-notify about) alerts that were already ingested. A missing file is
        not an error: Snort may start after SentryPi, and the file is picked up when
        it appears.
        """
        if not self.enabled:
            log.info("Snort ingestion disabled (SENTRYPI_SNORT_ENABLED is off)")
            return False
        if self._running:
            return True
        self._tailer = JsonLineTailer(
            self.alert_log,
            from_start=False,
            checkpoints=self.checkpoints,
            checkpoint_key=f"tailer:snort:{self.alert_log}",
        )
        self._running = True
        self.stats.enabled = True
        self.stats.running = True
        self.stats.alert_log = str(self.alert_log)
        if is_there(self.alert_log):
            log.info("Snort ingestion following %s", self.alert_log)
        else:
            log.warning("Snort enabled but %s cannot be read yet; waiting for it", self.alert_log)
        return True

    def stop(self) -> None:
        """Stop ingesting. Does not stop an externally-managed Snort process."""
        self._running = False
        self._tailer = None
        self._held = []
        self.stats.running = False
        self.stats.pid = None
        log.info("Snort adapter stopped ingesting")

    def tailers(self) -> list[JsonLineTailer]:
        return [self._tailer] if self._tailer is not None else []

    # ------------------------------------------------------------------ polling
    def poll(self, now: float | None = None) -> int:
        """Read new Snort alerts and submit them to the pipeline.

        Returns the number of detections submitted.
        """
        if not self._running:
            return 0
        now = now if now is not None else time.time()
        submitted = 0
        alerts = self._read_alerts()
        self.stats.received += len(alerts)
        alerts, self._held = [*self._held, *alerts], []
        for at, alert in enumerate(alerts):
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
                except sqlite3.OperationalError as exc:  # the database, not the alert: try again
                    self.stats.errors += 1
                    self._held = alerts[at:][:MAX_HELD]
                    problem = f"the database cannot store Snort alerts: {exc}"
                    if problem != self.stats.last_error:
                        log.error("%s; %d are kept and tried again", problem, len(self._held))
                    self.stats.last_error = problem
                    break
                except Exception:  # noqa: BLE001 - pipeline failure must not crash Snort
                    log.exception(
                        "pipeline rejected Snort alert %s", detection.alert.alert_id
                    )
                    self.stats.errors += 1
                    continue
                if stored is not None:
                    self.stats.submitted += 1
                    self.stats.last_alert_ts = detection.alert.ts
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
        self.stats.alert_log = str(self.alert_log)
        self.stats.alert_log_present = is_there(self.alert_log)
        self.stats.malformed_lines = self._tailer.malformed if self._tailer else 0
        return self.stats

    # ------------------------------------------------------------------ alert reading
    def _read_alerts(self) -> list[dict[str, Any]]:
        """New complete JSON lines from Snort's alert log (see :class:`JsonLineTailer`)."""
        if self._tailer is None:
            return []
        try:
            return self._tailer.poll()
        except OSError as exc:
            self.stats.errors += 1
            problem = f"cannot read {self.alert_log}: {exc}"
            if problem != self.stats.last_error:  # once, not every second
                log.warning(problem)
            self.stats.last_error = problem
            return []

    # ------------------------------------------------------------------ normalization
    def _normalize(self, raw: dict[str, Any]) -> Detection | None:
        """Convert one Snort alert_json object into a Detection.

        Returns None when the alert lacks the minimum fields needed to be
        meaningful (no rule/SID and no message).
        """
        rule = raw.get("rule", "")
        msg = str(raw.get("msg") or "")

        # Parse the composite rule field "gid:sid:rev"; explicit gid/sid/rev fields win.
        gid, sid, rev = self._parse_rule(rule)
        gid = self._as_int(raw.get("gid"), gid)
        sid = self._as_int(raw.get("sid"), sid)
        rev = self._as_int(raw.get("rev"), rev)
        if sid is None and gid is None and not msg:
            return None  # not a meaningful alert

        rule_id = f"{gid}:{sid}" if gid is not None else str(sid) if sid is not None else None

        # Event time: the epoch "seconds" field when configured, else Snort's
        # "timestamp" string; ingest time only as a last resort.
        ts = self._event_time(raw)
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
        src_ip = raw.get("src_addr") or src_ip
        dst_ip = raw.get("dst_addr") or dst_ip
        src_port = self._as_int(raw.get("src_port"), src_port)
        dst_port = self._as_int(raw.get("dst_port"), dst_port)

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
                    "seconds",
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
                    "service",
                    "iface",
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
    def _as_int(value: Any, default: int | None) -> int | None:
        if isinstance(value, bool):
            return default
        if isinstance(value, int):
            return value
        try:
            return int(str(value)) if value not in (None, "") else default
        except ValueError:
            return default

    @classmethod
    def _event_time(cls, raw: dict[str, Any]) -> float | None:
        """Epoch seconds of the alert, from ``seconds`` or ``timestamp``."""
        seconds = raw.get("seconds")
        if isinstance(seconds, int | float) and not isinstance(seconds, bool):
            # "seconds" is whole seconds; take the microseconds from "timestamp".
            stamp = str(raw.get("timestamp") or "")
            micros = stamp.rpartition(".")[2] if "." in stamp else ""
            fraction = int(micros) / 1_000_000 if micros.isdigit() else 0.0
            return float(int(seconds)) + fraction
        return cls._parse_timestamp(raw.get("timestamp", ""))

    @staticmethod
    def _parse_timestamp(value: Any, *, now: datetime | None = None) -> float | None:
        """Parse Snort's timestamp string into epoch seconds.

        Snort writes ``MM/DD-HH:MM:SS.uuuuuu``, or ``YY/MM/DD-HH:MM:SS.uuuuuu`` with
        ``output.show_year``, in the Snort host's local time unless Snort runs with
        ``-U``. SentryPi reads the log on the same host, so local time is assumed.
        Without a year, the current year is assumed, or the previous one when that
        would put the alert more than a day in the future (a log read across New Year).
        """
        if not value or not isinstance(value, str):
            return None
        for fmt in ("%y/%m/%d-%H:%M:%S.%f", "%y/%m/%d-%H:%M:%S"):
            try:
                return datetime.strptime(value, fmt).timestamp()
            except ValueError:
                continue
        now = now or datetime.now()
        for fmt in ("%m/%d-%H:%M:%S.%f", "%m/%d-%H:%M:%S"):
            try:
                # Parse with an explicit leap year so "02/29" is accepted.
                parsed = datetime.strptime(f"2000/{value}", f"%Y/{fmt}")
            except ValueError:
                continue
            for year in (now.year, now.year - 1):
                try:
                    dt = parsed.replace(year=year)
                except ValueError:  # 29 February in a non-leap year
                    continue
                if (dt - now).total_seconds() <= 86_400:
                    return dt.timestamp()
            return None
        return None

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
