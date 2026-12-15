"""M04 — Zeek network visibility (optional sidecar).

Zeek runs as a **separate process** on the host (or in its own namespace) with JSON
logs enabled (``@load policy/tuning/json-logs.zeek``). SentryPi never launches Zeek; it
only reads its log files. This keeps privileged packet capture out of the Flask app.

Only ``notice.log`` becomes alerts. A notice is Zeek's own verdict that something is
worth a look (``Scan::Port_Scan``, ``SSL::Invalid_Server_Cert``, ...). The traffic
logs (``conn``, ``dns``, ``http``, ``ssl``, ``files``) describe normal activity: turning
each record into an alert would produce one alert per connection and bury real
detections, so records from those files are counted and skipped.

Zeek's JSON uses dotted connection keys (``id.orig_h``, ``id.orig_p``, ``id.resp_h``,
``id.resp_p``) and, by default, epoch-seconds timestamps as JSON numbers. Both are
handled; ISO 8601 timestamps (``LogAscii::json_timestamps``) are accepted too.

Disabled by default. When enabled, reading starts at the end of each existing file so
a restart does not replay old notices.

History: the first version looked for ``src_ip``/``orig_h`` keys that Zeek never
writes and called ``.endswith`` on numeric timestamps. On real Zeek output it raised
out of the application tick, and with ISO timestamps it raised one MEDIUM alert per
connection.
"""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sentrypi.core.ids import new_id
from sentrypi.core.models import Alert, Detection, Severity

log = logging.getLogger(__name__)

# Zeek notices carry no severity; they are worth a look, so MEDIUM.
DEFAULT_SEVERITY = Severity.MEDIUM

# The only log whose records are detections (see module docstring).
ALERT_LOGS = frozenset({"notice.log"})

# Zeek notice fields kept as evidence.
NOTICE_FIELDS = (
    "uid", "fuid", "note", "msg", "sub", "src", "dst", "p", "n",
    "peer_descr", "actions", "suppress_for", "proto",
)


@dataclass(slots=True)
class ZeekStatus:
    """Read-only status of the Zeek adapter."""

    enabled: bool = False
    running: bool = False
    log_dir: str = ""
    files: list[str] = field(default_factory=list)
    positions: dict[str, int] = field(default_factory=dict)
    received: int = 0
    normalized: int = 0
    submitted: int = 0
    skipped: int = 0
    errors: int = 0
    last_error: str | None = ""


class ZeekAdapter:
    """Optional Zeek log ingestion.

    Zeek writes JSON-format logs to a directory (typically
    /opt/zeek/logs/current/). This adapter tails those files on each tick,
    parses each JSON line, normalizes it into a Detection, and submits it to
    the AlertPipeline.

    Parameters
    ----------
    settings:
        Application settings (must expose ``zeek_*`` fields).
    pipeline:
        Optional AlertPipeline to submit detections to.
    devices:
        Optional DeviceRepo to map IPs to device IDs.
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
        self._positions: dict[str, int] = {}
        self.stats = ZeekStatus()

    @property
    def enabled(self) -> bool:
        """True when Zeek ingestion is configured and the log directory exists."""
        return bool(
            getattr(self.settings, "zeek_enabled", False)
            and Path(getattr(self.settings, "zeek_log_dir", "")).exists()
        )

    def start(self) -> bool:
        """Mark the adapter as ready to ingest.

        Does not launch Zeek (Zeek is operator-managed). Validates that the
        log directory exists so polling can read it.
        """
        if not self.enabled:
            log.info(
                "Zeek adapter disabled (zeek_enabled=False or log dir missing: %s)",
                getattr(self.settings, "zeek_log_dir", ""),
            )
            return False
        if self._running:
            return True

        log_dir = Path(self.settings.zeek_log_dir)
        if not log_dir.is_dir():
            log.warning("Zeek log directory does not exist: %s", log_dir)
            self.stats.last_error = f"log directory not found: {log_dir}"
            return False

        self._running = True
        # Start at the end of each existing file: a restart must not replay notices.
        self._positions = {}
        for name in self.settings.zeek_log_files:
            try:
                self._positions[name] = (log_dir / name).stat().st_size
            except OSError:
                self._positions[name] = 0
        self.stats.enabled = True
        self.stats.running = True
        self.stats.log_dir = str(log_dir)
        self.stats.files = list(self.settings.zeek_log_files)
        log.info("Zeek adapter ready (log dir=%s)", log_dir)
        return True

    def stop(self) -> None:
        """Stop ingesting. Does not stop an externally-managed Zeek process."""
        self._running = False
        self.stats.running = False
        log.info("Zeek adapter stopped ingesting")

    def poll(self, now: float | None = None) -> int:
        """Read new Zeek log lines and submit them to the pipeline.

        Returns the number of detections submitted.
        """
        if not self._running:
            return 0
        now = now if now is not None else time.time()
        submitted = 0
        for log_file in self.settings.zeek_log_files:
            for detection in self._read_log_file(log_file):
                self.stats.received += 1
                try:
                    if self.pipeline is not None:
                        stored = self.pipeline.submit(detection, now=now)
                    else:
                        stored = detection  # not deduplicated without a pipeline
                    if stored is not None:
                        self.stats.submitted += 1
                        submitted += 1
                    else:
                        self.stats.skipped += 1  # deduplicated
                except Exception:  # noqa: BLE001
                    log.exception("pipeline rejected Zeek alert %s", detection.alert.alert_id)
                    self.stats.errors += 1
        return submitted

    def status(self) -> ZeekStatus:
        """Return a read-only snapshot of adapter status."""
        self.stats.enabled = self.enabled
        self.stats.running = self._running
        self.stats.log_dir = self.settings.zeek_log_dir
        self.stats.files = list(self.settings.zeek_log_files)
        return self.stats

    # ------------------------------------------------------------------
    # log reading
    # ------------------------------------------------------------------
    def _read_log_file(self, log_file: str) -> list[Detection]:
        """Read new lines from one Zeek JSON log file.

        Tracks file position per file so log rotation is handled. Returns a list
        of Detection objects (malformed lines are skipped).
        """
        path = Path(self.settings.zeek_log_dir) / log_file
        if not path.exists():
            return []

        try:
            stat = path.stat()
        except OSError:
            return []

        # Detect log rotation: new inode or smaller size means restart reading.
        pos = self._positions.get(log_file, 0)
        if stat.st_size < pos:
            pos = 0
        self._positions[log_file] = pos

        detections: list[Detection] = []
        try:
            with path.open("r", encoding="utf-8", errors="replace") as fh:
                fh.seek(pos)
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                    except json.JSONDecodeError:
                        continue  # truncated line, skip
                    if not isinstance(obj, dict):
                        continue
                    try:
                        detection = self._normalize(obj, log_file)
                    except Exception as exc:  # noqa: BLE001 - one bad record must not stop the tick
                        self.stats.errors += 1
                        self.stats.last_error = f"cannot normalize {log_file} record: {exc}"
                        log.warning(self.stats.last_error)
                        continue
                    if detection is None:
                        self.stats.skipped += 1
                    else:
                        self.stats.normalized += 1
                        detections.append(detection)
                self._positions[log_file] = fh.tell()
        except OSError as exc:
            log.warning("cannot read Zeek log %s: %s", path, exc)
            self.stats.last_error = str(exc)
        return detections

    # ------------------------------------------------------------------
    # normalization
    # ------------------------------------------------------------------
    @staticmethod
    def _endpoints(raw: dict[str, Any]) -> tuple[str | None, Any, str | None, Any]:
        """Return (src_ip, src_port, dst_ip, dst_port) from a Zeek record.

        Zeek's JSON writer flattens the ``id`` record to ``id.orig_h`` and friends; a
        nested ``{"id": {...}}`` object is accepted as well. Notices without a
        connection fall back to their ``src``/``dst``/``p`` fields.
        """
        nested = raw.get("id")
        conn: dict[str, Any] = nested if isinstance(nested, dict) else {}

        def pick(key: str) -> Any:
            return raw.get(f"id.{key}", conn.get(key))

        src_ip = pick("orig_h") or raw.get("src")
        dst_ip = pick("resp_h") or raw.get("dst")
        src_port = pick("orig_p")
        dst_port = pick("resp_p") if pick("resp_p") is not None else raw.get("p")
        return src_ip, src_port, dst_ip, dst_port

    def _normalize(self, raw: dict[str, Any], log_file: str) -> Detection | None:
        """Convert one Zeek ``notice.log`` record into a Detection.

        Records from any other log, and notices with neither ``note`` nor ``msg``,
        return None.
        """
        if log_file not in ALERT_LOGS:
            return None
        note = raw.get("note")
        msg = raw.get("msg")
        if not note and not msg:
            return None

        src_ip, src_port, dst_ip, dst_port = self._endpoints(raw)

        parsed_ts = self._parse_timestamp(raw.get("ts"))
        # An unparsable timestamp must not produce an alert with ts=None (it breaks
        # ordering and retention); fall back to ingestion time and say so.
        ts = parsed_ts if parsed_ts is not None else time.time()

        evidence: dict[str, Any] = {"sensor": "zeek", "log_file": log_file}
        if parsed_ts is None:
            evidence["ts_source"] = "ingest_time"
        for key, value in (
            ("src_ip", src_ip), ("src_port", src_port),
            ("dst_ip", dst_ip), ("dst_port", dst_port),
        ):
            if value is not None:
                evidence[key] = value
        for key in NOTICE_FIELDS:
            if raw.get(key) is not None:
                evidence[key] = raw[key]

        device_id = self._device_id_for_ip(src_ip) or self._device_id_for_ip(dst_ip)

        title = f"Zeek notice: {note}" if note else f"Zeek notice: {msg}"
        description = str(msg or note)
        if raw.get("sub"):
            description += f" ({raw['sub']})"

        # One alert per notice type and endpoint pair; the pipeline's cooldown then
        # suppresses repeats (Zeek re-raises some notices on every connection).
        dedup_key = f"zeek|{note or msg}|{src_ip or 'any'}|{dst_ip or 'any'}"

        alert = Alert(
            alert_id=new_id("al-"),
            ts=ts,
            severity=DEFAULT_SEVERITY,
            title=title,
            source="zeek",
            device_id=device_id,
            device_name=None,
            description=description,
            rule_id=None,   # Zeek notices are not SR-style; rule_id stays None
            mitre=[],       # Zeek does not carry MITRE by default
            evidence=evidence,
            dedup_key=dedup_key,
        )
        return Detection(alert=alert, dedup_key=dedup_key)

    # ------------------------------------------------------------------
    # helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _parse_timestamp(value: Any) -> float | None:
        """Parse a Zeek timestamp (epoch number, epoch string or ISO 8601)."""
        if isinstance(value, bool):
            return None
        if isinstance(value, int | float):
            return float(value)
        if not value or not isinstance(value, str):
            return None
        try:
            # Zeek JSON logs use ISO 8601 like "2024-01-15T10:30:45.123456Z"
            if value.endswith("Z"):
                value = value[:-1] + "+00:00"
            from datetime import datetime
            dt = datetime.fromisoformat(value)
            return dt.timestamp()
        except (ValueError, TypeError):
            try:
                return float(value)
            except (ValueError, TypeError):
                return None

    def _device_id_for_ip(self, ip: str | None) -> str | None:
        """Map an IP to a known device ID, if devices repo is available."""
        if not ip or self.devices is None:
            return None
        try:
            for candidate in self.devices.list(limit=1000):
                if candidate.ip == ip:
                    return candidate.device_id
        except Exception:  # noqa: BLE001
            log.exception("device lookup failed for %s", ip)
        return None
