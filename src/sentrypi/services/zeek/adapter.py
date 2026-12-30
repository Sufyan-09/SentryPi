"""M04 — Zeek: SentryPi's record of network traffic.

Zeek captures the traffic on the bridge and writes what happened as logs (decided
2026-12-20: Zeek records traffic, Suricata matches signatures). It runs as a
**separate process** with JSON logs enabled (``config/zeek/sentrypi.zeek``); SentryPi
never launches Zeek, it only reads the log files. This keeps privileged packet capture
out of the Flask app.

* ``notice.log`` becomes **alerts**. A notice is Zeek's own verdict that something is
  worth a look (``Scan::Port_Scan``, ``SSL::Invalid_Server_Cert``, ...).
* ``conn``, ``dns``, ``http`` and ``ssl`` become **network events**
  (:class:`~sentrypi.storage.repos.NetworkEventRepo`): the SOC's searchable record of
  connections, lookups, web requests and TLS sessions, and the evidence shown beside an
  alert. They describe normal activity, so they never become alerts themselves.

Zeek's JSON uses dotted connection keys (``id.orig_h``, ``id.orig_p``, ``id.resp_h``,
``id.resp_p``) and, by default, epoch-seconds timestamps as JSON numbers. Both are
handled; ISO 8601 timestamps (``LogAscii::json_timestamps``) are accepted too.

Disabled by default. When enabled, reading starts at the end of each existing file so
a restart does not replay old notices. Files are followed with the shared
:class:`~sentrypi.services.capture.aggregator.LineTailer`, so a line Zeek is still
writing is read once it is complete, and hourly rotation is detected by inode.

History: the first version looked for ``src_ip``/``orig_h`` keys that Zeek never
writes and called ``.endswith`` on numeric timestamps. On real Zeek output it raised
out of the application tick, and with ISO timestamps it raised one MEDIUM alert per
connection.
"""

from __future__ import annotations

import logging
import math
import sqlite3
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sentrypi.core.ids import new_id
from sentrypi.core.models import Alert, Detection, Severity
from sentrypi.services.capture.aggregator import LineTailer, is_there, log_access, parse_json

log = logging.getLogger(__name__)

# Zeek notices carry no severity; they are worth a look, so MEDIUM.
DEFAULT_SEVERITY = Severity.MEDIUM

# The only log whose records are detections (see module docstring).
ALERT_LOGS = frozenset({"notice.log"})
# Logs whose records become network events, and the kind each becomes.
TRAFFIC_LOGS = {"conn.log": "conn", "dns.log": "dns", "http.log": "http", "ssl.log": "ssl"}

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
    malformed_lines: int = 0
    network_events: int = 0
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
        *,
        checkpoints: Any = None,
        network: Any = None,
    ) -> None:
        self.settings = settings
        # Where conn/dns/http/ssl records go (NetworkEventRepo); None keeps notices only.
        self.network = network
        self._pending_events: list[dict[str, Any]] = []
        self._ip_devices: dict[str, str] = {}
        # Where each file's tailer saves its place (SettingsRepo), so a restart resumes.
        self.checkpoints = checkpoints
        self.pipeline = pipeline
        self.devices = devices
        self._running = False
        self._tailers: dict[str, LineTailer] = {}
        # The folder was missing when reading began: all of it is newer than that.
        self._from_start = False
        self.stats = ZeekStatus()

    @property
    def enabled(self) -> bool:
        """True when Zeek ingestion is configured and the log directory exists."""
        return bool(
            getattr(self.settings, "zeek_enabled", False)
            and is_there(getattr(self.settings, "zeek_log_dir", ""))
        )

    def start(self) -> bool:
        """Mark the adapter as ready to ingest.

        Does not launch Zeek (Zeek is operator-managed). Validates that the
        log directory exists so polling can read it.
        """
        if not self.enabled:
            self._from_start = log_access(getattr(self.settings, "zeek_log_dir", "")) == "missing"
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
        # A file that does not exist yet is read from its first line once it appears.
        self._tailers = {
            name: LineTailer(
                log_dir / name,
                from_start=self._from_start,
                checkpoints=self.checkpoints,
                checkpoint_key=f"tailer:zeek:{log_dir / name}",
            )
            for name in self.settings.zeek_log_files
        }
        self.stats.enabled = True
        self.stats.running = True
        self.stats.log_dir = str(log_dir)
        self.stats.files = list(self.settings.zeek_log_files)
        log.info("Zeek adapter ready (log dir=%s)", log_dir)
        return True

    def stop(self) -> None:
        """Stop ingesting. Does not stop an externally-managed Zeek process."""
        self._running = False
        self._from_start = False
        self._pending_events = []
        self.stats.running = False
        log.info("Zeek adapter stopped ingesting")

    def tailers(self) -> list[LineTailer]:
        return list(self._tailers.values()) if self._running else []

    def poll(self, now: float | None = None) -> int:
        """Read new Zeek log lines and submit them to the pipeline.

        Returns the number of detections submitted.
        """
        if not self._running:
            return 0
        now = now if now is not None else time.time()
        submitted = 0
        self._ip_devices = self._device_map()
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
        if self._pending_events:
            events, self._pending_events = self._pending_events, []
            if self.network is not None:
                self._store_events(events)
        return submitted

    def _store_events(self, events: list[dict[str, Any]]) -> None:
        """Store the records read in this poll; one that cannot be stored costs only itself."""
        try:
            self.stats.network_events += self.network.insert_many(events)
            return
        except sqlite3.OperationalError as exc:  # the database, not a record
            self._store_error(exc)
            return
        except Exception:  # noqa: BLE001 - a value SQLite cannot hold
            log.debug("storing Zeek network events one by one")
        for event in events:
            try:
                self.stats.network_events += self.network.insert_many([event])
            except Exception as exc:  # noqa: BLE001 - one bad record must not stop the rest
                self._store_error(exc)

    def _store_error(self, exc: Exception) -> None:
        self.stats.errors += 1
        self.stats.last_error = f"cannot store Zeek network events: {exc}"
        log.warning(self.stats.last_error)

    def _device_map(self) -> dict[str, str]:
        if self.devices is None:
            return {}
        try:
            return {d.ip: d.device_id for d in self.devices.list(limit=1000) if d.ip}
        except Exception:  # noqa: BLE001
            log.exception("device lookup failed")
            return {}

    def status(self) -> ZeekStatus:
        """Return a read-only snapshot of adapter status."""
        self.stats.enabled = self.enabled
        self.stats.running = self._running
        self.stats.log_dir = self.settings.zeek_log_dir
        self.stats.files = list(self.settings.zeek_log_files)
        self.stats.positions = {name: t.position for name, t in self._tailers.items()}
        return self.stats

    # ------------------------------------------------------------------
    # log reading
    # ------------------------------------------------------------------
    def _read_log_file(self, log_file: str) -> list[Detection]:
        """Read new complete lines from one Zeek JSON log file.

        Follows the file with a :class:`LineTailer`: a line Zeek is still writing is left
        for the next poll, and Zeek's rotation (a new file under the same name) is
        detected by inode. Lines that are not JSON objects are counted in
        ``malformed_lines``.
        """
        tailer = self._tailers.get(log_file)
        if tailer is None:  # not started: read the file from the top
            tailer = self._tailers[log_file] = LineTailer(
                Path(self.settings.zeek_log_dir) / log_file
            )
        try:
            lines = tailer.poll_lines()
        except OSError as exc:
            if str(exc) != self.stats.last_error:  # once, not every second
                log.warning("cannot read Zeek log %s: %s", tailer.path, exc)
            self.stats.errors += 1
            self.stats.last_error = str(exc)
            return []

        detections: list[Detection] = []
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#"):
                continue  # blank, or a TSV header (Zeek is not writing JSON)
            obj = parse_json(line)
            if not isinstance(obj, dict):
                self.stats.malformed_lines += 1
                if self.stats.malformed_lines == 1:
                    log.warning("%s: line is not JSON; is json-logs.zeek loaded?", log_file)
                continue
            if log_file in TRAFFIC_LOGS:
                self.stats.skipped += 1  # traffic records are never alerts
                try:
                    event = network_event(obj, TRAFFIC_LOGS[log_file], self._ip_devices)
                except Exception as exc:  # noqa: BLE001 - one bad record must not stop the tick
                    self.stats.errors += 1
                    self.stats.last_error = f"cannot read {log_file} record: {exc}"
                    continue
                if event is not None:
                    self._pending_events.append(event)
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
            return _finite(value)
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
                return _finite(value)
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


# --------------------------------------------------------------------------- network events
def _finite(value: Any) -> float | None:
    """JSON readers accept NaN, Infinity and numbers no float can hold; a time or size is none."""
    try:
        number = float(value)
    except OverflowError:
        return None
    return number if math.isfinite(number) else None


def _num(value: Any) -> float | None:
    try:
        return None if value is None or isinstance(value, bool) else _finite(value)
    except (TypeError, ValueError):
        return None


def _size(n: Any) -> str:
    value = _num(n)
    if value is None:
        return "?"
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} GB"


# Zeek's connection states, in words (base/protocols/conn/main.zeek).
CONN_STATES = {
    "S0": "no reply", "S1": "open", "SF": "completed", "REJ": "rejected", "S2": "closed by client only",
    "S3": "closed by server only", "RSTO": "reset by client", "RSTR": "reset by server",
    "RSTOS0": "client reset after SYN", "RSTRH": "server reset", "SH": "half open (client)",
    "SHR": "half open (server)", "OTH": "no handshake seen",
}

# Fields kept from each kind of record (beside the columns), for the detail view.
_KEEP = {
    "conn": ("conn_state", "history", "local_orig", "local_resp", "orig_pkts", "resp_pkts", "missed_bytes"),
    "dns": ("query", "qtype_name", "rcode_name", "answers", "TTLs", "rejected", "AA", "RD", "RA"),
    "http": ("method", "host", "uri", "status_code", "status_msg", "user_agent", "referrer",
             "request_body_len", "response_body_len", "resp_mime_types"),
    "ssl": ("version", "cipher", "server_name", "established", "resumed", "validation_status",
            "ja3", "ja3s", "next_protocol"),
}


def network_event(raw: dict[str, Any], kind: str, devices: dict[str, str] | None = None) -> dict[str, Any] | None:
    """One Zeek conn/dns/http/ssl record as a network event row, or None if unusable."""
    ts = ZeekAdapter._parse_timestamp(raw.get("ts"))
    if ts is None:
        return None
    src_ip, src_port, dst_ip, dst_port = ZeekAdapter._endpoints(raw)
    devices = devices or {}
    data = {k: raw[k] for k in _KEEP.get(kind, ()) if raw.get(k) not in (None, "", [])}
    proto = raw.get("proto")
    service = raw.get("service")
    if kind == "conn":
        sizes = (f", {_size(raw.get('orig_bytes'))} out, {_size(raw.get('resp_bytes'))} in"
                 if raw.get("orig_bytes") is not None or raw.get("resp_bytes") is not None else "")
        state = CONN_STATES.get(str(raw.get("conn_state") or ""), raw.get("conn_state"))
        summary = (f"{proto or '?'}{'/' + service if service else ''} {src_ip}:{src_port} → {dst_ip}:{dst_port}"
                   + sizes + (f", {state}" if state else ""))
    elif kind == "dns":
        answers = raw.get("answers") or []
        result = ", ".join(str(a) for a in answers[:3]) or raw.get("rcode_name") or "no answer"
        summary = f"DNS {raw.get('qtype_name') or ''} {raw.get('query') or '?'} → {result}".replace("  ", " ")
        service = service or "dns"
    elif kind == "http":
        status = raw.get("status_code")
        summary = (f"{raw.get('method') or '?'} {raw.get('host') or dst_ip}{raw.get('uri') or ''}"
                   + (f" → {status}" if status else ""))
        service = service or "http"
    elif kind == "ssl":
        summary = (f"TLS {raw.get('version') or ''} {raw.get('server_name') or dst_ip}"
                   + (f" ({raw['validation_status']})" if raw.get("validation_status") else "")).replace("  ", " ")
        service = service or "ssl"
    else:
        return None
    return {
        "ts": ts,
        "kind": kind,
        "uid": raw.get("uid"),
        "src_ip": src_ip,
        "src_port": src_port,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "proto": proto,
        "service": service,
        "device_id": devices.get(src_ip or "") or devices.get(dst_ip or ""),
        "summary": summary[:300],
        "bytes_out": raw.get("orig_bytes") if kind == "conn" else None,
        "bytes_in": raw.get("resp_bytes") if kind == "conn" else None,
        "duration": _num(raw.get("duration")),
        "data": data,
    }
