"""M04 — Zeek protocol-level network visibility (optional sidecar).

Zeek writes structured logs (conn.log, dns.log, http.log, ssl.log, files.log) when
LogAsJSON::use_json is enabled. SentryPi tails these files and normalizes each record
into a Detection that flows through the existing AlertPipeline.

Zeek runs as a **separate process** on the host (or in its own namespace). SentryPi
never launches Zeek — it only reads its JSON log output. This keeps privileged
packet capture (libpcap/AF_PACKET) isolated from the Flask application.

Zeek is **disabled by default** and only ingests when explicitly enabled and its
log directory is present.

Alert normalization:
* conn.log    → connection events (src/dst IP/port/proto/bytes)
* dns.log     → DNS queries (query name, answers)
* http.log    → HTTP requests (method, host, URI, status, user-agent)
* ssl.log     → TLS handshakes (subject, issuer, cipher, version)
* files.log   → file transfers (filename, size, md5/sha1/sha256)

Deduplication and cooldown are handled by the existing AlertPipeline.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sentrypi.core.ids import new_id
from sentrypi.core.models import Alert, Detection, Severity

log = logging.getLogger(__name__)

# Zeek severity is not present in JSON logs; we map to medium by default.
DEFAULT_SEVERITY = Severity.MEDIUM

# Fields we consider meaningful enough to create an alert.
MEANINGFUL_FIELDS = (
    "src_ip", "dst_ip", "src_port", "dst_port", "proto",
    "query", "answers", "method", "host", "uri", "status_code", "user_agent",
    "subject", "issuer", "cipher", "version",
    "filename", "size", "md5", "sha1", "sha256",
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
        self._positions = {f: 0 for f in self.settings.zeek_log_files}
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
                    detection = self._normalize(obj, log_file)
                    if detection is not None:
                        detections.append(detection)
                self._positions[log_file] = fh.tell()
        except OSError as exc:
            log.warning("cannot read Zeek log %s: %s", path, exc)
            self.stats.last_error = str(exc)
        return detections

    # ------------------------------------------------------------------
    # normalization
    # ------------------------------------------------------------------
    def _normalize(self, raw: dict[str, Any], log_file: str) -> Detection | None:
        """Convert one Zeek JSON log record into a Detection.

        Returns None when the alert lacks the minimum fields needed to be
        meaningful (no rule/SID and no message).
        """
        # Determine the source IP and destination IP from the record.
        src_ip = raw.get("src_ip") or raw.get("orig_h") or raw.get("client")
        dst_ip = raw.get("dst_ip") or raw.get("resp_h") or raw.get("server")

        # Skip traffic where both endpoints are private/LAN — internal-only
        # traffic is not a security signal (consistent with DNS security NFR-02).
        if src_ip and dst_ip:
            try:
                if ipaddress.ip_address(src_ip).is_private and ipaddress.ip_address(dst_ip).is_private:
                    return None
            except ValueError:
                pass
        proto = raw.get("proto") or raw.get("transport_proto") or ""

        # Map Zeek timestamp (ISO 8601 or epoch) to epoch seconds.
        parsed_ts = self._parse_timestamp(raw.get("ts", ""))
        # An unparsable timestamp must not produce an alert with ts=None (it breaks
        # ordering and retention); fall back to ingestion time and say so.
        ts = parsed_ts if parsed_ts is not None else time.time()

        # Build evidence from the raw record, stripping nothing (everything is
        # already network-observable; no private data is added).
        evidence: dict[str, Any] = {
            "sensor": "zeek",
            "log_file": log_file,
            "proto": proto,
        }
        if parsed_ts is None:
            evidence["ts_source"] = "ingest_time"
        if src_ip:
            evidence["src_ip"] = src_ip
        if dst_ip:
            evidence["dst_ip"] = dst_ip
        # Copy known Zeek fields that are safe to store.
        for key in (
            "uid", "conn_state", "missed_bytes", "orig_bytes", "resp_bytes",
            "orig_pkts", "resp_pkts", "query", "qtype", "qtype_name",
            "rcode", "answers", "ttl", "rejected", "method", "host", "uri",
            "referrer", "user_agent", "status_code", "status_msg",
            "subject", "issuer", "cipher", "curve", "server_name",
            "version", "algorithm", "filename", "size", "md5", "sha1", "sha256",
        ):
            if key in raw and raw[key] is not None:
                evidence[key] = raw[key]

        # Only create an alert if there's something meaningful.
        if not any(raw.get(f) for f in MEANINGFUL_FIELDS if f in raw):
            return None

        # Map IPs to known devices.
        device_id = self._device_id_for_ip(src_ip) or self._device_id_for_ip(dst_ip)

        title = self._zeek_title(raw, log_file)
        description = self._zeek_description(raw, log_file)

        dedup_key = f"zeek|{log_file}|{raw.get('uid','')}|{src_ip or 'any'}|{dst_ip or 'any'}"

        alert = Alert(
            alert_id=new_id("al-"),
            ts=ts,
            severity=DEFAULT_SEVERITY,
            title=title,
            source="zeek",
            device_id=device_id,
            device_name=None,
            description=description,
            rule_id=None,   # Zeek rules are not SR-style; rule_id stays None
            mitre=[],       # Zeek does not carry MITRE by default
            evidence=evidence,
            dedup_key=dedup_key,
        )
        return Detection(alert=alert, dedup_key=dedup_key)

    # ------------------------------------------------------------------
    # helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _zeek_title(raw: dict[str, Any], log_file: str) -> str:
        """Build a human-readable title from a Zeek record."""
        log_file = log_file.replace(".log", "")
        if log_file == "conn":
            return f"Zeek connection {raw.get('src_ip','?')}:{raw.get('src_port','?')} → {raw.get('dst_ip','?')}:{raw.get('dst_port','?')}"
        if log_file == "dns":
            return f"Zeek DNS query {raw.get('query','?')}"
        if log_file == "http":
            return f"Zeek HTTP {raw.get('method','?')} {raw.get('host','')}{raw.get('uri','')}"
        if log_file == "ssl":
            return f"Zeek TLS {raw.get('subject','?')} ({raw.get('cipher','?')})"
        if log_file == "files":
            return f"Zeek file {raw.get('filename','?')} ({raw.get('size','?')} bytes)"
        return f"Zeek {log_file} event"

    @staticmethod
    def _zeek_description(raw: dict[str, Any], log_file: str) -> str:
        """Build a plain-English description from a Zeek record."""
        parts = []
        if log_file == "conn":
            parts.append(f"Connection from {raw.get('src_ip','?')}:{raw.get('src_port','?')} to {raw.get('dst_ip','?')}:{raw.get('dst_port','?')} over {raw.get('proto','?')}")
            if raw.get("orig_bytes"):
                parts.append(f"{raw['orig_bytes']} bytes sent, {raw.get('resp_bytes','?')} received")
        elif log_file == "dns":
            parts.append(f"DNS query for {raw.get('query','?')} (type {raw.get('qtype','?')})")
            if raw.get("answers"):
                parts.append(f"answers: {', '.join(str(a) for a in raw['answers'][:5])}")
        elif log_file == "http":
            parts.append(f"HTTP {raw.get('method','?')} {raw.get('host','')}{raw.get('uri','')} → status {raw.get('status_code','?')} ({raw.get('status_msg','')})")
        elif log_file == "ssl":
            parts.append(f"TLS handshake to {raw.get('server_name','?')} using {raw.get('cipher','?')} ({raw.get('version','?')})")
        elif log_file == "files":
            parts.append(f"File transfer: {raw.get('filename','?')} ({raw.get('size','?')} bytes, MD5 {raw.get('md5','?')})")
        return ". ".join(parts) or "Zeek network event"

    @staticmethod
    def _parse_timestamp(value: str) -> float | None:
        """Parse a Zeek timestamp (ISO 8601 or epoch) to epoch seconds."""
        if not value:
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
