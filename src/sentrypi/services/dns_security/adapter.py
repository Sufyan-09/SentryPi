"""M17 — optional DNS security visibility (Pi-hole / AdGuard Home).

Reads DNS query logs from Pi-hole or AdGuard Home sidecars and normalizes them
into SentryPi detection events. Runs as a separate process; SentryPi only reads
the log file and never modifies DNS configuration, router settings, or upstream
resolvers.

Disabled by default. Enable with ``SENTRYPI_DNS_SECURITY_ENABLED=1`` and point
``SENTRYPI_DNS_SECURITY_LOG_PATH`` at the Pi-hole/AdGuard Home query log.
"""

from __future__ import annotations

import json
import logging
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sentrypi.core.ids import new_id
from sentrypi.core.models import Alert, Detection, Severity

log = logging.getLogger(__name__)

DEFAULT_SEVERITY = Severity.LOW


@dataclass(slots=True)
class DnsSecurityStatus:
    """Read-only status of the DNS security adapter."""

    enabled: bool = False
    running: bool = False
    log_path: str = ""
    provider: str | None = None
    received: int = 0
    normalized: int = 0
    submitted: int = 0
    skipped: int = 0
    errors: int = 0
    last_error: str | None = ""


class DnsSecurityAdapter:
    """Parse DNS query logs from Pi-hole or AdGuard Home into SentryPi detections.

    Pi-hole writes a dnsmasq-style text log (``/var/log/pihole/pihole.log``)::

        Aug  5 14:22:33 dnsmasq[1234]: query[A] evil.example from 192.168.1.50
        Aug  5 14:22:33 dnsmasq[1234]: gravity blocked evil.example is 0.0.0.0

    AdGuard Home writes JSON lines (``querylog.json``) with ``QH`` (domain), ``IP``
    (client), ``QT`` (type) and ``Result.IsFiltered``.

    Only **blocked** lookups become detections; ordinary queries are traffic. The
    adapter never modifies DNS configuration, never changes router settings, and
    never sends device data anywhere.
    """

    def __init__(
        self,
        settings: Any,
        pipeline: Any = None,
    ) -> None:
        self.settings = settings
        self.pipeline = pipeline
        self._running = False
        self._log_position = 0
        self._log_inode: int | None = None
        self._last_client: dict[str, str] = {}
        self.stats = DnsSecurityStatus()

    @property
    def enabled(self) -> bool:
        return bool(
            getattr(self.settings, "dns_security_enabled", False)
            and Path(getattr(self.settings, "dns_security_log_path", "")).exists()
        )

    def start(self) -> bool:
        if not self.enabled:
            log.info(
                "DNS security adapter disabled (dns_security_enabled=False or log path missing)"
            )
            return False
        if self._running:
            return True

        log_path = Path(self.settings.dns_security_log_path)
        if not log_path.exists():
            log.warning("DNS security log path does not exist: %s", log_path)
            self.stats.last_error = f"log path not found: {log_path}"
            return False

        self._running = True
        # Start at the end of the existing log: a restart must not replay (and
        # re-notify about) every block already written.
        try:
            st = log_path.stat()
            self._log_position, self._log_inode = st.st_size, st.st_ino
        except OSError:
            self._log_position, self._log_inode = 0, None
        self.stats.enabled = True
        self.stats.running = True
        self.stats.log_path = self.settings.dns_security_log_path
        # Detect provider from log path/content
        path_str = str(log_path).lower()
        if "pihole" in path_str or "pi.hole" in path_str:
            self.stats.provider = "pihole"
        elif "adguard" in path_str:
            self.stats.provider = "adguard"
        else:
            self.stats.provider = "unknown"
        log.info("DNS security adapter ready (log=%s, provider=%s)", log_path, self.stats.provider)
        return True

    def stop(self) -> None:
        self._running = False
        self.stats.running = False
        log.info("DNS security adapter stopped ingesting")

    def poll(self, now: float | None = None) -> int:
        if not self._running:
            return 0
        now = now if now is not None else time.time()
        submitted = 0
        for record in self._read_log():
            self.stats.received += 1
            try:
                detection = self._normalize(record)
            except Exception:  # noqa: BLE001
                log.exception("failed to normalize DNS security record")
                self.stats.errors += 1
                continue
            if detection is None:
                self.stats.skipped += 1
                continue
            if self.pipeline is not None:
                try:
                    stored = self.pipeline.submit(detection, now=now)
                except Exception:  # noqa: BLE001
                    log.exception(
                        "pipeline rejected DNS security alert %s", detection.alert.alert_id
                    )
                    self.stats.errors += 1
                    continue
                if stored is not None:
                    self.stats.submitted += 1
                    submitted += 1
                else:
                    self.stats.skipped += 1
            else:
                submitted += 1
        return submitted

    def status(self) -> DnsSecurityStatus:
        self.stats.enabled = self.enabled
        self.stats.running = self._running
        self.stats.log_path = self.settings.dns_security_log_path
        return self.stats

    # ------------------------------------------------------------------
    # log reading
    # ------------------------------------------------------------------
    def _read_log(self) -> list[dict[str, Any]]:
        log_path = Path(self.settings.dns_security_log_path)
        if not log_path.exists():
            return []

        try:
            stat = log_path.stat()
        except OSError:
            return []

        if self._log_inode is not None and (
            stat.st_ino != self._log_inode or stat.st_size < self._log_position
        ):
            self._log_position = 0
        self._log_inode = stat.st_ino

        records: list[dict[str, Any]] = []
        try:
            with log_path.open("r", encoding="utf-8", errors="replace") as fh:
                fh.seek(self._log_position)
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                        if isinstance(obj, dict):
                            records.append(obj)
                    except json.JSONDecodeError:
                        # Not JSON — try Pi-hole/dnsmasq text format
                        obj = self._parse_text_line(line)
                        if obj is not None:
                            records.append(obj)
                self._log_position = fh.tell()
        except OSError as exc:
            log.warning("cannot read DNS security log: %s", exc)
            self.stats.last_error = str(exc)
        return records

    # dnsmasq / Pi-hole text log. The prefix is "Mon DD HH:MM:SS dnsmasq[pid]:" in older
    # Pi-hole releases and "Mon DD HH:MM:SS:" in Pi-hole v6; both are accepted.
    _TEXT_PREFIX = r"^\w+\s+\d+\s+\d+:\d+:\d+(?::|\s+\S+\[\d+\]:)\s+"
    _QUERY_RE = re.compile(_TEXT_PREFIX + r"query\[([A-Z0-9]+)\]\s+(\S+)\s+from\s+(\S+)")
    # A block verdict names the domain but not the client; the client comes from the
    # query line for the same domain, which dnsmasq writes just before it.
    _BLOCK_RE = re.compile(
        _TEXT_PREFIX
        + r"((?:gravity|regex|exactly|special domain)\s*(?:blocked|blacklisted|denied)?)"
        + r"\s+(\S+)\s+is\s+"
    )
    _MAX_PENDING_QUERIES = 4096

    def _parse_text_line(self, line: str) -> dict[str, Any] | None:
        """Parse one Pi-hole/dnsmasq text log line.

        Query lines (``query[A] example.com from 192.168.1.50``) are returned with
        ``blocked=False`` and remembered, so that the block verdict that follows
        (``gravity blocked example.com is 0.0.0.0``) can be attributed to the client
        that asked. Block lines are returned with ``blocked=True``. Other lines
        (forwarded, reply, cached) return ``None``.
        """
        m = self._QUERY_RE.match(line)
        if m:
            domain = m.group(2).lower()
            if len(self._last_client) >= self._MAX_PENDING_QUERIES:
                self._last_client.pop(next(iter(self._last_client)))
            self._last_client[domain] = m.group(3)
            return {
                "query_type": m.group(1),
                "domain": domain,
                "client": m.group(3),
                "provider": "pihole",
                "blocked": False,
                "timestamp": None,  # text logs don't include a parseable year
            }
        m = self._BLOCK_RE.match(line)
        if m:
            domain = m.group(2).lower()
            return {
                "domain": domain,
                "client": self._last_client.get(domain),
                "provider": "pihole",
                "blocked": True,
                "block_reason": m.group(1).strip(),
                "timestamp": None,
            }
        return None

    # ------------------------------------------------------------------
    # normalization
    # ------------------------------------------------------------------
    @staticmethod
    def _is_blocked(raw: dict[str, Any]) -> bool:
        """True when the resolver blocked this query.

        Pi-hole text lines carry ``blocked``. AdGuard Home's JSON query log carries
        ``Result.IsFiltered``.
        """
        if raw.get("blocked") is True:
            return True
        result = raw.get("Result")
        return isinstance(result, dict) and result.get("IsFiltered") is True

    def _normalize(self, raw: dict[str, Any]) -> Detection | None:
        """Turn a **blocked** DNS query into a Detection.

        Ordinary queries are traffic, not detections, and return ``None``. Clients on
        the LAN are the whole point: a home device looking up a blocked domain is the
        signal, so private client addresses are kept. Nothing here leaves the LAN.
        """
        if not self._is_blocked(raw):
            return None
        domain = raw.get("name") or raw.get("query") or raw.get("domain") or raw.get("QH")
        client_ip = raw.get("client") or raw.get("src") or raw.get("src_ip") or raw.get("IP")
        if not domain:
            return None
        query_type = raw.get("query_type") or raw.get("type") or raw.get("QT") or ""
        raw_result = raw.get("Result")
        result: dict[str, Any] = raw_result if isinstance(raw_result, dict) else {}
        provider = raw.get("provider") or ("adguard" if "QH" in raw else "unknown")
        reason = raw.get("block_reason") or result.get("Reason") or ""

        dedup_key = f"dns|blocked|{domain}|{client_ip or 'unknown'}"
        evidence: dict[str, Any] = {
            "sensor": "dns_security",
            "provider": provider,
            "query_type": query_type,
            "blocked": True,
            "block_reason": reason,
            "domain": domain,
        }
        if client_ip:
            evidence["src_ip"] = client_ip
            evidence["client_ip"] = client_ip
        who = client_ip or "an unknown device"

        alert = Alert(
            alert_id=new_id("al-"),
            ts=time.time(),
            severity=DEFAULT_SEVERITY,
            title=f"Blocked DNS lookup: {domain}",
            source="dns_security",
            device_id=None,
            device_name=None,
            description=f"{provider} blocked a lookup of {domain} from {who}",
            rule_id=None,
            mitre=[],
            evidence=evidence,
            dedup_key=dedup_key,
        )
        return Detection(alert=alert, dedup_key=dedup_key)
