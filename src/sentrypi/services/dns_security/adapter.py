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

    Pi-hole writes query logs in a space-separated format:
        Aug  5 14:22:33 dnsmasq[1234]: query[A] example.com from 192.168.1.50

    AdGuard Home writes query logs in a similar format or as structured JSON
    depending on configuration.

    Only queries are logged — never responses to arbitrary external hosts. The
    adapter never modifies DNS configuration, never changes router settings, and
    never sends device data anywhere.
    """

    # Pi-hole/dnsmasq query log regex:
    #   Aug  5 14:22:33 dnsmasq[pid]: query[A] example.com from 192.168.1.50
    PIHOLE_RE = re.compile(
        r"\w+\s+\d+\s+\d+:\d+:\d+\s+dnsmasq\[\d+\]:\s+query\[([A-Z]+)\]\s+(\S+)\s+from\s+(\S+)"
    )

    # AdGuard Home query log (JSON format when enabled):
    #   {"time":"2024-01-01T12:00:00Z","client":"192.168.1.50","name":"example.com","type":"A","reply_type":"NXDOMAIN","reply_code":2,"elapsed":12}
    ADGUARD_RE = None  # parsed per-line as JSON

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
        self._log_position = 0
        self._log_inode = None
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

    @staticmethod
    def _parse_text_line(line: str) -> dict[str, Any] | None:
        """Parse a Pi-hole/dnsmasq text query log line.

        Format: Aug  5 14:22:33 dnsmasq[pid]: query[A] example.com from 192.168.1.50
        """
        m = re.match(
            r"\w+\s+\d+\s+\d+:\d+:\d+\s+dnsmasq\[\d+\]:\s+query\[([A-Z]+)\]\s+(\S+)\s+from\s+(\S+)",
            line,
        )
        if not m:
            return None
        return {
            "query_type": m.group(1),
            "domain": m.group(2),
            "client": m.group(3),
            "provider": "pihole",
            "timestamp": None,  # text logs don't include a parseable year
        }

    # ------------------------------------------------------------------
    # normalization
    # ------------------------------------------------------------------
    def _normalize(self, raw: dict[str, Any]) -> Detection | None:
        """Convert one DNS query log record into a Detection.

        Returns None when the record lacks a query/domain.
        """
        domain = raw.get("name") or raw.get("query") or raw.get("domain")
        client_ip = raw.get("client") or raw.get("src") or raw.get("src_ip")
        query_type = raw.get("query_type") or raw.get("type", "")
        reply_code = raw.get("reply_code", "")
        reply_type = raw.get("reply_type", "")

        if not domain or not client_ip:
            return None

        # NFR-02: never alert on queries to private/LAN addresses — those are
        # internal and not a security signal.
        import ipaddress

        try:
            addr = ipaddress.ip_address(client_ip)
            if addr.is_private or addr.is_loopback or addr.is_link_local:
                return None
        except ValueError:
            return None

        # Build dedup key from domain + client IP.
        dedup_key = f"dns|{domain}|{client_ip}"

        evidence: dict[str, Any] = {
            "sensor": "dns_security",
            "provider": raw.get("provider", "unknown"),
            "query_type": query_type,
            "reply_code": reply_code,
            "reply_type": reply_type,
            "src_ip": client_ip,
            "client_ip": client_ip,
            "domain": domain,
        }

        alert = Alert(
            alert_id=new_id("al-"),
            ts=time.time(),
            severity=DEFAULT_SEVERITY,
            title=f"DNS query: {domain}",
            source="dns_security",
            device_id=None,
            device_name=None,
            description=f"DNS query for {domain} from {client_ip}",
            rule_id=None,
            mitre=[],
            evidence=evidence,
            dedup_key=dedup_key,
        )
        return Detection(alert=alert, dedup_key=dedup_key)
