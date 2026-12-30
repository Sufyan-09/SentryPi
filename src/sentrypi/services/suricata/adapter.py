"""M35 — Suricata IDS ingestion (FR-11).

Suricata runs as an **independent, operator-managed process** (e.g. its own systemd
unit) with ``eve-log`` JSON output enabled. SentryPi never launches, configures or
controls it, and needs no privileges for this: it only reads ``eve.json``.

This adapter is deliberately thin. It connects two pieces that already exist and are
tested on their own:

* :class:`~sentrypi.services.capture.aggregator.EveTailer` follows ``eve.json``. It
  survives rotation and truncation, leaves a partially written last line for the next
  poll, and keeps only ``event_type == "alert"`` records.
* :meth:`AlertPipeline.handle_suricata` normalises one alert: severity, device
  lookup, MITRE mapping, and a per-signature, per-flow ID and dedup key. It refuses a
  record that is not a whole alert (:mod:`sentrypi.services.suricata.eve`), which is
  counted in ``rejected``; the records after it are read as usual.

Only **alert** records become alerts. Suricata's ``dns``/``http``/``tls``/``flow``
records describe normal traffic, and turning each one into a dashboard alert would
bury real detections.

Suricata alerts are detection-only. Like every other source, they reach remediation
only through REQUEST → CONFIRM → EXECUTE → AUDIT. SentryPi never blocks automatically
on a Suricata alert.

Disabled by default (``SENTRYPI_SURICATA_ENABLED=0``). When disabled, or when the EVE
file does not exist, every method is a cheap no-op and SentryPi works normally.

History: the version added in ``40d551c`` filtered records on ``event`` instead of
Suricata's ``event_type`` key, so it would have discarded every real EVE line. It
treated benign protocol records as detections, required the Suricata binary path to
exist on the SentryPi host, and was never called by the application.
"""

from __future__ import annotations

import logging
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sentrypi.services.capture.aggregator import EveTailer, is_there
from sentrypi.services.suricata.eve import MalformedEveAlert

log = logging.getLogger(__name__)

#: Alerts kept in memory while the database cannot store them.
MAX_HELD = 10_000


@dataclass(slots=True)
class SuricataStatus:
    """Read-only status of the Suricata adapter (shown under ``/api/v1/status``)."""

    enabled: bool = False
    running: bool = False
    eve_log: str = ""
    eve_present: bool = False
    received: int = 0
    submitted: int = 0
    deduplicated: int = 0
    #: Alert records refused because they do not say what matched or whose traffic it was.
    rejected: int = 0
    errors: int = 0
    malformed_lines: int = 0
    last_alert_ts: float | None = None
    last_error: str | None = None


class SuricataAdapter:
    """Follow Suricata's EVE log and feed alert records into the alert pipeline."""

    def __init__(
        self,
        settings: Any,
        pipeline: Any = None,
        *,
        from_start: bool = False,
        checkpoints: Any = None,
    ) -> None:
        self.settings = settings
        # Where the tailer saves its place (SettingsRepo), so a restart resumes there.
        self.checkpoints = checkpoints
        self.pipeline = pipeline
        # Start at the end of an existing file by default: a restart must not replay
        # (and re-notify about) every alert Suricata ever wrote.
        self._from_start = from_start
        self._tailer: EveTailer | None = None
        self._held: list[dict[str, Any]] = []
        self._running = False
        self.stats = SuricataStatus()

    @property
    def enabled(self) -> bool:
        return bool(getattr(self.settings, "suricata_enabled", False))

    @property
    def eve_path(self) -> Path:
        return Path(getattr(self.settings, "suricata_eve_log", "/var/log/suricata/eve.json"))

    # ------------------------------------------------------------------ lifecycle
    def start(self) -> bool:
        """Begin following ``eve.json``. Returns False (and does nothing) when disabled."""
        if not self.enabled:
            log.debug("Suricata ingestion disabled")
            return False
        if self._running:
            return True
        self._tailer = EveTailer(
            self.eve_path,
            from_start=self._from_start,
            checkpoints=self.checkpoints,
            checkpoint_key=f"tailer:suricata:{self.eve_path}",
        )
        self._running = True
        if not is_there(self.eve_path):
            # Not an error: Suricata may start after SentryPi. The tailer picks the
            # file up when it appears.
            log.warning("Suricata enabled but %s cannot be read yet; waiting for it", self.eve_path)
        else:
            log.info("Suricata ingestion following %s", self.eve_path)
        return True

    def stop(self) -> None:
        """Stop reading. Never touches the Suricata process itself."""
        self._running = False
        self._tailer = None
        self._held = []

    def tailers(self) -> list[EveTailer]:
        return [self._tailer] if self._tailer is not None else []

    # ------------------------------------------------------------------ polling
    def poll(self, now: float | None = None) -> int:
        """Submit new alert records to the pipeline; returns how many were stored."""
        if not self._running or self._tailer is None:
            return 0
        now = now if now is not None else time.time()
        try:
            records = self._tailer.poll()
        except OSError as exc:
            self.stats.errors += 1
            problem = f"cannot read {self.eve_path}: {exc}"
            if problem != self.stats.last_error:  # once, not every second
                log.warning(problem)
            self.stats.last_error = problem
            records = []
        self.stats.received += len(records)
        records, self._held = [*self._held, *records], []
        stored = 0
        for at, record in enumerate(records):
            if self.pipeline is None:
                continue
            try:
                alert = self.pipeline.handle_suricata(record, now=now)
            except MalformedEveAlert as exc:
                self.stats.rejected += 1
                self.stats.last_error = f"refused an incomplete Suricata alert: {exc}"
                log.warning("%s (%d so far)", self.stats.last_error, self.stats.rejected)
                continue
            except sqlite3.OperationalError as exc:  # the database, not the record: try again
                self.stats.errors += 1
                self._held = records[at:][:MAX_HELD]
                problem = f"the database cannot store Suricata alerts: {exc}"
                if problem != self.stats.last_error:
                    log.error("%s; %d are kept and tried again", problem, len(self._held))
                self.stats.last_error = problem
                break
            except Exception as exc:  # noqa: BLE001 - one bad record must not stop the rest
                self.stats.errors += 1
                self.stats.last_error = f"pipeline rejected a Suricata record: {exc}"
                log.exception("pipeline rejected a Suricata record")
                continue
            if alert is None:
                self.stats.deduplicated += 1
            else:
                stored += 1
                self.stats.submitted += 1
                self.stats.last_alert_ts = alert.ts
        return stored

    def status(self) -> SuricataStatus:
        self.stats.enabled = self.enabled
        self.stats.running = self._running
        self.stats.eve_log = str(self.eve_path)
        self.stats.eve_present = is_there(self.eve_path)
        self.stats.malformed_lines = self._tailer.malformed if self._tailer else 0
        return self.stats
