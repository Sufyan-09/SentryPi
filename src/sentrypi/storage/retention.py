"""M11/M19 — retention and the disk guard (FR-28).

Two thresholds, straight from the report:

* 80 % used  -> warn (a HIGH alert in the dashboard, not a notification storm)
* 90 % used  -> prune aggressively and say so

Contaminated metric rows are never deleted: they are the forensic record of what the
model was *not* allowed to learn from (FR-14), and deleting them would silently
change what a retrain can prove.
"""

from __future__ import annotations

import logging
from typing import Any

from sentrypi.storage.db import Database
from sentrypi.storage.repos import AlertRepo, MetricRepo, NetworkEventRepo

log = logging.getLogger(__name__)


class RetentionJob:
    def __init__(
        self,
        db: Database,
        *,
        retention_days: int = 30,
        warn_pct: float = 80.0,
        prune_pct: float = 90.0,
        network_retention_days: int = 7,
    ) -> None:
        self.db = db
        self.alerts = AlertRepo(db)
        self.metrics = MetricRepo(db)
        self.network = NetworkEventRepo(db)
        # Zeek network events are high volume and only needed for recent investigations.
        self.network_retention_days = network_retention_days
        self.retention_days = retention_days
        self.warn_pct = warn_pct
        self.prune_pct = prune_pct

    def run(self, now: float, *, disk_used_pct: float | None = None) -> dict[str, Any]:
        """Prune aged rows, then escalate if the disk is still filling up."""
        cutoff = now - self.retention_days * 86400
        report: dict[str, Any] = {
            "cutoff": cutoff,
            "alerts_pruned": self.alerts.purge_before(cutoff),
            "metrics_pruned": self.metrics.purge_before(cutoff, keep_contaminated=True),
            "network_events_pruned": self.network.purge_before(
                now - min(self.network_retention_days, self.retention_days) * 86400
            ),
            "severity": None,
        }

        if disk_used_pct is None:
            return report

        if disk_used_pct >= self.prune_pct:
            # Last resort: halve the window. Contaminated rows still survive.
            emergency_cutoff = now - max(1, self.retention_days // 2) * 86400
            report["metrics_pruned"] += self.metrics.purge_before(emergency_cutoff, keep_contaminated=True)
            report["alerts_pruned"] += self.alerts.purge_before(emergency_cutoff)
            report["network_events_pruned"] += self.network.purge_before(
                now - max(1, self.network_retention_days // 2) * 86400
            )
            report["severity"] = "high"
            report["reason"] = (
                f"disk {disk_used_pct:.1f}% >= {self.prune_pct}%: retention shortened to "
                f"{max(1, self.retention_days // 2)} days"
            )
        elif disk_used_pct >= self.warn_pct:
            report["severity"] = "medium"
            report["reason"] = f"disk {disk_used_pct:.1f}% >= {self.warn_pct}% warn threshold"

        if report["severity"]:
            log.warning("retention: %s", report["reason"])
        return report
