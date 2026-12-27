"""SOC statistics over the alerts table: counts, timeline, top rules and devices, search.

Everything here is a read-only SQL query on ``alerts``. The live part of the SOC view
is the existing event stream (``alert.new`` / ``alert.updated`` over SSE); these
queries give the view its starting state and its counters, and are cheap enough to
re-run every few seconds on a Pi (they use the ``ts`` index and a bounded window).
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from typing import Any

from sentrypi.core.models import Alert
from sentrypi.storage.repos import AlertRepo

SEVERITY_ORDER = ("info", "low", "medium", "high", "critical")
# Timeline bands: two that need action now, and the rest.
TIMELINE_BANDS = ("critical", "high", "other")
SOURCES = ("rules", "snort", "suricata", "zeek", "dns", "anomaly", "scan", "health", "system")

WINDOWS = {"1h": (3600, 60), "6h": (6 * 3600, 600), "24h": (86400, 3600), "7d": (7 * 86400, 6 * 3600)}

_CATEGORY_SQL = "COALESCE(json_extract(evidence, '$.soc_category'), '')"


class SocStats:
    def __init__(self, alerts: AlertRepo) -> None:
        self.alerts = alerts
        self.db = alerts.db

    # ------------------------------------------------------------------ overview
    def overview(self, now: float, window: str = "1h") -> dict[str, Any]:
        span, bucket = WINDOWS[window]
        since = now - span
        by_severity = {s: 0 for s in SEVERITY_ORDER}
        for row in self.db.query(
            "SELECT severity, COUNT(*) AS n FROM alerts WHERE ts >= ? GROUP BY severity", (since,)
        ):
            by_severity[row["severity"]] = int(row["n"])
        open_by_severity = {s: 0 for s in SEVERITY_ORDER}
        for row in self.db.query(
            "SELECT severity, COUNT(*) AS n FROM alerts WHERE status IN ('new','acknowledged') "
            "GROUP BY severity"
        ):
            open_by_severity[row["severity"]] = int(row["n"])
        by_source = {
            row["source"]: int(row["n"])
            for row in self.db.query(
                "SELECT source, COUNT(*) AS n FROM alerts WHERE ts >= ? GROUP BY source ORDER BY n DESC",
                (since,),
            )
        }
        by_category = {
            (row["category"] or "uncategorised"): int(row["n"])
            for row in self.db.query(
                f"SELECT {_CATEGORY_SQL} AS category, COUNT(*) AS n FROM alerts "  # nosec B608
                "WHERE ts >= ? GROUP BY category ORDER BY n DESC",
                (since,),
            )
        }
        top_rules = [
            {
                "source": row["source"],
                "rule_id": row["rule_id"],
                "title": row["title"],
                "severity": row["severity"],
                "count": int(row["n"]),
                "last_ts": row["last_ts"],
            }
            for row in self.db.query(
                "SELECT source, rule_id, MAX(title) AS title, MAX(severity) AS severity, "
                "COUNT(*) AS n, MAX(ts) AS last_ts FROM alerts WHERE ts >= ? AND rule_id IS NOT NULL "
                "GROUP BY source, rule_id ORDER BY n DESC, last_ts DESC LIMIT 8",
                (since,),
            )
        ]
        # MAX(severity) above is alphabetical; take the worst real severity per rule instead.
        for item in top_rules:
            item["severity"] = self._worst_severity(item["source"], item["rule_id"], since)
        top_devices = [
            {
                "device_id": row["device_id"],
                "device_name": row["device_name"] or row["device_id"],
                "count": int(row["n"]),
                "critical": int(row["crit"]),
                "last_ts": row["last_ts"],
            }
            for row in self.db.query(
                "SELECT device_id, MAX(device_name) AS device_name, COUNT(*) AS n, "
                "SUM(CASE WHEN severity IN ('critical','high') THEN 1 ELSE 0 END) AS crit, "
                "MAX(ts) AS last_ts FROM alerts WHERE ts >= ? AND device_id IS NOT NULL "
                "GROUP BY device_id ORDER BY crit DESC, n DESC LIMIT 8",
                (since,),
            )
        ]
        recent = self.db.query_one("SELECT COUNT(*) AS n FROM alerts WHERE ts >= ?", (now - 300,))
        return {
            "window": window,
            "since": since,
            "now": now,
            "total": sum(by_severity.values()),
            "by_severity": by_severity,
            "open_by_severity": open_by_severity,
            "open_total": sum(open_by_severity.values()),
            "by_source": by_source,
            "by_category": by_category,
            "timeline": self.timeline(now, span, bucket),
            "top_rules": top_rules,
            "top_devices": top_devices,
            "last_5m": int(recent["n"]) if recent else 0,
        }

    def _worst_severity(self, source: str, rule_id: str, since: float) -> str:
        rows = self.db.query(
            "SELECT DISTINCT severity FROM alerts WHERE source=? AND rule_id=? AND ts >= ?",
            (source, rule_id, since),
        )
        present = {r["severity"] for r in rows}
        for sev in reversed(SEVERITY_ORDER):
            if sev in present:
                return sev
        return "info"

    def timeline(self, now: float, span: int, bucket: int) -> dict[str, Any]:
        """Alert counts per bucket, oldest first, split into critical / high / other."""
        count = math.ceil(span / bucket)
        # Buckets end at ``now`` so the newest bar is always the current one.
        start = now - count * bucket
        series = {band: [0] * count for band in TIMELINE_BANDS}
        for row in self.db.query(
            "SELECT CAST((ts - ?) / ? AS INTEGER) AS b, severity, COUNT(*) AS n FROM alerts "
            "WHERE ts >= ? AND ts <= ? GROUP BY b, severity",
            (start, bucket, start, now),
        ):
            index = min(int(row["b"]), count - 1)
            band = row["severity"] if row["severity"] in ("critical", "high") else "other"
            series[band][index] += int(row["n"])
        return {"start": start, "bucket_s": bucket, "bands": list(TIMELINE_BANDS), "series": series}

    # ------------------------------------------------------------------ rules
    def rule_hits(self, now: float) -> dict[tuple[str, str], dict[str, Any]]:
        hits: dict[tuple[str, str], dict[str, Any]] = {}
        for row in self.db.query(
            "SELECT source, rule_id, COUNT(*) AS n7, "
            "SUM(CASE WHEN ts >= ? THEN 1 ELSE 0 END) AS n24, MAX(ts) AS last_ts "
            "FROM alerts WHERE ts >= ? AND rule_id IS NOT NULL GROUP BY source, rule_id",
            (now - 86400, now - 7 * 86400),
        ):
            hits[(row["source"], row["rule_id"])] = {
                "hits_7d": int(row["n7"]),
                "hits_24h": int(row["n24"] or 0),
                "last_hit": row["last_ts"],
            }
        return hits

    def technique_hits(self, now: float) -> dict[str, dict[str, Any]]:
        """Alerts per MITRE technique in the last 24 hours and 7 days."""
        hits: dict[str, dict[str, Any]] = {}
        for row in self.db.query(
            "SELECT j.value AS tid, COUNT(*) AS n7, "
            "SUM(CASE WHEN a.ts >= ? THEN 1 ELSE 0 END) AS n24, MAX(a.ts) AS last_ts "
            "FROM alerts a, json_each(a.mitre) j WHERE a.ts >= ? GROUP BY j.value",
            (now - 86400, now - 7 * 86400),
        ):
            hits[str(row["tid"])] = {
                "hits_7d": int(row["n7"]),
                "hits_24h": int(row["n24"] or 0),
                "last_hit": row["last_ts"],
            }
        return hits

    # ------------------------------------------------------------------ search
    def search(
        self,
        *,
        limit: int = 200,
        min_severity: str | None = None,
        sources: Sequence[str] | None = None,
        statuses: Sequence[str] | None = None,
        rule_id: str | None = None,
        device_id: str | None = None,
        category: str | None = None,
        technique: str | None = None,
        text: str | None = None,
        since: float | None = None,
        before: float | None = None,
    ) -> list[Alert]:
        sql = "SELECT * FROM alerts WHERE 1=1"
        params: list[Any] = []
        if min_severity:
            allowed = SEVERITY_ORDER[SEVERITY_ORDER.index(min_severity):]
            sql += f" AND severity IN ({','.join('?' for _ in allowed)})"
            params.extend(allowed)
        if sources:
            sql += f" AND source IN ({','.join('?' for _ in sources)})"
            params.extend(sources)
        if statuses:
            sql += f" AND status IN ({','.join('?' for _ in statuses)})"
            params.extend(statuses)
        if rule_id:
            sql += " AND rule_id = ?"
            params.append(rule_id)
        if device_id:
            sql += " AND device_id = ?"
            params.append(device_id)
        if category:
            sql += f" AND {_CATEGORY_SQL} = ?"
            params.append(category)
        if technique:
            sql += " AND EXISTS (SELECT 1 FROM json_each(alerts.mitre) WHERE json_each.value = ?)"
            params.append(technique)
        if text:
            pattern = "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            sql += (
                " AND (title LIKE ? ESCAPE '\\' OR description LIKE ? ESCAPE '\\' "
                "OR device_name LIKE ? ESCAPE '\\' OR rule_id LIKE ? ESCAPE '\\' "
                "OR evidence LIKE ? ESCAPE '\\')"
            )
            params.extend([pattern] * 5)
        if since is not None:
            sql += " AND ts >= ?"
            params.append(since)
        if before is not None:
            sql += " AND ts < ?"
            params.append(before)
        sql += " ORDER BY ts DESC LIMIT ?"
        params.append(limit)
        # Only "?" placeholders and fixed column expressions are formatted in.
        return [self.alerts._row(r) for r in self.db.query(sql, params)]  # noqa: SLF001

