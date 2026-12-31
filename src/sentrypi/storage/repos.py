"""M11 — repositories.

One class per aggregate. Rules the tests actually assert on:

* ``MetricRepo.clean_snapshots`` reads the ``clean_training_data`` **view**, never the
  table, so a contaminated row cannot be trained on (FR-14 / T-AI-04).
* ``MetricRepo.mark_contaminated`` is synchronous — it commits before returning, so a
  rule that fires mid-training is recorded before the detector's caller resumes.
* ``RemediationRepo.append`` is hash-chained; ``verify_chain`` detects tampering that
  bypassed the append-only triggers.
* ``AlertRepo.insert`` deduplicates on ``dedup_key`` within a cooldown window so a
  rule that keeps being true produces one alert per episode (T-SR-*c).
"""

from __future__ import annotations

import builtins
import hashlib
import json
import logging
import time
from collections.abc import Sequence
from typing import Any

from sentrypi.core.ids import new_id, new_token, normalise_mac, stable_id
from sentrypi.core.models import (
    ALERT_STATUSES,
    Alert,
    Device,
    DeviceClass,
    MetricSnapshot,
    RemediationAction,
    Severity,
    TrustState,
)
from sentrypi.storage.db import Database

log = logging.getLogger(__name__)


def _now() -> float:
    return time.time()


def _j(value: Any) -> str:
    return json.dumps(value, default=str)


def _loads(value: str | None, default: Any) -> Any:
    if not value:
        return default
    try:
        return json.loads(value)
    except json.JSONDecodeError:
        return default


# ---------------------------------------------------------------------------
class DeviceRepo:
    def __init__(self, db: Database) -> None:
        self.db = db

    def upsert(self, device: Device) -> Device:
        device.mac = normalise_mac(device.mac)
        if not device.device_id:
            device.device_id = stable_id(device.mac)
        self.db.execute(
            """
            INSERT INTO devices (device_id, mac, ip, hostname, vendor, model, device_class, trust,
                                 fragile, fragile_reason, first_seen, last_seen, services, labels, notes)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(mac) DO UPDATE SET
                ip        = COALESCE(excluded.ip, devices.ip),
                hostname  = COALESCE(excluded.hostname, devices.hostname),
                vendor    = COALESCE(excluded.vendor, devices.vendor),
                model     = COALESCE(excluded.model, devices.model),
                last_seen = MAX(devices.last_seen, excluded.last_seen),
                services  = excluded.services
            """,
            (
                device.device_id, device.mac, device.ip, device.hostname, device.vendor, device.model,
                device.device_class.value, device.trust.value, int(device.fragile), device.fragile_reason,
                device.first_seen, device.last_seen, _j(device.services), _j(device.labels), device.notes,
            ),
        )
        stored = self.get_by_mac(device.mac)
        return stored or device

    def get(self, device_id: str) -> Device | None:
        row = self.db.query_one("SELECT * FROM devices WHERE device_id = ?", (device_id,))
        return None if row is None else self._row(row)

    def get_by_mac(self, mac: str) -> Device | None:
        row = self.db.query_one("SELECT * FROM devices WHERE mac = ?", (mac,))
        return None if row is None else self._row(row)

    def ensure(self, mac: str, *, ip: str | None = None, ts: float | None = None,
               ip_ts: float | None = None, **fields: Any) -> Device:
        """Get-or-create by MAC. The one entry point discovery should use.

        ``ts`` is when the device sent the frame this comes from. ``last_seen`` only moves
        forward: a clock that was set back does not make a device look unseen.

        ``ip_ts`` is when the device itself named ``ip``; None if ``ip`` is a guess.
        """
        mac = normalise_mac(mac)
        existing = self.get_by_mac(mac)
        now = ts if ts is not None else _now()
        if existing is not None:
            if ip and ip != existing.ip:
                existing.ip = ip
            for key, value in fields.items():
                if value is not None and getattr(existing, key, None) != value:
                    setattr(existing, key, value)
            existing.last_seen = max(existing.last_seen, now)
            self._touch(existing)
            if ip and ip_ts is not None:
                self._confirm_ip(mac, ip_ts)
            return existing
        # Drop explicit ``None`` values: they mean "nothing learned this time", and
        # passing them to the dataclass would clobber a field's default (a None
        # ``device_class`` used to crash the trust lookup).
        clean = {k: v for k, v in fields.items() if v is not None}
        device = Device(
            device_id=stable_id(mac),
            mac=mac,
            ip=ip,
            first_seen=now,
            last_seen=now,
            **clean,
        )
        stored = self.upsert(device)
        if ip and ip_ts is not None:
            self._confirm_ip(mac, ip_ts)
        return stored

    def _confirm_ip(self, mac: str, ip_ts: float) -> None:
        self.db.execute("UPDATE devices SET ip_ts=? WHERE mac=?", (ip_ts, mac))

    def _touch(self, device: Device) -> None:
        self.db.execute(
            """
            UPDATE devices SET ip=?, hostname=COALESCE(?, hostname), vendor=COALESCE(?, vendor),
                model=COALESCE(?, model), device_class=?, last_seen=MAX(last_seen, ?), services=?, labels=?
            WHERE device_id=?
            """,
            (
                device.ip, device.hostname, device.vendor, device.model, device.device_class.value,
                device.last_seen, _j(device.services), _j(device.labels), device.device_id,
            ),
        )

    def record_activity(self, seen: Sequence[tuple[str, float, str | None]]) -> None:
        """Take in ``(mac, ts, ip)`` rows in one transaction: heard at ``ts``, using ``ip``.

        ``last_seen`` never moves back and ``first_seen`` is not touched. ``ip`` is None when
        the frame did not name one. An address only replaces one that the device named
        earlier. That is judged by the time of the claim, never by ``last_seen``, which any
        frame moves. Of two claims from the same instant, the one that arrives last counts.
        A MAC that is not registered is ignored.
        """
        with self.db.transaction():
            self.db.executemany(
                "UPDATE devices SET last_seen=MAX(last_seen, ?) WHERE mac=?",
                [(ts, mac) for mac, ts, _ip in seen],
            )
            self.db.executemany(
                "UPDATE devices SET ip=?, ip_ts=? WHERE mac=? AND (ip_ts IS NULL OR ip_ts<=?)",
                [(ip, ts, mac, ts) for mac, ts, ip in seen if ip is not None],
            )

    def forget_future_addresses(self, now: float) -> None:
        """Let the next claim replace an address that was confirmed after ``now``.

        A clock that was wrong and has been set back leaves such times behind. Kept, they
        would refuse every change of address until the clock is there again.
        """
        self.db.execute("UPDATE devices SET ip_ts=NULL WHERE ip_ts>?", (now,))

    def set_class(self, device_id: str, device_class: DeviceClass, *, source: str, reason: str) -> None:
        self.db.execute(
            "UPDATE devices SET device_class=?, class_source=?, class_reason=? WHERE device_id=?",
            (device_class.value, source, reason, device_id),
        )

    def sharing_ip(self, device: Device) -> builtins.list[Device]:
        """Other devices recorded at this device's address."""
        rows = self.db.query(
            "SELECT * FROM devices WHERE ip=? AND device_id<>?", (device.ip, device.device_id)
        )
        return [self._row(r) for r in rows]

    def holder_of_ip(self, ip: str, since: float) -> str | None:
        """MAC of the device that used ``ip`` most recently, if that was after ``since``."""
        mac = self.db.scalar(
            "SELECT mac FROM devices WHERE ip=? AND last_seen>=? ORDER BY last_seen DESC LIMIT 1",
            (ip, since),
        )
        return None if mac is None else str(mac)

    def set_trust(self, device_id: str, trust: TrustState, *, fragile: bool | None = None,
                  reason: str | None = None) -> None:
        if fragile is None:
            self.db.execute("UPDATE devices SET trust=? WHERE device_id=?", (trust.value, device_id))
            return
        self.db.execute(
            "UPDATE devices SET trust=?, fragile=?, fragile_reason=? WHERE device_id=?",
            (trust.value, int(fragile), reason, device_id),
        )

    def set_owner_fields(
        self,
        device_id: str,
        *,
        name: str | None = None,
        clear_name: bool = False,
        labels: builtins.list[str] | None = None,
        fragile: bool | None = None,
        fragile_reason: str | None = None,
        trust: TrustState | None = None,
    ) -> None:
        """Apply an owner's edit in one transaction. ``None`` leaves a field alone."""
        sets: builtins.list[str] = []
        args: builtins.list[Any] = []
        if clear_name or name is not None:
            sets.append("name=?")
            args.append(None if clear_name else name)
        if labels is not None:
            sets.append("labels=?")
            args.append(_j(labels))
        if fragile is not None:
            sets += ["fragile=?", "fragile_reason=?"]
            args += [int(fragile), fragile_reason]
        if trust is not None:
            sets.append("trust=?")
            args.append(trust.value)
        if not sets:
            return
        # Every column name above is a literal in this method; values are bound parameters.
        columns = ", ".join(sets)
        self.db.execute(
            f"UPDATE devices SET {columns} WHERE device_id=?", (*args, device_id)  # nosec B608
        )

    # ``list`` shadows the builtin inside the class body, so the return annotation
    # must name it explicitly or mypy reads it as the method itself.
    def list(self, *, trust: str | None = None, limit: int = 500) -> builtins.list[Device]:
        if trust:
            rows = self.db.query(
                "SELECT * FROM devices WHERE trust=? ORDER BY last_seen DESC LIMIT ?", (trust, limit)
            )
        else:
            rows = self.db.query("SELECT * FROM devices ORDER BY last_seen DESC LIMIT ?", (limit,))
        return [self._row(r) for r in rows]

    def count(self) -> int:
        return int(self.db.scalar("SELECT COUNT(*) FROM devices") or 0)

    def add_event(self, device_id: str, kind: str, *, ts: float | None = None, detail: str = "") -> None:
        self.db.execute(
            "INSERT INTO device_events (device_id, ts, kind, detail) VALUES (?,?,?,?)",
            (device_id, ts if ts is not None else _now(), kind, detail),
        )

    def events(self, device_id: str, limit: int = 50) -> builtins.list[dict[str, Any]]:
        rows = self.db.query(
            "SELECT ts, kind, detail FROM device_events WHERE device_id=? ORDER BY ts DESC LIMIT ?",
            (device_id, limit),
        )
        return [dict(r) for r in rows]

    @staticmethod
    def _row(row: Any) -> Device:
        return Device(
            device_id=row["device_id"],
            mac=row["mac"],
            ip=row["ip"],
            hostname=row["hostname"],
            vendor=row["vendor"],
            model=row["model"],
            device_class=DeviceClass(row["device_class"]),
            trust=TrustState(row["trust"]),
            fragile=bool(row["fragile"]),
            fragile_reason=row["fragile_reason"],
            first_seen=row["first_seen"],
            last_seen=row["last_seen"],
            services=_loads(row["services"], []),
            labels=_loads(row["labels"], []),
            notes=row["notes"],
            name=row["name"],
            class_source=row["class_source"],
            class_reason=row["class_reason"],
        )


# ---------------------------------------------------------------------------
class MetricRepo:
    """Snapshot store. ``clean_snapshots`` is the trainer's only legal input."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def upsert(self, snap: MetricSnapshot) -> None:
        self.db.execute(
            """
            INSERT INTO metric_snapshots (device_id, ts, bytes_out, bytes_in, distinct_contacts,
                                          dns_queries, connections)
            VALUES (?,?,?,?,?,?,?)
            ON CONFLICT(device_id, ts) DO UPDATE SET
                bytes_out=excluded.bytes_out, bytes_in=excluded.bytes_in,
                distinct_contacts=excluded.distinct_contacts, dns_queries=excluded.dns_queries,
                connections=excluded.connections
            """,
            (snap.device_id, snap.ts, snap.bytes_out, snap.bytes_in, snap.distinct_contacts,
             snap.dns_queries, snap.connections),
        )

    def mark_contaminated(self, device_id: str, ts_from: float, ts_to: float, rule_id: str) -> int:
        """FR-14: synchronous, committed immediately, never reversible by deletion."""
        cursor = self.db.execute(
            """
            UPDATE metric_snapshots
               SET is_contaminated=1, contamination_rule=?
             WHERE device_id=? AND ts>=? AND ts<=? AND is_contaminated=0
            """,
            (rule_id, device_id, ts_from, ts_to),
        )
        return int(cursor.rowcount or 0)

    def clean_snapshots(self, device_id: str, limit: int = 10_000) -> list[MetricSnapshot]:
        rows = self.db.query(
            "SELECT * FROM clean_training_data WHERE device_id=? ORDER BY ts ASC LIMIT ?",
            (device_id, limit),
        )
        return [self._row(r) for r in rows]

    def all_snapshots(self, device_id: str, limit: int = 10_000) -> list[MetricSnapshot]:
        rows = self.db.query(
            "SELECT * FROM metric_snapshots WHERE device_id=? ORDER BY ts ASC LIMIT ?",
            (device_id, limit),
        )
        return [self._row(r) for r in rows]

    def hourly_traffic(self, since: float, device_id: str | None = None) -> dict[str, list[dict[str, float]]]:
        """Traffic per device and hour since ``since``, oldest hour first.

        Summed by SQLite, so the dashboard can ask for every device at once without
        loading a day of snapshots into Python.
        """
        where = "ts >= ?"
        params: tuple[Any, ...] = (since,)
        if device_id is not None:
            where, params = "ts >= ? AND device_id = ?", (since, device_id)
        rows = self.db.query(
            "SELECT device_id, CAST(ts / 3600 AS INTEGER) * 3600 AS hour, SUM(bytes_out) AS bytes_out, "
            "SUM(bytes_in) AS bytes_in, SUM(dns_queries) AS dns_queries "
            f"FROM metric_snapshots WHERE {where} GROUP BY device_id, hour ORDER BY hour",  # noqa: S608  # nosec B608
            params,
        )
        series: dict[str, list[dict[str, float]]] = {}
        for row in rows:
            series.setdefault(row["device_id"], []).append({
                "ts": row["hour"], "bytes_out": float(row["bytes_out"] or 0),
                "bytes_in": float(row["bytes_in"] or 0), "dns_queries": float(row["dns_queries"] or 0),
            })
        return series

    def clean_count(self, device_id: str) -> int:
        return int(
            self.db.scalar("SELECT COUNT(*) FROM clean_training_data WHERE device_id=?", (device_id,)) or 0
        )

    def total_count(self, device_id: str) -> int:
        return int(
            self.db.scalar("SELECT COUNT(*) FROM metric_snapshots WHERE device_id=?", (device_id,)) or 0
        )

    def contaminated_fraction(self, device_id: str) -> float:
        total = self.total_count(device_id)
        if total == 0:
            return 0.0
        return round(1.0 - self.clean_count(device_id) / total, 4)

    def baseline_median(self, device_id: str, metric: str, since_ts: float) -> float | None:
        """Median of a clean metric over a window — feeds the SR-03/SR-19 baseline rules."""
        if metric not in MetricSnapshot.FEATURES:
            raise ValueError(f"unknown metric: {metric}")
        # metric is checked against MetricSnapshot.FEATURES above, so it is a column name.
        rows = self.db.query(
            f"SELECT {metric} AS v FROM clean_training_data WHERE device_id=? AND ts>=? ORDER BY v",  # nosec B608
            (device_id, since_ts),
        )
        values = [float(r["v"]) for r in rows if r["v"] is not None]
        if len(values) < 5:
            return None
        mid = len(values) // 2
        return values[mid] if len(values) % 2 else (values[mid - 1] + values[mid]) / 2

    def latest(self, device_id: str) -> MetricSnapshot | None:
        row = self.db.query_one(
            "SELECT * FROM metric_snapshots WHERE device_id=? ORDER BY ts DESC LIMIT 1", (device_id,)
        )
        return None if row is None else self._row(row)

    def purge_before(self, cutoff_ts: float, *, keep_contaminated: bool = True) -> int:
        """FR-28 retention. Contaminated rows are forensic evidence and are kept."""
        if keep_contaminated:
            cursor = self.db.execute(
                "DELETE FROM metric_snapshots WHERE ts < ? AND is_contaminated = 0", (cutoff_ts,)
            )
        else:
            cursor = self.db.execute("DELETE FROM metric_snapshots WHERE ts < ?", (cutoff_ts,))
        return int(cursor.rowcount or 0)

    @staticmethod
    def _row(row: Any) -> MetricSnapshot:
        return MetricSnapshot(
            device_id=row["device_id"],
            ts=row["ts"],
            bytes_out=row["bytes_out"],
            bytes_in=row["bytes_in"],
            distinct_contacts=row["distinct_contacts"],
            dns_queries=row["dns_queries"],
            connections=row["connections"],
        )


# ---------------------------------------------------------------------------
class AlertRepo:
    def __init__(self, db: Database) -> None:
        self.db = db

    def insert(self, alert: Alert, *, cooldown_s: int = 0) -> bool:
        """Insert unless an identical ``dedup_key`` fired less than ``cooldown_s`` from it.

        At exactly ``cooldown_s`` the cooldown is over, as it is for the rule engine. The
        difference is computed the way the engine does, so rounding cannot tell them apart.

        Only alerts near this one in time count. One stamped far in the future, by a clock
        that has since been set back, must not silence every later alert until then.

        Returns True when a new row was written. Deduplication is what makes
        "fires exactly once per qualifying episode" true (T-SR-*).

        When no ``dedup_key`` is supplied one is derived from the alert's identity,
        because the safe default for a security appliance is one alert per episode,
        not one per evaluation tick.
        """
        if not alert.dedup_key:
            alert.dedup_key = "|".join(
                str(part) for part in (alert.source, alert.rule_id, alert.device_id) if part
            )
        if alert.dedup_key and cooldown_s > 0:
            existing = self.db.query_one(
                "SELECT ts FROM alerts WHERE dedup_key=? AND ts BETWEEN ? AND ?"
                " AND ABS(? - ts) < ? LIMIT 1",
                (alert.dedup_key, alert.ts - cooldown_s - 1, alert.ts + cooldown_s + 1,
                 alert.ts, cooldown_s),
            )
            if existing is not None:
                return False
        self.db.execute(
            """
            INSERT OR REPLACE INTO alerts (alert_id, ts, severity, title, description, source,
                device_id, device_name, rule_id, mitre, evidence, translation, translation_status,
                acknowledged, dedup_key, status, status_ts, status_by, status_note)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                alert.alert_id, alert.ts, alert.severity.value, alert.title, alert.description,
                alert.source, alert.device_id, alert.device_name, alert.rule_id, _j(alert.mitre),
                _j(alert.evidence), alert.translation, alert.translation_status,
                int(alert.acknowledged), alert.dedup_key, alert.status, alert.status_ts,
                alert.status_by, alert.status_note,
            ),
        )
        return True

    def last_ts(self, dedup_key: str, *, after: float, until: float) -> float | None:
        """When this alert was last stored in ``(after, until]``, or None."""
        ts = self.db.scalar(
            "SELECT MAX(ts) FROM alerts WHERE dedup_key=? AND ts>? AND ts<=?", (dedup_key, after, until)
        )
        return None if ts is None else float(ts)

    def get(self, alert_id: str) -> Alert | None:
        row = self.db.query_one("SELECT * FROM alerts WHERE alert_id=?", (alert_id,))
        return None if row is None else self._row(row)

    def list(self, *, limit: int = 100, severity: str | None = None,
             device_id: str | None = None,
             statuses: Sequence[str] | None = None) -> builtins.list[Alert]:
        sql = "SELECT * FROM alerts WHERE 1=1"
        params: list[Any] = []
        if severity:
            sql += " AND severity=?"
            params.append(severity)
        if statuses:
            # Only "?" placeholders are formatted in; the values are bound parameters.
            sql += f" AND status IN ({','.join('?' for _ in statuses)})"  # nosec B608
            params.extend(statuses)
        if device_id:
            sql += " AND device_id=?"
            params.append(device_id)
        sql += " ORDER BY ts DESC LIMIT ?"
        params.append(limit)
        return [self._row(r) for r in self.db.query(sql, params)]

    def pending_translation(self, limit: int = 20) -> builtins.list[Alert]:
        rows = self.db.query(
            "SELECT * FROM alerts WHERE translation_status='pending' ORDER BY ts ASC LIMIT ?", (limit,)
        )
        return [self._row(r) for r in rows]

    def merge_evidence(self, alert_id: str, extra: dict[str, Any]) -> None:
        """Add or replace top-level evidence keys in one statement (no read-modify-write)."""
        self.db.execute(
            "UPDATE alerts SET evidence=json_patch(COALESCE(evidence, '{}'), ?) WHERE alert_id=?",
            (_j(extra), alert_id),
        )

    def set_translation(self, alert_id: str, text: str, status: str = "done") -> None:
        self.db.execute(
            "UPDATE alerts SET translation=?, translation_status=? WHERE alert_id=?",
            (text, status, alert_id),
        )

    def acknowledge(self, alert_id: str, value: bool = True, *, actor: str = "system",
                    ts: float | None = None) -> None:
        self.set_status(alert_id, "acknowledged" if value else "new", actor=actor, ts=ts)

    def set_status(self, alert_id: str, status: str, *, actor: str, note: str | None = None,
                   ts: float | None = None, detail: str = "") -> None:
        """Change an alert's lifecycle status and record who did it (blueprint 8.3)."""
        if status not in ALERT_STATUSES:
            raise ValueError(f"unknown alert status {status!r}")
        now = ts if ts is not None else _now()
        acknowledged = status in {"acknowledged", "resolved", "dismissed"}
        self.db.execute(
            "UPDATE alerts SET status=?, acknowledged=?, status_ts=?, status_by=?, status_note=? "
            "WHERE alert_id=?",
            (status, int(acknowledged), now, actor, note, alert_id),
        )
        self.add_history(alert_id, action=status, actor=actor, ts=now,
                         detail="; ".join(part for part in (note, detail) if part))

    def add_history(self, alert_id: str, *, action: str, actor: str, ts: float | None = None,
                    detail: str = "") -> None:
        self.db.execute(
            "INSERT INTO alert_history (alert_id, ts, actor, action, detail) VALUES (?,?,?,?,?)",
            (alert_id, ts if ts is not None else _now(), actor, action, detail),
        )

    def history(self, alert_id: str, limit: int = 50) -> builtins.list[dict[str, Any]]:
        rows = self.db.query(
            "SELECT ts, actor, action, detail FROM alert_history WHERE alert_id=? "
            "ORDER BY ts DESC, id DESC LIMIT ?",
            (alert_id, limit),
        )
        return [dict(r) for r in rows]

    def count(self) -> int:
        return int(self.db.scalar("SELECT COUNT(*) FROM alerts") or 0)

    def counts_by_severity(
        self, since_ts: float | None = None, statuses: Sequence[str] | None = None
    ) -> dict[str, int]:
        """Alerts per severity, zeros included. The one query behind every severity summary."""
        where = "1=1"
        params: builtins.list[Any] = []
        if since_ts is not None:
            where += " AND ts>=?"
            params.append(since_ts)
        if statuses is not None:
            where += f" AND status IN ({','.join('?' for _ in statuses)})"
            params.extend(statuses)
        rows = self.db.query(
            f"SELECT severity, COUNT(*) AS n FROM alerts WHERE {where} GROUP BY severity",  # noqa: S608  # nosec B608
            params,
        )
        return {**{s.value: 0 for s in Severity}, **{r["severity"]: int(r["n"]) for r in rows}}

    def purge_before(self, cutoff_ts: float) -> int:
        self.db.execute(
            "DELETE FROM alert_history WHERE alert_id IN (SELECT alert_id FROM alerts WHERE ts < ?)",
            (cutoff_ts,),
        )
        self.db.execute("DELETE FROM alert_mutes WHERE expires_ts < ?", (cutoff_ts,))
        return int(self.db.execute("DELETE FROM alerts WHERE ts < ?", (cutoff_ts,)).rowcount or 0)

    @staticmethod
    def _row(row: Any) -> Alert:
        return Alert(
            alert_id=row["alert_id"],
            ts=row["ts"],
            severity=Severity(row["severity"]),
            title=row["title"],
            description=row["description"],
            source=row["source"],
            device_id=row["device_id"],
            device_name=row["device_name"],
            rule_id=row["rule_id"],
            mitre=_loads(row["mitre"], []),
            evidence=_loads(row["evidence"], {}),
            translation=row["translation"],
            translation_status=row["translation_status"],
            acknowledged=bool(row["acknowledged"]),
            dedup_key=row["dedup_key"],
            status=row["status"],
            status_ts=row["status_ts"],
            status_by=row["status_by"],
            status_note=row["status_note"],
        )


class AlertMuteRepo:
    """Owner mutes: alerts matching (source, rule, device) are stored as suppressed."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def add(self, *, source: str, rule_id: str, device_id: str | None, created_ts: float,
            expires_ts: float, created_by: str, reason: str = "", from_alert_id: str | None = None,
            title: str = "", device_name: str | None = None) -> dict[str, Any]:
        mute_id = new_id("mu-")
        self.db.execute(
            """
            INSERT INTO alert_mutes (mute_id, source, rule_id, device_id, created_ts, expires_ts,
                created_by, reason, from_alert_id, title, device_name)
            VALUES (?,?,?,?,?,?,?,?,?,?,?)
            """,
            (mute_id, source, rule_id, device_id, created_ts, expires_ts, created_by, reason,
             from_alert_id, title, device_name),
        )
        return self.get(mute_id) or {}

    def get(self, mute_id: str) -> dict[str, Any] | None:
        row = self.db.query_one("SELECT * FROM alert_mutes WHERE mute_id=?", (mute_id,))
        return None if row is None else dict(row)

    def active(self, now: float) -> builtins.list[dict[str, Any]]:
        rows = self.db.query(
            "SELECT * FROM alert_mutes WHERE lifted_ts IS NULL AND expires_ts > ? "
            "ORDER BY expires_ts ASC",
            (now,),
        )
        return [dict(r) for r in rows]

    def match(self, *, source: str, rule_id: str | None, device_id: str | None,
              now: float) -> dict[str, Any] | None:
        if not rule_id:
            return None
        row = self.db.query_one(
            "SELECT * FROM alert_mutes WHERE source=? AND rule_id=? AND device_id IS ? "
            "AND lifted_ts IS NULL AND expires_ts > ? ORDER BY expires_ts DESC LIMIT 1",
            (source, rule_id, device_id, now),
        )
        return None if row is None else dict(row)

    def lift(self, mute_id: str, *, actor: str, ts: float) -> bool:
        cursor = self.db.execute(
            "UPDATE alert_mutes SET lifted_ts=?, lifted_by=? WHERE mute_id=? AND lifted_ts IS NULL",
            (ts, actor, mute_id),
        )
        return bool(cursor.rowcount)


# ---------------------------------------------------------------------------
class RemediationRepo:
    """Append-only, hash-chained audit log (FR-22).

    ``row_hash = sha256(prev_hash || canonical(fields))``. SQLite triggers already
    make UPDATE/DELETE impossible through the API; the chain additionally detects a
    direct file edit, which the triggers cannot.
    """

    GENESIS = "0" * 64

    def __init__(self, db: Database) -> None:
        self.db = db

    def _last_hash(self) -> str:
        row = self.db.query_one("SELECT row_hash FROM remediation_log ORDER BY id DESC LIMIT 1")
        return self.GENESIS if row is None else str(row["row_hash"])

    @staticmethod
    def _digest(prev_hash: str, payload: dict[str, Any]) -> str:
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
        return hashlib.sha256((prev_hash + canonical).encode("utf-8")).hexdigest()

    def append(
        self,
        *,
        action_id: str,
        action: str,
        target: str,
        actor: str,
        status: str,
        device_id: str | None = None,
        alert_id: str | None = None,
        params: dict[str, Any] | None = None,
        result: str | None = None,
        error: str | None = None,
        rollback_of: str | None = None,
        ts: float | None = None,
    ) -> str:
        ts = ts if ts is not None else _now()
        params = params or {}
        payload = {
            "action_id": action_id, "ts": ts, "action": action, "target": target,
            "device_id": device_id, "alert_id": alert_id, "actor": actor, "status": status,
            "params": params, "result": result, "error": error, "rollback_of": rollback_of,
        }
        # Reading the previous hash and inserting must be one atomic step: two
        # concurrent appends could otherwise chain off the same predecessor and
        # leave a log that fails its own integrity check.
        with self.db.transaction():
            prev = self._last_hash()
            digest = self._digest(prev, payload)
            self.db.execute(
                """
                INSERT INTO remediation_log (action_id, ts, action, target, device_id, alert_id, actor,
                    status, params, result, error, rollback_of, prev_hash, row_hash)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (action_id, ts, action, target, device_id, alert_id, actor, status, _j(params),
                 result, error, rollback_of, prev, digest),
            )
        return digest

    def list(self, limit: int = 200) -> builtins.list[dict[str, Any]]:
        # Newest first by number, not by time: nothing is ever inserted in between, and the clock can be set back.
        rows = self.db.query("SELECT * FROM remediation_log ORDER BY id DESC LIMIT ?", (limit,))
        out = []
        for row in rows:
            item = dict(row)
            item["params"] = _loads(item["params"], {})
            out.append(item)
        return out

    def for_action(self, action_id: str) -> builtins.list[dict[str, Any]]:
        rows = self.db.query(
            "SELECT * FROM remediation_log WHERE action_id=? ORDER BY id ASC", (action_id,)
        )
        return [dict(r) for r in rows]

    def verify_chain(self) -> tuple[bool, str | None]:
        """Recompute every hash. Returns ``(ok, first_bad_id)``."""
        prev = self.GENESIS
        for row in self.db.query("SELECT * FROM remediation_log ORDER BY id ASC"):
            payload = {
                "action_id": row["action_id"], "ts": row["ts"], "action": row["action"],
                "target": row["target"], "device_id": row["device_id"], "alert_id": row["alert_id"],
                "actor": row["actor"], "status": row["status"], "params": _loads(row["params"], {}),
                "result": row["result"], "error": row["error"], "rollback_of": row["rollback_of"],
            }
            expected = self._digest(prev, payload)
            if expected != row["row_hash"] or prev != row["prev_hash"]:
                return False, str(row["id"])
            prev = row["row_hash"]
        return True, None


# ---------------------------------------------------------------------------
class PendingActionRepo:
    """Two-phase destructive actions (FR-22, T-RM-01)."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def create(self, action: RemediationAction, ttl_s: int = 300) -> RemediationAction:
        action.confirm_token = action.confirm_token or new_token(16)
        self.db.execute(
            """
            INSERT INTO pending_actions (action_id, action, target, device_id, alert_id, requested_by,
                requested_ts, confirm_token, status, params, expires_ts)
            VALUES (?,?,?,?,?,?,?,?,?,?,?)
            """,
            (action.action_id, action.action, action.target, action.device_id, action.alert_id,
             action.requested_by, action.requested_ts, action.confirm_token, action.status,
             _j(action.params), action.requested_ts + ttl_s),
        )
        return action

    def get(self, action_id: str) -> RemediationAction | None:
        row = self.db.query_one("SELECT * FROM pending_actions WHERE action_id=?", (action_id,))
        return None if row is None else self._row(row)

    def list_pending(self) -> list[RemediationAction]:
        rows = self.db.query(
            "SELECT * FROM pending_actions WHERE status='pending' ORDER BY requested_ts DESC"
        )
        return [self._row(r) for r in rows]

    def set_status(self, action_id: str, status: str, *, error: str | None = None) -> None:
        self.db.execute(
            "UPDATE pending_actions SET status=?, error=? WHERE action_id=?", (status, error, action_id)
        )

    def transition(self, action_id: str, old: str, new: str) -> bool:
        """Move from ``old`` to ``new`` in one step. False when it was not (or no longer) ``old``."""
        cursor = self.db.execute(
            "UPDATE pending_actions SET status=?, error=NULL WHERE action_id=? AND status=?",
            (new, action_id, old),
        )
        return cursor.rowcount == 1

    def in_status(self, *statuses: str) -> list[RemediationAction]:
        rows = self.db.query(
            "SELECT * FROM pending_actions WHERE status IN (SELECT value FROM json_each(?)) "
            "ORDER BY requested_ts, action_id",
            (json.dumps(statuses),),
        )
        return [self._row(r) for r in rows]

    def expired(self, now: float) -> list[str]:
        rows = self.db.query(
            "SELECT action_id FROM pending_actions WHERE status='pending' AND expires_ts < ?", (now,)
        )
        return [str(r["action_id"]) for r in rows]

    @staticmethod
    def _row(row: Any) -> RemediationAction:
        return RemediationAction(
            action_id=row["action_id"],
            action=row["action"],
            target=row["target"],
            device_id=row["device_id"],
            requested_ts=row["requested_ts"],
            requested_by=row["requested_by"],
            status=row["status"],
            confirm_token=row["confirm_token"],
            alert_id=row["alert_id"],
            params=_loads(row["params"], {}),
            error=row["error"],
        )


# ---------------------------------------------------------------------------
class UserRepo:
    def __init__(self, db: Database) -> None:
        self.db = db

    def create(self, username: str, password_hash: str, *, must_change: bool = True,
               recovery_hash: str | None = None) -> str:
        user_id = new_id("u-")
        self.db.execute(
            """
            INSERT INTO users (user_id, username, password_hash, must_change, recovery_hash, created_ts)
            VALUES (?,?,?,?,?,?)
            """,
            (user_id, username.lower(), password_hash, int(must_change), recovery_hash, _now()),
        )
        return user_id

    def get_by_username(self, username: str) -> dict[str, Any] | None:
        row = self.db.query_one("SELECT * FROM users WHERE username=?", (username.lower(),))
        return None if row is None else dict(row)

    def get(self, user_id: str) -> dict[str, Any] | None:
        row = self.db.query_one("SELECT * FROM users WHERE user_id=?", (user_id,))
        return None if row is None else dict(row)

    def count(self) -> int:
        return int(self.db.scalar("SELECT COUNT(*) FROM users") or 0)

    # Columns ``update`` may write. Column names are interpolated into SQL, so they
    # must come from this fixed set, never from a caller-supplied key.
    UPDATABLE = frozenset({
        "username", "password_hash", "must_change", "totp_secret", "totp_enabled",
        "recovery_hash", "recovery_used", "last_login_ts", "failed_attempts", "locked_until",
    })

    def update(self, user_id: str, **fields: Any) -> None:
        if not fields:
            return
        unknown = set(fields) - self.UPDATABLE
        if unknown:
            raise ValueError(f"not an updatable users column: {sorted(unknown)}")
        columns = ", ".join(f"{k}=?" for k in fields)
        # Column names were checked against UPDATABLE above; values are bound parameters.
        self.db.execute(
            f"UPDATE users SET {columns} WHERE user_id=?", (*fields.values(), user_id)  # nosec B608
        )

    def record_login(self, user_id: str, ok: bool) -> None:
        if ok:
            self.db.execute(
                "UPDATE users SET last_login_ts=?, failed_attempts=0 WHERE user_id=?", (_now(), user_id)
            )
        else:
            self.db.execute("UPDATE users SET failed_attempts=failed_attempts+1 WHERE user_id=?", (user_id,))


MODE_PREFIX = "session_mode:"  # app_settings key of one session's display mode
MODE_KEEP_S = 7 * 86400  # how long after a session's end, for a browser that signs in again


class SessionRepo:
    def __init__(self, db: Database) -> None:
        self.db = db

    def create(self, user_id: str, ttl_s: int, *, user_agent: str = "", remote_addr: str = "") -> str:
        session_id = new_id("s-")
        now = _now()
        self.db.execute(
            """
            INSERT INTO sessions (session_id, user_id, created_ts, last_seen_ts, expires_ts, revoked,
                user_agent, remote_addr)
            VALUES (?,?,?,?,?,0,?,?)
            """,
            (session_id, user_id, now, now, now + ttl_s, user_agent[:200], remote_addr[:64]),
        )
        return session_id

    def get(self, session_id: str) -> dict[str, Any] | None:
        row = self.db.query_one("SELECT * FROM sessions WHERE session_id=?", (session_id,))
        return None if row is None else dict(row)

    def touch(self, session_id: str, extend_s: int = 0) -> None:
        """Record activity, optionally sliding the absolute expiry forward."""
        now = _now()
        if extend_s > 0:
            self.db.execute(
                """
                UPDATE sessions
                   SET last_seen_ts=?, expires_ts=MAX(expires_ts, ?)
                 WHERE session_id=?
                """,
                (now, now + extend_s, session_id),
            )
            return
        self.db.execute("UPDATE sessions SET last_seen_ts=? WHERE session_id=?", (now, session_id))

    def revoke(self, session_id: str) -> None:
        self.db.execute("UPDATE sessions SET revoked=1 WHERE session_id=?", (session_id,))

    def revoke_all(self, user_id: str) -> None:
        self.db.execute("UPDATE sessions SET revoked=1 WHERE user_id=?", (user_id,))

    def revoke_all_except(self, user_id: str, keep_session_id: str) -> int:
        """Kill every session but one — used after a password change."""
        cursor = self.db.execute(
            "UPDATE sessions SET revoked=1 WHERE user_id=? AND session_id<>?",
            (user_id, keep_session_id),
        )
        return int(cursor.rowcount or 0)


    def forget_old_modes(self) -> None:
        """Drop the display modes of sessions that ended some time ago, or that are gone."""
        self.db.execute(
            """
            DELETE FROM app_settings
             WHERE substr(key, 1, ?) = ?
               AND substr(key, ?) NOT IN (SELECT session_id FROM sessions WHERE expires_ts >= ?)
            """,
            (len(MODE_PREFIX), MODE_PREFIX, len(MODE_PREFIX) + 1, _now() - MODE_KEEP_S),
        )


class SettingsRepo:
    def __init__(self, db: Database) -> None:
        self.db = db

    def get(self, key: str, default: Any = None) -> Any:
        row = self.db.query_one("SELECT value FROM app_settings WHERE key=?", (key,))
        return default if row is None else _loads(row["value"], default)

    def set(self, key: str, value: Any) -> None:
        self.db.execute(
            "INSERT INTO app_settings (key, value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, _j(value)),
        )

    def all(self) -> dict[str, Any]:
        return {r["key"]: _loads(r["value"], None) for r in self.db.query("SELECT key, value FROM app_settings")}


class CveRepo:
    def __init__(self, db: Database) -> None:
        self.db = db

    def add_finding(self, device_id: str, *, port: int | None, product: str, version: str,
                    cve_id: str, severity: str, summary: str, ts: float | None = None) -> None:
        self.db.execute(
            """
            INSERT OR REPLACE INTO cve_findings (device_id, ts, port, product, version, cve_id,
                severity, summary)
            VALUES (?,?,?,?,?,?,?,?)
            """,
            (device_id, ts if ts is not None else _now(), port, product, version, cve_id, severity,
             summary[:600]),
        )

    def for_device(self, device_id: str) -> list[dict[str, Any]]:
        rows = self.db.query(
            "SELECT * FROM cve_findings WHERE device_id=? ORDER BY severity DESC, ts DESC", (device_id,)
        )
        return [dict(r) for r in rows]

    def add_credential(self, device_id: str, *, port: int, service: str, username: str,
                       status: str, ts: float | None = None) -> None:
        self.db.execute(
            """
            INSERT OR REPLACE INTO device_credentials_found (device_id, ts, port, service, username, status)
            VALUES (?,?,?,?,?,?)
            """,
            (device_id, ts if ts is not None else _now(), port, service, username, status),
        )

    def credentials_for_device(self, device_id: str) -> list[dict[str, Any]]:
        rows = self.db.query("SELECT * FROM device_credentials_found WHERE device_id=?", (device_id,))
        return [dict(r) for r in rows]


class OtaRepo:
    def __init__(self, db: Database) -> None:
        self.db = db

    def record(self, *, to_version: str, sha256: str, signature_ok: bool, status: str,
               from_version: str | None = None, detail: str = "") -> None:
        self.db.execute(
            """
            INSERT INTO ota_history (ts, from_version, to_version, sha256, signature_ok, status, detail)
            VALUES (?,?,?,?,?,?,?)
            """,
            (_now(), from_version, to_version, sha256, int(signature_ok), status, detail[:600]),
        )

    def history(self, limit: int = 20) -> list[dict[str, Any]]:
        return [dict(r) for r in self.db.query(
            "SELECT * FROM ota_history ORDER BY ts DESC LIMIT ?", (limit,)
        )]


# ---------------------------------------------------------------------------
NETWORK_EVENT_KINDS = ("conn", "dns", "http", "ssl")
_NETEV_COLUMNS = (
    "ts", "kind", "uid", "src_ip", "src_port", "dst_ip", "dst_port", "proto", "service",
    "device_id", "summary", "bytes_out", "bytes_in", "duration", "data",
)


class NetworkEventRepo:
    """Zeek's record of network activity (conn, dns, http, ssl), for the SOC."""

    def __init__(self, db: Database) -> None:
        self.db = db

    def insert_many(self, events: Sequence[dict[str, Any]]) -> int:
        if not events:
            return 0
        rows = [
            tuple(_j(e.get("data") or {}) if c == "data" else e.get(c) for c in _NETEV_COLUMNS)
            for e in events
        ]
        with self.db.transaction():  # all or none, so a failed batch can be tried again
            self.db.executemany(
                f"INSERT INTO network_events ({', '.join(_NETEV_COLUMNS)}) "  # noqa: S608  # nosec B608 - fixed column names
                f"VALUES ({', '.join('?' for _ in _NETEV_COLUMNS)})",
                rows,
            )
        return len(rows)

    def search(
        self,
        *,
        kinds: Sequence[str] | None = None,
        ip: str | None = None,
        ips: Sequence[str] | None = None,
        uid: str | None = None,
        device_id: str | None = None,
        text: str | None = None,
        since: float | None = None,
        before: float | None = None,
        limit: int = 200,
    ) -> builtins.list[dict[str, Any]]:
        sql = "SELECT * FROM network_events WHERE 1=1"
        params: list[Any] = []
        if kinds:
            sql += f" AND kind IN ({','.join('?' for _ in kinds)})"
            params.extend(kinds)
        wanted = [a for a in ([ip] if ip else []) + list(ips or []) if a]
        if wanted:
            marks = ",".join("?" for _ in wanted)
            sql += f" AND (src_ip IN ({marks}) OR dst_ip IN ({marks}))"
            params.extend(wanted * 2)
        if uid:
            sql += " AND uid = ?"
            params.append(uid)
        if device_id:
            sql += " AND device_id = ?"
            params.append(device_id)
        if text:
            pattern = "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            sql += " AND (summary LIKE ? ESCAPE '\\' OR service LIKE ? ESCAPE '\\')"
            params.extend([pattern, pattern])
        if since is not None:
            sql += " AND ts >= ?"
            params.append(since)
        if before is not None:
            sql += " AND ts < ?"
            params.append(before)
        sql += " ORDER BY ts DESC LIMIT ?"
        params.append(limit)
        return [self._row(r) for r in self.db.query(sql, params)]

    def counts_since(self, since: float) -> dict[str, int]:
        return {
            str(r["kind"]): int(r["n"])
            for r in self.db.query(
                "SELECT kind, COUNT(*) AS n FROM network_events WHERE ts >= ? GROUP BY kind", (since,)
            )
        }

    def latest_ts(self) -> float | None:
        row = self.db.query_one("SELECT MAX(ts) AS ts FROM network_events")
        return float(row["ts"]) if row and row["ts"] is not None else None

    def purge_before(self, cutoff_ts: float) -> int:
        return int(self.db.execute("DELETE FROM network_events WHERE ts < ?", (cutoff_ts,)).rowcount or 0)

    @staticmethod
    def _row(row: Any) -> dict[str, Any]:
        out = {c: row[c] for c in _NETEV_COLUMNS if c != "data"}
        out["id"] = row["id"]
        out["data"] = _loads(row["data"], {})
        return out
