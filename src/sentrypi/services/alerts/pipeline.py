"""M09 — alert pipeline (FR-11, FR-23, FR-25).

One funnel. Suricata, the static rules, the Isolation Forest, the scanner and M19's
health checks all produce ``Detection`` and hand it here. Everything downstream —
persistence, MITRE enrichment, the LLM queue, the WebSocket push, the ntfy push —
happens exactly once, in one place.

Ordering matters and is deliberate:

1. **Contamination first.** If the alert came from a static rule, the training window
   for that device is marked contaminated *before* anything else runs, so a slow LLM
   or a dead notification endpoint cannot open a window where a rule hit becomes
   training data (FR-14).
2. **Persist second.** An alert that only exists in a socket event is an alert that
   vanished on restart.
3. **Fan out third.** Socket and ntfy are side effects; they may fail.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any

from sentrypi.core.events import (
    EV_ALERT_NEW,
    EV_ALERT_TRANSLATED,
    EventBus,
)
from sentrypi.core.ids import new_id
from sentrypi.core.models import Alert, Detection, Severity
from sentrypi.services.alerts.mitre import MitreMapper
from sentrypi.storage.repos import AlertRepo, DeviceRepo

log = logging.getLogger(__name__)

# Severity at or above which a push notification is sent (FR-23).
NOTIFY_THRESHOLD = Severity.HIGH


class AlertPipeline:
    def __init__(
        self,
        *,
        alerts: AlertRepo,
        devices: DeviceRepo,
        bus: EventBus,
        mitre: MitreMapper | None = None,
        anomaly: Any = None,
        translator: Any = None,
        notifier: Any = None,
        mutes: Any = None,
        catalog: Any = None,
    ) -> None:
        self.alerts = alerts
        self.devices = devices
        self.bus = bus
        self.mitre = mitre
        self.anomaly = anomaly
        self.translator = translator
        self.notifier = notifier
        self.mutes = mutes
        # SOC detection catalogue: what kind of attack each rule detects, and the MITRE
        # techniques of Snort signatures (Snort's alert output carries neither).
        self.catalog = catalog
        self.stats: dict[str, int] = {
            "received": 0, "stored": 0, "deduplicated": 0, "notified": 0, "suppressed": 0,
        }

    # ------------------------------------------------------------------
    def submit(self, detection: Detection, *, now: float, cooldown_s: int = 900) -> Alert | None:
        """Process one detection. Returns the stored alert, or None if deduplicated."""
        alert = detection.alert
        self.stats["received"] += 1

        # 1. contamination guard
        if (
            self.anomaly is not None and alert.source == "rules" and alert.device_id
            and detection.contaminates
        ):
            window = int(alert.evidence.get("window_s", 3600))
            self.anomaly.on_rule_hit(alert.device_id, alert.ts, alert.rule_id or "unknown", window)

        # 2. enrichment
        if alert.device_id and not alert.device_name:
            device = self.devices.get(alert.device_id)
            alert.device_name = device.display_name if device else None
        # A SentryPi signature's own techniques (the catalogue's @soc line) come first.
        if self.catalog is not None and not alert.mitre:
            alert.mitre = self.catalog.mitre_for(alert.source, alert.rule_id)
        if self.mitre is not None and alert.rule_id and not alert.mitre:
            alert.mitre = [t.id for t in self.mitre.resolve(list(alert.mitre))] or []
            if not alert.mitre:
                # Rules carry their own technique list in YAML; Suricata events and
                # system alerts are resolved by category.
                alert.mitre = self._resolve_mitre(alert)

        if self.catalog is not None:
            category, techniques = self.catalog.classify(alert)
            if not alert.mitre:
                alert.mitre = techniques
            if category:
                alert.evidence.setdefault("soc_category", category)

        # 2b. owner mutes (blueprint 8.3): a muted alert is still stored as evidence,
        # but arrives closed and nobody's phone buzzes for it.
        mute = None
        if self.mutes is not None:
            mute = self.mutes.match(
                source=alert.source, rule_id=alert.rule_id, device_id=alert.device_id, now=now
            )
        if mute is not None:
            alert.status = "suppressed"
            alert.acknowledged = True
            alert.status_ts = now
            alert.status_by = mute["created_by"]
            alert.status_note = "muted by the owner"

        # 3. persistence
        stored = self.alerts.insert(alert, cooldown_s=cooldown_s)
        if not stored:
            self.stats["deduplicated"] += 1
            return None
        self.stats["stored"] += 1
        if mute is not None:
            self.stats["suppressed"] += 1
            self.alerts.add_history(
                alert.alert_id, action="suppressed", actor="mute", ts=now,
                detail=f"matched mute {mute['mute_id']} set by {mute['created_by']}",
            )

        # 4. fan-out
        self.bus.publish(EV_ALERT_NEW, alert.to_dict())
        if alert.translation_status == "pending" and self.translator is not None:
            self.translator.enqueue(alert)
        if self.notifier is not None and mute is None and alert.severity >= NOTIFY_THRESHOLD:
            try:
                sent = self.notifier.send_alert(alert)
                if sent:
                    self.stats["notified"] += 1
            except Exception:  # noqa: BLE001 - a phone that cannot be reached is not an outage
                log.exception("notification failed for alert %s", alert.alert_id)
        return alert

    def _resolve_mitre(self, alert: Alert) -> list[str]:
        if self.mitre is None:
            return []
        if alert.source == "suricata":
            category = alert.evidence.get("category")
            return self.mitre.for_suricata_category(category)
        if alert.rule_id:
            return list(alert.evidence.get("mitre") or [])
        return []

    # ------------------------------------------------------------------
    def attach_translation(self, alert_id: str, text: str, status: str = "done") -> None:
        self.alerts.set_translation(alert_id, text, status)
        alert = self.alerts.get(alert_id)
        if alert is not None:
            self.bus.publish(EV_ALERT_TRANSLATED, alert.to_dict())

    def handle_suricata(self, event: dict[str, Any], *, now: float) -> Alert | None:
        """Normalise one ``eve.json`` alert record into the pipeline (FR-11)."""
        signature = event.get("alert", {}).get("signature", "Suricata signature")
        category = event.get("alert", {}).get("category", "")
        sev = int(event.get("alert", {}).get("severity", 3))
        severity = {1: Severity.CRITICAL, 2: Severity.HIGH, 3: Severity.MEDIUM}.get(sev, Severity.LOW)
        src_ip = event.get("src_ip")
        # The home device is the source of outbound alerts and the destination of
        # inbound ones (a scan or exploit aimed at it); the source wins when both are.
        device = None
        addresses = [a for a in (src_ip, event.get("dest_ip")) if a]
        if addresses:
            by_ip = {c.ip: c for c in self.devices.list(limit=1000) if c.ip}
            device = next((by_ip[a] for a in addresses if a in by_ip), None)
        # flow_id alone is shared by every signature that fires on one flow; using
        # it as the primary key let a second alert overwrite the first.
        signature_id = event.get("alert", {}).get("signature_id")
        gid = event.get("alert", {}).get("gid", 1)
        rule_id = f"{gid}:{signature_id}" if signature_id is not None else None
        ts = _eve_timestamp(event.get("timestamp"), now)
        # The ID names one alert *event*. Signature + flow alone is not enough: the same
        # signature can fire again on a long flow after the cooldown, and alerts are
        # stored with INSERT OR REPLACE, so the second would overwrite the first (and
        # its acknowledgement). The event time in microseconds tells them apart, while
        # an EVE line read twice still maps to the same row.
        if event.get("flow_id") is not None:
            alert_id = f"suri-{signature_id}-{event.get('flow_id')}-{round(ts * 1_000_000)}"
        else:
            alert_id = new_id("suri-")  # no flow to anchor on; never collide
        alert = Alert(
            alert_id=alert_id,
            ts=ts,
            severity=severity,
            title=signature,
            description=f"Signature match from the intrusion detection engine ({category or 'uncategorised'}).",
            source="suricata",
            device_id=device.device_id if device else None,
            device_name=device.display_name if device else None,
            rule_id=rule_id,
            mitre=[],
            evidence={
                "sensor": "suricata",
                "category": category,
                "classification": category,
                "signature_id": signature_id,
                "gid": gid,
                "rev": event.get("alert", {}).get("rev"),
                "priority": sev,
                "action": event.get("alert", {}).get("action"),
                "src_ip": src_ip,
                "src_port": event.get("src_port"),
                # dst_* as the other sensors write it; dest_* as Suricata does.
                "dst_ip": event.get("dest_ip"),
                "dst_port": event.get("dest_port"),
                "dest_ip": event.get("dest_ip"),
                "dest_port": event.get("dest_port"),
                "protocol": event.get("proto"),
                "proto": event.get("proto"),
                "app_proto": event.get("app_proto"),
                "direction": event.get("direction"),
                "flow_id": event.get("flow_id"),
                "interface": event.get("in_iface"),
                "mitre": [],
            },
            dedup_key=f"suricata|{event.get('alert', {}).get('signature_id')}|{src_ip}",
        )
        # SentryPi's own signatures carry their techniques in the catalogue (applied in
        # submit); the category map is for other rulesets such as Emerging Threats.
        known = self.catalog is not None and self.catalog.signature(rule_id) is not None
        if self.mitre is not None and not known:
            alert.mitre = self.mitre.for_suricata_category(category)
        return self.submit(Detection(alert=alert, dedup_key=alert.dedup_key or ""), now=now)


def _eve_timestamp(value: Any, fallback: float) -> float:
    """Event time of an EVE record, or ``fallback`` when it cannot be read.

    Suricata writes ``"2026-12-15T20:00:01.123456+0000"`` (offset without a colon).
    Numbers are accepted as epoch seconds for hand-written fixtures.
    """
    if isinstance(value, bool):
        return fallback
    if isinstance(value, int | float):
        return float(value)
    if isinstance(value, str) and value:
        for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
            try:
                return datetime.strptime(value, fmt).timestamp()
            except ValueError:
                continue
        try:
            parsed = datetime.fromisoformat(value)
        except ValueError:
            return fallback
        if parsed.tzinfo is None:
            return fallback  # an offset-less time is ambiguous; keep ingest time
        return parsed.timestamp()
    return fallback
