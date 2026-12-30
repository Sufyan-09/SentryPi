"""What each part of SentryPi is doing right now, for both dashboards.

Every engine keeps its own counters and reasons. This puts them into one list with one set
of states, so that no page has to guess whether silence means "nothing happened" or "nothing
is listening". A part is only called ``operational`` when something shows that it works.
"""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
from typing import Any

OPERATIONAL = "operational"
LEARNING = "learning"        # works, but has not seen enough yet
DEGRADED = "degraded"        # works in part, or could not read some of its records
UNVERIFIED = "unverified"    # switched on, but nothing shows that it works
UNAVAILABLE = "unavailable"  # switched on and not working
DISABLED = "disabled"
SIMULATED = "simulated"      # recorded example data on mock hardware

#: How long unreadable or refused records keep a part "degraded".
PROBLEM_WINDOW_S = 3600.0
#: Without a processing round for this long, nothing is being analysed.
STALLED_S = 120.0

#: Counters of records that an engine could not use.
PROBLEM_COUNTERS = ("rejected", "malformed_lines", "errors")
_COUNTERS = {
    "received": "Records read", "network_events": "Network events stored", "submitted": "Alerts passed on",
    "deduplicated": "Repeats held back", "skipped": "Not relevant", "rejected": "Incomplete alerts refused",
    "malformed_lines": "Unreadable lines", "errors": "Errors",
}
_SENSOR_STATES = {"ok": OPERATIONAL, "warn": DEGRADED, "off": DISABLED, "crit": UNAVAILABLE}

#: Home mode: what a part is for, and what its state means to the owner.
_PLAIN = {
    "capture": ("Listening to your network", "what your devices send"),
    "rules": ("Checking for unusual behaviour", "unusual behaviour"),
    "anomaly": ("Learning what is normal", "changes in a device's habits"),
    "suricata": ("Attack detection", "known attacks"),
    "snort": ("Second attack detection", "known attacks"),
    "zeek": ("Connection records", "who your devices talk to"),
    "dns": ("Blocked websites", "websites that your filter blocked"),
}


class ProblemWatch:
    """Remembers when an engine's problem counters last rose; the counters alone never say."""

    def __init__(self) -> None:
        self._totals: dict[str, int] = {}
        self._since: dict[str, float] = {}

    def note(self, name: str, status: Any, now: float) -> None:
        total = sum(int(getattr(status, counter, 0) or 0) for counter in PROBLEM_COUNTERS)
        if total > self._totals.get(name, 0):
            self._since[name] = now
        self._totals[name] = total

    def recent(self, name: str, now: float) -> bool:
        since = self._since.get(name)
        return since is not None and abs(now - since) < PROBLEM_WINDOW_S


NO_CONSENT = "waiting for consent to monitor this network"


def services(ctx: Any, sensors: Iterable[dict[str, Any]], now: float) -> list[dict[str, Any]]:
    """One row per part. ``sensors`` are the SOC's rows for the detection engines."""
    rows = [_capture(ctx)]
    adapters = {"suricata": ctx.suricata, "snort": ctx.snort, "zeek": ctx.zeek, "dns": ctx.dns_security}
    for sensor in [*sensors, _dns(ctx)]:
        row = {"id": sensor["id"], "name": sensor["name"], "detail": sensor["detail"],
               "state": _SENSOR_STATES.get(sensor["state"], sensor["state"]), "counters": [],
               "last_error": None, "last_record_ts": sensor.get("last_alert_ts")}
        if row["id"] == "rules":
            _analysis(row, ctx, now)
        elif row["id"] == "anomaly" and ctx.anomaly.enabled:
            ready = sum(1 for model in ctx.anomaly.summary() if model["ready"])
            row["state"] = OPERATIONAL if ready else LEARNING
            row["detail"] = f"{ready} of {len(ctx.anomaly.summary())} device models ready"
        elif row["id"] != "anomaly":
            status = adapters[row["id"]].status()
            row["counters"] = [
                {"id": key, "label": label, "value": int(getattr(status, key))}
                for key, label in _COUNTERS.items() if hasattr(status, key)
            ]
            if row["id"] == "zeek" and adapters["zeek"].settings.zeek_enabled and not status.running:
                # The adapter calls itself disabled while the folder is missing.
                row["state"] = UNAVAILABLE
                row["detail"] = f"{adapters['zeek'].settings.zeek_log_dir} was not there when SentryPi started; " \
                                "restart SentryPi once Zeek writes its logs there"
            elif sensor.get("simulated"):
                row["state"] = SIMULATED if row["state"] == OPERATIONAL else row["state"]
            elif row["state"] == DEGRADED and _nothing_arrives(row["id"], status):
                row["state"] = UNAVAILABLE
            elif row["state"] == DEGRADED and row["id"] == "zeek" and not sensor.get("events_5m") and not status.errors:
                row["state"] = UNVERIFIED  # quiet for 15 minutes: broken, or nothing to record
            elif row["state"] == OPERATIONAL and sensor.get("running") is None and not sensor.get("events_5m"):
                row["state"] = UNVERIFIED
            if status.enabled:
                row["last_error"] = status.last_error or None
                if row["state"] in (OPERATIONAL, UNVERIFIED, SIMULATED) and ctx.problems.recent(row["id"], now):
                    row["state"] = DEGRADED
                    row["detail"] += "; some of its records could not be used in the last hour"
        rows.append(row)
    if not ctx.monitoring_allowed():
        for row in rows:
            if row["id"] != "anomaly" and row["state"] != DISABLED:
                row["state"], row["detail"] = UNAVAILABLE, NO_CONSENT
    for row in rows:
        row["plain_name"], subject = _PLAIN[row["id"]]
        row["summary"] = _summary(row, subject)
    return rows


def for_home(rows: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """The same parts and states, in plain words and without paths, addresses or counters."""
    return [{"id": r["id"], "name": r["plain_name"], "state": r["state"], "summary": r["summary"]} for r in rows]


def _nothing_arrives(engine: str, status: Any) -> bool:
    """Without its alert log an engine may run, but SentryPi hears nothing from it."""
    present = {"suricata": "eve_present", "snort": "alert_log_present"}.get(engine)
    return present is not None and not getattr(status, present)


def _capture(ctx: Any) -> dict[str, Any]:
    capture = ctx.capture_status()
    limited = (capture.get("visibility") or {}).get("state") == "limited"
    if capture["simulated"]:
        state, detail = SIMULATED, "scripted scenario on mock hardware"
    elif capture["state"] == "capturing":
        state = DEGRADED if limited else OPERATIONAL
        detail = "traffic between other devices does not seem to arrive" if limited else "receiving packets"
    elif capture["state"] == "quiet":
        state, detail = DEGRADED, "open, but no packets are arriving"
    else:
        state, detail = UNAVAILABLE, str(capture.get("error") or "stopped")
    return {"id": "capture", "name": "Packet capture", "state": state, "detail": detail, "counters": [],
            "last_error": capture.get("last_error"), "last_record_ts": capture.get("last_packet_ts")}


def _analysis(row: dict[str, Any], ctx: Any, now: float) -> None:
    """Rules only detect something while the processing rounds run."""
    last = ctx.last_tick
    if last is None:
        row["state"], row["detail"] = UNVERIFIED, f"{row['detail']}; no processing round has run yet"
    elif now - last > STALLED_S:
        row["state"], row["detail"] = UNAVAILABLE, "processing has stopped"


def _dns(ctx: Any) -> dict[str, Any]:
    adapter = ctx.dns_security
    status = adapter.status()
    path = adapter.settings.dns_security_log_path
    # The adapter calls itself disabled while the log is missing; the owner did switch it on.
    if not adapter.settings.dns_security_enabled:
        state, detail = "off", "not enabled (Pi-hole or AdGuard Home log)"
    elif not Path(path).exists():
        state, detail = "crit", f"no query log at {path}"
    elif not status.running:
        state, detail = "crit", f"{path} was not there when SentryPi started; restart SentryPi to read it"
    else:
        state, detail = "ok", f"reading {path}"
    # Records that arrived show that the filter works; an empty log does not.
    return {"id": "dns", "name": "DNS filter log", "state": state, "detail": detail,
            "running": True if status.received else None}


def _summary(row: dict[str, Any], subject: str) -> str:
    if row["detail"] == NO_CONSENT:
        return "Not listening, because nobody has confirmed that this network may be monitored."
    if row["state"] == DEGRADED and row["id"] == "rules":
        return "Working. Some checks wait for a list that SentryPi has not downloaded yet."
    if row["state"] == DEGRADED and row["id"] == "capture":
        return "Working in part. SentryPi may not hear everything your devices send."
    return {
        OPERATIONAL: "Working.",
        LEARNING: "Still learning. It cannot notice changes yet.",
        DEGRADED: f"Working in part. SentryPi may miss some information about {subject}.",
        UNVERIFIED: "Switched on, but SentryPi cannot confirm that it is working.",
        UNAVAILABLE: f"Not working. SentryPi gets no information about {subject}.",
        DISABLED: "Not set up.",
        SIMULATED: "Showing example data, not your network.",
    }[row["state"]]
