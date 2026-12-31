"""SOC view API: overview counters, alert search and the detection rule catalogue.

These routes are registered by :func:`sentrypi.api.routes.register_routes`, so they get
the same authentication, CSRF and rate-limit wrapping as every other route.

They answer only in **Professional** mode. A SOC console is made of exactly the
technical detail that Home mode withholds (rule ids, MITRE techniques, addresses,
evidence; T-UI-02), so in Home mode the routes refuse rather than return a view with
its content stripped out. Live updates come over the existing event stream
(``/api/v1/events/stream``: ``alert.new``, ``alert.updated``).
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable
from typing import Any

from flask import g, jsonify, request

from sentrypi.core.models import ALERT_STATUSES, OPEN_ALERT_STATUSES
from sentrypi.services.overview import services
from sentrypi.services.soc.catalog import CATEGORIES
from sentrypi.services.soc.engine_state import KINDS
from sentrypi.services.soc.sensors import snort_sensor, suricata_sensor, zeek_sensor
from sentrypi.services.soc.stats import SEVERITY_ORDER, WINDOWS, SocStats
from sentrypi.storage.repos import NETWORK_EVENT_KINDS

SEARCH_TEXT_MAX = 100
TECHNIQUE_ID = re.compile(r"T\d{4}(\.\d{3})?")
ZEEK_UID = re.compile(r"[A-Za-z0-9]{6,32}")
# How far either side of an alert to look for the network events behind it.
PIVOT_MINUTES = 5.0


ATTACK_DOMAINS = ("enterprise", "ics")
_NO_HITS = {"hits_7d": 0, "hits_24h": 0, "last_hit": None}


def _error(code: str, message: str, status: int):
    return jsonify({"error": {"code": code, "message": message}}), status


def pro_only():
    if getattr(g, "mode", "layman") != "pro":
        return _error(
            "pro_mode_required",
            "The SOC view shows technical detail. Switch to Professional mode to use it.",
            403,
        )
    return None


def _csv(name: str, allowed: tuple[str, ...]) -> list[str] | None:
    raw = request.args.get(name, "")
    if not raw:
        return None
    values = [v.strip() for v in raw.split(",") if v.strip()]
    bad = [v for v in values if v not in allowed]
    if bad:
        raise ValueError(f"{name}: unknown value(s) {', '.join(bad)}")
    return values


def _float(name: str) -> float | None:
    raw = request.args.get(name)
    if raw in (None, ""):
        return None
    value = float(raw)
    if value != value or value in (float("inf"), float("-inf")):  # NaN / infinity
        raise ValueError(f"{name} must be a number")
    return value


def register_soc_routes(get: Callable[..., Any], ctx: Any) -> None:
    stats = SocStats(ctx.alerts)

    @get("/api/v1/soc/overview")
    def soc_overview():
        """SOC counters, alert timeline, top rules and devices, sensor state (Professional mode)."""
        refused = pro_only()
        if refused:
            return refused
        window = request.args.get("window", "1h")
        if window not in WINDOWS:
            return _error("bad_request", f"window must be one of {', '.join(WINDOWS)}", 400)
        payload = stats.overview(ctx.clock.now(), window)
        payload["sensors"] = _sensors(ctx)
        rows = {row["id"]: row for row in services(ctx, payload["sensors"], ctx.clock.now())}
        for sensor in payload["sensors"]:
            row = rows[sensor["id"]]
            sensor.update(service_state=row["state"], detail=row["detail"], counters=row["counters"],
                          last_error=row["last_error"])
        payload["categories"] = CATEGORIES
        return jsonify(payload)

    @get("/api/v1/soc/alerts")
    def soc_alerts():
        """Search alerts by severity, engine, kind, status, rule, device, text and time (Professional mode)."""
        refused = pro_only()
        if refused:
            return refused
        try:
            limit = int(request.args.get("limit", 200))
            if not 1 <= limit <= 500:
                raise ValueError("limit must be between 1 and 500")
            min_severity = request.args.get("min_severity") or None
            if min_severity is not None and min_severity not in SEVERITY_ORDER:
                raise ValueError(f"min_severity must be one of {', '.join(SEVERITY_ORDER)}")
            status = request.args.get("status", "all")
            if status in ("", "all"):
                statuses: list[str] | None = None
            elif status == "open":
                statuses = list(OPEN_ALERT_STATUSES)
            else:
                statuses = _csv("status", ALERT_STATUSES)
            category = request.args.get("category") or None
            if category is not None and category not in CATEGORIES:
                raise ValueError("unknown category")
            text = (request.args.get("q") or "").strip()[:SEARCH_TEXT_MAX] or None
            sources = None
            raw_sources = request.args.get("source", "")
            if raw_sources:
                sources = [s.strip() for s in raw_sources.split(",") if s.strip()]
                if any(len(s) > 32 or not s.replace("_", "").isalnum() for s in sources):
                    raise ValueError("source must be a comma-separated list of source names")
            technique = request.args.get("technique") or None
            if technique is not None and not TECHNIQUE_ID.fullmatch(technique):
                raise ValueError("technique must be a MITRE technique ID such as T1110 or T1021.002")
            alerts = stats.search(
                technique=technique,
                limit=limit,
                min_severity=min_severity,
                sources=sources,
                statuses=statuses,
                rule_id=(request.args.get("rule_id") or None),
                device_id=(request.args.get("device_id") or None),
                category=category,
                text=text,
                since=_float("since"),
                before=_float("before"),
            )
        except ValueError as exc:
            return _error("bad_request", str(exc), 400)
        return jsonify([{**a.to_dict(), "can_mute": bool(a.rule_id)} for a in alerts])

    @get("/api/v1/soc/attack")
    def soc_attack():
        """MITRE ATT&CK coverage matrix: techniques SentryPi detects and how often each fired (Professional mode)."""
        refused = pro_only()
        if refused:
            return refused
        library = ctx.mitre.library
        if library is None:
            return _error("unavailable", "The MITRE ATT&CK library is not installed (config/mitre/attack.json.gz).", 503)
        domain = request.args.get("domain", "enterprise")
        if domain not in ATTACK_DOMAINS:
            return _error("bad_request", f"domain must be one of {', '.join(ATTACK_DOMAINS)}", 400)
        now = ctx.clock.now()
        rules = ctx.soc_catalog.describe({}, engines=_engines(ctx))
        hits = stats.technique_hits(now)
        covered: dict[str, dict[str, Any]] = {}
        for rule in rules:
            for tid in rule["mitre"]:
                tid = library.canonical(tid)
                entry = covered.setdefault(tid, {"rules": [], **_NO_HITS})
                entry["rules"].append({"engine": rule["engine"], "rule_id": rule["rule_id"], "name": rule["name"]})
        for tid, counts in hits.items():
            canonical = library.canonical(tid)
            entry = covered.setdefault(canonical, {"rules": [], **_NO_HITS})
            entry["hits_7d"] += counts["hits_7d"]
            entry["hits_24h"] += counts["hits_24h"]
            entry["last_hit"] = max(filter(None, (entry["last_hit"], counts["last_hit"])), default=None)
        in_domain = {tid: v for tid, v in covered.items()
                     if tid in library.techniques and library.techniques[tid]["domain"] == domain}
        return jsonify({
            "version": library.version,
            "domain": domain,
            "domains": {d: sum(1 for t in covered if t in library.techniques and library.techniques[t]["domain"] == d)
                        for d in ATTACK_DOMAINS},
            "library": library.counts(),
            "detected": len(in_domain),
            "fired_7d": sum(1 for v in in_domain.values() if v["hits_7d"]),
            "matrix": library.matrix(domain, in_domain),
        })

    @get("/api/v1/soc/attack/<technique_id>")
    def soc_attack_technique(technique_id: str):
        """One ATT&CK technique: description, mitigations, groups, SentryPi rules and recent alerts (Professional mode)."""
        refused = pro_only()
        if refused:
            return refused
        library = ctx.mitre.library
        if library is None:
            return _error("unavailable", "The MITRE ATT&CK library is not installed (config/mitre/attack.json.gz).", 503)
        if not TECHNIQUE_ID.fullmatch(technique_id):
            return _error("bad_request", "not a MITRE technique ID", 400)
        detail = library.technique(technique_id)
        if detail is None:
            return _error("not_found", f"{technique_id} is not in ATT&CK {library.version}", 404)
        ids = {technique_id, detail["id"]}
        rules = ctx.soc_catalog.describe({}, engines=_engines(ctx))
        detail["rules"] = [
            {"engine": r["engine"], "rule_id": r["rule_id"], "name": r["name"], "severity": r["severity"]}
            for r in rules if ids & ({library.canonical(t) for t in r["mitre"]} | set(r["mitre"]))
        ]
        recent: list[Any] = []
        for tid in sorted(ids):
            recent.extend(stats.search(technique=tid, limit=20))
        recent.sort(key=lambda a: a.ts, reverse=True)
        detail["recent_alerts"] = [
            {"alert_id": a.alert_id, "ts": a.ts, "title": a.title, "severity": a.severity.value,
             "device_name": a.device_name, "status": a.status}
            for a in recent[:20]
        ]
        detail["version"] = library.version
        return jsonify(detail)

    @get("/api/v1/soc/network")
    def soc_network():
        """Zeek's network events (connections, DNS, HTTP, TLS): search by kind, address, device, text and time (Professional mode)."""
        refused = pro_only()
        if refused:
            return refused
        try:
            limit = int(request.args.get("limit", 200))
            if not 1 <= limit <= 500:
                raise ValueError("limit must be between 1 and 500")
            kinds = _csv("kind", NETWORK_EVENT_KINDS)
            ip = (request.args.get("ip") or "").strip() or None
            if ip is not None:
                ip = str(ipaddress.ip_address(ip))
            uid = (request.args.get("uid") or "").strip() or None
            if uid is not None and not ZEEK_UID.fullmatch(uid):
                raise ValueError("uid must be a Zeek connection uid")
            text = (request.args.get("q") or "").strip()[:SEARCH_TEXT_MAX] or None
            events = ctx.network_events.search(
                kinds=kinds, ip=ip, uid=uid, device_id=(request.args.get("device_id") or None),
                text=text, since=_float("since"), before=_float("before"), limit=limit,
            )
        except ValueError as exc:
            return _error("bad_request", str(exc), 400)
        _name_devices(ctx, events)
        now = ctx.clock.now()
        return jsonify({
            "enabled": bool(ctx.zeek.status().enabled),
            "counts_1h": ctx.network_events.counts_since(now - 3600),
            "events": events,
        })

    @get("/api/v1/soc/alerts/<alert_id>/network")
    def soc_alert_network(alert_id: str):
        """What Zeek saw around an alert: network events on its addresses within a few minutes (Professional mode)."""
        refused = pro_only()
        if refused:
            return refused
        alert = ctx.alerts.get(alert_id)
        if alert is None:
            return _error("not_found", "no such alert", 404)
        try:
            minutes = float(request.args.get("minutes", PIVOT_MINUTES))
            if not 0 < minutes <= 60:
                raise ValueError("minutes must be between 0 and 60")
        except ValueError as exc:
            return _error("bad_request", str(exc), 400)
        evidence = alert.evidence or {}
        ips: list[str] = []
        for key in ("src_ip", "dst_ip", "dest_ip"):
            value = evidence.get(key)
            if isinstance(value, str) and value and value not in ips:
                ips.append(value)
        if not ips and alert.device_id:
            device = ctx.devices.get(alert.device_id)
            if device is not None and device.ip:
                ips.append(device.ip)
        payload: dict[str, Any] = {
            "alert_id": alert.alert_id, "ips": ips, "since": alert.ts - minutes * 60,
            "before": alert.ts + minutes * 60, "enabled": bool(ctx.zeek.status().enabled), "events": [],
        }
        if not ips:
            return jsonify(payload)
        events = ctx.network_events.search(ips=ips, since=payload["since"], before=payload["before"], limit=200)
        ports = {p for p in (evidence.get("src_port"), evidence.get("dst_port"), evidence.get("dest_port"))
                 if isinstance(p, int)}
        pair = set(ips[:2])
        for event in events:
            # The same connection as the alert: both addresses match, and a port too when known.
            same_pair = {event["src_ip"], event["dst_ip"]} == pair if len(pair) == 2 else True
            event["matches_alert"] = bool(
                same_pair and (not ports or event["src_port"] in ports or event["dst_port"] in ports)
            )
        events.sort(key=lambda e: (not e["matches_alert"], abs(e["ts"] - alert.ts)))
        _name_devices(ctx, events)
        payload["events"] = events
        return jsonify(payload)

    @get("/api/v1/soc/rules")
    def soc_rules():
        """Every detection rule (Snort 3 and behaviour) with its hit counts (Professional mode)."""
        refused = pro_only()
        if refused:
            return refused
        now = ctx.clock.now()
        rules = ctx.soc_catalog.describe(
            stats.rule_hits(now), engines=_engines(ctx)
        )
        for rule in rules:
            rule["mitre_detail"] = ctx.mitre.describe(rule["mitre"])
        return jsonify({"rules": rules, "categories": CATEGORIES})


def _name_devices(ctx: Any, events: list[dict[str, Any]]) -> None:
    """Add each event's device name, as the dashboard shows devices by name."""
    names: dict[str, str | None] = {}
    for event in events:
        device_id = event.get("device_id")
        if device_id and device_id not in names:
            device = ctx.devices.get(device_id)
            names[device_id] = device.display_name if device is not None else None
        event["device_name"] = names.get(device_id) if device_id else None


def _process(ctx: Any, wanted: bool, *names: str) -> bool | None:
    """Is a process with one of these names visible? Asked only when ingestion is really on."""
    if not wanted:
        return None
    try:
        answers = [ctx.hal.health.process_running(name) for name in names]
    except Exception:  # noqa: BLE001 - a sensor check must never break the overview
        return None
    if any(a is True for a in answers):
        return True
    return False if any(a is False for a in answers) else None


def _engines(ctx: Any) -> dict[str, bool]:
    return {"suricata": bool(ctx.suricata.status().enabled), "snort": bool(ctx.snort.status().enabled)}


def engine_services(ctx: Any) -> list[dict[str, Any]]:
    return services(ctx, _sensors(ctx), ctx.clock.now())


def _sensors(ctx: Any) -> list[dict[str, Any]]:
    """Which detection engines are feeding the SOC right now."""
    snort = ctx.snort.status()
    suricata = ctx.suricata.status()
    zeek = ctx.zeek.status()
    now = ctx.clock.now()
    inert = len(ctx.rules.skipped)
    total = len(ctx.rules.specs)
    return [
        {
            "id": "rules",
            "name": "Behaviour rules",
            "state": "ok" if inert == 0 else "warn",
            "detail": f"{total - inert} of {total} rules active"
            + (f", {inert} waiting for a data set" if inert else ""),
        },
        suricata_sensor(
            ctx.suricata.settings, suricata, ctx.soc_catalog.rules_path, len(ctx.soc_catalog.signatures),
            running=_process(ctx, suricata.enabled and ctx.sim_ids is None, *KINDS["suricata"].processes),
            simulated=ctx.sim_ids is not None,
        ),
        snort_sensor(
            ctx.snort.settings, snort,
            ctx.settings.config_dir / "snort" / "rules" / "sentrypi.rules", len(ctx.soc_catalog.signatures),
            running=_process(ctx, snort.enabled, *KINDS["snort"].processes),
        ),
        zeek_sensor(
            zeek,
            events_5m=sum(ctx.network_events.counts_since(now - 300).values()),
            last_event_ts=ctx.network_events.latest_ts(),
            now=now,
            running=_process(ctx, zeek.enabled and ctx.sim_ids is None, *KINDS["zeek"].processes),
            simulated=ctx.sim_ids is not None and zeek.enabled,
        ),
        {
            "id": "anomaly",
            "name": "Behaviour learning",
            "state": "ok" if ctx.anomaly.enabled else "off",
            "detail": f"{len(ctx.anomaly.summary())} device models" if ctx.anomaly.enabled else "switched off",
        },
    ]
