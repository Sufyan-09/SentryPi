"""Is each detection engine actually feeding the SOC? Checks that need no privileges.

SentryPi never starts or controls Suricata or Snort (it only reads their alert logs), so
an empty alert table can mean "nothing is happening" or "the IDS is not running". These checks
tell the two apart from what an unprivileged process can see:

* whether the engine's process exists (asked of the HAL's ``SystemHealth``; the mock
  hardware layer does not know, so it answers None);
* whether the engine's installed ``sentrypi.rules`` is the same file SentryPi ships,
  since the SOC's rule list and alert categories come from SentryPi's copy;
* how many rules the engine's extra ruleset holds (Emerging Threats Open for Suricata,
  the community ruleset for Snort).
"""

from __future__ import annotations

import hashlib
import logging
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

COMMUNITY_RELATIVE = Path("snort3-community-rules") / "snort3-community.rules"

_count_cache: dict[str, tuple[float, int]] = {}


def _digest(path: Path) -> str | None:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def rules_sync_state(shipped: Path, installed: Path) -> str:
    """``current``, ``outdated``, ``missing`` or ``unreadable`` for Snort's copy of our rules."""
    if not installed.exists():
        return "missing"
    theirs = _digest(installed)
    if theirs is None:
        return "unreadable"
    return "current" if theirs == _digest(shipped) else "outdated"


def count_rules(path: Path) -> int | None:
    """Number of enabled rules in a rules file, cached by modification time."""
    try:
        mtime = path.stat().st_mtime
    except OSError:
        return None
    cached = _count_cache.get(str(path))
    if cached and cached[0] == mtime:
        return cached[1]
    count = 0
    try:
        with path.open(encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.lstrip().startswith(("alert ", "block ", "drop ", "reject ")):
                    count += 1
    except OSError:
        return None
    _count_cache[str(path)] = (mtime, count)
    return count


def ids_sensor(
    *,
    sensor_id: str,
    name: str,
    enabled: bool,
    log_present: bool,
    log_path: str,
    last_alert_ts: float | None,
    rules_dir: Path,
    shipped_rules: Path,
    own_rules: int,
    extra_rules: Path,
    extra_label: str,
    service: str,
    setup_script: str,
    running: bool | None = None,
    simulated: bool = False,
    off_detail: str = "",
) -> dict[str, Any]:
    """One IDS row of the SOC's sensor list, with the reason for any warning.

    ``simulated`` marks the mock-hardware replay feed (``sentrypi.sim.ids_replay``):
    there is no process or installed rule file to check, only the replay log.
    """
    if simulated:
        return {
            "id": sensor_id, "name": name,
            "state": "ok" if log_present else "warn",
            "detail": f"simulated: replaying alerts recorded from real {name.split(' IDS')[0]} "
                      f"({own_rules} SentryPi signatures)",
            "last_alert_ts": last_alert_ts, "running": None, "rules_sync": None,
            "community_rules": None, "simulated": True,
        }
    sync = rules_sync_state(shipped_rules, rules_dir / "sentrypi.rules")
    extra = count_rules(extra_rules)
    running = running if enabled else None
    problems: list[str] = []
    if enabled:
        if running is False:
            problems.append(f"{name.split(' IDS')[0]} is not running (sudo systemctl status {service})")
        if not log_present:
            problems.append(f"no alert log at {log_path} yet")
        if sync == "outdated":
            problems.append(f"the installed sentrypi.rules differs from SentryPi's: run {setup_script}")
        elif sync == "missing":
            problems.append(f"sentrypi.rules is not installed in {rules_dir}")
    if not enabled:
        state, detail = "off", off_detail or f"not enabled ({setup_script} sets it up)"
    elif running is False:
        state, detail = "crit", "; ".join(problems)
    elif problems:
        state, detail = "warn", "; ".join(problems)
    else:
        state = "ok"
        detail = f"{own_rules} SentryPi signatures" + (f" + {extra:,} {extra_label}" if extra else "")
        if running is None:
            detail += "; process not visible from here"
    return {
        "id": sensor_id, "name": name, "state": state, "detail": detail,
        "last_alert_ts": last_alert_ts, "running": running, "rules_sync": sync,
        "community_rules": extra, "simulated": False,
    }


def snort_sensor(settings: Any, status: Any, shipped_rules: Path, own_rules: int,
                 *, running: bool | None = None, simulated: bool = False) -> dict[str, Any]:
    """The optional Snort 3 engine's row."""
    rules_dir = Path(settings.snort_rules_dir)
    return ids_sensor(
        sensor_id="snort", name="Snort 3 IDS", enabled=bool(status.enabled),
        log_present=bool(status.alert_log_present), log_path=str(status.alert_log),
        last_alert_ts=status.last_alert_ts, rules_dir=rules_dir, shipped_rules=shipped_rules,
        own_rules=own_rules, extra_rules=rules_dir / COMMUNITY_RELATIVE,
        extra_label="community rules", service="snort",
        setup_script="deploy/snort/setup-snort.sh", running=running, simulated=simulated,
        off_detail="optional second engine, not enabled (deploy/snort/setup-snort.sh)",
    )


def suricata_sensor(settings: Any, status: Any, shipped_rules: Path, own_rules: int,
                    *, running: bool | None = None, simulated: bool = False) -> dict[str, Any]:
    """Suricata's row: SentryPi's signature engine."""
    rules_dir = Path(settings.suricata_rules_dir)
    return ids_sensor(
        sensor_id="suricata", name="Suricata IDS", enabled=bool(status.enabled),
        log_present=bool(status.eve_present), log_path=str(status.eve_log),
        last_alert_ts=status.last_alert_ts, rules_dir=rules_dir, shipped_rules=shipped_rules,
        own_rules=own_rules, extra_rules=rules_dir / "suricata.rules",
        extra_label="Emerging Threats rules", service="suricata",
        setup_script="deploy/suricata/setup-suricata.sh", running=running, simulated=simulated,
    )


def zeek_sensor(status: Any, *, events_5m: int, last_event_ts: float | None, now: float,
                running: bool | None = None, simulated: bool = False) -> dict[str, Any]:
    """Zeek's row: SentryPi's record of network traffic (conn, dns, http, ssl, notices)."""
    base = {"id": "zeek", "name": "Zeek network capture", "last_alert_ts": last_event_ts,
            "running": running if status.enabled else None, "rules_sync": None,
            "community_rules": None, "simulated": simulated, "events_5m": events_5m}
    if not status.enabled:
        return {**base, "state": "off",
                "detail": "not enabled: no network activity is recorded (deploy/zeek/setup-zeek.sh)"}
    recent = f"{events_5m:,} network events in the last 5 minutes"
    if simulated:
        return {**base, "state": "ok", "detail": f"simulated: replaying logs recorded from real Zeek; {recent}"}
    if running is False:
        return {**base, "state": "crit", "detail": "Zeek is not running (sudo systemctl status zeek)"}
    if status.errors and status.last_error:
        return {**base, "state": "warn", "detail": f"{recent}; last problem: {status.last_error}"}
    if last_event_ts is None or now - last_event_ts > 900:
        return {**base, "state": "warn",
                "detail": f"no network events for 15 minutes from {status.log_dir}; is Zeek capturing?"}
    return {**base, "state": "ok", "detail": recent + ("" if running else "; process not visible from here")}
