"""Is each detection engine actually feeding the SOC? Checks that need no privileges.

SentryPi never starts or controls Snort (it only reads Snort's alert log), so an empty
alert table can mean "nothing is happening" or "Snort is not running". These checks
tell the two apart from what an unprivileged process can see:

* whether a ``snort`` process exists (asked of the HAL's ``SystemHealth``; the mock
  hardware layer does not know, so it answers None);
* whether Snort's installed ``sentrypi.rules`` is the same file SentryPi ships, since
  the SOC's rule list and alert categories come from SentryPi's copy;
* whether the Snort 3 community ruleset is installed, and how many rules it holds.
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


def snort_sensor(settings: Any, status: Any, shipped_rules: Path, own_rules: int,
                 *, running: bool | None = None, simulated: bool = False) -> dict[str, Any]:
    """The Snort row of the SOC's sensor list, with the reason for any warning.

    ``simulated`` marks the mock-hardware replay feed (``sentrypi.sim.ids_replay``):
    there is no Snort process or installed rules to check, only the replay log.
    """
    if simulated:
        return {
            "id": "snort",
            "name": "Snort 3 IDS",
            "state": "ok" if status.alert_log_present else "warn",
            "detail": "simulated: replaying alerts recorded from real Snort 3 "
                      f"({own_rules} SentryPi signatures)",
            "last_alert_ts": status.last_alert_ts,
            "running": None,
            "rules_sync": None,
            "community_rules": None,
            "simulated": True,
        }
    rules_dir = Path(settings.snort_rules_dir)
    sync = rules_sync_state(shipped_rules, rules_dir / "sentrypi.rules")
    community = count_rules(rules_dir / COMMUNITY_RELATIVE)
    running = running if status.enabled else None
    problems: list[str] = []
    if status.enabled:
        if running is False:
            problems.append("Snort is not running (sudo systemctl status snort)")
        if not status.alert_log_present:
            problems.append(f"no alert log at {status.alert_log} yet")
        if sync == "outdated":
            problems.append("Snort's copy of sentrypi.rules differs from SentryPi's: "
                            "run deploy/snort/setup-snort.sh")
        elif sync == "missing":
            problems.append(f"sentrypi.rules is not installed in {rules_dir}")
    if not status.enabled:
        state, detail = "off", "not enabled (deploy/snort/setup-snort.sh sets it up)"
    elif running is False:
        state = "crit"
        detail = "; ".join(problems)
    elif problems:
        state, detail = "warn", "; ".join(problems)
    else:
        state = "ok"
        detail = f"{own_rules} SentryPi signatures" + (
            f" + {community:,} community rules" if community else "")
        if running is None:
            detail += "; process not visible from here"
    return {
        "id": "snort",
        "name": "Snort 3 IDS",
        "state": state,
        "detail": detail,
        "last_alert_ts": status.last_alert_ts,
        "running": running,
        "rules_sync": sync,
        "community_rules": community,
        "simulated": False,
    }
