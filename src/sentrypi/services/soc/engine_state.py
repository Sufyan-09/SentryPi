"""What each detection engine is really doing, from what can be observed (Stage 19B).

Suricata, Snort and Zeek are programs of their own. SentryPi reads their logs and never starts,
stops or configures them, so two questions have two answers: does the engine capture, and does
SentryPi use what it writes? Withdrawing consent ends the second. Only the owner of the engine,
or ``deploy/engines/consent_guard.py``, ends the first, and no page may claim otherwise.

Everything here is seen without privileges: the process list, ``systemctl show``, the program's
version, and the log file itself. What cannot be seen is said to be unknown, not assumed.
"""

from __future__ import annotations

import os
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sentrypi.services.capture.aggregator import log_access

LABELS = {
    "disabled": "Disabled",
    "not_installed": "Not installed",
    "awaiting_consent": "Awaiting consent",
    "configuration_invalid": "Configuration invalid",
    "starting": "Starting",
    "running": "Running",
    "degraded": "Degraded",
    "failed": "Failed",
    "log_inaccessible": "Log inaccessible",
    "ingestion_stalled": "Ingestion stalled",
    "externally_managed": "Externally managed",
    "unsupported_version": "Unsupported version",
}
#: How long an engine may take from its first sight to its first log.
STARTING_S = 60.0
#: Observations are kept this long: a page asks often, and each one starts two programs.
LOOK_AGAIN_S = 10.0


@dataclass(frozen=True)
class Kind:
    title: str
    #: What /proc calls it. Suricata and Snort 3 name their main thread themselves.
    processes: tuple[str, ...]
    #: Major versions that SentryPi supports.
    majors: tuple[int, ...]
    version_flag: str


KINDS = {
    "suricata": Kind("Suricata", ("Suricata-Main", "suricata"), (7, 8), "-V"),
    "snort": Kind("Snort", ("snort3", "snort"), (3,), "-V"),
    "zeek": Kind("Zeek", ("zeek",), (6, 7, 8, 9), "--version"),
}


@dataclass
class Facts:
    """What was seen of one engine. None means that it cannot be seen from here."""

    enabled: bool
    consent: bool
    process: bool | None = None
    #: ``systemctl show``, or None without systemd or without such a service.
    service: dict[str, str] | None = None
    #: None: not installed where it was looked for. Empty: installed, version unknown.
    version: str | None = None
    version_known: bool = False
    log: str = "readable"
    fresh_start: bool = False
    fault: str | None = None
    stalled: bool = False
    received: int = 0
    malformed: int = 0
    troubles: tuple[str, ...] = ()


def major(version: str | None) -> int | None:
    found = re.match(r"(\d+)\.", version or "")
    return int(found.group(1)) if found else None


def assess(kind: Kind, facts: Facts, *, service: str, log_path: str) -> tuple[str, str]:
    """The state, and one sentence that says why and what to do."""
    title, unit = kind.title, facts.service or {}
    active = unit.get("ActiveState")
    look = f"journalctl -u {service}"
    if not facts.enabled:
        also = f"; {title} itself is running" if facts.process else ""
        return "disabled", f"SentryPi does not read {title}{also}"
    if not facts.consent:
        if facts.process or active == "active":
            return "awaiting_consent", (f"SentryPi reads nothing from {title}, but {title} itself is running and "
                                        "captures until it is stopped where it was started")
        known = "is not running" if facts.process is False else "may be running where SentryPi cannot see it"
        return "awaiting_consent", f"SentryPi reads nothing from {title}; {title} {known}"
    if active == "failed" and unit.get("PreStartFailed") == "yes":
        return "configuration_invalid", f"the check before the start of {service} failed ({look})"
    if active == "failed":
        code = unit.get("ExecMainStatus", "")
        why = f"exit status {code}" if unit.get("Result") == "exit-code" and code else unit.get("Result") or "no reason given"
        return "failed", f"{service} failed: {why} ({look})"
    if active in ("activating", "reloading"):
        again = int(unit.get("NRestarts") or 0) if (unit.get("NRestarts") or "0").isdigit() else 0
        if again > 2:
            return "failed", f"{service} keeps ending and was started again {again} times ({look})"
        return "starting", f"{service} is starting"
    if facts.process is False:
        if facts.version_known and facts.version is None and not unit:
            return "not_installed", f"{title} was not found on this machine, and it does not run"
        return "failed", f"{title} is not running (sudo systemctl status {service})"
    release = major(facts.version)
    if release is not None and release not in kind.majors:
        return "unsupported_version", (f"{title} {facts.version} is not one of the versions that SentryPi supports "
                                       f"({', '.join(map(str, kind.majors))}); its alerts may be read wrongly")
    if facts.log == "not a file":
        return "configuration_invalid", f"{log_path} is not a log file"
    if facts.log == "missing":
        if facts.process and facts.fresh_start:
            return "starting", f"{title} runs and has not opened {log_path} yet"
        return "log_inaccessible", f"there is no log at {log_path}"
    if facts.log == "denied":
        return "log_inaccessible", (f"SentryPi may not read {log_path}: its user has to be in the group that owns "
                                    "the log")
    if facts.malformed and not facts.received:
        return "configuration_invalid", f"nothing in {log_path} is what {title} writes with SentryPi's settings"
    if facts.fault:
        return "failed", facts.fault
    if facts.stalled:
        return "ingestion_stalled", f"{log_path} grows, and SentryPi does not get any further in it"
    if facts.troubles:
        return "degraded", "; ".join(facts.troubles)
    if facts.process is None and active != "active":
        return "externally_managed", (f"SentryPi reads {log_path}; it cannot see from here whether {title} runs")
    return "running", f"{title}{' ' + facts.version if facts.version else ''} runs, and SentryPi reads its log"


class EngineWatch:
    """Looks at the engines, not more often than every few seconds."""

    def __init__(self, health: Any, settings: Any, clock: Callable[[], float] = time.monotonic) -> None:
        self.health, self.clock = health, clock
        self.places = {
            "suricata": (settings.suricata_service, settings.suricata_binary),
            "snort": (settings.snort_service, settings.snort_binary),
            "zeek": (settings.zeek_service, settings.zeek_binary),
        }
        self._seen: dict[str, tuple[float, dict[str, Any]]] = {}
        self._running_since: dict[str, float] = {}

    def _ask(self, question: str, *args: Any) -> Any:
        """One question to the hardware layer. Not every one can answer, and none may break a page."""
        try:
            return getattr(self.health, question)(*args)
        except Exception:  # noqa: BLE001 - not seen is an answer
            return None

    def look(self, name: str) -> dict[str, Any]:
        now = self.clock()
        kept = self._seen.get(name)
        if kept and now - kept[0] < LOOK_AGAIN_S:
            return kept[1]
        kind, (service, program) = KINDS[name], self.places[name]
        answers = [self._ask("process_running", process) for process in kind.processes]
        process = True if True in answers else False if False in answers else None
        if process:
            self._running_since.setdefault(name, now)
        else:
            self._running_since.pop(name, None)
        found = self._ask("program_version", program, kind.version_flag)
        seen = {"process": process, "service": self._ask("service_state", service) or None,
                "version": found.get("version") if isinstance(found, dict) else None,
                "version_known": isinstance(found, dict)}
        self._seen[name] = (now, seen)
        return seen

    def describe(self, name: str, *, engine: Any, consent: bool, troubles: tuple[str, ...] = ()) -> dict[str, Any]:
        """``state``, ``label``, ``detail``, ``version`` and whether the engine itself is ``capturing``."""
        kind, status = KINDS[name], engine.status()
        settings = engine.adapter.settings
        path = settings.zeek_log_dir if name == "zeek" else (
            settings.suricata_eve_log if name == "suricata" else settings.snort_alert_log)
        seen = self.look(name)
        since = self._running_since.get(name)
        facts = Facts(
            enabled=bool(engine.wanted()), consent=consent, **seen,
            log=folder_access(path) if name == "zeek" else log_access(path),
            fresh_start=since is not None and self.clock() - since < STARTING_S,
            fault=engine.fault, stalled=engine.stalled, troubles=troubles,
            received=int(status.received) + int(getattr(status, "network_events", 0)),
            malformed=int(status.malformed_lines))
        state, detail = assess(kind, facts, service=self.places[name][0], log_path=str(path))
        active = (seen["service"] or {}).get("ActiveState") == "active"
        return {"state": state, "label": LABELS[state], "detail": detail, "version": seen["version"],
                "capturing": True if seen["process"] or active else seen["process"]}


def folder_access(path: str | Path) -> str:
    """The same answers as ``log_access``, for a folder of logs."""
    try:
        if not Path(path).is_dir():
            os.stat(path)
            return "not a file"
        return "readable" if os.access(path, os.R_OK | os.X_OK) else "denied"
    except FileNotFoundError:
        return "missing"
    except OSError:
        return "denied"
