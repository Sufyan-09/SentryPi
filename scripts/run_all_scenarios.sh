#!/usr/bin/env bash
# Replay every built-in scenario headlessly and report what fired.
#
# This is the fastest way to sanity-check a change to the rules engine: each scenario
# is a small, deterministic assertion about what *should* be detected.
#
# Usage:  bash scripts/run_all_scenarios.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

PY="${PYTHON:-.venv/Scripts/python.exe}"
if [ ! -x "$PY" ]; then PY="python"; fi

export PYTHONPATH="$ROOT/src"
export PYTHONIOENCODING=utf-8

"$PY" - <<'PY'
import logging, os, sys, tempfile
from collections import Counter

logging.disable(logging.CRITICAL)

from sentrypi.clock import FrozenClock
from sentrypi.context import Application
from sentrypi.settings import Settings
from sentrypi.sim.scenarios import builtin_scenarios, load_scenario

# One scenario that must produce nothing is as important as the ones that must fire.
EXPECTED = {
    "quiet_home": 0,
    "bulb_exfil": 1,          # SR-01 at minimum
    "telnet_probe": 1,        # SR-04
    "dns_tunnel": 1,          # SR-11
    "c2_beacon_fanout": 1,    # SR-09/SR-12
    "new_device_3am": 1,      # SR-05 / SR-21
    "arp_conflict": 1,        # SR-20
    "fragile_medical": 0,     # never scanned, nothing anomalous
}

failures = []
for name, scenario in sorted(builtin_scenarios().items()):
    with tempfile.TemporaryDirectory() as tmp:
        settings = Settings(
            data_dir=tmp, db_path=os.path.join(tmp, "sentrypi.db"),
            hal="mock", llm_mode="template", cache_backend="memory",
        )
        clock = FrozenClock(start=1_700_000_000.0)
        app = Application(settings, clock=clock, scenario=scenario, notify=False)
        app.start()
        for step in range(0, scenario.duration_s + 1, 60):
            clock._frozen = 1_700_000_000.0 + step
            app.tick(clock.now())
        alerts = app.alerts.list(limit=2000)
        by_rule = Counter(a.rule_id or a.source for a in alerts)
        print(f"{name:<18} alerts={len(alerts):>3} devices={len(app.devices.list()):>2}  {dict(sorted(by_rule.items()))}")
        minimum = EXPECTED.get(name, 0)
        if len(alerts) < minimum:
            failures.append(f"{name}: expected at least {minimum} alert(s), got {len(alerts)}")
        if name == "quiet_home" and alerts:
            failures.append("quiet_home produced alerts; the baseline ruleset is too eager")
        if name == "fragile_medical":
            fragile = [d for d in app.devices.list() if d.fragile]
            if not fragile:
                failures.append("fragile_medical: the medical device was not flagged fragile")
            if app.scanner.skipped == [] and app.hal.scanner.calls:
                failures.append("fragile_medical: the scanner touched a fragile device")
        app.stop()

print()
if failures:
    print("FAILURES:")
    for failure in failures:
        print(f"  - {failure}")
    sys.exit(1)
print("all scenarios behaved as expected")
PY
