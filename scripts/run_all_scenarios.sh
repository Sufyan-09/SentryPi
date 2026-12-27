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

logging.disable(logging.CRITICAL)

from sentrypi.clock import FrozenClock
from sentrypi.context import Application
from sentrypi.settings import Settings
from sentrypi.sim.scenarios import builtin_scenarios, load_scenario

# Exact expected rule sets per scenario: a missing rule and an unexpected one both
# fail, and scenarios that should be silent (quiet_home, fragile_medical) must
# produce zero alerts. Counts are deliberately not asserted because they can
# vary with tick alignment; rule presence is the deterministic signal.
EXPECTED_RULES = {
    "quiet_home": set(),                          # false-positive guard: silent
    "bulb_exfil": {"SR-01", "SR-09", "SR-10", "SR-17", "SR-22"},  # data exfiltration
    "telnet_probe": {"SR-04", "SR-09", "SR-13", "SR-14"},  # reconnaissance; 420 addresses, under SR-12
    "dns_tunnel": {"SR-10", "SR-11", "SR-32"},    # covert channel
    "c2_beacon_fanout": {"SR-09", "SR-12", "SR-18"},  # command and control
    "new_device_3am": {"SR-05", "SR-08", "SR-09"},  # unknown device at night; 465 addresses, under SR-12
    "arp_conflict": {"SR-05", "SR-20", "SR-21"},  # address hijacking
    "fragile_medical": set(),                     # fragile devices never scanned
}

# Replays must not depend on the machine's timezone. The time-boxed rules (SR-17,
# SR-21) read the hour of day, and the expected sets above were validated with the
# scenarios starting at 03:13:20 local time (epoch 1_700_000_000 in UTC+5). Pinning
# the rules engine to UTC and starting at the same wall-clock instant in UTC gives
# every machine, CI included, the timeline the oracle was written against.
SCENARIO_TZ = "UTC"
BASE_EPOCH = 1_700_018_000.0  # 2023-11-15 03:13:20 UTC

failures = []
for name, scenario in sorted(builtin_scenarios().items()):
    with tempfile.TemporaryDirectory() as tmp:
        settings = Settings(
            data_dir=tmp, db_path=os.path.join(tmp, "sentrypi.db"),
            hal="mock", llm_mode="template", cache_backend="memory",
            timezone=SCENARIO_TZ,
        )
        clock = FrozenClock(start=BASE_EPOCH + scenario.clock_offset_s)
        app = Application(settings, clock=clock, scenario=scenario, notify=False)
        app.start()
        base = BASE_EPOCH + scenario.clock_offset_s
        for step in range(0, scenario.duration_s + 1, 60):
            clock._frozen = base + step
            app.tick(clock.now())
        alerts = app.alerts.list(limit=2000)
        fired = {a.rule_id for a in alerts if a.rule_id}
        expected = EXPECTED_RULES[name]
        missing = expected - fired
        print(f"{name:<18} alerts={len(alerts):>3} devices={len(app.devices.list()):>2}  fired={sorted(fired)}")
        if missing:
            failures.append(f"{name}: expected rules {sorted(expected)} not fired; missing {sorted(missing)}")
        if fired - expected:
            failures.append(f"{name}: unexpected rules {sorted(fired - expected)}")
        if name in ("quiet_home", "fragile_medical") and fired:
            failures.append(f"{name}: should be silent but fired {sorted(fired)}")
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
