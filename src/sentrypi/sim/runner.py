"""M20 — the simulation runner.

Drives an ``Application`` through scenarios faster than real time. This is the same
code path the appliance takes in production; the only thing being simulated is the
clock and where frames come from. That is the point: a demo that exercises different
code proves nothing.

The runner is also the reason the 24/48/72-hour policy and the 7-day Isolation Forest
baseline are demonstrable on a laptop in minutes rather than next week.
"""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Any

from sentrypi.clock import FrozenClock
from sentrypi.sim.scenarios import Scenario, builtin_scenarios, load_scenario

log = logging.getLogger(__name__)

# The playlist loops forever at ~8 s per scenario (2400 simulated seconds at 300x),
# so an unbounded history would grow all day and bloat every /status response.
SCENARIO_HISTORY = 50

DEFAULT_PLAYLIST = (
    "quiet_home",
    "bulb_exfil",
    "telnet_probe",
    "dns_tunnel",
    "c2_beacon_fanout",
    "new_device_3am",
    "arp_conflict",
    "quiet_home",
)


@dataclass
class RunnerStats:
    steps: int = 0
    scenarios_run: list[str] = field(default_factory=list)
    packets: int = 0
    alerts: int = 0
    simulated_seconds: float = 0.0
    started_at: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "steps": self.steps,
            "packets": self.packets,
            "alerts": self.alerts,
            "scenarios_run": list(self.scenarios_run),
            "simulated_hours": round(self.simulated_seconds / 3600, 2),
            "wall_seconds": round(time.time() - self.started_at, 1) if self.started_at else 0,
        }


class ScenarioRunner(threading.Thread):
    """Background thread advancing simulated time and calling ``app.tick``."""

    def __init__(
        self,
        app: Any,
        *,
        playlist: list[str] | None = None,
        step_s: int = 60,
        speed: float = 300.0,
        loop: bool = True,
        daemon: bool = True,
    ) -> None:
        super().__init__(name="sentrypi-sim", daemon=daemon)
        self.app = app
        self.playlist = list(playlist or DEFAULT_PLAYLIST)
        self.step_s = step_s
        self.speed = max(speed, 1.0)   # simulated seconds per wall second
        self.loop = loop
        self._stop_event = threading.Event()
        self.stats = RunnerStats()
        self.current: Scenario | None = None
        self._index = 0
        self._scenario_end = 0.0
        self.paused = False

    # ------------------------------------------------------------------
    @property
    def simulated_now(self) -> float:
        return self.app.clock.now()

    def stop(self) -> None:
        self._stop_event.set()

    def pause(self) -> None:
        self.paused = True

    def resume(self) -> None:
        self.paused = False

    # ------------------------------------------------------------------
    def load(self, name: str, *, now: float | None = None) -> Scenario:
        scenario = load_scenario(name)
        from sentrypi.hal.mock.generator import SyntheticTraffic

        source = self.app.hal.packet_source
        if hasattr(source, "traffic"):
            source.traffic = SyntheticTraffic(scenario)
        self.app.rewind(new_origin=now)
        self.app._trust_seeded = False  # noqa: SLF001 - runner owns simulation state
        self.current = scenario
        self._scenario_end = scenario.duration_s
        self.stats.scenarios_run.append(scenario.name)
        del self.stats.scenarios_run[:-SCENARIO_HISTORY]
        log.info(
            "scenario '%s' loaded (%s), %ds of simulated time",
            scenario.name, scenario.description[:60], scenario.duration_s,
        )
        return scenario

    # ------------------------------------------------------------------
    def run(self) -> None:  # noqa: C901 - a loop with clear phases
        self.stats.started_at = time.time()
        clock = self.app.clock
        if not isinstance(clock, FrozenClock):
            log.warning("scenario runner expects a FrozenClock; simulation time will drift")

        if self.current is None:
            self.load(self.playlist[0])

        origin = clock.now()
        while not self._stop_event.is_set():
            if self.paused:
                time.sleep(0.2)
                continue

            step = self.step_s
            elapsed = clock.now() - origin
            if elapsed >= self._scenario_end:
                if not self.loop:
                    break
                self._index = (self._index + 1) % len(self.playlist)
                origin = clock.now()
                self.load(self.playlist[self._index], now=origin)

            clock._frozen = clock.now() + step  # noqa: SLF001
            report = self.app.tick(clock.now())
            self.stats.steps += 1
            self.stats.packets += report.packets
            self.stats.alerts += report.stored_alerts
            self.stats.simulated_seconds += step

            # Sleep so simulated time advances at `speed` × real time.
            time.sleep(step / self.speed)
        log.info("scenario runner stopped after %d steps", self.stats.steps)

    # ------------------------------------------------------------------
    def status(self) -> dict[str, Any]:
        return {
            **self.stats.to_dict(),
            "current_scenario": self.current.name if self.current else None,
            "scenario_description": self.current.description if self.current else "",
            "scenario_progress": (
                round((self.app.clock.now() - self.app._time_origin) / self._scenario_end, 3)  # noqa: SLF001
                if self.current and self.app._time_origin is not None else 0.0  # noqa: SLF001
            ),
            "speed": self.speed,
            "paused": self.paused,
            "playlist": list(self.playlist),
            "available": sorted(builtin_scenarios()),
        }


def run_scenario_cli(name: str, *, speed: float = 100_000.0, step_s: int = 60) -> dict[str, Any]:
    """Headless replay used by ``python -m sentrypi.sim.runner <scenario>`` and tests."""
    from sentrypi.context import Application
    from sentrypi.settings import Settings

    settings = Settings()
    # A fresh checkout has no ./data; create it as the server does (get_settings).
    settings.ensure_dirs()
    scenario = load_scenario(name, settings.data_dir / "scenarios")
    clock = FrozenClock(start=time.time())
    app = Application(settings, clock=clock, scenario=scenario, notify=False)
    app.start()
    runner = ScenarioRunner(app, playlist=[name], step_s=step_s, speed=speed, loop=False)
    runner.load(name)
    # +1 so the CLI replays the same number of ticks as scripts/run_all_scenarios.sh;
    # the old (duration // step) count silently dropped the final minute.
    steps = scenario.duration_s // step_s + 1
    for _ in range(steps):
        clock._frozen = clock.now() + step_s  # noqa: SLF001
        report = app.tick(clock.now())
        runner.stats.steps += 1
        runner.stats.packets += report.packets
        runner.stats.alerts += report.stored_alerts
        runner.stats.simulated_seconds += step_s
    result = {
        "scenario": name,
        "devices": len(app.devices.list()),
        "alerts": len(app.alerts.list(limit=1000)),
        "alerts_by_rule": _by_rule(app),
        "stats": runner.stats.to_dict(),
    }
    app.stop()
    return result


def _by_rule(app: Any) -> dict[str, int]:
    counts: dict[str, int] = {}
    for alert in app.alerts.list(limit=2000):
        key = alert.rule_id or alert.source
        counts[key] = counts.get(key, 0) + 1
    return dict(sorted(counts.items()))


def main(argv: list[str] | None = None) -> int:
    import sys

    args = argv or sys.argv[1:]
    if not args:
        print("available scenarios:")
        for name, scenario in sorted(builtin_scenarios().items()):
            print(f"  {name:<20} {scenario.description}")
        print("\nusage: python -m sentrypi.sim.runner <scenario>")
        return 2
    result = run_scenario_cli(args[0])
    print(json_dumps(result))
    return 0


def json_dumps(value: Any) -> str:
    import json

    return json.dumps(value, indent=2, default=str)


if __name__ == "__main__":
    raise SystemExit(main())
