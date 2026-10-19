"""M20 — the simulation runner's own bookkeeping.

The playlist loops, so ``scenarios_run`` is a rolling window, not an append-only log:
at the shipped 300x speed a scenario finishes every few seconds and an unbounded list
would grow for the lifetime of the process.
"""

from __future__ import annotations

from sentrypi.sim.runner import SCENARIO_HISTORY, ScenarioRunner


class FakeSource:
    traffic = None


class FakeHal:
    packet_source = FakeSource()


class FakeClock:
    def now(self) -> float:
        return 1_700_000_000.0


class FakeApp:
    def __init__(self) -> None:
        self.hal = FakeHal()
        self.clock = FakeClock()
        self._time_origin: float | None = None
        self._trust_seeded = True
        self.rewinds = 0

    def rewind(self, new_origin: float | None = None) -> None:
        self.rewinds += 1
        self._time_origin = new_origin


def test_scenario_history_is_bounded_and_keeps_the_latest():
    app = FakeApp()
    runner = ScenarioRunner(app, playlist=["quiet_home"], step_s=60, speed=300)

    for _ in range(SCENARIO_HISTORY + 10):
        runner.load("quiet_home")

    assert len(runner.stats.scenarios_run) == SCENARIO_HISTORY
    assert set(runner.stats.scenarios_run) == {"quiet_home"}
    assert app.rewinds == SCENARIO_HISTORY + 10, "every load restarts the timeline"


def test_status_describes_the_current_scenario():
    app = FakeApp()
    runner = ScenarioRunner(app, playlist=["quiet_home", "bulb_exfil"])
    runner.load("bulb_exfil")

    status = runner.status()
    assert status["current_scenario"] == "bulb_exfil"
    assert status["playlist"] == ["quiet_home", "bulb_exfil"]
    assert "bulb_exfil" in status["available"]
    assert status["scenario_progress"] == 0.0
    assert status["steps"] == 0
