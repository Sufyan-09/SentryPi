"""Shared fixtures.

Every fixture is hermetic: a fresh temporary directory, an in-memory cache, and a
frozen clock. Nothing in this suite reaches the network, opens a real socket, or
depends on wall-clock time — the appliance's whole job is time- and network-sensitive,
so a test that depends on either is a test that will lie.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

CONFIG = ROOT / "config"

# These programs in deploy/ are for Debian: they use file locks, accounts and signals that
# Windows does not have.
collect_ignore = ["unit/test_release_tool.py", "unit/test_consent_guard.py"] if sys.platform == "win32" else []


@pytest.fixture(scope="session")
def repo_root() -> Path:
    return ROOT


@pytest.fixture(scope="session")
def config_dir() -> Path:
    return CONFIG


@pytest.fixture
def frozen_time() -> float:
    """2023-11-14 22:13:20 UTC — a fixed, unremarkable instant."""
    return 1_700_000_000.0


@pytest.fixture
def clock(frozen_time: float):
    from sentrypi.clock import FrozenClock

    return FrozenClock(start=frozen_time)


@pytest.fixture
def settings(tmp_path: Path):
    from sentrypi.settings import Settings

    return Settings(
        data_dir=tmp_path,
        db_path=tmp_path / "sentrypi.db",
        env="dev",
        hal="mock",
        cache_backend="memory",
        llm_mode="template",
        config_dir=CONFIG,
        secret_key="test-secret-key-that-is-long-enough-for-hs256",
    )


@pytest.fixture
def db(settings):
    from sentrypi.storage.db import Database

    database = Database(settings.db_path)
    database.migrate()
    yield database
    database.close()


@pytest.fixture
def repos(db):
    from sentrypi.storage import repos as module

    class Bundle:
        devices = module.DeviceRepo(db)
        metrics = module.MetricRepo(db)
        alerts = module.AlertRepo(db)
        remediation = module.RemediationRepo(db)
        pending = module.PendingActionRepo(db)
        users = module.UserRepo(db)
        sessions = module.SessionRepo(db)
        settings = module.SettingsRepo(db)
        cve = module.CveRepo(db)
        ota = module.OtaRepo(db)

    return Bundle()


@pytest.fixture
def hal(settings):
    from sentrypi.hal import load_hal
    from sentrypi.sim.scenarios import load_scenario

    bundle = load_hal(settings, load_scenario("quiet_home"))
    bundle.packet_source.start()
    return bundle


@pytest.fixture
def application(settings):
    """A fully wired appliance on the mock HAL, driven by an explicit clock."""
    from sentrypi.clock import FrozenClock
    from sentrypi.context import Application
    from sentrypi.sim.scenarios import load_scenario

    clock = FrozenClock(start=1_700_000_000.0)
    app = Application(settings, clock=clock, scenario=load_scenario("quiet_home"), notify=False)
    app.start()
    yield app
    app.stop()


def replay(app, scenario, *, start: float = 1_700_000_000.0, step_s: int = 60):
    """Advance a scenario to completion. The one helper every scenario test uses."""
    for step in range(0, scenario.duration_s + 1, step_s):
        app.clock._frozen = start + step  # noqa: SLF001 - tests own the clock
        app.tick(app.clock.now())
    return app


@pytest.fixture
def mock_http():
    """A ``requests.Session`` double that records every outbound call.

    Used to prove privacy properties (T-VS-03, T-GE-01) by inspecting what actually
    left the process, rather than by trusting the code to stay correct.
    """

    class FakeResponse:
        def __init__(self, status_code=200, payload=None, text=""):
            self.status_code = status_code
            self._payload = payload if payload is not None else {}
            self.text = text or ""

        def json(self):
            return self._payload

        def raise_for_status(self):
            if self.status_code >= 400:
                import requests

                raise requests.HTTPError(f"HTTP {self.status_code}")

    class FakeSession:
        def __init__(self):
            self.requests: list[dict] = []
            self.responses: dict[str, FakeResponse] = {}
            self.default = FakeResponse(200, {})

        def queue(self, url_fragment: str, response: FakeResponse) -> None:
            self.responses[url_fragment] = response

        def get(self, url, params=None, **kwargs):
            self.requests.append({"method": "GET", "url": url, "params": params or {}, **kwargs})
            for fragment, response in self.responses.items():
                if fragment in url:
                    return response
            return self.default

        def post(self, url, data=None, json=None, headers=None, **kwargs):
            self.requests.append(
                {
                    "method": "POST",
                    "url": url,
                    "data": data,
                    "json": json,
                    "headers": headers or {},
                    **kwargs,
                }
            )
            for fragment, response in self.responses.items():
                if fragment in url:
                    return response
            return self.default

        def text_of(self) -> str:
            import json as _json

            return _json.dumps(self.requests, default=str)

    return FakeSession()
