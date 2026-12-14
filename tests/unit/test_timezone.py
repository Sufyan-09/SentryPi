"""Time-of-day evaluation is explicit about its timezone.

SR-17/SR-21 and the 02:00 scan window read the hour of day. Before ``Settings.timezone``
existed they used the host's local zone implicitly, so the same scenario replay fired
different rules on a UTC+5 laptop and a UTC CI runner. These tests pin the contract:
``None`` keeps host-local behaviour (the appliance default), and an explicit zone gives
the same answer on every machine.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest

from sentrypi.clock import FrozenClock, local_hour, resolve_timezone
from sentrypi.services.rules.engine import RuleEngine, RuleSpec
from sentrypi.services.vulnscan.scanner import ScanScheduler

# 2023-11-15 03:13:20 UTC
TS = 1_700_018_000.0


def test_resolve_timezone_none_and_empty_mean_host_local():
    assert resolve_timezone(None) is None
    assert resolve_timezone("") is None


@pytest.mark.parametrize("name", ["UTC", "utc", "Etc/UTC", "Z"])
def test_resolve_timezone_utc_needs_no_tzdata(name):
    assert resolve_timezone(name) is UTC


def test_resolve_timezone_rejects_unknown_names():
    with pytest.raises(Exception):  # noqa: B017 - ZoneInfoNotFoundError or ValueError
        resolve_timezone("Mars/Olympus_Mons")


def test_local_hour_with_explicit_zone_is_machine_independent():
    assert local_hour(TS, UTC) == 3
    assert local_hour(TS, timezone(timedelta(hours=5))) == 8
    assert local_hour(TS, timezone(timedelta(hours=-8))) == 19


def test_local_hour_without_zone_matches_host_local_time():
    assert local_hour(TS, None) == datetime.fromtimestamp(TS).hour


def test_frozen_clock_reports_hour_in_its_zone():
    assert FrozenClock(start=TS, tz=UTC).local_hour() == 3
    assert FrozenClock(start=TS, tz=timezone(timedelta(hours=5))).local_hour() == 8


def _overnight_spec() -> RuleSpec:
    return RuleSpec.from_dict(
        {
            "id": "SR-T1",
            "name": "overnight_probe",
            "description": "test",
            "type": "time_box",
            "inner_type": "event",
            "hours": [1, 2, 3, 4],
            "match": {"kind": "device_new"},
            "window_s": 60,
            "comparator": ">",
            "threshold": 0,
            "severity": "medium",
            "scope": "device",
        }
    )


def test_rule_engine_time_box_uses_configured_zone():
    spec = _overnight_spec()
    assert RuleEngine([spec], tz=UTC)._in_hours(spec, TS) is True  # 03:13 UTC
    plus_five = timezone(timedelta(hours=5))
    assert RuleEngine([spec], tz=plus_five)._in_hours(spec, TS) is False  # 08:13


def test_scan_scheduler_uses_configured_zone():
    class _Scanner:  # the scheduler never calls into the scanner from due()
        pass

    two_am_utc = datetime(2023, 11, 15, 2, 30, tzinfo=UTC).timestamp()
    utc = ScanScheduler(_Scanner(), hour=2, tz=UTC)  # type: ignore[arg-type]
    assert utc.due(two_am_utc) is True
    assert utc.due(two_am_utc + 60) is False  # once per night
    plus_five = ScanScheduler(_Scanner(), hour=2, tz=timezone(timedelta(hours=5)))  # type: ignore[arg-type]
    assert plus_five.due(two_am_utc) is False  # 07:30 there


def test_settings_timezone_validation(tmp_path):
    from sentrypi.settings import Settings

    assert Settings(data_dir=tmp_path, timezone="UTC").timezone == "UTC"
    assert Settings(data_dir=tmp_path).timezone is None
    with pytest.raises(ValueError):
        Settings(data_dir=tmp_path, timezone="Mars/Olympus_Mons")


def test_application_passes_zone_to_rules_and_scheduler(settings, clock):
    from sentrypi.context import Application

    settings = settings.model_copy(update={"timezone": "UTC"})
    app = Application(settings, clock=clock, notify=False)
    try:
        assert app.rules.tz is UTC
        assert app.scan_scheduler.tz is UTC
    finally:
        app.stop()
