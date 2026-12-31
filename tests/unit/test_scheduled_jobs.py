"""Scheduled background jobs: daily blocklist refresh and the 02:00 vulnerability scan.

Both used to exist only as libraries: the feeds refreshed only when someone called
``POST /feeds/refresh``, and ``ScanScheduler`` was never called. These tests drive
them through ``Application.tick`` the way the appliance does.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from sentrypi.core.models import Device, TrustState
from sentrypi.services.feeds.manager import BlocklistManager
from sentrypi.services.jobs import BackgroundJob
from sentrypi.services.onboarding.consent import CONSENT_VERSION
from sentrypi.services.rules.engine import RuleEngine

TWO_AM_UTC = datetime(2026, 12, 16, 2, 0, 5, tzinfo=UTC).timestamp()

TOR = "203.0.113.5\n"
FIREHOL = "# firehol\n198.51.100.0/24\n"
HAGEZI = "evil.example\n"


def _queue_feeds(mock_http, response_cls) -> None:
    mock_http.queue("torbulkexitlist", response_cls(200, text=TOR))
    mock_http.queue("firehol_level1", response_cls(200, text=FIREHOL))
    mock_http.queue("tif.txt", response_cls(200, text=HAGEZI))


def _fake_response(mock_http):
    return type(mock_http.default)


def _app(settings, *, start: float, **overrides):
    from sentrypi.clock import FrozenClock
    from sentrypi.context import Application
    from sentrypi.sim.scenarios import load_scenario

    patched = settings.model_copy(update={"timezone": "UTC", **overrides})
    app = Application(
        patched, clock=FrozenClock(start=start), scenario=load_scenario("quiet_home"), notify=False
    )
    app.start()
    return app


# ---------------------------------------------------------------------------
class TestFeedBackoff:
    @pytest.fixture
    def manager(self, tmp_path, mock_http):
        return BlocklistManager(data_dir=tmp_path / "feeds", session=mock_http, retry_s=3600)

    def test_a_failed_feed_is_not_retried_within_the_hour(self, manager, mock_http):
        Response = _fake_response(mock_http)
        mock_http.queue("torbulkexitlist", Response(500))
        manager.refresh("tor_exit", now=1000.0)
        assert "tor_exit" not in manager.due(1000.0 + 60)
        assert "tor_exit" in manager.due(1000.0 + 3600)

    def test_force_ignores_the_backoff(self, manager, mock_http):
        Response = _fake_response(mock_http)
        mock_http.queue("torbulkexitlist", Response(500))
        manager.refresh("tor_exit", now=1000.0)
        assert "tor_exit" in manager.due(1000.0 + 60, force=True)

    def test_a_fresh_list_is_not_due_until_its_ttl(self, manager, mock_http):
        _queue_feeds(mock_http, _fake_response(mock_http))
        manager.refresh_due(1000.0)
        assert manager.due(1000.0 + 3600 * 2) == []
        assert set(manager.due(1000.0 + 86400 + 1)) == {"tor_exit", "firehol_level1", "domain_blocklist"}


class TestBlocklistLoading:
    def test_load_blocklists_indexes_networks(self):
        """``blocklists.update`` skipped the CIDR index, so FireHOL never matched."""
        engine = RuleEngine([])
        engine.load_blocklists({"firehol_level1": {"198.51.100.0/24"}})
        assert engine._blocklist_match("firehol_level1", "198.51.100.7")  # noqa: SLF001
        assert not engine._blocklist_match("firehol_level1", "192.0.2.1")  # noqa: SLF001


# ---------------------------------------------------------------------------
class TestScheduledFeedRefresh:
    def test_off_in_dev_by_default(self, settings, mock_http):
        app = _app(settings, start=TWO_AM_UTC - 7200)
        try:
            app.feeds.session = mock_http
            app.tick(app.clock.now())
            assert app.feed_job.runs == 0 and not app.feed_job.running
            assert mock_http.requests == []
        finally:
            app.stop()

    def test_on_in_prod_by_default(self, settings):
        prod = settings.model_copy(update={"env": "prod"})
        assert prod.feeds_auto_refresh_on is True
        assert prod.scan_schedule_on is True
        assert settings.feeds_auto_refresh_on is False

    def test_the_tick_downloads_missing_lists_and_loads_them_into_the_rules(self, settings, mock_http):
        app = _app(settings, start=TWO_AM_UTC - 7200, feeds_auto_refresh=True)
        try:
            app.feeds.session = mock_http
            _queue_feeds(mock_http, _fake_response(mock_http))
            app.tick(app.clock.now())
            app.feed_job.join(timeout=10)
            assert app.feed_job.runs == 1 and app.feed_job.last_error is None
            app.clock.advance(1)
            app.tick(app.clock.now())  # the tick thread applies the finished refresh
            assert app.rules.available_blocklists() == {
                "tor_exit": 1, "firehol_level1": 1, "domain_blocklist": 1,
            }
            assert app.rules._blocklist_match("firehol_level1", "198.51.100.9")  # noqa: SLF001
        finally:
            app.stop()

    def test_the_tick_does_not_ask_again_for_five_minutes(self, settings, mock_http):
        app = _app(settings, start=TWO_AM_UTC - 7200, feeds_auto_refresh=True)
        try:
            app.feeds.session = mock_http
            Response = _fake_response(mock_http)
            for fragment in ("torbulkexitlist", "firehol_level1", "tif.txt"):
                mock_http.queue(fragment, Response(500))
            app.tick(app.clock.now())
            app.feed_job.join(timeout=10)
            calls = len(mock_http.requests)
            assert calls == 3
            for _ in range(10):
                app.clock.advance(30)
                app.tick(app.clock.now())
            app.feed_job.join(timeout=10)
            assert len(mock_http.requests) == calls  # back-off, no hammering
        finally:
            app.stop()


# ---------------------------------------------------------------------------
class TestNightlyScan:
    def _device(self, app, mac: str, **fields) -> Device:
        base = {"ip": "192.168.1.50", "ts": app.clock.now() - 3 * 86400}
        base.update(fields)
        return app.devices.ensure(mac, **base)

    def test_candidates_leave_out_fragile_ignored_young_and_addressless(self, settings):
        app = _app(settings, start=TWO_AM_UTC)
        try:
            ok = self._device(app, "AA:00:00:00:00:01")
            fragile = self._device(app, "AA:00:00:00:00:02")
            app.devices.set_trust(fragile.device_id, TrustState.VERIFIED, fragile=True, reason="camera")
            ignored = self._device(app, "AA:00:00:00:00:03")
            app.devices.set_trust(ignored.device_id, TrustState.IGNORED)
            young = self._device(app, "AA:00:00:00:00:04", ts=app.clock.now() - 3600)
            no_ip = app.devices.ensure("AA:00:00:00:00:05", ts=app.clock.now() - 3 * 86400)
            unasked = self._device(app, "AA:00:00:00:00:06")
            by_hand = self._device(app, "AA:00:00:00:00:07")
            for device in (ok, fragile, ignored, young, no_ip):
                app.scan_permissions.give(device, actor="owner", nightly=True, now=app.clock.now())
            app.scan_permissions.give(by_hand, actor="owner", nightly=False, now=app.clock.now())

            eligible, skipped = app.scan_candidates(app.clock.now())
            ids = {d.device_id for d in eligible}
            assert ok.device_id in ids
            assert skipped[fragile.device_id] == "camera"
            assert skipped[ignored.device_id] == "ignored by the owner"
            assert skipped[young.device_id] == "still in the listen-only period"
            assert skipped[no_ip.device_id] == "no IP address"
            assert "nobody has given permission" in skipped[unasked.device_id]
            assert "does not include the nightly" in skipped[by_hand.device_id]
        finally:
            app.stop()

    def test_no_scan_without_ownership_consent(self, settings, mock_http):
        app = _app(settings, start=TWO_AM_UTC)
        try:
            app.scanner.cve.session = mock_http
            self._device(app, "AA:00:00:00:00:01")
            app._scheduled_scan(app.clock.now())  # noqa: SLF001
            assert app.last_scheduled_scan == {"ts": app.clock.now(), "skipped": "consent not recorded"}
        finally:
            app.stop()

    def test_scan_runs_eligible_devices_after_consent(self, settings, mock_http):
        app = _app(settings, start=TWO_AM_UTC)
        try:
            app.scanner.cve.session = mock_http
            app.consent.permits.write("monitoring", "g")
            app.settings_repo.set("onboarding", {"consent": True, "consent_version": CONSENT_VERSION, "consent_grant": "g"})
            ok = self._device(app, "AA:00:00:00:00:01")
            app.scan_permissions.give(ok, actor="owner", nightly=True, now=app.clock.now())
            app._scheduled_scan(app.clock.now())  # noqa: SLF001
            summary = app.last_scheduled_scan
            assert summary is not None and summary["errors"] == {}
            assert summary["scanned"] >= 1
            assert ok.device_id not in summary["skipped"]
        finally:
            app.stop()

    def test_the_tick_starts_the_scan_at_two_and_only_once(self, settings, mock_http):
        app = _app(settings, start=TWO_AM_UTC - 120, scan_schedule_enabled=True)
        try:
            app.scanner.cve.session = mock_http
            app.tick(app.clock.now())  # 01:58: not yet
            assert app.scan_job.runs == 0 and not app.scan_job.running
            app.clock.advance(120)
            app.tick(app.clock.now())  # 02:00
            app.scan_job.join(timeout=30)
            assert app.scan_job.runs == 1
            for _ in range(5):
                app.clock.advance(60)
                app.tick(app.clock.now())
            app.scan_job.join(timeout=30)
            assert app.scan_job.runs == 1
        finally:
            app.stop()

    def test_off_in_dev_by_default(self, settings):
        app = _app(settings, start=TWO_AM_UTC)
        try:
            app.tick(app.clock.now())
            assert app.scan_job.runs == 0 and not app.scan_job.running
        finally:
            app.stop()


# ---------------------------------------------------------------------------
class TestBackgroundJob:
    def test_a_running_job_is_not_started_twice(self):
        import threading

        gate = threading.Event()
        job = BackgroundJob("t")
        assert job.start(gate.wait, 5) is True
        assert job.start(gate.wait, 5) is False
        gate.set()
        job.join(timeout=5)
        assert job.runs == 1

    def test_a_failure_is_recorded_not_raised(self):
        def boom() -> None:
            raise RuntimeError("nope")

        job = BackgroundJob("t")
        job.start(boom)
        job.join(timeout=5)
        assert job.last_error == "RuntimeError: nope"
        assert job.report() == {"running": False, "runs": 1, "last_error": "RuntimeError: nope"}


# ---------------------------------------------------------------------------
FOUR_AM_UTC = datetime(2026, 12, 16, 4, 0, 5, tzinfo=UTC).timestamp()


class TestScheduledBackup:
    def test_off_in_dev_by_default(self, settings):
        app = _app(settings, start=FOUR_AM_UTC)
        try:
            app.tick(FOUR_AM_UTC)
            app.backup_job.join(timeout=10)
            assert app.backups is not None and app.backups.list_backups() == []
        finally:
            app.stop()

    def test_one_backup_a_day_after_the_hour(self, settings):
        app = _app(settings, start=FOUR_AM_UTC, backup_schedule_enabled=True)
        try:
            assert not app.backup_due(FOUR_AM_UTC - 2 * 3600)  # 02:00, before backup_hour=3
            app.tick(FOUR_AM_UTC)
            app.backup_job.join(timeout=10)
            assert len(app.backups.list_backups()) == 1
            assert app.last_scheduled_backup["ok"] is True
            assert app.settings_repo.get("backup_schedule")["last_day"] == "2026-12-16"
            # Later the same day: nothing new, even once the 5-minute check comes round.
            app.tick(FOUR_AM_UTC + 3600)
            app.backup_job.join(timeout=10)
            assert len(app.backups.list_backups()) == 1
            assert app.backup_due(FOUR_AM_UTC + 86_400)  # tomorrow
        finally:
            app.stop()
