"""DEF-12B4-01: the address a device named last is the one it has, whatever order frames arrive in."""

from __future__ import annotations

import itertools

import pytest
from tests.unit.test_restart_and_clock import CAMERA, LAPTOP, T0, arp, packet

from sentrypi.clock import FrozenClock
from sentrypi.context import Application
from sentrypi.core.models import TrustState
from sentrypi.storage.db import MIGRATIONS_DIR, Database
from sentrypi.storage.repos import DeviceRepo

OLD, NEW, THIRD = "10.10.10.13", "10.10.10.14", "10.10.10.15"


@pytest.fixture
def boot(settings):
    running = []

    def start(ts=T0):
        if running:
            running.pop().stop()
        running.append(Application(settings, clock=FrozenClock(start=ts), notify=False))
        return running[0]

    yield start
    for app in running:
        app.stop()


def seen(app, mac=CAMERA):
    device = app.devices.get_by_mac(mac)
    return device.ip, device.last_seen - T0


def test_the_registers_reproduction(boot):
    """.14 at +10 s is written, then .13 at +2 s is written separately."""
    app = boot()
    app.tick(T0, packets=[arp(T0, CAMERA, OLD)])
    app.tick(T0 + 20, packets=[arp(T0 + 10, CAMERA, NEW)])
    before = app.devices.get_by_mac(CAMERA)
    app.tick(T0 + 40, packets=[arp(T0 + 2, CAMERA, OLD)])
    after = app.devices.get_by_mac(CAMERA)
    assert seen(app) == (NEW, 10)
    assert (after.device_id, after.mac, after.first_seen) == (before.device_id, before.mac, before.first_seen)


@pytest.mark.parametrize("order", itertools.permutations([(0, OLD), (10, NEW), (20, THIRD)]))
@pytest.mark.parametrize("together", [True, False], ids=["one write", "a write each"])
def test_any_order_of_arrival_gives_the_same_answer(boot, order, together):
    app = boot()
    frames = [arp(T0 + s, CAMERA, ip) for s, ip in order]
    batches = [frames] if together else [[f] for f in frames]
    for n, batch in enumerate(batches):
        app.tick(T0 + 30 + 20 * n, packets=batch)
    assert seen(app) == (THIRD, 20)


@pytest.mark.parametrize(("second", "wins"), [(9.999, False), (10, True), (10.001, True)])
@pytest.mark.parametrize("together", [True, False], ids=["one write", "a write each"])
def test_just_before_at_and_just_after_the_stored_claim(boot, second, wins, together):
    """Nothing orders two claims of the same instant but their arrival, so the later one counts."""
    app = boot()
    first, late = arp(T0 + 10, CAMERA, OLD), arp(T0 + second, CAMERA, NEW)
    for n, batch in enumerate([[first, late]] if together else [[first], [late]]):
        app.tick(T0 + 30 + 20 * n, packets=batch)
    assert seen(app) == (NEW if wins else OLD, pytest.approx(max(10, second), abs=1e-5))


def test_other_traffic_does_not_make_a_newer_address_look_old(boot):
    """``last_seen`` is ahead of the claim, which is still newer than the stored address."""
    app = boot()
    app.tick(T0, packets=[arp(T0, CAMERA, OLD)])
    app.tick(T0 + 40, packets=[packet(T0 + 40, CAMERA, NEW)])
    assert seen(app) == (OLD, 40)
    app.tick(T0 + 60, packets=[arp(T0 + 30, CAMERA, NEW)])
    assert seen(app) == (NEW, 40)


def test_a_late_claim_after_a_restart(boot):
    boot().tick(T0 + 10, packets=[arp(T0 + 10, CAMERA, NEW)])
    app = boot(T0 + 60)
    app.tick(T0 + 60, packets=[arp(T0 + 2, CAMERA, OLD)])
    assert seen(app) == (NEW, 10)
    app.tick(T0 + 80, packets=[arp(T0 + 70, CAMERA, THIRD)])
    assert seen(app) == (THIRD, 70)


class TestReassignment:
    def test_an_address_passes_to_the_next_device_within_one_write(self, boot):
        app = boot()
        app.tick(T0, packets=[arp(T0, CAMERA, OLD), arp(T0, LAPTOP, THIRD)])
        app.tick(T0 + 20, packets=[arp(T0 + 11, LAPTOP, OLD), arp(T0 + 10, CAMERA, NEW)])
        assert (seen(app)[0], seen(app, LAPTOP)[0]) == (NEW, OLD)

    def test_an_old_claim_of_the_former_holder_does_not_take_it_back(self, boot):
        app = boot()
        app.tick(T0, packets=[arp(T0, CAMERA, OLD)])
        app.tick(T0 + 20, packets=[arp(T0 + 10, CAMERA, NEW)])
        app.tick(T0 + 40, packets=[arp(T0 + 30, LAPTOP, OLD)])
        app.tick(T0 + 60, packets=[arp(T0 + 5, CAMERA, OLD)])
        assert (seen(app), seen(app, LAPTOP)) == ((NEW, 10), (OLD, 30))

    def test_an_address_in_use_is_still_not_taken(self, boot):
        app = boot()
        app.tick(T0, packets=[arp(T0, CAMERA, OLD), arp(T0, LAPTOP, THIRD)])
        app.tick(T0 + 20, packets=[packet(T0 + 19, CAMERA, OLD), arp(T0 + 19, LAPTOP, OLD)])
        assert (seen(app)[0], seen(app, LAPTOP)) == (OLD, (THIRD, 19))

    def test_two_new_claimants_in_one_write_do_not_both_get_it(self, boot):
        app = boot()
        app.tick(T0, packets=[arp(T0, CAMERA, OLD), arp(T0, LAPTOP, THIRD)])
        app.tick(T0 + 20, packets=[arp(T0 + 19, LAPTOP, NEW), arp(T0 + 18, CAMERA, NEW)])
        assert (seen(app)[0], seen(app, LAPTOP)[0]) == (NEW, THIRD)


class TestClockCorrection:
    """A time from a wrong clock must not hold back every later change of address."""

    def test_while_running(self, boot):
        app = boot()
        app.tick(T0 + 86400, packets=[arp(T0 + 86400, CAMERA, OLD)])
        app.tick(T0, packets=[arp(T0, CAMERA, NEW)])
        assert app.devices.get_by_mac(CAMERA).ip == NEW

    def test_with_a_claim_not_yet_written(self, boot):
        app = boot()
        app.tick(T0 + 86400, packets=[arp(T0 + 86400, CAMERA, OLD)])
        app.tick(T0 + 86401, packets=[arp(T0 + 86401, CAMERA, THIRD)])
        app.tick(T0)
        app.tick(T0 + 20, packets=[arp(T0 + 19, CAMERA, NEW)])
        assert app.devices.get_by_mac(CAMERA).ip == NEW

    def test_while_stopped(self, boot):
        boot(T0 + 86400).tick(T0 + 86400, packets=[arp(T0 + 86400, CAMERA, OLD)])
        app = boot(T0)
        app.tick(T0, packets=[arp(T0, CAMERA, NEW)])
        assert app.devices.get_by_mac(CAMERA).ip == NEW


class TestStorage:
    def test_the_database_itself_refuses_an_older_claim(self, repos):
        repos.devices.ensure(CAMERA, ip=OLD, ts=T0)
        for ts, ip in ((T0 + 10, NEW), (T0 + 2, OLD), (T0 + 30, None)):
            repos.devices.record_activity([(CAMERA, ts, ip)])
        device = repos.devices.get_by_mac(CAMERA)
        assert (device.ip, device.last_seen) == (NEW, T0 + 30)

    def test_an_existing_database_is_upgraded_without_losing_anything(self, tmp_path, monkeypatch):
        """The column is only added. An address of unknown age gives way to the next claim."""
        from sentrypi.storage import db as module

        before = tmp_path / "before"
        before.mkdir()
        for path in MIGRATIONS_DIR.glob("00[1-5]_*.sql"):
            (before / path.name).write_text(path.read_text(encoding="utf-8"), encoding="utf-8")
        monkeypatch.setattr(module, "MIGRATIONS_DIR", before)
        db = Database(tmp_path / "old.db")
        assert db.migrate() == 5
        db.execute("INSERT INTO devices (device_id, mac, ip, first_seen, last_seen, trust, notes)"
                   " VALUES ('d', ?, ?, 1, ?, 'verified', 'mine')", (CAMERA, OLD, T0))
        monkeypatch.setattr(module, "MIGRATIONS_DIR", MIGRATIONS_DIR)
        assert db.migrate() == 6
        devices = DeviceRepo(db)
        kept = devices.get("d")
        assert (kept.ip, kept.last_seen, kept.trust, kept.notes) == (OLD, T0, TrustState.VERIFIED, "mine")
        devices.record_activity([(CAMERA, T0 + 5, NEW)])
        assert devices.get("d").ip == NEW
        db.close()
