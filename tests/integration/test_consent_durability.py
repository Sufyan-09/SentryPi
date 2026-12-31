"""OBS-19B-01: a withdrawal of consent counts after a restart, whatever failed when it was made.

Consent is stored in two places that must agree, the database and a permit file next to it. Each
test breaks one or both of them in the way a disk, a crash or an old backup would.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import threading

import pytest
from tests.integration.test_consent import CAMERA, IP, T0, WITHDRAW, arp, boot, box, heard, sign_in  # noqa: F401
from tests.unit.test_restart_and_clock import packet

from sentrypi.services.onboarding.consent import CONSENT_VERSION
from sentrypi.services.onboarding.permits import NotStored, Permits


def permit(app):
    return app.permits.folder / "monitoring"


def refuse(*_args, **_kwargs):
    raise OSError(30, "Read-only file system")


def listens(app):
    return app.monitoring_allowed() or app.hal.packet_source.running


def notice(app):
    return json.loads(app.consent_notice.path.read_text())["consent"]


def stored(app):
    """What the database alone says."""
    return app.consent.snapshot().get("consent")


def withdrawn_without(app, survives=True):
    """Withdraw, expect the failure to be said, and nothing to go on."""
    with pytest.raises(NotStored) as failure:
        app.withdraw_consent(actor="owner")
    assert failure.value.survives_restart is survives
    assert not listens(app) and app.scan_blocked_reason() and not heard(app, T0 + 5)
    assert notice(app) is False, "the engines are told all the same"


@pytest.fixture
def app(boot):  # noqa: F811
    app = boot()
    assert app.give_consent(actor="owner")
    assert heard(app, T0 + 1) and notice(app) is True
    return app


# ── the database fails ───────────────────────────────────────────────────────
class TestTheDatabaseFails:
    def test_it_is_read_only(self, app, boot):  # noqa: F811
        app.db.raw.execute("PRAGMA query_only=ON")
        withdrawn_without(app)
        assert stored(app) is True, "the database could not be told"
        later = boot(T0 + 100)
        assert not listens(later) and not heard(later, T0 + 101) and notice(later) is False
        assert later.consent.describe()["consent_history"][-1]["answer"] == "not_confirmed"

    def test_it_cannot_be_reached_at_all(self, app, boot):  # noqa: F811
        app.db.close()
        with pytest.raises(NotStored) as failure:
            app.withdraw_consent(actor="owner")
        assert failure.value.survives_restart and not listens(app) and notice(app) is False
        assert not listens(boot(T0 + 100))

    @pytest.mark.parametrize("broken", ["set", "append"])
    def test_the_transaction_fails_half_way(self, app, boot, monkeypatch, broken):  # noqa: F811
        where = app.settings_repo if broken == "set" else app.audit
        with monkeypatch.context() as patch:
            patch.setattr(where, broken, lambda *_a, **_k: (_ for _ in ()).throw(sqlite3.OperationalError("full")))
            withdrawn_without(app)
            assert stored(app) is True and app.audit.verify_chain()[0], "nothing half done"
        assert not listens(boot(T0 + 100))

    def test_it_is_stored_as_soon_as_that_works_with_its_own_time_and_name(self, app):
        app.db.raw.execute("PRAGMA query_only=ON")
        withdrawn_without(app)
        at = app.clock.now()
        app.tick(T0 + 30)
        app.db.raw.execute("PRAGMA query_only=OFF")
        app.clock.advance(300)
        app.tick(T0 + 300)
        last = app.consent.describe()["consent_history"][-1]
        assert (last["answer"], last["by"], last["ts"]) == ("withdrawn", "owner", at)
        assert app.consent_state()["problem"] is None

    def test_history_devices_and_alerts_stay(self, app, boot):  # noqa: F811
        app.hal.packet_source.arrive(packet(T0 + 2, CAMERA, IP, "203.0.113.9"))
        app.tick(T0 + 2)
        before = {t: n for t, n in app.db.table_counts().items() if t in ("devices", "alerts", "activity_daily")}
        app.db.raw.execute("PRAGMA query_only=ON")
        withdrawn_without(app)
        after = boot(T0 + 100).db.table_counts()
        assert before["devices"] >= 1 and {t: after[t] for t in before} == before


# ── the other place fails, or both do ────────────────────────────────────────
class TestThePermitFails:
    def test_the_database_alone_is_enough(self, app, boot, monkeypatch):  # noqa: F811
        monkeypatch.setattr(app.permits, "remove", refuse)
        assert app.withdraw_consent(actor="owner") and not listens(app)
        assert permit(app).exists()
        assert not listens(boot(T0 + 100))

    def test_a_folder_that_cannot_be_changed_still_leaves_the_file(self, app, monkeypatch):
        from pathlib import Path

        monkeypatch.setattr(Path, "unlink", refuse)
        app.permits.remove("monitoring")
        assert app.permits.read("monitoring") is None and not app.consent.given()

    def test_both_fail_and_that_is_said_without_a_promise(self, app, monkeypatch):
        app.db.raw.execute("PRAGMA query_only=ON")
        with monkeypatch.context() as patch:
            patch.setattr(app.permits, "remove", refuse)
            withdrawn_without(app, survives=False)
            state = app.consent_state()
            assert state["survives_restart"] is False and not state["given"]
            assert "Do not restart" in state["problem"] and str(app.permits.folder) in state["problem"]
            app.clock.advance(120)
            app.tick(T0 + 120)
            assert app.consent_state()["survives_restart"] is False and not listens(app)
        app.clock.advance(120)
        app.tick(T0 + 240)  # one of the two works again
        assert app.consent_state()["survives_restart"] is True and not permit(app).exists()

    def test_a_restart_while_neither_can_be_changed_monitors_nothing(self, app, boot, monkeypatch):  # noqa: F811
        app.db.raw.execute("PRAGMA query_only=ON")
        monkeypatch.setattr(Permits, "remove", refuse)
        monkeypatch.setattr(Permits, "write", refuse)
        withdrawn_without(app, survives=False)
        later = boot(T0 + 100)
        assert later.consent.given(), "both places still hold the old answer"
        assert not listens(later) and not heard(later, T0 + 101) and notice(later) is False
        assert "could not store a withdrawal" in later.consent_state()["problem"]

    def test_the_documented_recovery(self, app, boot, monkeypatch):  # noqa: F811
        """Stop the service, delete the file, start it."""
        app.db.raw.execute("PRAGMA query_only=ON")
        with monkeypatch.context() as patch:
            patch.setattr(app.permits, "remove", refuse)
            withdrawn_without(app, survives=False)
        app.stop()
        permit(app).unlink()
        assert not listens(boot(T0 + 100))

    def test_monitoring_that_could_not_be_taken_back_waits_for_the_disk(self, app, boot, monkeypatch):  # noqa: F811
        with monkeypatch.context() as patch:
            patch.setattr(Permits, "write", refuse)
            later = boot(T0 + 100)
            assert not listens(later)
        later.clock.advance(120)
        later.tick(T0 + 220)
        assert later.monitoring_allowed() and heard(later, T0 + 221), "nobody withdrew it"

    def test_without_a_permit_no_consent_is_recorded(self, boot, monkeypatch):  # noqa: F811
        app = boot()
        monkeypatch.setattr(app.permits, "write", refuse)
        with pytest.raises(OSError, match="Read-only"):
            app.give_consent(actor="owner")
        assert not listens(app) and not stored(app)


# ── crashes ──────────────────────────────────────────────────────────────────
CRASH = """
import os, sys
from pathlib import Path
from sentrypi.context import Application
from sentrypi.settings import Settings
folder, config, point = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3]
app = Application(Settings(data_dir=folder, db_path=folder / "sentrypi.db", env="dev", hal="mock",
    cache_backend="memory", llm_mode="template", config_dir=config, secret_key="k" * 40), notify=False)
app.give_consent(actor="owner")
assert app.consent.given()
die = lambda *a, **k: os._exit(9)
if point == "before":
    app._drop_permit = die
elif point == "between":
    app.consent.withdraw = die
elif point == "inside":
    app.audit.append = die
elif point == "after":
    app._end_scan_permissions = die
app.withdraw_consent(actor="owner")
os._exit(9)
"""


@pytest.mark.parametrize(("point", "monitors"), [
    ("before", True), ("between", False), ("inside", False), ("after", False), ("done", False)])
def test_a_process_that_dies_during_a_withdrawal(boot, tmp_path, config_dir, point, monitors):  # noqa: F811
    """Without a stop, a commit or a flush. Before the first step nobody had been told it worked."""
    done = subprocess.run([sys.executable, "-c", CRASH, str(tmp_path), str(config_dir), point],  # noqa: S603
                          capture_output=True, text=True, check=False, timeout=60)
    assert done.returncode == 9, done.stderr
    app = boot()
    assert app.monitoring_allowed() is monitors and app.hal.packet_source.running is monitors
    assert app.audit.verify_chain()[0] and app.db.integrity_check()


# ── information that is missing, damaged or old ──────────────────────────────
class TestWhatCannotBeTrusted:
    @pytest.mark.parametrize("content", [None, b"", b"\n", b"mc-somebody-else\n", b"\xff\xfe\x00", b"x" * 5000])
    def test_a_permit_that_is_not_the_one(self, app, boot, content):  # noqa: F811
        app.stop()
        permit(app).unlink() if content is None else permit(app).write_bytes(content)
        later = boot(T0 + 100)
        assert not listens(later) and not later.consent.given()
        permit(app).write_text("anything\n")
        later.tick(T0 + 200)
        assert not listens(later)

    def test_a_permit_that_cannot_be_read(self, app, boot):  # noqa: F811
        app.stop()
        permit(app).unlink()
        permit(app).mkdir()
        later = boot(T0 + 100)
        assert not listens(later) and later.consent_state()["problem"]

    @pytest.mark.parametrize("value", [
        "null", "[]", "1", '"yes"', "{", '{"consent": "true"}', '{"consent": true}',
        '{"consent": true, "consent_version": "3", "consent_grant": 5}',
        '{"consent": true, "consent_version": 3}', '{"consent": true, "consent_version": 3, "consent_grant": ""}',
        '{"consent": true, "consent_version": 3, "consent_grant": null}'])
    def test_a_damaged_answer_in_the_database(self, app, boot, value):  # noqa: F811
        app.db.execute("UPDATE app_settings SET value=? WHERE key='onboarding'", (value,))
        app.tick(T0 + 2)
        assert not listens(app)
        assert not listens(boot(T0 + 100))

    def test_consent_to_the_earlier_wording(self, app, boot):  # noqa: F811
        app.settings_repo.set("onboarding", {**app.settings_repo.get("onboarding"), "consent_version": CONSENT_VERSION - 1})
        later = boot(T0 + 100)
        assert not listens(later) and later.consent.describe()["consent_outdated"]

    def test_an_old_copy_of_the_database_that_is_put_back_by_hand(self, app, boot, tmp_path):  # noqa: F811
        app.stop()
        old = shutil.copy(app.settings.db_path, tmp_path / "old.db")
        middle = boot(T0 + 100)
        assert middle.monitoring_allowed() and middle.withdraw_consent(actor="owner")
        middle.stop()
        for name in ("-wal", "-shm"):
            app.settings.db_path.with_name(app.settings.db_path.name + name).unlink(missing_ok=True)
        shutil.copy(old, app.settings.db_path)
        later = boot(T0 + 200)
        assert not listens(later) and not later.consent.given()

    def test_nor_does_new_consent_make_the_old_copy_count(self, app, boot, tmp_path):  # noqa: F811
        app.stop()
        old = shutil.copy(app.settings.db_path, tmp_path / "old.db")
        middle = boot(T0 + 100)
        middle.withdraw_consent(actor="owner")
        middle.give_consent(actor="owner")
        middle.stop()
        for name in ("-wal", "-shm"):
            app.settings.db_path.with_name(app.settings.db_path.name + name).unlink(missing_ok=True)
        shutil.copy(old, app.settings.db_path)
        assert not listens(boot(T0 + 200))


# ── what brings monitoring back ──────────────────────────────────────────────
class TestOnlyANewAnswerCounts:
    def test_signing_in_does_not(self, box):  # noqa: F811
        app, ctx = box
        ctx.give_consent(actor="admin")
        ctx.permits.remove("monitoring")  # as after a withdrawal that the database never got
        client, headers = sign_in(app)
        ctx.tick()
        for path in ("status", "onboarding/state", "services", "devices"):
            client.get(f"/api/v1/{path}")
        client.post("/api/v1/settings/mode", json={"mode": "pro"}, headers=headers)
        assert not ctx.monitoring_allowed() and not ctx.consent.given()
        assert client.post("/api/v1/onboarding/consent", json={}, headers=headers).status_code == 403
        assert client.post("/api/v1/onboarding/consent", json={"accepted": True}, headers=headers).status_code == 200
        assert ctx.monitoring_allowed()

    def test_after_a_failed_withdrawal_it_does(self, app, boot):  # noqa: F811
        app.db.raw.execute("PRAGMA query_only=ON")
        withdrawn_without(app)
        later = boot(T0 + 100)
        assert not listens(later)
        assert later.give_consent(actor="owner") and heard(later, T0 + 101)
        assert heard(boot(T0 + 200), T0 + 201), "and it lasts"

    def test_the_number_changes_with_every_answer(self, app):
        first = permit(app).read_text()
        app.withdraw_consent(actor="owner")
        assert not permit(app).exists()
        app.give_consent(actor="owner")
        assert permit(app).read_text() != first
        assert permit(app).read_text().strip() not in json.dumps(app.consent.describe())

    def test_answers_at_the_same_time_leave_one_whole_answer(self, app, boot):  # noqa: F811
        go = threading.Barrier(8)
        failed = []

        def answer(number):
            go.wait()
            for _ in range(5):
                try:
                    (app.give_consent if number % 2 else app.withdraw_consent)(actor=f"u{number}")
                except Exception as exc:  # noqa: BLE001
                    failed.append(exc)

        people = [threading.Thread(target=answer, args=(n,)) for n in range(8)]
        for person in people:
            person.start()
        for person in people:
            person.join(30)
        assert failed == []
        last = app.consent.setup()["consent_history"][-1]["answer"]
        assert app.monitoring_allowed() is (last == "given") is permit(app).exists() is app.hal.packet_source.running
        assert app.audit.verify_chain()[0]
        assert boot(T0 + 100).monitoring_allowed() is (last == "given")


# ── what the user is told ────────────────────────────────────────────────────
@pytest.mark.parametrize("both", [False, True])
def test_the_api_says_whether_a_restart_is_safe(box, monkeypatch, both):  # noqa: F811
    app, ctx = box
    ctx.give_consent(actor="admin")
    client, headers = sign_in(app)
    monkeypatch.setattr(ctx.consent, "withdraw", lambda **_k: (_ for _ in ()).throw(sqlite3.OperationalError("full")))
    if both:
        monkeypatch.setattr(ctx.permits, "remove", refuse)
    answer = client.post(WITHDRAW, json={}, headers=headers)
    said = answer.get_json()["error"]
    assert answer.status_code == 500 and said["code"] == "not_stored" and not ctx.monitoring_allowed()
    assert ("estart" in said["message"]) and ("might" in said["message"]) is both
    warnings = client.get("/api/v1/onboarding/state").get_json()["warnings"]
    assert next(w for w in warnings if w["id"] == "CONSENT")["level"] == "critical"
    assert client.post(WITHDRAW, json={}, headers=headers).status_code == 500, "asked again, it is tried again"


def test_the_permit_says_nothing_and_is_nobody_elses(app):
    assert len(permit(app).read_text().split()) == 1 and "owner" not in permit(app).read_text()
    if os.name != "nt":
        assert app.permits.folder.stat().st_mode & 0o077 == 0


@pytest.mark.parametrize("broken", ["permit", "answer"])
def test_the_setup_page_works_with_damaged_information_and_new_consent_repairs_it(box, broken):  # noqa: F811
    app, ctx = box
    ctx.give_consent(actor="admin")
    client, headers = sign_in(app)
    if broken == "permit":
        permit(ctx).unlink()
        permit(ctx).mkdir()
    else:
        ctx.db.execute("UPDATE app_settings SET value='\"x\"' WHERE key='onboarding'")
        client, headers = sign_in(app)  # signing in reads the setup too
    ctx.tick()
    state = client.get("/api/v1/onboarding/state")
    assert state.status_code == 200 and state.get_json()["consent"] is False
    if broken == "permit":
        permit(ctx).rmdir()
    assert client.post("/api/v1/onboarding/consent", json={"accepted": True}, headers=headers).status_code == 200
    assert ctx.monitoring_allowed()


def test_stopping_with_a_broken_database_ends_everything(app):
    """The database stayed open and the note about the running release was left behind."""
    app.db.raw.execute("PRAGMA query_only=ON")
    app.stop()
    assert not app.hal.packet_source.running
    with pytest.raises(sqlite3.ProgrammingError):
        app.db.scalar("SELECT 1")
