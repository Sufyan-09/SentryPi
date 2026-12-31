"""Stage 19A in the application: upgrades, restores, and saying which release runs."""

from __future__ import annotations

import json
import sqlite3

import pytest
from tests.integration.test_consent import boot  # noqa: F401 - a fixture

import sentrypi.storage.db as storage
from sentrypi import release
from sentrypi.context import Application
from sentrypi.services import backup as backup_module
from sentrypi.services.backup import BackupError, BackupService, UpgradeRefused, upgrade
from sentrypi.storage.db import Database, SchemaTooNew
from sentrypi.storage.repos import SettingsRepo


@pytest.fixture
def newer(tmp_path, monkeypatch):
    """The next version's migrations: ``newer(sql)`` makes them the ones that ship."""
    def make(sql="CREATE TABLE extra (a TEXT);"):
        folder = tmp_path / "migrations"
        folder.mkdir(exist_ok=True)
        for path in storage.MIGRATIONS_DIR.glob("*.sql"):
            if path.parent != folder:
                (folder / path.name).write_text(path.read_text(encoding="utf-8"), encoding="utf-8")
        (folder / "007_next.sql").write_text(sql, encoding="utf-8")
        monkeypatch.setattr(storage, "MIGRATIONS_DIR", folder)
    return make


@pytest.fixture
def live(tmp_path):
    db = Database(tmp_path / "live.db")
    db.migrate()
    SettingsRepo(db).set("kept", "history")
    yield db
    db.close()


def _service(db, tmp_path):
    return BackupService(db, tmp_path / "backups")


class TestUpgrade:
    def test_a_newer_database_is_refused_and_left_alone(self, settings):
        """OBS-16D-09: it was opened and written to."""
        with sqlite3.connect(settings.db_path) as con:
            con.execute("CREATE TABLE schema_version (version INTEGER NOT NULL, applied_ts REAL NOT NULL)")
            con.execute("INSERT INTO schema_version VALUES (99, 1)")
        con.close()
        with pytest.raises(SchemaTooNew, match="schema 99.*up to 6"):
            Application(settings, notify=False)
        with sqlite3.connect(settings.db_path) as con:
            assert con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall() == [("schema_version",)]
        con.close()

    def test_the_process_ends_with_the_status_that_systemd_does_not_restart(self, settings, monkeypatch, caplog):
        import sentrypi.app as module

        def refuse(*_args, **_kwargs):
            raise SchemaTooNew(99, 6, "x.db")

        monkeypatch.setattr(module, "get_settings", lambda: settings)
        monkeypatch.setattr(module, "create_app", refuse)
        assert module.main([]) == 78 and "schema 99" in caplog.text

    def test_there_is_a_backup_before_a_migration_and_only_then(self, live, tmp_path, newer):
        backups = _service(live, tmp_path)
        assert upgrade(live, backups) == 6 and backups.list_backups() == []
        newer()
        assert upgrade(live, backups) == 7
        made = backups.list_backups()
        assert [m.schema_version for m in made] == [6] and "before the upgrade" in made[0].notes
        assert SettingsRepo(live).get("kept") == "history"

    def test_without_a_backup_it_does_not_migrate(self, live, tmp_path, newer, monkeypatch):
        newer()
        monkeypatch.setattr(backup_module, "_free_bytes", lambda _folder: 10)
        with pytest.raises(UpgradeRefused, match="not enough free space"):
            upgrade(live, _service(live, tmp_path))
        assert live.schema_version() == 6

    def test_a_damaged_database_is_not_migrated(self, live, tmp_path, newer, monkeypatch):
        newer()
        monkeypatch.setattr(live, "integrity_check", lambda: False)
        with pytest.raises(UpgradeRefused, match="damaged"):
            upgrade(live, _service(live, tmp_path))
        assert live.schema_version() == 6

    @pytest.mark.parametrize("sql", ["CREATE TABLE extra (a);\nNOT SQL;", "CREATE TABLE extra (a);\nPRAGMA foreign_keys;\n"
                                     "INSERT INTO no_such VALUES (1);"])
    def test_a_failed_migration_changes_nothing(self, live, newer, sql):
        newer(sql)
        with pytest.raises(sqlite3.Error):
            live.migrate()
        assert live.schema_version() == 6 and live.scalar("SELECT COUNT(*) FROM sqlite_master WHERE name='extra'") == 0

    def test_a_migration_may_not_leave_records_without_their_parent(self, live, newer):
        live.execute("INSERT INTO users (user_id, username, password_hash, created_ts) VALUES ('u','u','h',1)")
        live.execute("INSERT INTO sessions (session_id, user_id, created_ts, last_seen_ts, expires_ts) "
                     "VALUES ('s','u',1,1,9)")
        newer("ALTER TABLE users RENAME TO old_users;\nCREATE TABLE users (user_id TEXT PRIMARY KEY);\n"
              "CREATE TABLE s2 (session_id TEXT, user_id TEXT REFERENCES users(user_id));\n"
              "INSERT INTO s2 SELECT session_id, user_id FROM sessions;")
        with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY"):
            live.migrate()
        assert live.schema_version() == 6 and live.scalar("SELECT COUNT(*) FROM users") == 1


class TestBackups:
    def test_records_without_a_parent_are_found(self, live, tmp_path):
        live.raw.execute("PRAGMA foreign_keys=OFF")
        live.execute("INSERT INTO sessions (session_id, user_id, created_ts, last_seen_ts, expires_ts) "
                     "VALUES ('s','nobody',1,1,9)")
        backups = _service(live, tmp_path)
        valid, errors = backups.verify_backup(backups.create_backup().metadata)
        assert not valid and "lost their parent" in " ".join(errors)

    def test_what_a_crash_left_is_removed_but_not_what_is_being_written(self, live, tmp_path):
        import os

        folder = tmp_path / "backups"
        folder.mkdir()
        old, new = folder / ".stage-old.db", folder / ".snap-new.db"
        for path in (old, new):
            path.write_bytes(b"x")
        os.utime(old, (1, 1))
        _service(live, tmp_path)
        assert not old.exists() and new.exists()

    def test_a_full_disk_is_reported_and_leaves_no_file(self, live, tmp_path, monkeypatch):
        backups = _service(live, tmp_path)
        monkeypatch.setattr(backup_module, "_free_bytes", lambda _folder: 10)
        result = backups.create_backup()
        assert not result.success and "not enough free space" in result.error
        assert list((tmp_path / "backups").iterdir()) == []


class TestRestore:
    def _restore(self, live, tmp_path, **how):
        backups = _service(live, tmp_path)
        meta = backups.create_backup().metadata
        SettingsRepo(live).set("kept", "changed since")
        return backups, meta, lambda: backups.restore(meta, confirm=True, **how)

    def test_a_failure_while_preparing_it_leaves_the_live_database_as_it_was(self, live, tmp_path):
        """It used to be copied first and migrated afterwards, in place."""
        def fails(_staged):
            raise RuntimeError("the disk went away")

        _backups, _meta, restore = self._restore(live, tmp_path, prepare=fails)
        result = restore()
        assert not result.success and "nothing was replaced" in result.error
        assert SettingsRepo(live).get("kept") == "changed since"

    def test_a_backup_whose_migration_fails_is_not_put_in_place(self, live, tmp_path, newer):
        _backups, _meta, restore = self._restore(live, tmp_path)
        newer("CREATE TABLE extra (a TEXT);")
        live.migrate()
        newer("CREATE TABLE extra (a TEXT);\nNOT SQL;")
        assert not restore().success
        assert SettingsRepo(live).get("kept") == "changed since" and live.schema_version() == 7

    def test_the_answer_about_consent_is_todays_and_not_that_of_the_backup(self, boot):  # noqa: F811
        app = boot()
        app.give_consent(actor="owner")
        meta = app.backups.create_backup().metadata
        app.withdraw_consent(actor="owner")
        assert app.restore_backup(meta.backup_id, actor="owner").success
        assert not app.consent.given() and not app.monitoring_allowed() and not app.hal.packet_source.running

    def test_ended_sessions_and_used_confirmations_do_not_come_back(self, boot):  # noqa: F811
        app = boot()
        app.db.execute("INSERT INTO users (user_id, username, password_hash, created_ts) VALUES ('u','u','h',1)")
        for name in ("ended", "acting"):
            app.db.execute("INSERT INTO sessions (session_id, user_id, created_ts, last_seen_ts, expires_ts) "
                           "VALUES (?,'u',1,1,9e9)", (name,))
        app.db.execute("INSERT INTO pending_actions (action_id, action, target, requested_by, requested_ts, "
                       "confirm_token, expires_ts) VALUES ('a','block_ip','10.0.0.9','u',1,'t',9e9)")
        app.settings_repo.set("tailer:x", {"offset": 5})
        meta = app.backups.create_backup().metadata
        app.db.execute("UPDATE sessions SET revoked=1 WHERE session_id='ended'")
        app.db.execute("UPDATE pending_actions SET status='confirmed'")
        assert app.restore_backup(meta.backup_id, actor="u", session="acting").success
        assert {r["session_id"]: r["revoked"] for r in app.db.query("SELECT * FROM sessions")} == {
            "ended": 1, "acting": 0}
        assert app.db.scalar("SELECT status FROM pending_actions") == "expired"
        assert app.settings_repo.get("tailer:x") is None
        assert app.audit.verify_chain()[0]

    def test_an_unknown_backup_is_an_error_and_changes_nothing(self, boot):  # noqa: F811
        app = boot()
        with pytest.raises(BackupError, match="no backup named"):
            app.restore_backup("bk-nothing", actor="u")


class TestWhichReleaseRuns:
    COMMIT = "a" * 40

    def test_a_prepared_release_says_its_name(self, tmp_path):
        (tmp_path / "release.json").write_text(json.dumps({"release_id": "0.2.0-abc", "commit": self.COMMIT}))
        found = release.identify(tmp_path)
        assert (found["release_id"], found["commit"], found["source"]) == ("0.2.0-abc", self.COMMIT, "release")

    @pytest.mark.parametrize("packed", [False, True])
    def test_a_checkout_says_its_commit(self, tmp_path, packed):
        git = tmp_path / ".git"
        (git / "refs/heads").mkdir(parents=True)
        (git / "HEAD").write_text("ref: refs/heads/x\n")
        if packed:
            (git / "packed-refs").write_text(f"# pack-refs\n{self.COMMIT} refs/heads/x\n")
        else:
            (git / "refs/heads/x").write_text(self.COMMIT + "\n")
        assert release.identify(tmp_path)["commit"] == self.COMMIT

    @pytest.mark.parametrize("content", [None, "not json", "[]", '{"release_id": ""}'])
    def test_anything_else_is_unknown_and_not_guessed(self, tmp_path, content):
        if content is not None:
            (tmp_path / "release.json").write_text(content)
        found = release.identify(tmp_path)
        assert found["release_id"] is None and found["commit"] is None and found["source"] == "unknown"

    def test_the_note_exists_while_it_runs(self, settings):
        import os

        app = Application(settings, notify=False)
        app.start()
        note = json.loads((settings.data_dir / "runtime.json").read_text(encoding="utf-8"))
        assert note["pid"] == os.getpid() and note["schema"] == 6 and note["root"] == str(release.REPO_ROOT)
        assert app.status()["release"] == app.release
        app.stop()
        assert not (settings.data_dir / "runtime.json").exists()

    def test_the_note_of_another_process_is_left_alone(self, tmp_path):
        (tmp_path / "runtime.json").write_text('{"pid": 1}')
        release.RuntimeNote(tmp_path).remove()
        assert (tmp_path / "runtime.json").exists()

    def test_a_folder_that_cannot_be_written_does_not_stop_the_start(self, tmp_path, caplog):
        (tmp_path / "file").write_text("x")
        release.RuntimeNote(tmp_path / "file").write(schema=6, db_path=tmp_path / "x.db")
        assert "could not note" in caplog.text
