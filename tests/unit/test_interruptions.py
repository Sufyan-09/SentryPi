"""Stage 16D: a power cut in the middle of a migration, and a stop by systemd."""

from __future__ import annotations

import os
import signal
import sqlite3
import threading

import pytest

import sentrypi.storage.db as storage
from sentrypi.storage.db import Database


class TestInterruptedMigration:
    @pytest.fixture
    def path(self, tmp_path, monkeypatch):
        """A database at version 1, and a second migration that breaks after its first change."""
        folder = tmp_path / "migrations"
        folder.mkdir()
        (folder / "001_first.sql").write_text("CREATE TABLE things (a TEXT);", encoding="utf-8")
        monkeypatch.setattr(storage, "MIGRATIONS_DIR", folder)
        db = Database(tmp_path / "x.db")
        assert db.migrate() == 1
        db.close()
        (folder / "002_second.sql").write_text(
            "ALTER TABLE things ADD COLUMN b TEXT;\nINSERT INTO no_such_table VALUES (1);", encoding="utf-8")
        return tmp_path / "x.db"

    def test_nothing_of_it_stays_and_the_next_start_can_finish_it(self, path):
        db = Database(path)
        with pytest.raises(sqlite3.Error, match="no_such_table"):
            db.migrate()
        assert [row["name"] for row in db.query("PRAGMA table_info(things)")] == ["a"]
        assert db.scalar("SELECT MAX(version) FROM schema_version") == 1
        db.execute("INSERT INTO things VALUES ('still usable')")
        db.close()
        (storage.MIGRATIONS_DIR / "002_second.sql").write_text(
            "ALTER TABLE things ADD COLUMN b TEXT;", encoding="utf-8")
        again = Database(path)
        assert again.migrate() == 2 and again.migrate() == 2
        assert again.scalar("SELECT COUNT(*) FROM schema_version") == 2
        again.close()

    def test_the_change_and_its_number_are_stored_together(self, path):
        """At every step of the script, another reader sees both or neither."""
        (storage.MIGRATIONS_DIR / "002_second.sql").write_text(
            "ALTER TABLE things ADD COLUMN b TEXT;", encoding="utf-8")
        reader, seen = sqlite3.connect(path), set()

        def look():
            columns = len(reader.execute("PRAGMA table_info(things)").fetchall())
            seen.add((columns, reader.execute("SELECT MAX(version) FROM schema_version").fetchone()[0]))
            return 0

        db = Database(path)
        db.raw.set_progress_handler(look, 1)
        db.migrate()
        db.raw.set_progress_handler(None, 0)
        look()
        assert seen == {(1, 1), (2, 2)}
        reader.close()
        db.close()


class TestStop:
    @pytest.fixture
    def app(self, settings):
        from sentrypi.app import create_app

        app = create_app(settings, notify=False, simulate=False, initial_password="Stop-Password-12345")
        yield app
        app.extensions["sentrypi"].stop()

    def test_the_live_loop_ends_before_the_database_closes(self, app, caplog):
        ctx = app.extensions["sentrypi"]
        began, tick = threading.Event(), ctx.tick

        def slow():
            began.set()
            threading.Event().wait(0.3)
            return tick()

        ctx.tick = slow
        assert began.wait(5)
        ctx.stop()
        assert not ctx.tick_thread.is_alive()
        ctx.stop()  # a second call has nothing left to do
        assert not [r for r in caplog.records if "tick failed" in r.getMessage()]

    def test_a_stop_signal_shuts_down_in_order(self, settings, monkeypatch):
        import sentrypi.app as module

        built, handlers = [], {}
        create = module.create_app

        def remember(*args, **kwargs):
            built.append(create(*args, **{**kwargs, "notify": False}))
            return built[0]

        monkeypatch.setattr(module, "create_app", remember)
        monkeypatch.setattr(module, "get_settings", lambda: settings)
        monkeypatch.setattr(module.signal, "signal", handlers.__setitem__)
        monkeypatch.setattr(
            "flask.Flask.run", lambda *_a, **_k: handlers[signal.SIGTERM](signal.SIGTERM, None))
        with pytest.raises(SystemExit) as ended:
            module.main(["--no-simulate", "--password", "Stop-Password-12345"])
        ctx = built[0].extensions["sentrypi"]
        assert ended.value.code == 0 and ctx.stopping.is_set() and not ctx.tick_thread.is_alive()
        with pytest.raises(sqlite3.ProgrammingError, match="closed"):
            ctx.db.scalar("SELECT 1")
        assert not os.path.exists(f"{settings.db_path}-wal")
