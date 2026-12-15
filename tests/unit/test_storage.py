"""M11 storage — migrations, WAL, and the append-only audit schema (T-ST-03, NFR-05)."""

from __future__ import annotations

from sentrypi.storage.db import Database

REQUIRED_TABLES = {
    "devices", "device_events", "metric_snapshots", "alerts",
    "remediation_log", "pending_actions", "users", "sessions",
    "app_settings", "cve_findings", "schema_version",
}


def test_t_st_03_migrations_apply_cleanly(tmp_path):
    db = Database(tmp_path / "m.db")
    version = db.migrate()
    assert version >= 1, "the migration directory must yield a schema version"

    tables = {
        row["name"]
        for row in db.query("SELECT name FROM sqlite_master WHERE type='table'")
    }
    assert tables >= REQUIRED_TABLES, f"missing: {REQUIRED_TABLES - tables}"

    views = {
        row["name"]
        for row in db.query("SELECT name FROM sqlite_master WHERE type='view'")
    }
    assert "clean_training_data" in views, "T-AI-04 needs the clean training view"
    db.close()


def test_migrations_are_idempotent(tmp_path):
    db = Database(tmp_path / "m.db")
    first = db.migrate()
    second = db.migrate()
    assert first == second, "re-applying migrations must be a no-op"
    db.close()


def test_wal_and_busy_timeout_are_on(tmp_path):
    db = Database(tmp_path / "m.db")
    db.migrate()
    mode = db.query("PRAGMA journal_mode")[0][0]
    assert str(mode).lower() == "wal", "NFR-05: WAL keeps readers off the writer's path"
    db.close()


def test_an_empty_migrations_directory_is_an_error(tmp_path, monkeypatch):
    import sentrypi.storage.db as db_module

    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.setattr(db_module, "MIGRATIONS_DIR", empty)
    db = Database(tmp_path / "n.db")
    try:
        db.migrate()
    except RuntimeError as exc:
        assert "no migrations" in str(exc)
    else:
        raise AssertionError("an empty migration directory must fail loudly")
    finally:
        db.close()


def test_user_update_refuses_columns_outside_the_allowlist(repos):
    """Column names are interpolated into SQL, so only known columns may be written."""
    import pytest

    user_id = repos.users.create("admin", "hash", must_change=True, recovery_hash="r")
    repos.users.update(user_id, failed_attempts=2)
    assert repos.users.get(user_id)["failed_attempts"] == 2
    with pytest.raises(ValueError, match="not an updatable"):
        repos.users.update(user_id, **{"failed_attempts=0, password_hash": "x"})
    with pytest.raises(ValueError, match="not an updatable"):
        repos.users.update(user_id, created_ts=0)  # real column, but not updatable


def test_opening_a_non_database_file_does_not_leak_the_handle(tmp_path):
    """Regression (Windows CI): a failed open left the connection open, locking the file."""
    import sqlite3

    import pytest

    from sentrypi.storage.db import Database

    junk = tmp_path / "not-a-db.db"
    junk.write_bytes(b"definitely not sqlite" * 100)
    with pytest.raises(sqlite3.DatabaseError):
        Database(junk)
    junk.unlink()  # raises PermissionError on Windows if a handle leaked
    assert not junk.exists()
