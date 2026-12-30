"""M11 — SQLite access (FR-28, NFR-05).

WAL, ``busy_timeout`` and a single write lock. NFR-05 asks for crash resilience;
WAL plus ``synchronous=NORMAL`` gives durability across a power cut without the
fsync-per-write cost that would stall a Pi's SD/NVMe on a busy alert stream.

Migrations are plain ``.sql`` files applied in filename order and recorded in
``schema_version``, so ``T-ST-03`` (migrations apply cleanly) is a real assertion
rather than a hope.
"""

from __future__ import annotations

import contextlib
import logging
import sqlite3
import threading
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

MIGRATIONS_DIR = Path(__file__).parent / "migrations"

PRAGMAS = (
    "PRAGMA journal_mode=WAL",
    "PRAGMA synchronous=NORMAL",
    "PRAGMA foreign_keys=ON",
    "PRAGMA busy_timeout=5000",
    "PRAGMA temp_store=MEMORY",
)


class SchemaTooNew(RuntimeError):
    """The database was made by a newer version of SentryPi. It has not been touched."""

    def __init__(self, found: int, supported: int, path: str = "") -> None:
        self.found, self.supported = found, supported
        super().__init__(
            f"the database {path} has schema {found}, and this version of SentryPi knows schemas up to "
            f"{supported}. It was left as it is. Start the version that made it, or recover the "
            "database that belongs to this version (docs/deployment/RELEASES.md)"
        )


def _migrations() -> list[tuple[int, Path]]:
    """The migrations shipped with this build, in the order they are applied."""
    found = []
    for path in sorted(MIGRATIONS_DIR.glob("*.sql")):
        try:
            found.append((int(path.name.split("_", 1)[0]), path))
        except ValueError:
            log.warning("skipping migration with unparsable name: %s", path.name)
    return sorted(found)


class Database:
    """Thread-safe SQLite handle.

    The appliance is single-process but multi-threaded (capture thread, LLM worker,
    SocketIO). One connection plus an RLock is correct and simple; a connection pool
    would buy nothing at this write rate and would risk "database is locked".
    """

    def __init__(self, path: str | Path = ":memory:") -> None:
        self.path = str(path)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        try:
            with self._lock:
                for pragma in PRAGMAS:
                    self._conn.execute(pragma)
        except BaseException:
            # A file that is not a database fails on the first PRAGMA. Close the handle
            # before propagating: an orphaned connection keeps the file locked on
            # Windows, so the caller could not even delete it.
            self._conn.close()
            raise

    # -- lifecycle ---------------------------------------------------------
    def migrate(self) -> int:
        """Apply pending migrations, returning the resulting schema version.

        All of them are one transaction together with the notes that they were made. A power
        cut or a failure in any of them leaves the database exactly as it was, so the version
        that ran before can still open it. A database that a newer version made is refused
        before anything is written to it: this version does not know what it must keep there.
        """
        with self._lock:
            current = self.schema_version()
            self.refuse_newer(current)
            pending = [(v, path) for v, path in _migrations() if v > current]
            if not pending:
                if current == 0:
                    raise RuntimeError("no migrations were applied — migrations directory is empty")
                return current
            script = ["BEGIN IMMEDIATE;", "CREATE TABLE IF NOT EXISTS schema_version "
                      "(version INTEGER NOT NULL, applied_ts REAL NOT NULL);"]
            for _version, path in pending:
                log.info("applying migration %s", path.name)
                script += [path.read_text(encoding="utf-8"), ";"]
            try:
                self._conn.executescript("\n".join(script))
                self._conn.executemany("INSERT INTO schema_version VALUES (?, strftime('%s','now'))",
                                       [(version,) for version, _path in pending])
                self._conn.execute("COMMIT")
            except sqlite3.Error:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise
            return pending[-1][0]

    def refuse_newer(self, version: int | None = None) -> None:
        """Raise ``SchemaTooNew`` when a newer version of SentryPi made this database."""
        version = self.schema_version() if version is None else version
        latest = self.latest_schema_version()
        if version > latest:
            raise SchemaTooNew(version, latest, self.path)

    def close(self) -> None:
        with self._lock:
            # Flush the WAL before exit so SIGTERM never loses the last alerts.
            with contextlib.suppress(sqlite3.Error):
                self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            self._conn.close()

    @property
    def raw(self) -> sqlite3.Connection:
        return self._conn

    # -- query helpers -----------------------------------------------------
    def execute(self, sql: str, params: Sequence[Any] = ()) -> sqlite3.Cursor:
        with self._lock:
            return self._conn.execute(sql, tuple(params))

    def executemany(self, sql: str, rows: Sequence[Sequence[Any]]) -> sqlite3.Cursor:
        with self._lock:
            return self._conn.executemany(sql, rows)

    def query(self, sql: str, params: Sequence[Any] = ()) -> list[sqlite3.Row]:
        with self._lock:
            return list(self._conn.execute(sql, tuple(params)).fetchall())

    def query_one(self, sql: str, params: Sequence[Any] = ()) -> sqlite3.Row | None:
        with self._lock:
            return self._conn.execute(sql, tuple(params)).fetchone()

    def scalar(self, sql: str, params: Sequence[Any] = ()) -> Any:
        row = self.query_one(sql, params)
        return None if row is None else row[0]

    @contextlib.contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Explicit transaction. Nested calls reuse the outer one."""
        with self._lock:
            already = self._conn.in_transaction
            if not already:
                self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield self._conn
            except Exception:
                if not already:
                    self._conn.execute("ROLLBACK")
                raise
            else:
                if not already:
                    self._conn.execute("COMMIT")

    # -- online backup -----------------------------------------------------
    def backup_to(self, target: sqlite3.Connection) -> None:
        """Copy a consistent snapshot of this database into ``target``.

        Uses SQLite's online backup API under the write lock, so the snapshot includes
        every committed page (WAL contents too) and no writer can interleave.
        """
        with self._lock:
            self._conn.backup(target)

    def restore_from(self, source: sqlite3.Connection) -> None:
        """Replace this database's contents with ``source``, in place.

        The page copy happens through the live connection under the write lock, so
        other threads never observe a half-replaced file and no file is swapped under
        an open handle. Callers are responsible for verifying ``source`` first.
        """
        with self._lock:
            source.backup(self._conn)

    @staticmethod
    def latest_schema_version() -> int:
        """Highest migration number shipped with this build."""
        return max((version for version, _path in _migrations()), default=0)

    def schema_version(self) -> int:
        """Schema version recorded in this database (0 if it was never migrated)."""
        try:
            return int(self.scalar("SELECT MAX(version) FROM schema_version") or 0)
        except sqlite3.OperationalError:
            return 0

    # -- diagnostics -------------------------------------------------------
    def integrity_check(self) -> bool:
        return self.scalar("PRAGMA integrity_check") == "ok"

    def foreign_key_violations(self) -> list[tuple[str, int | None, str, int]]:
        """Records whose parent is missing. ``integrity_check`` does not look for these."""
        return [(row[0], row[1], row[2], row[3]) for row in self.query("PRAGMA foreign_key_check")]

    def journal_mode(self) -> str:
        return str(self.scalar("PRAGMA journal_mode"))

    def table_counts(self) -> dict[str, int]:
        tables = [
            "devices",
            "device_events",
            "metric_snapshots",
            "alerts",
            "remediation_log",
            "users",
            "cve_findings",
            "device_credentials_found",
        ]
        # Table names come from the fixed list above, never from input.
        return {
            t: int(self.scalar(f"SELECT COUNT(*) FROM {t}") or 0)  # nosec B608
            for t in tables
        }
