"""Permissions that a restart, a failed write or an old database must not bring back (OBS-19B-01).

A permission is a row in the database **and** a small file next to it that holds the same random
number. It counts only while both agree, so ending it needs only one of the two to work:

* Removing a file still works when the disk is full or SQLite cannot write.
* A database from an earlier day has another number, or finds no file at all.
* Whoever cannot use the console any more can end monitoring by deleting the file.

The files say nothing about people or devices beyond the internal id in the name.
"""

from __future__ import annotations

import contextlib
import os
import re
import sqlite3
from pathlib import Path

#: What can go wrong with either half.
STORE_ERRORS = (sqlite3.Error, OSError)
_NAME = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}")


class NotStored(sqlite3.OperationalError):
    """A permission was ended, and that could not be recorded completely. It has ended all the same."""

    def __init__(self, reason: str, *, survives_restart: bool) -> None:
        super().__init__(reason)
        #: False when neither half could be changed: a restart could then find both.
        self.survives_restart = survives_restart


class Permits:
    """``folder`` is None for a database in memory: there is no restart to protect against."""

    def __init__(self, folder: Path | None) -> None:
        self.folder = Path(folder) if folder is not None else None
        self._memory: dict[str, str] = {}

    def _path(self, name: str) -> Path:
        if self.folder is None or not _NAME.fullmatch(name):
            raise ValueError(f"not a permit: {name!r}")
        return self.folder / name

    def read(self, name: str) -> str | None:
        """The number, or None when there is no permit. ``OSError`` when that cannot be told."""
        if self.folder is None:
            return self._memory.get(name)
        try:
            return self._path(name).read_text(encoding="ascii").strip() or None
        except FileNotFoundError:
            return None
        except UnicodeDecodeError:
            return None  # damaged: it is nobody's number

    def write(self, name: str, number: str) -> None:
        """Returns only when it would survive a power cut."""
        if self.folder is None:
            self._memory[name] = number
            return
        path = self._path(name)
        self.folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        fresh = path.with_name(f".{path.name}.tmp")
        try:
            with fresh.open("w", encoding="ascii") as out:
                out.write(number + "\n")
                out.flush()
                os.fsync(out.fileno())
            os.replace(fresh, path)
        except OSError:
            with contextlib.suppress(OSError):
                fresh.unlink()
            raise
        self._sync_folder()

    def remove(self, name: str) -> None:
        """End a permit. ``OSError`` when it is still there."""
        if self.folder is None:
            self._memory.pop(name, None)
            return
        path = self._path(name)
        try:
            path.unlink()
        except FileNotFoundError:
            return
        except OSError:
            # A folder that cannot be changed may hold a file that can. An empty one is no permit.
            with path.open("r+", encoding="ascii") as out:
                out.truncate(0)
                os.fsync(out.fileno())
            return
        self._sync_folder()

    def names(self) -> list[str]:
        if self.folder is None:
            return sorted(self._memory)
        try:
            return sorted(p.name for p in self.folder.iterdir() if _NAME.fullmatch(p.name))
        except FileNotFoundError:
            return []

    def _sync_folder(self) -> None:
        """Make the change of a name durable. Windows has no such operation."""
        if self.folder is None or os.name == "nt":
            return
        handle = os.open(self.folder, os.O_RDONLY)
        try:
            os.fsync(handle)
        finally:
            os.close(handle)
