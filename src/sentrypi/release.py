"""Which build this process runs, and the note about it for the person who installed it.

``release.json`` is written by ``deploy/release.py`` when it prepares a release. In a git
checkout the commit is read from the repository's own files. Otherwise the build is unknown,
and says so instead of naming only a version that many builds share.
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
from pathlib import Path
from typing import Any

from sentrypi import __version__
from sentrypi.settings import REPO_ROOT

log = logging.getLogger(__name__)

RELEASE_FILE = "release.json"
RUNTIME_FILE = "runtime.json"
_COMMIT = re.compile(r"[0-9a-f]{40}")


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        return ""


def git_commit(root: Path) -> str | None:
    """The commit checked out in ``root``, or None. Reads files only, and runs nothing."""
    git = root / ".git"
    if git.is_file():  # a worktree names its real folder
        git = root / _read(git).removeprefix("gitdir:").strip()
    head = _read(git / "HEAD")
    if head.startswith("ref:"):
        ref = head.removeprefix("ref:").strip()
        shared = git / (_read(git / "commondir") or ".")
        head = _read(git / ref) or _read(shared / ref)
        if not head:
            for line in _read(shared / "packed-refs").splitlines():
                if line.endswith(f" {ref}"):
                    head = line.split(" ", 1)[0]
    return head if _COMMIT.fullmatch(head) else None


def identify(root: Path = REPO_ROOT) -> dict[str, Any]:
    """``release_id``, ``version`` and ``commit`` of the code in ``root``, and how that is known."""
    try:
        stored = json.loads(_read(root / RELEASE_FILE) or "null")
    except ValueError:
        stored = None
    if isinstance(stored, dict) and stored.get("release_id"):
        commit = stored.get("commit")
        return {"release_id": str(stored["release_id"]), "version": __version__,
                "commit": commit if isinstance(commit, str) else None, "source": "release"}
    commit = git_commit(root)
    if commit:
        return {"release_id": f"{__version__}-{commit[:12]}", "version": __version__,
                "commit": commit, "source": "git checkout"}
    return {"release_id": None, "version": __version__, "commit": None, "source": "unknown"}


class RuntimeNote:
    """``<data_dir>/runtime.json``: what runs right now, for ``deploy/release.py`` to compare.

    A note that cannot be written is only a warning. The note of a process that died stays
    behind, so whoever reads it must compare the process number.
    """

    def __init__(self, data_dir: Path) -> None:
        self.path = Path(data_dir) / RUNTIME_FILE

    def write(self, *, schema: int, db_path: Path) -> None:
        note = {**identify(), "root": str(REPO_ROOT), "pid": os.getpid(), "started": time.time(),
                "schema": schema, "database": str(Path(db_path).resolve())}
        fresh = self.path.with_suffix(".tmp")
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fresh.write_text(json.dumps(note, indent=2), encoding="utf-8")
            os.replace(fresh, self.path)
        except OSError as exc:
            log.warning("could not note the running release in %s: %s", self.path, exc)

    def remove(self) -> None:
        """Take the note away at an orderly stop, unless another process has written its own."""
        try:
            if json.loads(_read(self.path) or "{}").get("pid") == os.getpid():
                self.path.unlink()
        except (OSError, ValueError, AttributeError):
            return
