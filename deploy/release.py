#!/usr/bin/env python3
"""Install, activate and take back releases of SentryPi. For the administrator, at a terminal.

    release.py prepare  --source DIR            build a release beside the others, change nothing else
    release.py adopt    --service NAME          make the installation that a service runs known here
    release.py check    ID [--service NAME]     what activating it would do, tried on a copy
    release.py activate ID [--service NAME]     switch to it; goes back by itself when it does not work
    release.py recover  [--authorized-by WHO]   go back to what ran before the last activation
    release.py status   [--service NAME]        what is installed, and what really runs
    release.py list

Security boundary: this is a program that the administrator runs as root, like install.sh. It
is not a service, it listens to nothing, and SentryPi itself never calls it and has no right
to. Programs of a release (its Python, its migrations) run as the service's own user, never as
root. docs/deployment/RELEASES.md describes every step and what can go wrong in it.

It needs only Python's standard library, so it also works while a release is broken.
"""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import hashlib
import json
import os
import pwd
import re
import shlex
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.request
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

SERVICE = "sentrypi.service"
HELPER = "sentrypi-helper.service"
TEMPLATE_DIR = "/opt/sentrypi"  # what the units in deploy/systemd name, replaced by the release's folder
MIB = 1024 * 1024
#: What a virtual environment with the capture extra takes, roughly.
ENVIRONMENT_SPACE = 600 * MIB
MARGIN = 32 * MIB
RELEASE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,79}")
UNIT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9:_.@-]{0,200}\.service")
CODE = ("src", "config", "deploy", "pyproject.toml", "requirements.lock", "README.md", "LICENSE")
SKIP = {"__pycache__", ".git", ".venv", ".pytest_cache", ".mypy_cache", ".ruff_cache", "data", "node_modules"}
# The answer to the consent question, as services/onboarding/consent.py stores it.
CONSENT_FIELDS = ("consent", "consent_at", "consent_by", "consent_version", "consent_withdrawn_at",
                  "consent_history", "consent_grant")
PERMIT_SINCE = 3  # from this wording on, consent counts only together with the file permits/monitoring

ASK_SETTINGS = """
import json
from pathlib import Path
from sentrypi.settings import get_settings
s = get_settings()
print(json.dumps({"db": str(Path(s.db_path).resolve()), "data": str(Path(s.data_dir).resolve()),
                  "hal": s.hal, "topology": s.topology, "env": s.env}))
"""
MIGRATE = """
import sys
from sentrypi.storage.db import Database
db = Database(sys.argv[1])
print(db.migrate())
db.close()
"""


class Refused(Exception):
    """It was not done, and the message says why and what state things are in."""


class NotStarted(Exception):
    """The previous release is back, but must not monitor. The message says what is needed."""


def is_root() -> bool:
    return os.geteuid() == 0


def say(text: str) -> None:
    print(text, flush=True)


# -- files -------------------------------------------------------------------------------
def write_file(path: Path, content: str | bytes, mode: int = 0o600) -> None:
    """Replace ``path`` in one step, so a power cut leaves the old or the new content."""
    data = content.encode() if isinstance(content, str) else content
    fd, fresh = tempfile.mkstemp(dir=path.parent, prefix=".new-")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(fresh, mode)
        os.replace(fresh, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(fresh)
        raise
    sync_folder(path.parent)


def sync_folder(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def read_json(path: Path, default: Any = None) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default
    except (OSError, ValueError) as exc:
        raise Refused(f"{path} cannot be read ({exc}). Nothing was changed") from exc


def digest(path: Path) -> str:
    found = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(MIB), b""):
            found.update(block)
    return found.hexdigest()


def tree_digest(root: Path) -> str:
    """One value for all code and configuration in a release, to notice later changes."""
    found = hashlib.sha256()
    for top in ("src", "config", "deploy", "pyproject.toml"):
        base = root / top
        paths = [base] if base.is_file() else sorted(p for p in base.rglob("*") if p.is_file())
        for path in paths:
            relative = path.relative_to(root)
            if any(part in SKIP or part.endswith(".egg-info") for part in relative.parts):
                continue
            found.update(f"{relative.as_posix()}\0{digest(path)}\n".encode())
    return found.hexdigest()


def need_space(folder: Path, amount: int, what: str) -> None:
    free = shutil.disk_usage(folder).free
    if free < amount + MARGIN:
        raise Refused(f"not enough free space in {folder} for {what}: "
                      f"{(amount + MARGIN) // MIB} MiB are needed, {free // MIB} MiB are free")


# -- databases ---------------------------------------------------------------------------
@contextlib.contextmanager
def opened(path: Path) -> Iterator[sqlite3.Connection]:
    """An existing database. Files that SQLite makes beside it get the owner of the database."""
    if not path.is_file():
        raise sqlite3.OperationalError(f"there is no database {path}")
    con = sqlite3.connect(f"{path.resolve().as_uri()}?mode=rw", uri=True, timeout=30)
    try:
        yield con
    finally:
        con.close()
        same_owner(path, *(path.with_name(path.name + tail) for tail in ("-wal", "-shm")))


def same_owner(like: Path, *paths: Path) -> None:
    if is_root():
        owner = like.stat()
        for path in paths:
            with contextlib.suppress(FileNotFoundError):
                os.chown(path, owner.st_uid, owner.st_gid)


def copy_database(source: Path, target: Path) -> None:
    """A consistent copy, also of a database in use and of what is only in its write-ahead log."""
    target.unlink(missing_ok=True)
    os.close(os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    with opened(source) as live:
        copy = sqlite3.connect(target)
        try:
            live.backup(copy)
            copy.execute("PRAGMA journal_mode=DELETE")  # one file, nothing beside it
        finally:
            copy.close()
    sync = os.open(target, os.O_RDONLY)
    os.fsync(sync)
    os.close(sync)


def tables(con: sqlite3.Connection) -> set[str]:
    return {row[0] for row in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def inspect_database(path: Path) -> dict[str, Any]:
    """``schema``, record counts and problems of a database. It is damaged when ``error`` is set."""
    try:
        with opened(path) as con:
            result = con.execute("PRAGMA integrity_check").fetchone()[0]
            if result != "ok":
                return {"schema": None, "counts": {}, "error": f"integrity check: {result}"}
            names = tables(con)
            if "schema_version" not in names:
                return {"schema": None, "counts": {}, "error": "it is not a SentryPi database"}
            schema = con.execute("SELECT MAX(version) FROM schema_version").fetchone()[0]
            counts = {name: con.execute(f'SELECT COUNT(*) FROM "{name}"').fetchone()[0]  # noqa: S608 - its own names
                      for name in names if not name.startswith("sqlite_")}
            orphans = len(con.execute("PRAGMA foreign_key_check").fetchall())
            return {"schema": int(schema or 0), "counts": counts, "orphans": orphans, "error": None}
    except sqlite3.Error as exc:
        return {"schema": None, "counts": {}, "error": str(exc)}


def stored_answer(path: Path) -> dict[str, Any] | None:
    """What counts as consent for this database, or None when that cannot be read.

    A consent whose permit file is missing or about another answer was withdrawn, and the database
    never got it (services/onboarding/permits.py). It does not count here either.
    """
    try:
        with opened(path) as con:
            row = con.execute("SELECT value FROM app_settings WHERE key='onboarding'").fetchone()
        state = json.loads(row[0]) if row else {}
    except (sqlite3.Error, ValueError):
        return None
    if not isinstance(state, dict):
        return None
    answer = {name: state[name] for name in CONSENT_FIELDS if name in state}
    version = state.get("consent_version")
    if answer.get("consent") is True and isinstance(version, int) and version >= PERMIT_SINCE:
        try:
            permit = (path.parent / "permits" / "monitoring").read_text(encoding="ascii").strip()
        except (FileNotFoundError, UnicodeDecodeError):
            permit = ""
        except OSError:
            return None
        if not permit or permit != state.get("consent_grant"):
            answer["consent"] = False
    return answer


def take_out_the_past(path: Path, answer: dict[str, Any] | None) -> None:
    """Prepare an older database: today's consent, no permission to scan a device, no sessions, no
    open confirmations.

    An ``answer`` of None means that today's is not known, which counts as not given.
    """
    with opened(path) as con, con:
        names = tables(con)
        if "sessions" in names:
            con.execute("UPDATE sessions SET revoked=1")
        if "pending_actions" in names:
            con.execute("UPDATE pending_actions SET status='expired' WHERE status='pending'")
        con.execute("DELETE FROM app_settings WHERE key LIKE 'tailer:%' OR key='scan_permissions'")
        row = con.execute("SELECT value FROM app_settings WHERE key='onboarding'").fetchone()
        state = json.loads(row[0]) if row else {}
        if answer is None:
            state["consent"] = False
        else:
            state = {k: v for k, v in state.items() if k not in CONSENT_FIELDS} | answer
        con.execute("INSERT INTO app_settings (key, value) VALUES ('onboarding', ?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (json.dumps(state),))


# -- service definitions -----------------------------------------------------------------
class Unit:
    """The parts of a systemd unit that decide what runs, as whom, and with which settings."""

    def __init__(self, name: str, text: str) -> None:
        self.name, self.text = name, text
        self.values: dict[str, list[str]] = {}
        section = ""
        for line in text.replace("\\\n", " ").splitlines():
            line = line.strip()
            if line.startswith("["):
                section = line
            elif line and line[0] not in "#;" and "=" in line and section == "[Service]":
                key, value = (part.strip() for part in line.split("=", 1))
                if value:
                    self.values.setdefault(key, []).append(value)
                else:
                    self.values.pop(key, None)  # an empty value forgets the earlier ones

    def last(self, key: str) -> str:
        return (self.values.get(key) or [""])[-1]

    @property
    def command(self) -> list[str]:
        return shlex.split(self.last("ExecStart").lstrip("@-:+!"))

    @property
    def env_files(self) -> list[tuple[Path, bool]]:
        """Each file, and whether the service starts without it."""
        return [(Path(v.lstrip("-")), v.startswith("-")) for v in self.values.get("EnvironmentFile", [])]

    def environment(self) -> dict[str, str]:
        found: dict[str, str] = {}
        for value in self.values.get("Environment", []):
            found.update(part.split("=", 1) for part in shlex.split(value) if "=" in part)
        for path, _optional in self.env_files:
            with contextlib.suppress(FileNotFoundError):
                for line in path.read_text(encoding="utf-8").splitlines():
                    line = line.strip()
                    if line and line[0] not in "#;" and "=" in line:
                        key, value = line.split("=", 1)
                        value = value.strip()
                        if len(value) > 1 and value[0] == value[-1] and value[0] in "\"'":
                            value = value[1:-1]
                        found[key.strip()] = value
        return found

    def folder(self) -> Path | None:
        """The installation it runs from: the folder of its environment, or its working folder."""
        words = [self.command[0]] if self.command else []
        words += [v for v in (self.environment().get("SENTRYPI_CONFIG_DIR"), self.last("WorkingDirectory")) if v]
        for word in words:
            for parent in [Path(word), *Path(word).parents]:
                if (parent / "src" / "sentrypi" / "__init__.py").is_file():
                    return parent
        return None

    def address(self) -> tuple[str, int]:
        words, env = self.command, self.environment()

        def option(name: str, otherwise: str) -> str:
            for at, word in enumerate(words):
                if word == name and at + 1 < len(words):
                    return words[at + 1]
                if word.startswith(name + "="):
                    return word.split("=", 1)[1]
            return otherwise

        host = option("--host", env.get("SENTRYPI_HOST", "127.0.0.1"))
        return ("127.0.0.1" if host in ("0.0.0.0", "::", "") else host,  # noqa: S104 - read, not bound
                int(option("--port", env.get("SENTRYPI_PORT", "5000"))))


class Systemd:
    """The few things asked of systemd. Tests replace this class."""

    folder = Path("/etc/systemd/system")

    def _run(self, *words: str, check: bool = True) -> str:
        done = subprocess.run(["systemctl", *words], capture_output=True, text=True, timeout=180, check=False)
        if check and done.returncode:
            raise Refused(f"systemctl {' '.join(words)} failed: {done.stderr.strip()[-300:]}")
        return done.stdout.strip()

    def _show(self, name: str, what: str) -> str:
        return self._run("show", "--property", what, "--value", name)

    def read(self, name: str) -> dict[str, Any] | None:
        """The definition with its drop-ins, or None when systemd has none.

        A unit made with systemd-run lives only in /run and is gone when it stops, so its
        text is part of every recovery point.
        """
        path = self._show(name, "FragmentPath")
        if not path:
            return None
        extra = {p: Path(p).read_text(encoding="utf-8") for p in self._show(name, "DropInPaths").split()}
        return {"name": name, "path": path, "text": Path(path).read_text(encoding="utf-8"), "drop_ins": extra,
                "enabled": self._run("is-enabled", name, check=False) == "enabled",
                "transient": self._show(name, "Transient") == "yes"}

    def active(self, name: str) -> bool:
        return self._show(name, "ActiveState") in ("active", "activating", "reloading", "deactivating")

    def pid(self, name: str) -> int:
        return int(self._show(name, "MainPID") or 0)

    def start(self, name: str) -> None:
        self._run("reset-failed", name, check=False)
        self._run("start", name)

    def stop(self, name: str) -> None:
        if self._show(name, "LoadState") != "not-found":
            self._run("stop", name)
            if self.active(name):
                raise Refused(f"{name} did not stop")

    def install(self, name: str, text: str) -> None:
        write_file(self.folder / name, text, 0o644)
        self._run("daemon-reload")

    def enable(self, name: str, on: bool) -> None:
        self._run("enable" if on else "disable", name, check=on)

    def verify(self, unit: Unit) -> str:
        """What systemd finds wrong with a definition, or an empty text."""
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / unit.name
            path.write_text(unit.text, encoding="utf-8")
            done = subprocess.run(["systemd-analyze", "verify", "--man=no", "--recursive-errors=no", str(path)],
                                  capture_output=True, text=True, timeout=60, check=False)
        return done.stderr.strip()[-500:] if done.returncode else ""


# -- releases ----------------------------------------------------------------------------
def inspect_code(folder: Path) -> dict[str, Any]:
    """What the code in ``folder`` is and can do, without running any of it."""
    package = folder / "src" / "sentrypi"
    try:
        version = re.search(r'__version__ = "([^"]+)"', (package / "__init__.py").read_text(encoding="utf-8"))
        schemas = [int(p.name[:3]) for p in (package / "storage" / "migrations").glob("[0-9][0-9][0-9]_*.sql")]
    except OSError as exc:
        raise Refused(f"{folder} does not contain SentryPi: {exc}") from exc
    if not version or not schemas:
        raise Refused(f"{folder} does not contain a complete SentryPi")
    consent = None
    with contextlib.suppress(OSError):
        text = (package / "services" / "onboarding" / "consent.py").read_text(encoding="utf-8")
        found = re.search(r"^CONSENT_VERSION\b[^=\n]*=\s*(\d+)", text, re.M)
        consent = int(found.group(1)) if found else None
    return {"version": version.group(1), "schema": max(schemas),
            # None: this version monitors without asking whether there is consent.
            "consent_version": consent,
            "tells_runtime": (package / "release.py").is_file()}


def git(folder: Path, *words: str) -> str | None:
    done = subprocess.run(["git", "-c", "core.fsmonitor=false", "-c", f"safe.directory={folder}", "-C", str(folder), *words],
                          capture_output=True, text=True, timeout=120, check=False)
    return done.stdout.strip() if done.returncode == 0 else None


def commit_of(folder: Path) -> str | None:
    """The commit of a checkout, or of a prepared release that is still as it was."""
    top = git(folder, "rev-parse", "--show-toplevel")
    if top and Path(top).resolve() == folder.resolve():
        return git(folder, "rev-parse", "HEAD")
    own = read_json(folder / "release.json", {})
    return own.get("commit") if own and own.get("tree") == tree_digest(folder) else None


class Keeper:
    """Everything this program keeps, and what it does with it."""

    def __init__(self, *, root: Path = Path("/opt/sentrypi"), state: Path = Path("/var/lib/sentrypi-release"),
                 systemd: Any = None, timeout: float = 90.0, settle: float = 3.0, patience: float = 10.0) -> None:
        self.releases = root / "releases"
        self.state = state
        self.systemd = systemd or Systemd()
        self.timeout, self.settle, self.patience = timeout, settle, patience
        self.points = state / "points"

    # -- state ---------------------------------------------------------------------
    @contextlib.contextmanager
    def locked(self) -> Iterator[None]:
        """One change at a time. The lock ends with the process that holds it."""
        self.points.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.state, 0o700)  # holds copies of the database and of the settings
        with (self.state / "lock").open("w") as handle:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                raise Refused("another release.py is at work. Nothing was changed") from exc
            yield

    def known(self) -> dict[str, dict[str, Any]]:
        return read_json(self.state / "releases.json", {})

    def _remember(self, record: dict[str, Any]) -> None:
        write_file(self.state / "releases.json", json.dumps({**self.known(), record["id"]: record}, indent=2))

    def record(self, release_id: str) -> dict[str, Any]:
        found = self.known().get(release_id)
        if found is None:
            raise Refused(f"there is no release {release_id} here. `list` shows them")
        return found

    def _active(self) -> dict[str, Any]:
        return read_json(self.state / "active.json", {})

    def _operation(self) -> dict[str, Any] | None:
        return read_json(self.state / "operation.json")

    def _step(self, operation: dict[str, Any], step: str) -> None:
        """Written before the step is done, so that after a power cut it is known how far it got."""
        operation["step"] = step
        write_file(self.state / "operation.json", json.dumps(operation, indent=2))
        self._note(operation["kind"], step=step, release=operation["release"])
        say(f"==> {step}")

    def _done(self) -> None:
        (self.state / "operation.json").unlink(missing_ok=True)
        sync_folder(self.state)

    def _note(self, event: str, **facts: Any) -> None:
        line = json.dumps({"ts": time.time(), "by": os.environ.get("SUDO_USER") or str(os.getuid()),
                           "event": event, **facts})
        fd = os.open(self.state / "journal.jsonl", os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as handle:
            handle.write(line + "\n")

    # -- prepare and adopt ---------------------------------------------------------
    def prepare(self, source: Path, *, release_id: str | None = None, extras: str = "capture",
                python: str = sys.executable, wheels: Path | None = None) -> dict[str, Any]:
        """Build a release in a folder of its own. What runs now is not touched."""
        source = source.resolve()
        commit = commit_of(source)
        if commit and git(source, "status", "--porcelain", "--", *(c for c in CODE if (source / c).exists())):
            raise Refused(f"{source} has changes that are not committed, so its commit would not say what is "
                          "installed. Commit or remove them first. Nothing was changed")
        facts = inspect_code(source)
        if release_id is None:
            release_id = f"{facts['version']}-{commit[:12] if commit else 'tree-' + tree_digest(source)[:12]}"
        if not RELEASE_ID.fullmatch(release_id):
            raise Refused(f"{release_id!r} cannot be the name of a release")
        folder = self.releases / release_id
        if (folder / "release.json").is_file():
            stored = read_json(folder / "release.json")
            if stored.get("commit") != commit or not (
                    stored.get("tree") == tree_digest(folder) == tree_digest(source)):
                raise Refused(f"a different release {release_id} is already in {folder}. Nothing was changed")
            say(f"{release_id} is already prepared")
            record = self._describe(folder, release_id, commit, stored["tree"])
            self._remember(record)
            return record
        if folder.exists():
            say(f"removing the unfinished {folder}")  # release.json is written last
            shutil.rmtree(folder)
        self.releases.mkdir(parents=True, exist_ok=True)
        need_space(self.releases, ENVIRONMENT_SPACE, "a new release")
        say(f"==> building {release_id} in {folder}")
        try:
            folder.mkdir(mode=0o755)
            for name in CODE:
                if (source / name).is_dir():
                    shutil.copytree(source / name, folder / name,
                                    ignore=lambda _d, names: [n for n in names
                                                              if n in SKIP or n.endswith(".egg-info")])
                elif (source / name).is_file():
                    shutil.copy2(source / name, folder / name)
            self.build_environment(folder, extras=extras, python=python, wheels=wheels)
            readable(folder)
            tree = tree_digest(folder)
            write_file(folder / "release.json", json.dumps(
                {"release_id": release_id, "commit": commit, "version": facts["version"], "tree": tree,
                 "prepared": time.time()}, indent=2), 0o644)
        except BaseException:
            shutil.rmtree(folder, ignore_errors=True)
            say(f"the preparation failed; {folder} was removed and nothing else was changed")
            raise
        record = self._describe(folder, release_id, commit, tree)
        self._remember(record)
        self._note("prepared", release=release_id, commit=commit)
        return record

    def build_environment(self, folder: Path, *, extras: str, python: str, wheels: Path | None) -> None:
        """A virtual environment for this release alone, with the locked versions."""
        subprocess.run([python, "-m", "venv", str(folder / ".venv")], check=True, timeout=300)
        inside = str(folder / ".venv" / "bin" / "python")
        words = [inside, "-m", "pip", "install", "--quiet", "--disable-pip-version-check"]
        if (folder / "requirements.lock").is_file():
            words += ["-c", str(folder / "requirements.lock")]
        if wheels is not None:
            words += ["--no-index", "--find-links", str(wheels.resolve())]
        subprocess.run([*words, "-e", f"{folder}[{extras}]"], check=True, timeout=3600)
        wanted = "import sentrypi.app" + (", scapy, nmap, zeroconf" if "capture" in extras.split(",") else "")
        subprocess.run([inside, "-c", wanted], check=True, timeout=300, cwd=folder)

    def _describe(self, folder: Path, release_id: str, commit: str | None, tree: str, *,
                  python: str | None = None, adopted: bool = False) -> dict[str, Any]:
        return {"id": release_id, "folder": str(folder), "commit": commit, "tree": tree, "adopted": adopted,
                "python": python or str(folder / ".venv" / "bin" / "python"), "known_since": time.time(),
                **inspect_code(folder)}

    def adopt(self, service: str, *, release_id: str | None = None, commit: str | None = None) -> dict[str, Any]:
        """Learn about an installation made another way, wherever it is. Nothing in it changes."""
        definition = self._definition(service)
        unit = effective(definition)
        folder = unit.folder()
        if folder is None or not unit.command:
            raise Refused(f"{service} does not say where its SentryPi is installed. Nothing was changed")
        for known in self.known().values():
            if known["folder"] == str(folder) and known["tree"] == tree_digest(folder):
                return known
        commit = commit or commit_of(folder)
        if commit is not None and not re.fullmatch(r"[0-9a-f]{40}", commit):
            raise Refused(f"{commit!r} is not a full commit")
        tree = tree_digest(folder)
        name = release_id or f"adopted-{commit[:12] if commit else 'tree-' + tree[:12]}"
        if not RELEASE_ID.fullmatch(name):
            raise Refused(f"{name!r} cannot be the name of a release")
        if name in self.known():
            name = f"{name}-{tree[:8]}"
        record = self._describe(folder, name, commit, tree, python=unit.command[0], adopted=True)
        self._remember(record)
        self._note("adopted", release=name, folder=str(folder), service=service)
        say(f"{folder} is known as {name}" + ("" if commit else " (its commit is unknown: give --commit)"))
        return record

    # -- looking -------------------------------------------------------------------
    def _definition(self, service: str) -> dict[str, Any]:
        if not UNIT_NAME.fullmatch(service):
            raise Refused(f"{service!r} is not the name of a service")
        found = self.systemd.read(service)
        if found is None:
            raise Refused(f"there is no service definition {service}. Nothing was changed")
        return found

    def settings_of(self, unit: Unit, python: str) -> dict[str, Any]:
        """The settings as this release reads them, which also proves that it accepts them."""
        done = self.run_as(unit, [python, "-c", ASK_SETTINGS])
        if done.returncode:
            raise Refused("the release does not accept its configuration:\n" + without_values(done.stderr))
        return json.loads(done.stdout.strip().splitlines()[-1])

    def run_as(self, unit: Unit, words: list[str]) -> subprocess.CompletedProcess[str]:
        """Run a program of a release with the service's user, folder and settings."""
        who: dict[str, Any] = {}
        if is_root():
            account = account_of(unit)
            who = {"user": account.pw_uid, "group": account.pw_gid, "extra_groups": []}
        return subprocess.run(words, capture_output=True, text=True, timeout=900, check=False,
                              cwd=unit.last("WorkingDirectory") or "/",
                              env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", **unit.environment()}, **who)

    def running(self, service: str) -> dict[str, Any]:
        """What really runs, from the process itself and not from what was meant to run."""
        definition = self.systemd.read(service)
        if definition is None:
            return {"service": service, "defined": False, "active": False, "pid": 0, "release": None}
        unit = effective(definition)
        pid = self.systemd.pid(service)
        folder = unit.folder()
        found: dict[str, Any] = {
            "service": service, "defined": True, "active": self.systemd.active(service), "pid": pid,
            "folder": str(folder) if folder else None, "release": None, "commit": None, "changed": None,
            "note": None, "database": None, "consent": None}
        record = next((r for r in self.known().values() if folder and r["folder"] == str(folder)), None)
        if record:
            found.update(release=record["id"], commit=record["commit"],
                         changed=record["tree"] != tree_digest(Path(record["folder"])))
        try:
            facts = self.settings_of(unit, unit.command[0])
        except (Refused, OSError, IndexError) as exc:
            found["problem"] = str(exc)
            return found
        note = None
        with contextlib.suppress(Refused):
            note = read_json(Path(facts["data"]) / "runtime.json")
        found["note"] = note if isinstance(note, dict) and pid and note.get("pid") == pid else None
        found["database"] = {"path": facts["db"], "schema": inspect_database(Path(facts["db"]))["schema"]}
        answer = stored_answer(Path(facts["db"]))
        found["consent"] = "unknown" if answer is None else "given" if answer.get("consent") is True else "not given"
        return found

    def verify_running(self, service: str, unit: Unit, record: dict[str, Any], data: Path) -> str:
        """Wait until this release answers under this service. Returns what is wrong, or ''."""
        host, port = unit.address()
        end, steady, since, why = time.monotonic() + self.timeout, 0, 0.0, "it did not start"
        web = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        ran, processes = time.monotonic(), set[int]()
        while time.monotonic() < end:
            pid = self.systemd.pid(service) if self.systemd.active(service) else 0
            if pid:
                ran = time.monotonic()
                processes.add(pid)
                if len(processes) > 3:
                    return "the service keeps ending and being started again"
            elif time.monotonic() - ran > self.patience:
                return "the service ended and was not started again"
            why = self._wrong(pid, record, data, web, f"http://{host}:{port}/api/v1/health")
            if why or pid != steady:
                steady, since = (0 if why else pid), time.monotonic()
            elif time.monotonic() - since >= self.settle:
                return ""
            time.sleep(0.25)
        return why or "it did not stay up"

    def _wrong(self, pid: int, record: dict[str, Any], data: Path, web: Any, url: str) -> str:
        if not pid:
            return "the service does not run"
        if record["tells_runtime"]:
            note = None
            with contextlib.suppress(Refused):
                note = read_json(data / "runtime.json")
            if not isinstance(note, dict) or note.get("pid") != pid:
                return "the running process has not said which release it is"
            if note.get("root") != record["folder"]:
                return f"another release runs: {note.get('release_id')} in {note.get('root')}"
        else:  # a version from before that note: its working folder is what there is to see
            with contextlib.suppress(OSError):
                if not Path(os.readlink(f"/proc/{pid}/cwd")).is_relative_to(record["folder"]):
                    return "the running process belongs to another folder"
        try:
            with web.open(url, timeout=5) as answer:
                return "" if answer.status == 200 else f"{url} answered {answer.status}"
        except OSError as exc:
            return f"{url} does not answer: {exc}"

    # -- the definition of the new release -----------------------------------------
    def plan(self, record: dict[str, Any], *, service: str, replaces: str | None, placement: str | None,
             unit_file: Path | None) -> dict[str, Any]:
        """Everything about an activation that can be checked while the old release runs."""
        folder = Path(record["folder"])
        if not (folder / "src").is_dir() or tree_digest(folder) != record["tree"]:
            raise Refused(f"{folder} was changed after {record['id']} was prepared. Nothing was changed")
        if not UNIT_NAME.fullmatch(service):
            raise Refused(f"{service!r} is not the name of a service")
        old = self.systemd.read(replaces or service)
        if old is None and replaces:
            raise Refused(f"there is no service definition {replaces}. Nothing was changed")
        old_folder = effective(old).folder() if old else None
        units: dict[str, str] = {}
        if unit_file is not None:
            units[service] = unit_file.read_text(encoding="utf-8")
        elif placement:
            names = {"passive": {service: "sentrypi-passive.service"},
                     "inline": {service: SERVICE, HELPER: HELPER}}[placement]
            for name, template in names.items():
                text = (folder / "deploy" / "systemd" / template).read_text(encoding="utf-8")
                units[name] = re.sub(re.escape(TEMPLATE_DIR) + r"(?=/|\s|$)", str(folder), text)
        elif old is not None and old_folder is not None:
            old_path = re.escape(str(old_folder)) + r"(?=/|\s|\"|$)"
            units[service] = re.sub(old_path, str(folder), old["text"])
            helper = self.systemd.read(HELPER)
            if helper and HELPER in old["text"] and re.search(old_path, helper["text"]):
                units[HELPER] = re.sub(old_path, str(folder), helper["text"])
        else:
            raise Refused("nothing says how to run it: give --placement passive, --placement inline or "
                          "--unit-file. Nothing was changed")
        here = self.systemd.read(service)
        unit = Unit(service, "\n".join([units[service], *(here["drop_ins"].values() if here else ())]))
        self._check_unit(unit, record)
        settings = self.settings_of(unit, record["python"])
        old_db = None
        if old is not None and old_folder is not None:
            before = effective(old)
            old_db = Path(self.settings_of(before, before.command[0])["db"])
        return {"units": units, "unit": unit, "settings": settings, "old": old, "old_db": old_db}

    def _check_unit(self, unit: Unit, record: dict[str, Any]) -> None:
        folder, command = record["folder"], unit.command
        problems = []
        if not command or not Path(command[0]).is_file():
            problems.append("its program does not exist")
        elif command[0] != record["python"]:
            problems.append(f"it runs {command[0]} and not the environment of {record['id']}. "
                            "A drop-in in /etc/systemd/system may override it")
        if unit.folder() != Path(folder):
            problems.append(f"it does not run from {folder}")
        if not Path(unit.last("WorkingDirectory") or "/nowhere").is_dir():
            problems.append("its working folder does not exist")
        problems += [f"its settings file {path} does not exist" for path, optional in unit.env_files
                     if not optional and not path.is_file()]
        if is_root():
            try:
                if account_of(unit).pw_uid == 0:
                    problems.append("it would run SentryPi as root")
            except Refused as exc:
                problems.append(str(exc))
        if not problems:
            found = self.systemd.verify(unit)
            problems += [found] if found else []
        if problems:
            raise Refused(f"the service definition {unit.name} cannot be used: " + "; ".join(problems)
                          + ". Nothing was changed")

    # -- activation ----------------------------------------------------------------
    def rehearse(self, record: dict[str, Any], plan: dict[str, Any]) -> dict[str, Any]:
        """Try the migration on a copy, with the release's own code and the service's user."""
        live, source = Path(plan["settings"]["db"]), plan["old_db"]
        if source is not None and source != live and live.exists():
            raise Refused(f"the new release would use {live}, which is already there and is not the database "
                          f"in use ({source}). Nothing was changed")
        source = source if source is not None and source.exists() else live
        if not source.exists():
            return {"source": None, "schema": None, "target": record["schema"], "migrate": False}
        found = inspect_database(source)
        if found["error"]:
            raise Refused(f"the database {source} is damaged ({found['error']}). Nothing was changed")
        if found["schema"] > record["schema"]:
            raise Refused(f"the database has schema {found['schema']}, and {record['id']} knows schemas up to "
                          f"{record['schema']}. An older release cannot use it: `recover` goes back to a "
                          "database that it can. Nothing was changed")
        size = source.stat().st_size
        need_space(live.parent, 3 * size, "copies of the database")
        need_space(self.state, 2 * size, "the recovery point")
        if found["schema"] < record["schema"]:
            staged = self._migrated_copy(source, live, record, plan["unit"])
            staged.unlink()
        return {"source": str(source), "schema": found["schema"], "target": record["schema"],
                "migrate": found["schema"] < record["schema"], "orphans": found["orphans"]}

    def _migrated_copy(self, source: Path, live: Path, record: dict[str, Any], unit: Unit) -> Path:
        """A copy of ``source`` beside ``live``, migrated and compared with the original."""
        before = inspect_database(source)
        staged = live.with_name(f".{live.name}.next")
        try:
            copy_database(source, staged)
            same_owner(source, staged)
            done = self.run_as(unit, [record["python"], "-c", MIGRATE, str(staged)])
            if done.returncode:
                raise Refused("the migration failed on a copy of the database:\n" + without_values(done.stderr))
            with opened(staged) as con:
                con.execute("PRAGMA journal_mode=DELETE")
            after = inspect_database(staged)
            if after["error"] or after["schema"] != record["schema"]:
                raise Refused(f"the migrated copy is not right: {after['error'] or after['schema']}")
            if after["orphans"] > before["orphans"]:
                raise Refused("the migration would leave records without their parent record")
            lost = {t: (n, after["counts"].get(t, 0)) for t, n in before["counts"].items()
                    if after["counts"].get(t, 0) < n}
            if lost:
                raise Refused(f"the migration would lose records: {lost}")
            return staged
        except BaseException:
            for tail in ("", "-wal", "-shm", "-journal"):
                staged.with_name(staged.name + tail).unlink(missing_ok=True)
            raise

    def check(self, release_id: str, **how: Any) -> dict[str, Any]:
        record = self.record(release_id)
        plan = self.plan(record, **how)
        return {**self.rehearse(record, plan), "release": release_id, "database": plan["settings"]["db"]}

    def activate(self, release_id: str, *, service: str = SERVICE, replaces: str | None = None,
                 placement: str | None = None, unit_file: Path | None = None,
                 authorized_by: str | None = None) -> str:
        unfinished = self._operation()
        if unfinished:
            raise Refused(f"the change to {unfinished['release']} was interrupted at \"{unfinished['step']}\". "
                          "Run `recover` first. Nothing was changed")
        record = self.record(release_id)
        plan = self.plan(record, service=service, replaces=replaces, placement=placement, unit_file=unit_file)
        old, old_name = plan["old"], replaces or service
        data = Path(plan["settings"]["data"])
        if old and old_name == service and old["text"] == plan["units"][service] and self.systemd.active(service):
            why = self.verify_running(service, plan["unit"], record, data)
            if not why:
                return f"{release_id} already runs as {service}"
        trial = self.rehearse(record, plan)
        self._may_start(record, stored_answer(Path(trial["source"])) if trial["source"] else {}, authorized_by)
        previous = None
        if old is not None and effective(old).folder() is not None:
            previous = self.adopt(old_name)
        point = self._point(record, service, plan, old_name if old else None, previous)
        operation = {"kind": "activate", "release": release_id, "service": service, "point": point["id"]}
        try:
            self._step(operation, "stop what runs now")
            for name in [n for n in (service, old_name, *plan["units"]) if n]:
                self.systemd.stop(name)
            self._step(operation, "back up the database")
            if trial["source"]:
                self._keep_database(point, Path(trial["source"]))
            self._step(operation, "put the migrated database in place")
            live = Path(plan["settings"]["db"])
            if trial["source"] and (trial["migrate"] or Path(trial["source"]) != live):
                replace_database(live, self._migrated_copy(Path(trial["source"]), live, record, plan["unit"]))
            self._step(operation, "install the service definition")
            for name, text in plan["units"].items():
                self.systemd.install(name, text)
            self._step(operation, "start and watch the new release")
            for name in sorted(plan["units"], key=lambda n: n == service):  # the helper first
                self.systemd.start(name)
            why = self.verify_running(service, plan["unit"], record, data)
            if why:
                raise Refused(f"{release_id} does not work: {why}")
        except (Refused, OSError, sqlite3.Error, subprocess.SubprocessError) as exc:
            say(f"activation failed: {exc}")
            self._note("activation failed", release=release_id, why=str(exc))
            if previous is None:
                self.systemd.stop(service)
                self._done()
                raise Refused(f"{exc}\nThere was no release before it, so {service} was stopped") from exc
            result = self.recover(point_id=point["id"], authorized_by=authorized_by)
            raise Refused(f"{exc}\n{result}") from exc
        for name in plan["units"]:
            self.systemd.enable(name, True)
        if old is not None and old_name != service and not old["transient"]:
            self.systemd.enable(old_name, False)
        self._now_active(record, service, point["id"])
        return f"{release_id} runs as {service}. `recover` goes back to {previous['id'] if previous else 'nothing'}"

    def _now_active(self, record: dict[str, Any], service: str, point: str, *, recovered: bool = False) -> None:
        write_file(self.state / "active.json", json.dumps(
            {"release": record["id"], "service": service, "point": point,
             "recovered": recovered, "since": time.time()}, indent=2))
        self._note("active", release=record["id"], service=service)
        self._done()

    # -- recovery points -----------------------------------------------------------
    def _point(self, record: dict[str, Any], service: str, plan: dict[str, Any], old_name: str | None,
               previous: dict[str, Any] | None) -> dict[str, Any]:
        """Everything needed to go back, copied, so that nothing depends on it still being there."""
        name = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        folder = self.points / name
        while folder.exists():
            name += "x"
            folder = self.points / name
        folder.mkdir(mode=0o700)
        units = [{**u, "active": self.systemd.active(u["name"])}
                 for u in (plan["old"], self.systemd.read(HELPER)) if u] if old_name else []
        settings_files = {}
        if plan["old"]:
            for number, (path, _optional) in enumerate(effective(plan["old"]).env_files):
                if path.is_file():
                    write_file(folder / f"settings-{number}", path.read_bytes())
                    settings_files[str(path)] = {"copy": f"settings-{number}", **owner_and_mode(path)}
        packages = ""
        if previous:
            with contextlib.suppress(OSError, subprocess.SubprocessError):
                packages = subprocess.run([previous["python"], "-I", "-m", "pip", "freeze", "--all"],
                                          capture_output=True, text=True, timeout=120, check=False).stdout
        write_file(folder / "packages.txt", packages)
        live = plan["old_db"]
        point = {
            "id": name, "made": time.time(), "for": record["id"], "service": service,
            "previous": previous["id"] if previous else None, "previous_service": old_name,
            "units": units, "settings_files": settings_files,
            "python_capabilities": file_capabilities(previous["python"]) if previous else None,
            "database": {"path": str(live), "copy": None, "sha256": None,
                         **(owner_and_mode(live) if live.exists() else {})} if live else None,
        }
        write_file(folder / "point.json", json.dumps(point, indent=2))
        return point

    def _keep_database(self, point: dict[str, Any], source: Path) -> None:
        copy = self.points / point["id"] / "sentrypi.db"
        copy_database(source, copy)
        found = inspect_database(copy)
        if found["error"]:
            raise Refused(f"the backup of the database cannot be used: {found['error']}")
        point["database"] = {**(point["database"] or {"path": str(source), **owner_and_mode(source)}),
                             "copy": copy.name, "sha256": digest(copy), "schema": found["schema"],
                             "counts": found["counts"]}
        write_file(self.points / point["id"] / "point.json", json.dumps(point, indent=2))

    def _may_start(self, record: dict[str, Any], answer: dict[str, Any] | None, authorized_by: str | None) -> None:
        """Whether a release may be started, given what it does about consent."""
        if record["consent_version"] is not None:
            return  # it asks for consent itself, and does not listen without it
        if answer is None or answer.get("consent") is not True:
            raise NotStarted(
                f"{record['id']} would monitor the network without asking for consent, and consent is "
                f"{'not known' if answer is None else 'not given'} now. It must not run until somebody gives "
                "consent in a release that asks for it")
        if not authorized_by:
            raise NotStarted(
                f"{record['id']} would monitor the network without checking consent, and would go on after a "
                "withdrawal. Consent is given now. Whoever is responsible for this network has to authorize "
                "this: repeat the command with --authorized-by NAME")

    # -- recovery ------------------------------------------------------------------
    def recover(self, *, point_id: str | None = None, authorized_by: str | None = None) -> str:
        """Go back to what ran before. Safe to repeat, also after it was interrupted."""
        operation = self._operation()
        point_id = point_id or (operation or {}).get("point") or self._active().get("point")
        if not point_id:
            raise Refused("there is nothing to go back to. Nothing was changed")
        if not RELEASE_ID.fullmatch(point_id) or not (self.points / point_id / "point.json").is_file():
            raise Refused(f"there is no recovery point {point_id}. Nothing was changed")
        point = read_json(self.points / point_id / "point.json")
        if point["previous"] is None:
            raise Refused(f"nothing ran before {point['for']}, so there is nothing to go back to")
        record, service = self.record(point["previous"]), point["previous_service"]
        folder = Path(record["folder"])
        if not Path(record["python"]).exists() or not (folder / "src" / "sentrypi").is_dir():
            raise Refused(f"{record['id']} is no longer in {folder}. Prepare it again (its packages are listed in "
                          f"{self.points / point_id / 'packages.txt'}). Nothing was changed")
        definition = next((u for u in point["units"] if u["name"] == service), None)
        if definition is None:
            raise Refused(f"the recovery point {point_id} has no service definition. Nothing was changed")
        active = self._active()
        if not operation and active.get("recovered") and active.get("point") == point_id and (
                self.systemd.active(service)):
            unit = effective(self._definition(service))
            data = Path(self.settings_of(unit, record["python"])["data"])
            if not self.verify_running(service, unit, record, data):
                return f"{record['id']} is already back and runs as {service}"
        self._choose_database(point, record)  # refuse before anything is stopped

        again = {"kind": "recover", "release": record["id"], "service": service, "point": point_id}
        self._step(again, "stop what runs now")
        for name in dict.fromkeys([point["service"], service, *(u["name"] for u in point["units"])]):
            self.systemd.stop(name)
        self._step(again, "bring back settings and service definitions")
        self._settings_back(point)
        for unit in point["units"]:
            # Also one that was transient: it becomes a file, or it would be gone again.
            self.systemd.install(unit["name"], "\n".join([unit["text"], *(
                text for path, text in unit["drop_ins"].items() if not Path(path).is_file())]))
        self._step(again, "bring back the database")
        # Again, because the release that was stopped may have written until now.
        choice = self._choose_database(point, record)
        if choice["use"] == "copy":
            self._database_back(point, choice)
        warnings = []
        if tree_digest(folder) != record["tree"]:
            warnings.append(f"{folder} was changed since {record['id']} became known here")
        if file_capabilities(record["python"]) != point["python_capabilities"]:
            warnings.append(f"the capabilities of {record['python']} are not what they were")
        if point["service"] != service:
            self.systemd.enable(point["service"], False)
        told = f"{record['id']} is back with {choice['why']}"
        unit = effective(self._definition(service))
        try:
            self._may_start(record, choice["answer"], authorized_by)
        except NotStarted as exc:
            self.systemd.enable(service, False)
            self._now_active(record, service, point_id, recovered=True)
            raise NotStarted(f"{told}, but it was NOT started. {exc}") from None
        self._step(again, "start and watch the previous release")
        for name in sorted((u["name"] for u in point["units"] if u["active"] or u["name"] == service),
                           key=lambda n: n == service):
            self.systemd.start(name)
        why = self.verify_running(service, unit, record, Path(self.settings_of(unit, record["python"])["data"]))
        if why:
            raise Refused(f"{told}, but it does not work: {why}. Repeat `recover` when that is solved")
        for old in point["units"]:
            self.systemd.enable(old["name"], old["enabled"] or old["transient"])
        self._now_active(record, service, point_id, recovered=True)
        if authorized_by and record["consent_version"] is None:
            self._note("monitoring without consent checks authorized", release=record["id"], by_name=authorized_by)
        if "[Install]" not in definition["text"]:
            warnings.append(f"{service} has no [Install] section, so it does not start by itself when the machine does")
        return "\n".join([f"{told}. It runs as {service}", *(f"warning: {w}" for w in warnings)])

    def _choose_database(self, point: dict[str, Any], record: dict[str, Any]) -> dict[str, Any]:
        """The present database when the older release can use it, otherwise the copy."""
        kept = point["database"]
        if not kept:
            return {"use": "present", "why": "no database", "answer": {}}
        live = Path(kept["path"])
        found = inspect_database(live)
        answer = None if found["error"] else stored_answer(live)
        if not found["error"] and found["schema"] <= record["schema"]:
            return {"use": "present", "why": "the present database, with everything recorded since", "answer": answer}
        why = found["error"] or f"schema {found['schema']} is newer than it knows"
        copy = self.points / point["id"] / (kept["copy"] or "none")
        if not kept["copy"] or not copy.is_file():
            raise Refused(f"{record['id']} cannot use the present database ({why}), and the recovery point has "
                          "no copy. The database was not touched")
        if digest(copy) != kept["sha256"] or inspect_database(copy)["error"]:
            raise Refused(f"{record['id']} cannot use the present database ({why}), and the copy {copy} is damaged. "
                          "The database was not touched")
        return {"use": "copy", "answer": answer,
                "why": f"the database from before {point['for']}, because {why}. What was recorded since is kept in "
                       f"{self.points / point['id']} and is not visible now"}

    def _database_back(self, point: dict[str, Any], choice: dict[str, Any]) -> None:
        kept, folder = point["database"], self.points / point["id"]
        live = Path(kept["path"])
        need_space(live.parent, 2 * (folder / kept["copy"]).stat().st_size, "the older database")
        if live.exists():
            aside = folder / f"replaced-{int(time.time())}.db"
            try:
                copy_database(live, aside)
            except sqlite3.Error:  # damaged: kept byte for byte, for whoever has to look at it
                shutil.copy2(live, aside)
        staged = live.with_name(f".{live.name}.back")
        shutil.copyfile(folder / kept["copy"], staged)
        take_out_the_past(staged, choice["answer"])
        found = inspect_database(staged)
        if found["error"]:
            raise Refused(f"the prepared copy is damaged: {found['error']}")
        set_owner_and_mode(staged, kept)
        replace_database(live, staged)

    def _settings_back(self, point: dict[str, Any]) -> None:
        folder = self.points / point["id"]
        for name, kept in point["settings_files"].items():
            path, before = Path(name), (folder / kept["copy"]).read_bytes()
            if path.is_file() and path.read_bytes() == before:
                continue
            if path.is_file():
                write_file(folder / f"replaced-{int(time.time())}-{kept['copy']}", path.read_bytes())
            write_file(path, before, kept["mode"])
            set_owner_and_mode(path, kept)

    # -- telling -------------------------------------------------------------------
    def status(self, service: str | None = None) -> dict[str, Any]:
        active = self._active()
        return {"meant_to_run": active or None, "unfinished": self._operation(),
                "runs": self.running(service or active.get("service") or SERVICE)}


def readable(folder: Path) -> None:
    """The service's user reads a release and never writes to it."""
    for path in [folder, *folder.rglob("*")]:
        if not path.is_symlink():
            os.chmod(path, 0o755 if path.is_dir() or path.stat().st_mode & 0o100 else 0o644)
            if is_root():
                os.chown(path, 0, 0)


def account_of(unit: Unit) -> pwd.struct_passwd:
    user = unit.last("User") or "root"
    try:
        return pwd.getpwuid(int(user)) if user.isdigit() else pwd.getpwnam(user)
    except KeyError:
        raise Refused(f"its user {user} does not exist") from None


def effective(definition: dict[str, Any]) -> Unit:
    return Unit(definition["name"], "\n".join([definition["text"], *definition["drop_ins"].values()]))


def without_values(text: str) -> str:
    """The end of an error, without the values: a setting can be a secret."""
    text = re.sub(r"input_value=.*?(?=, input_type|\]|$)", "input_value=(hidden)", text, flags=re.M)
    return "\n".join(text.strip().splitlines()[-12:])


def owner_and_mode(path: Path) -> dict[str, int]:
    found = path.stat()
    return {"uid": found.st_uid, "gid": found.st_gid, "mode": found.st_mode & 0o777}


def set_owner_and_mode(path: Path, kept: dict[str, Any]) -> None:
    if "mode" in kept:
        os.chmod(path, kept["mode"])
        if is_root():
            os.chown(path, kept["uid"], kept["gid"])


def file_capabilities(path: str) -> str | None:
    try:
        return os.getxattr(path, "security.capability").hex()
    except OSError:
        return None


def replace_database(live: Path, staged: Path) -> None:
    """Put ``staged`` in the place of ``live`` in one step. Nobody may have it open."""
    if live.exists():
        with contextlib.suppress(sqlite3.Error), opened(live) as con:
            con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        set_owner_and_mode(staged, owner_and_mode(live))
    fd = os.open(staged, os.O_RDONLY)
    os.fsync(fd)
    os.close(fd)
    # A write-ahead log of the old file must never be applied to the new one.
    for tail in ("-wal", "-shm"):
        live.with_name(live.name + tail).unlink(missing_ok=True)
    os.replace(staged, live)
    sync_folder(live.parent)


def main(argv: list[str] | None = None, keeper: Callable[..., Keeper] = Keeper) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    parser.add_argument("--root", type=Path, default=Path("/opt/sentrypi"), help="releases go to ROOT/releases")
    parser.add_argument("--state", type=Path, default=Path("/var/lib/sentrypi-release"),
                        help="recovery points and the list of releases (for root only)")
    parser.add_argument("--timeout", type=float, default=90.0, help="seconds a release has to start")
    todo = parser.add_subparsers(dest="todo", required=True)
    one = todo.add_parser("prepare")
    one.add_argument("--source", type=Path, required=True, help="a git checkout or an unpacked release")
    one.add_argument("--id")
    one.add_argument("--extras", default="capture")
    one.add_argument("--python", default=sys.executable)
    one.add_argument("--wheels", type=Path, help="install from this folder, without a network")
    one = todo.add_parser("adopt")
    one.add_argument("--service", default=SERVICE)
    one.add_argument("--id")
    one.add_argument("--commit", help="the full commit, where the folder does not say it")
    for name in ("check", "activate"):
        one = todo.add_parser(name)
        one.add_argument("id")
        one.add_argument("--service", default=SERVICE, help="the service that runs the release")
        one.add_argument("--replaces", help="the service that runs now, when it has another name")
        how = one.add_mutually_exclusive_group()
        how.add_argument("--placement", choices=("passive", "inline"), help="use the units that ship with it")
        how.add_argument("--unit-file", type=Path, help="use this definition")
    one.add_argument("--authorized-by", metavar="NAME")
    one = todo.add_parser("recover")
    one.add_argument("--point", help="an earlier recovery point")
    one.add_argument("--authorized-by", metavar="NAME",
                     help="who authorizes monitoring by a release that does not check consent")
    todo.add_parser("status").add_argument("--service")
    todo.add_parser("list")
    args = parser.parse_args(argv)

    if keeper is Keeper and not is_root():
        print("release.py must run as root", file=sys.stderr)
        return 1
    os.umask(0o022)
    kept = keeper(root=args.root, state=args.state, timeout=args.timeout)
    how_to = {} if args.todo not in ("check", "activate") else {
        "service": args.service, "replaces": args.replaces, "placement": args.placement, "unit_file": args.unit_file}
    try:
        with kept.locked():
            if args.todo == "prepare":
                say(kept.prepare(args.source, release_id=args.id, extras=args.extras, python=args.python,
                                 wheels=args.wheels)["id"])
            elif args.todo == "adopt":
                say(kept.adopt(args.service, release_id=args.id, commit=args.commit)["id"])
            elif args.todo == "check":
                say(json.dumps(kept.check(args.id, **how_to), indent=2))
            elif args.todo == "activate":
                say(kept.activate(args.id, authorized_by=args.authorized_by, **how_to))
            elif args.todo == "recover":
                say(kept.recover(point_id=args.point, authorized_by=args.authorized_by))
            elif args.todo == "status":
                say(json.dumps(kept.status(args.service), indent=2))
            else:
                say(json.dumps(kept.known(), indent=2))
    except NotStarted as exc:
        print(exc, file=sys.stderr)
        return 3
    except (Refused, OSError, sqlite3.Error, subprocess.SubprocessError) as exc:
        print(exc, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
