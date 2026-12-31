"""Stage 19A: preparing, activating and recovering a release (deploy/release.py).

Everything happens in temporary folders. ``Services`` stands in for systemd and really runs
what a definition says, so a release that does not start, does not start here either.
"""

from __future__ import annotations

import json
import os
import pwd
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest

from sentrypi.services.backup import without_the_past
from sentrypi.services.onboarding import consent as consent_module
from sentrypi.services.onboarding.consent import ConsentLog
from sentrypi.services.onboarding.permits import Permits
from sentrypi.storage.db import Database
from sentrypi.storage.repos import RemediationRepo, SettingsRepo

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "deploy"))
import release as tool  # noqa: E402

SERVICE = "home-monitor.service"  # deliberately not the shipped name
UNIT = """[Unit]
Description=a laboratory of its own
[Service]
User={user}
WorkingDirectory={folder}
Environment=SENTRYPI_CONFIG_DIR={folder}/config SENTRYPI_HAL=mock
EnvironmentFile={settings}
ExecStart={folder}/.venv/bin/python -m sentrypi.app \\
    --port {port} --no-simulate --no-sim-ids
[Install]
WantedBy=multi-user.target
"""


class Services:
    """systemd for one test: definitions in a folder, and real processes."""

    def __init__(self, folder: Path) -> None:
        self.folder, self.running, self.transient = folder, {}, {}
        self.enabled, self.starts, self.complaint = set(), [], ""
        self.on_start = None
        folder.mkdir()

    def read(self, name):
        path = self.folder / name
        text = self.transient.get(name) or (path.read_text() if path.is_file() else None)
        drops = {str(p): p.read_text() for p in sorted((self.folder / f"{name}.d").glob("*.conf"))}
        return text and {"name": name, "path": str(path), "text": text, "drop_ins": drops,
                         "enabled": name in self.enabled, "transient": name in self.transient}

    def active(self, name):
        return name in self.running and self.running[name].poll() is None

    def pid(self, name):
        return self.running[name].pid if self.active(name) else 0

    def start(self, name):
        self.starts.append(name)
        if self.on_start:
            self.on_start(name)
        unit = tool.effective(self.read(name))
        self.running[name] = subprocess.Popen(  # noqa: S603 - the test's own programs
            unit.command, cwd=unit.last("WorkingDirectory"), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            env={"PATH": os.environ["PATH"], **unit.environment()})

    def stop(self, name):
        process = self.running.pop(name, None)
        if process is not None:
            process.send_signal(signal.SIGTERM)
            try:
                process.wait(20)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(5)
        self.transient.pop(name, None)  # like systemd, which forgets it

    def install(self, name, text):
        (self.folder / name).write_text(text)

    def enable(self, name, on):
        (self.enabled.add if on else self.enabled.discard)(name)

    def verify(self, _unit):
        return self.complaint


class House:
    """An installation of the present code, in use, and what a test needs to change it."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder
        self.services = Services(folder / "units")
        self.keeper = tool.Keeper(root=folder / "opt", state=folder / "state", systemd=self.services,
                                  timeout=25, settle=0.3, patience=2)
        self.keeper.build_environment = self.environment
        self.old = self.code("somewhere/else/runtime-one")
        self.environment(self.old)
        self.settings = folder / "home.env"
        self.settings.write_text(f"SENTRYPI_DATA_DIR={folder}/data\nSENTRYPI_DB_PATH={folder}/data/home.db\n"
                                 "SENTRYPI_SECRET_KEY='a secret of this test only, long enough'\n")
        self.db = folder / "data" / "home.db"
        with socket.socket() as free:
            free.bind(("127.0.0.1", 0))
            port = free.getsockname()[1]
        user = pwd.getpwuid(os.geteuid()).pw_name
        self.unit = UNIT.format(folder=self.old, settings=self.settings, port=port, user=user)
        self.services.install(SERVICE, self.unit)
        self.services.enable(SERVICE, True)

    def code(self, name: str, *, schema: int | None = None, sql: str = "CREATE TABLE extra (a TEXT);") -> Path:
        folder = self.folder / name
        for part in ("src/sentrypi", "config", "deploy"):
            shutil.copytree(ROOT / part, folder / part, ignore=shutil.ignore_patterns("__pycache__", "landing", "fonts"))
        shutil.copy2(ROOT / "pyproject.toml", folder)
        if schema:
            (folder / f"src/sentrypi/storage/migrations/{schema:03d}_next.sql").write_text(sql)
        return folder

    def environment(self, folder: Path, **_kwargs) -> None:
        """Instead of pip: an interpreter that uses the code in this folder."""
        python = folder / ".venv/bin/python"
        python.parent.mkdir(parents=True)
        python.write_text(f'#!/bin/sh\nPYTHONPATH="{folder}/src" exec "{sys.executable}" "$@"\n')
        python.chmod(0o755)

    def fill(self, *, consent: bool | None = True) -> None:
        self.db.parent.mkdir(exist_ok=True)
        with self.database() as db:
            db.migrate()
            db.execute("INSERT INTO devices (device_id, mac, first_seen, last_seen) VALUES ('d1','AA:BB:CC:00:00:01',1,2)")
            SettingsRepo(db).set("kept", "history")
            if consent is not None:
                log = ConsentLog(SettingsRepo(db), RemediationRepo(db), Permits(self.db.parent / "permits"))
                log.give(actor="owner", now=100.0)
                if not consent:
                    log.drop_permit()
                    log.withdraw(actor="owner", now=200.0)

    def database(self) -> _Closing:
        return _Closing(self.db)

    def prepared(self, name="next", **how) -> str:
        with self.keeper.locked():
            return self.keeper.prepare(self.code(name, **how), release_id=name)["id"]

    def activate(self, release: str, **how) -> str:
        with self.keeper.locked():
            return self.keeper.activate(release, service=how.pop("service", SERVICE), **how)

    def recover(self, **how) -> str:
        with self.keeper.locked():
            return self.keeper.recover(**how)

    def runs(self) -> str | None:
        return self.keeper.running(SERVICE)["folder"] if self.services.active(SERVICE) else None

    def given(self) -> bool:
        with self.database() as db:
            return ConsentLog(SettingsRepo(db), RemediationRepo(db), Permits(self.db.parent / "permits")).given()

    def everything(self) -> dict[str, bytes]:
        """What must be the same after something that says "nothing was changed"."""
        found = {n: p.read_bytes() for n, p in {"db": self.db, "unit": self.services.folder / SERVICE,
                                                "settings": self.settings}.items() if p.exists()}
        return {**found, "active": str(self.services.pid(SERVICE)).encode()}

    def candidate_folder(self, release: str) -> Path:
        return self.keeper.releases / release


class _Closing:
    def __init__(self, path: Path) -> None:
        self.db = Database(path)

    def __enter__(self) -> Database:
        return self.db

    def __exit__(self, *_exc) -> None:
        self.db.close()


@pytest.fixture
def house(tmp_path, monkeypatch):
    # Where the tests run as root, nobody else's account is needed for them.
    monkeypatch.setattr(tool, "is_root", lambda: False)
    made = House(tmp_path)
    yield made
    for name in list(made.services.running):
        made.services.stop(name)


class TestPreparing:
    def test_it_is_built_beside_the_others_and_says_what_it_is(self, house):
        house.fill()
        before = house.everything()
        source = house.code("source")
        with house.keeper.locked():
            record = house.keeper.prepare(source)
        folder = Path(record["folder"])
        own = json.loads((folder / "release.json").read_text())
        assert record["id"].startswith("0.2.0-tree-") and own["release_id"] == record["id"]
        assert record["schema"] == Database.latest_schema_version()
        assert record["consent_version"] == consent_module.CONSENT_VERSION
        assert house.everything() == before
        with house.keeper.locked():
            again = house.keeper.prepare(source)
        assert again["id"] == record["id"] and len(list(house.keeper.releases.iterdir())) == 1

    def test_a_checkout_is_named_after_its_commit_and_must_be_clean(self, house):
        source = house.code("source")
        run = ["git", "-C", str(source), "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
        for words in (["init", "-q"], ["add", "."], ["commit", "-qm", "x"]):
            subprocess.run([*run, *words], check=True)  # noqa: S603
        head = subprocess.run([*run, "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()  # noqa: S603
        with house.keeper.locked():
            record = house.keeper.prepare(source)
            assert record["commit"] == head and record["id"] == f"0.2.0-{head[:12]}"
            (source / "src/sentrypi/app.py").write_text("changed")
            with pytest.raises(tool.Refused, match="not committed"):
                house.keeper.prepare(source, release_id="other")

    def test_a_failed_one_leaves_nothing_behind(self, house):
        def fails(folder, **_kwargs):
            (folder / ".venv").mkdir()
            raise subprocess.CalledProcessError(1, "pip")

        house.keeper.build_environment = fails
        with house.keeper.locked(), pytest.raises(subprocess.CalledProcessError):
            house.keeper.prepare(house.code("source"), release_id="next")
        assert list(house.keeper.releases.iterdir()) == [] and house.keeper.known() == {}

    def test_what_an_interrupted_one_left_is_built_again(self, house):
        (house.candidate_folder("next") / "src").mkdir(parents=True)
        with house.keeper.locked():
            house.keeper.prepare(house.code("source"), release_id="next")
        assert (house.candidate_folder("next") / "src/sentrypi/app.py").is_file()

    def test_two_different_builds_cannot_share_a_name(self, house):
        house.prepared("next")
        with house.keeper.locked(), pytest.raises(tool.Refused, match="different release"):
            house.keeper.prepare(house.code("other", schema=7), release_id="next")

    def test_one_change_at_a_time(self, house):
        other = tool.Keeper(root=house.folder / "opt", state=house.folder / "state", systemd=house.services)
        with house.keeper.locked(), pytest.raises(tool.Refused, match="another release.py"), other.locked():
            pass


class TestRefusedBeforeAnything:
    """Each of these is found while the old release still runs, and leaves everything as it is."""

    @pytest.fixture
    def calm(self, house):
        house.fill()
        house.prepared("next", schema=7)
        before = house.everything()
        yield house
        assert house.everything() == before and house.services.starts == []
        assert house.keeper._operation() is None and not list(house.db.parent.glob(".home.db.*"))

    def test_no_service_definition(self, calm):
        with pytest.raises(tool.Refused, match="nothing says how to run it"):
            calm.activate("next", service="other.service")
        with pytest.raises(tool.Refused, match="no service definition gone.service"):
            calm.activate("next", replaces="gone.service")

    def test_a_definition_that_runs_something_else(self, calm, tmp_path):
        wrong = tmp_path / "wrong.service"
        wrong.write_text(calm.unit)  # still the old folder
        with pytest.raises(tool.Refused, match="not the environment of next"):
            calm.activate("next", unit_file=wrong)

    def test_a_drop_in_that_would_override_it(self, calm):
        folder = calm.services.folder / f"{SERVICE}.d"
        folder.mkdir()
        (folder / "a.conf").write_text(f"[Service]\nExecStart=\nExecStart={calm.old}/.venv/bin/python -m sentrypi.app\n")
        with pytest.raises(tool.Refused, match="drop-in"):
            calm.activate("next")

    def test_what_systemd_complains_about(self, calm):
        calm.services.complaint = "Unknown section"
        with pytest.raises(tool.Refused, match="Unknown section"):
            calm.activate("next")

    def test_settings_it_does_not_accept_without_showing_them(self, calm, tmp_path):
        bad = tmp_path / "bad.env"
        bad.write_text(calm.settings.read_text() + "SENTRYPI_HAL=hunter2\n")
        unit = tmp_path / "bad.service"
        unit.write_text(calm.unit.replace(str(calm.old), str(calm.candidate_folder("next")))
                        .replace(str(calm.settings), str(bad)))
        with pytest.raises(tool.Refused, match="does not accept its configuration") as refused:
            calm.activate("next", unit_file=unit)
        assert "hunter2" not in str(refused.value)

    def test_a_migration_that_fails_on_a_copy(self, calm):
        with calm.keeper.locked():
            calm.keeper.prepare(calm.code("broken-code", schema=7, sql="CREATE TABLE extra (a);\nNOT SQL;"),
                                release_id="broken")
        with pytest.raises(tool.Refused, match="migration failed on a copy"):
            calm.activate("broken")

    def test_a_migration_that_loses_records(self, calm):
        calm.prepared("loses", schema=7, sql="DELETE FROM devices;")
        with pytest.raises(tool.Refused, match="would lose records.*devices"):
            calm.activate("loses")

    def test_a_release_that_was_changed_afterwards(self, calm):
        (calm.candidate_folder("next") / "src/sentrypi/app.py").write_text("something else")
        with pytest.raises(tool.Refused, match="was changed after"):
            calm.activate("next")

    def test_too_little_space(self, calm, monkeypatch):
        monkeypatch.setattr(tool.shutil, "disk_usage", lambda _p: shutil._ntuple_diskusage(10, 9, 1))
        with pytest.raises(tool.Refused, match="not enough free space"):
            calm.activate("next")

    def test_a_release_that_is_not_there(self, calm):
        with pytest.raises(tool.Refused, match="no release unknown"):
            calm.activate("unknown")


class TestDatabasesThatDoNotFit:
    def test_an_older_release_does_not_get_a_newer_database(self, house):
        house.fill()
        house.prepared("next")
        with house.database() as db:
            db.execute("INSERT INTO schema_version VALUES (99, 1)")
        with pytest.raises(tool.Refused, match="schema 99.*recover"):
            house.activate("next")

    def test_a_damaged_one_is_not_migrated(self, house):
        house.fill()
        house.prepared("next", schema=7)
        house.db.write_bytes(house.db.read_bytes()[:5000] + b"\xff" * 40_000)
        damaged = house.db.read_bytes()
        with pytest.raises(tool.Refused, match="damaged"):
            house.activate("next")
        assert house.db.read_bytes() == damaged

    def test_a_different_database_in_its_place_is_not_overwritten(self, house, tmp_path):
        house.fill()
        house.prepared("next")
        other = tmp_path / "data2" / "home.db"
        other.parent.mkdir()
        shutil.copy(house.db, other)
        env = tmp_path / "two.env"
        env.write_text(house.settings.read_text().replace(f"{tmp_path}/data", f"{tmp_path}/data2"))
        unit = tmp_path / "two.service"
        unit.write_text(house.unit.replace(str(house.old), str(house.candidate_folder("next")))
                        .replace(str(house.settings), str(env)))
        with pytest.raises(tool.Refused, match="not the database in use"):
            house.activate("next", unit_file=unit)


class TestActivatingAndGoingBack:
    """With real processes: the old and the new release each start, answer and stop."""

    def test_there_and_back_with_a_migration(self, house):
        house.fill()
        house.services.start(SERVICE)
        house.prepared("next", schema=7)
        assert "next runs" in house.activate("next")
        told = house.keeper.running(SERVICE)
        assert told["release"] == "next" and told["changed"] is False and told["note"]["release_id"] == "next"
        assert told["database"]["schema"] == 7 and told["consent"] == "given"
        starts = list(house.services.starts)
        assert "already runs" in house.activate("next") and house.services.starts == starts

        with house.database() as db:  # the owner says no while the new release runs
            ConsentLog(SettingsRepo(db), RemediationRepo(db), Permits(house.db.parent / "permits")).withdraw(actor="owner", now=300.0)
        said = house.recover()
        assert "from before next" in said and house.runs() == str(house.old)
        assert (house.services.folder / SERVICE).read_text().strip() == house.unit.strip()
        assert not house.given(), "the withdrawal is newer than the copy and counts"
        with house.database() as db:
            assert db.schema_version() == 6 and SettingsRepo(db).get("kept") == "history"
            assert db.scalar("SELECT COUNT(*) FROM devices WHERE device_id='d1'") == 1
        kept = list((house.keeper.points).glob("*/replaced-*.db"))
        assert len(kept) == 1 and tool.inspect_database(kept[0])["schema"] == 7
        starts = list(house.services.starts)
        assert "already back" in house.recover() and house.services.starts == starts

    def test_going_back_keeps_a_withdrawal_that_the_database_never_got(self, house):
        """OBS-19B-01: only the permit file was removed, because the database could not be written."""
        house.fill()
        house.services.start(SERVICE)
        house.prepared("next", schema=7)
        house.activate("next")
        with house.database() as db:
            assert SettingsRepo(db).get("onboarding")["consent"] is True
            SettingsRepo(db).set("scan_permissions", {"d1": {"grant": "g"}})
        (house.db.parent / "permits" / "monitoring").unlink()
        assert house.keeper.running(SERVICE)["consent"] != "given"
        house.recover()
        assert not house.given()
        with house.database() as db:
            assert SettingsRepo(db).get("onboarding")["consent"] is False
            assert SettingsRepo(db).get("scan_permissions") is None, "and no permission to scan comes back"

    @pytest.mark.parametrize("permit", [None, "", "another", "dir"])
    def test_what_counts_as_consent(self, house, permit):
        house.fill()
        assert tool.stored_answer(house.db)["consent"] is True
        file = house.db.parent / "permits" / "monitoring"
        file.unlink()
        if permit == "dir":
            file.mkdir()
        elif permit is not None:
            file.write_text(permit)
        answer = tool.stored_answer(house.db)
        assert answer is None if permit == "dir" else answer["consent"] is False

    def test_without_a_migration_nothing_recorded_since_is_lost(self, house):
        house.fill()
        house.services.start(SERVICE)
        house.prepared("next")
        house.activate("next")
        with house.database() as db:
            SettingsRepo(db).set("since", "new")
        assert "the present database" in house.recover()
        with house.database() as db:
            assert SettingsRepo(db).get("since") == "new"

    def test_a_release_that_does_not_start_is_taken_back_by_itself(self, house):
        house.fill()
        house.services.start(SERVICE)
        source = house.code("source", schema=7)
        app = source / "src/sentrypi/app.py"
        app.write_text(app.read_text().replace("def main(argv", "def main(argv: list[str] | None = None) -> int:\n"
                                               "    return 1\n\n\ndef _main(argv"))
        with house.keeper.locked():
            house.keeper.prepare(source, release_id="broken")
        with pytest.raises(tool.Refused, match="broken does not work.*\n.*is back"):
            house.activate("broken")
        assert house.runs() == str(house.old) and house.given()
        with house.database() as db:
            assert db.schema_version() == 6

    def test_a_service_known_only_to_the_running_systemd_can_be_recovered(self, house):
        """OPS-18-02: the unit was transient, and was gone when it was needed."""
        house.fill()
        (house.services.folder / SERVICE).unlink()
        house.services.enable(SERVICE, False)
        house.services.transient["lab-one.service"] = house.unit
        house.services.start("lab-one.service")
        house.prepared("next")
        house.activate("next", replaces="lab-one.service")
        assert house.runs() == str(house.candidate_folder("next"))
        assert house.services.read("lab-one.service") is None, "gone, as in the laboratory"
        house.settings.unlink()  # and so are its settings
        house.recover()
        assert house.services.active("lab-one.service") and not house.services.active(SERVICE)
        assert (house.services.folder / "lab-one.service").is_file()
        assert "a secret of this test" in house.settings.read_text()
        assert house.services.enabled == {"lab-one.service"}

    def test_a_service_that_systemd_starts_over_and_over_is_given_up_early(self, house, monkeypatch):
        house.fill()
        house.prepared("next")
        numbers = iter(range(100, 200))
        monkeypatch.setattr(house.services, "active", lambda _name: True)
        monkeypatch.setattr(house.services, "pid", lambda _name: next(numbers))
        monkeypatch.setattr(tool.time, "sleep", lambda _s: None)
        unit = tool.effective(house.services.read(SERVICE))
        assert "keeps ending" in house.keeper.verify_running(SERVICE, unit, house.keeper.record("next"), house.db.parent)

    def test_the_first_installation(self, house):
        (house.services.folder / SERVICE).unlink()
        house.prepared("next")
        unit = house.folder / "own.service"
        unit.write_text(house.unit.replace(str(house.old), str(house.candidate_folder("next"))))
        house.db.parent.mkdir()
        assert "goes back to nothing" in house.activate("next", unit_file=unit)
        with pytest.raises(tool.Refused, match="nothing ran before"):
            house.recover()


class Pretend:
    """Replaces the processes where a test is about the steps and not about starting."""

    @pytest.fixture
    def quick(self, house):
        house.keeper.verify_running = lambda *_a: ""
        house.services.running[SERVICE] = subprocess.Popen(["sleep", "300"])  # noqa: S607

        def start(name):
            house.services.starts.append(name)
            house.services.running[name] = subprocess.Popen(["sleep", "300"])  # noqa: S607

        house.services.start = start
        return house


class TestInterrupted(Pretend):
    STEPS = ("stop what runs now", "back up the database", "put the migrated database in place",
             "install the service definition", "start and watch the new release")

    @pytest.mark.parametrize("step", STEPS)
    def test_a_power_cut_in_every_step_can_be_recovered(self, quick, step):
        quick.fill()
        quick.prepared("next", schema=7)
        original = quick.keeper._step

        class PowerCut(BaseException):
            pass

        def cut(operation, name):
            original(operation, name)
            if name == step:
                raise PowerCut

        quick.keeper._step = cut
        with pytest.raises(PowerCut):
            quick.activate("next")
        quick.keeper._step = original
        with pytest.raises(tool.Refused, match=f"interrupted at \"{step}\""):
            quick.activate("next")
        assert "is back" in quick.recover()
        assert (quick.services.folder / SERVICE).read_text().strip() == quick.unit.strip()
        assert quick.services.active(SERVICE) and quick.given()
        with quick.database() as db:
            assert db.schema_version() == 6 and SettingsRepo(db).get("kept") == "history"

    def test_an_interrupted_recovery_can_be_repeated(self, quick):
        quick.fill()
        quick.prepared("next", schema=7)
        quick.activate("next")
        put_back, quick.keeper._database_back = quick.keeper._database_back, None  # raises a TypeError there
        with pytest.raises(TypeError):
            quick.recover()
        quick.keeper._database_back = put_back
        assert "is back" in quick.recover()
        with quick.database() as db:
            assert db.schema_version() == 6

    def test_a_damaged_copy_is_never_put_in_place(self, quick):
        quick.fill()
        quick.prepared("next", schema=7)
        quick.activate("next")
        copy = next(quick.keeper.points.glob("*/sentrypi.db"))
        copy.write_bytes(copy.read_bytes()[:-100] + b"x" * 100)
        with pytest.raises(tool.Refused, match="copy .* is damaged"):
            quick.recover()
        with quick.database() as db:
            assert db.schema_version() == 7
        assert quick.services.active(SERVICE), "refused before anything was stopped"


class TestConsent(Pretend):
    @pytest.fixture
    def careless(self, quick):
        """The previous release is one that monitors without asking, such as afd496b."""
        def build(consent):
            quick.fill(consent=consent)
            with quick.keeper.locked():
                record = quick.keeper.adopt(SERVICE)
                quick.keeper._remember({**record, "consent_version": None})
            quick.prepared("next", schema=7)
            quick.activate("next")
            return quick
        return build

    @pytest.mark.parametrize("consent", [False, None])
    def test_it_is_not_started_without_consent_whoever_authorizes_it(self, careless, consent):
        house = careless(consent)
        for who in (None, "the owner"):
            with pytest.raises(tool.NotStarted, match="must not run until"):
                house.recover(authorized_by=who)
            assert not house.services.active(SERVICE) and SERVICE not in house.services.enabled

    def test_with_consent_somebody_has_to_authorize_it(self, careless):
        house = careless(True)
        with pytest.raises(tool.NotStarted, match="--authorized-by"):
            house.recover()
        assert not house.services.active(SERVICE)
        assert "is back" in house.recover(authorized_by="the owner")
        assert house.services.active(SERVICE)
        assert "the owner" in (house.keeper.state / "journal.jsonl").read_text()

    def test_an_answer_that_cannot_be_read_counts_as_no(self, quick):
        quick.fill()
        quick.prepared("next", schema=7)
        quick.activate("next")
        quick.services.stop(SERVICE)
        quick.db.write_bytes(b"not a database")
        assert "is back" in quick.recover()
        assert not quick.given(), "the copy says yes, but that is not today's answer"

    def test_a_candidate_that_does_not_ask_is_not_started_either(self, quick):
        quick.fill(consent=False)
        quick.prepared("next")
        quick.keeper._remember({**quick.keeper.record("next"), "consent_version": None})
        with pytest.raises(tool.NotStarted):
            quick.activate("next", authorized_by="somebody")
        assert quick.services.starts == [] and quick.services.active(SERVICE)


class TestTheSameRulesAsTheApplication:
    """The tool must work without SentryPi, so it repeats two of its rules. They must agree."""

    def test_the_fields_of_the_answer(self):
        assert tool.CONSENT_FIELDS == consent_module._FIELDS

    def test_what_is_taken_out_of_an_older_database(self, house):
        house.fill()
        with house.database() as db:
            db.execute("INSERT INTO users (user_id, username, password_hash, created_ts) VALUES ('u','u','h',1)")
            db.execute("INSERT INTO sessions (session_id, user_id, created_ts, last_seen_ts, expires_ts) "
                       "VALUES ('s','u',1,1,9)")
            db.execute("INSERT INTO pending_actions (action_id, action, target, requested_by, requested_ts, "
                       "confirm_token, expires_ts) VALUES ('a','block_ip','10.0.0.9','u',1,'t',2)")
            SettingsRepo(db).set("tailer:x", {"offset": 5})
        other = house.db.with_name("other.db")
        tool.copy_database(house.db, other)
        tool.take_out_the_past(house.db, tool.stored_answer(house.db))
        with _Closing(other) as db:
            without_the_past(db)
        for path in (house.db, other):
            with _Closing(path) as db:
                assert db.scalar("SELECT revoked FROM sessions") == 1
                assert db.scalar("SELECT status FROM pending_actions") == "expired"
                assert not SettingsRepo(db).get("tailer:x")
        assert house.given()


class TestReadingDefinitions:
    def test_root_is_refused_as_the_user_of_the_service(self, house, monkeypatch):
        house.fill()
        house.prepared("next")
        monkeypatch.setattr(tool, "is_root", lambda: True)
        house.services.install(SERVICE, house.unit.replace("User=", "User=root #"))
        monkeypatch.setattr(tool, "account_of", lambda _unit: pwd.getpwuid(0))
        with pytest.raises(tool.Refused, match="would run SentryPi as root"):
            house.activate("next")

    def test_files_win_over_the_definition_and_an_empty_line_forgets(self, tmp_path):
        env = tmp_path / "e"
        env.write_text("# note\nA=from file\nB='quoted'\n")
        unit = tool.Unit("x.service", f"[Service]\nEnvironment=A=1 \"C=two words\"\nEnvironmentFile=-{env}\n"
                                      "ExecStart=/one\nExecStart=\nExecStart=/two --port=81\n[Install]\nUser=no\n")
        assert unit.environment() == {"A": "from file", "B": "quoted", "C": "two words"}
        assert unit.command[0] == "/two" and unit.address() == ("127.0.0.1", 81) and unit.last("User") == ""

    @pytest.mark.parametrize("placement", ["passive", "inline"])
    def test_the_shipped_units_are_fitted_to_the_release(self, house, placement):
        house.fill()
        house.prepared("next")
        seen = {}
        house.keeper._check_unit = lambda unit, _record: seen.update(unit=unit)
        house.keeper.settings_of = lambda *_a: {"db": str(house.db), "data": str(house.db.parent)}
        plan = house.keeper.plan(house.keeper.record("next"), service="sentrypi.service", replaces=None,
                                 placement=placement, unit_file=None)
        folder = str(house.candidate_folder("next"))
        assert all("/opt/sentrypi/" not in text.replace(folder, "") for text in plan["units"].values())
        assert seen["unit"].command[0] == f"{folder}/.venv/bin/python"
        assert (tool.HELPER in plan["units"]) == (placement == "inline")

    def test_a_missing_release_note_is_not_taken_for_success(self, house):
        """Another process that answers on the same port is not the new release."""
        house.fill()
        house.services.start(SERVICE)
        unit = tool.effective(house.services.read(SERVICE))
        house.prepared("next")
        house.keeper.timeout = 3
        end = time.monotonic() + 20
        while not (house.db.parent / "runtime.json").exists() and time.monotonic() < end:
            time.sleep(0.1)
        assert "another release runs" in house.keeper.verify_running(
            SERVICE, unit, house.keeper.record("next"), house.db.parent)


def test_a_backup_can_be_made_while_the_database_is_written(house):
    house.fill()
    with house.database() as db:
        SettingsRepo(db).set("late", 1)  # only in the write-ahead log
        tool.copy_database(house.db, house.folder / "copy.db")
    con = sqlite3.connect(house.folder / "copy.db")
    assert con.execute("SELECT value FROM app_settings WHERE key='late'").fetchone() == ("1",)
    con.close()
