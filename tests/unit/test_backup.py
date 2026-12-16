"""Backup and restore (services/backup).

The previous implementation was never exercised by the suite (its ad-hoc scripts lived
in the repository root with hard-coded Windows paths and did not parse). It could not
work: archives were named so that ``list_backups`` never found them, the metadata it
read was never written, its audit-chain check used a different hash from the one the
log is written with, and the restore audit INSERT had 14 columns and 13 placeholders.
These tests pin the rewritten behaviour against a real database.
"""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

import pytest

from sentrypi.services.backup import (
    BackupError,
    BackupMetadata,
    BackupService,
    build_backup_service,
    verify_audit_chain,
)
from sentrypi.storage.db import Database
from sentrypi.storage.repos import RemediationRepo, SettingsRepo

PASSPHRASE = "correct horse battery staple"


@pytest.fixture
def live(tmp_path: Path):
    (tmp_path / "live").mkdir()
    db = Database(tmp_path / "live" / "sentrypi.db")
    db.migrate()
    yield db
    db.close()


def _audit(db: Database, n: int = 3) -> None:
    repo = RemediationRepo(db)
    for i in range(n):
        repo.append(action_id=f"act-{i}", action="block_mac", target=f"aa:bb:cc:00:00:0{i}",
                    actor="admin", status="executed", params={"i": i})


def _service(db: Database, tmp_path: Path, **kwargs) -> BackupService:
    return BackupService(db, tmp_path / "backups", **kwargs)


# ---------------------------------------------------------------------------
class TestCreateAndList:
    def test_plain_backup_writes_archive_and_sidecar(self, live, tmp_path):
        svc = _service(live, tmp_path)
        result = svc.create_backup(notes="nightly")
        assert result.success, result.error
        meta = result.metadata
        assert meta.backup_id.startswith("bk-")
        assert Path(meta.archive_path).is_file()
        sidecar = json.loads((tmp_path / "backups" / f"{meta.backup_id}.json").read_text())
        assert sidecar["sha256"] == meta.sha256 and len(meta.sha256) == 64
        assert meta.schema_version == Database.latest_schema_version()
        assert meta.encrypted is False and "unencrypted" in meta.notes
        assert [m.backup_id for m in svc.list_backups()] == [meta.backup_id]
        assert svc.get(meta.backup_id).sha256 == meta.sha256

    def test_snapshot_contains_committed_rows_still_in_the_wal(self, live, tmp_path):
        SettingsRepo(live).set("marker", "before-checkpoint")  # no checkpoint has happened
        meta = _service(live, tmp_path).create_backup().metadata
        con = sqlite3.connect(meta.archive_path)
        try:
            row = con.execute("SELECT value FROM app_settings WHERE key='marker'").fetchone()
        finally:
            con.close()
        assert row is not None and "before-checkpoint" in row[0]

    def test_archive_is_self_contained_with_no_wal(self, live, tmp_path):
        meta = _service(live, tmp_path).create_backup().metadata
        con = sqlite3.connect(meta.archive_path)
        try:
            assert con.execute("PRAGMA journal_mode").fetchone()[0] == "delete"
        finally:
            con.close()

    def test_unreadable_sidecars_are_skipped(self, live, tmp_path):
        svc = _service(live, tmp_path)
        svc.create_backup()
        (tmp_path / "backups" / "bk-garbage.json").write_text("{not json")
        assert len(svc.list_backups()) == 1

    def test_in_memory_database_is_refused(self, tmp_path):
        with pytest.raises(BackupError):
            BackupService(Database(":memory:"), tmp_path)

    def test_default_location_is_next_to_the_database(self, live):
        svc = build_backup_service(live)
        assert svc.backup_dir == Path(live.path).parent / "backups"


# ---------------------------------------------------------------------------
class TestEncryption:
    def test_encrypted_archive_is_not_plaintext_sqlite(self, live, tmp_path):
        meta = _service(live, tmp_path, encryption_key=PASSPHRASE).create_backup().metadata
        data = Path(meta.archive_path).read_bytes()
        assert meta.encrypted and meta.archive_path.endswith(".db.enc")
        assert not data.startswith(b"SQLite format 3") and data.startswith(b"SPBK\x01")
        assert meta.encryption_key_id == "scrypt+AES-256-GCM"

    def test_encrypted_backup_verifies_with_the_passphrase(self, live, tmp_path):
        _audit(live)
        svc = _service(live, tmp_path, encryption_key=PASSPHRASE)
        meta = svc.create_backup().metadata
        assert svc.verify_backup(meta) == (True, [])

    def test_wrong_or_missing_passphrase_is_refused(self, live, tmp_path):
        meta = _service(live, tmp_path, encryption_key=PASSPHRASE).create_backup().metadata
        wrong = _service(live, tmp_path, encryption_key="nope")
        ok, errors = wrong.verify_backup(meta)
        assert not ok and "wrong passphrase" in errors[0]
        none = _service(live, tmp_path)
        ok, errors = none.verify_backup(meta)
        assert not ok and "SENTRYPI_BACKUP_KEY" in errors[0]

    def test_backup_id_is_bound_to_the_ciphertext(self, live, tmp_path):
        svc = _service(live, tmp_path, encryption_key=PASSPHRASE)
        meta = svc.create_backup().metadata
        forged = BackupMetadata.from_dict({**meta.to_dict(), "backup_id": "bk-other"})
        ok, errors = svc.verify_backup(forged)
        assert not ok and "decryption failed" in errors[0]

    def test_required_encryption_without_a_key_fails_and_writes_nothing(self, live, tmp_path, monkeypatch):
        monkeypatch.delenv("SENTRYPI_BACKUP_KEY", raising=False)
        svc = _service(live, tmp_path, require_encryption=True)
        result = svc.create_backup()
        assert not result.success and "encryption is required" in result.error
        assert list((tmp_path / "backups").iterdir()) == []

    def test_passphrase_can_come_from_the_environment(self, live, tmp_path, monkeypatch):
        monkeypatch.setenv("SENTRYPI_BACKUP_KEY", PASSPHRASE)
        meta = _service(live, tmp_path, require_encryption=True).create_backup().metadata
        assert meta.encrypted


# ---------------------------------------------------------------------------
class TestVerify:
    def test_real_audit_log_verifies(self, live, tmp_path):
        """Regression: the old checker used a different hash and failed every real log."""
        _audit(live, 5)
        assert verify_audit_chain(live) == (True, [])
        svc = _service(live, tmp_path)
        assert svc.verify_backup(svc.create_backup().metadata) == (True, [])

    def test_altered_archive_fails_the_digest_check(self, live, tmp_path):
        svc = _service(live, tmp_path)
        meta = svc.create_backup().metadata
        with open(meta.archive_path, "r+b") as fh:
            fh.seek(200)
            fh.write(b"\x00\xff\x00\xff")
        ok, errors = svc.verify_backup(meta)
        assert not ok and "SHA-256" in errors[0]

    def test_edited_audit_trail_in_a_backup_is_detected(self, live, tmp_path):
        _audit(live, 3)
        svc = _service(live, tmp_path)
        meta = svc.create_backup().metadata
        con = sqlite3.connect(meta.archive_path)
        con.execute("DROP TRIGGER remediation_log_no_update")
        con.execute("UPDATE remediation_log SET target='attacker' WHERE action_id='act-1'")
        con.commit()
        con.close()
        meta.sha256 = ""  # simulate an attacker who also rewrote the sidecar
        ok, errors = svc.verify_backup(meta)
        assert not ok and any("audit chain broken" in e for e in errors)

    def test_missing_archive(self, live, tmp_path):
        svc = _service(live, tmp_path)
        meta = svc.create_backup().metadata
        Path(meta.archive_path).unlink()
        ok, errors = svc.verify_backup(meta)
        assert not ok and "not found" in errors[0]

    def test_non_sqlite_archive(self, live, tmp_path):
        svc = _service(live, tmp_path)
        meta = svc.create_backup().metadata
        Path(meta.archive_path).write_bytes(b"definitely not sqlite" * 100)
        meta.sha256 = ""
        ok, errors = svc.verify_backup(meta)
        assert not ok


# ---------------------------------------------------------------------------
class TestRestore:
    def test_preview_changes_nothing(self, live, tmp_path):
        svc = _service(live, tmp_path)
        meta = svc.create_backup().metadata
        SettingsRepo(live).set("marker", "after")
        result = svc.restore(meta)
        assert result.pending_confirmation and not result.success
        assert len(svc.list_backups()) == 1  # no safety backup on a preview
        assert SettingsRepo(live).get("marker") == "after"

    def test_confirmed_restore_reverts_data_and_is_audited(self, live, tmp_path):
        _audit(live, 2)
        SettingsRepo(live).set("marker", "before")
        svc = _service(live, tmp_path)
        meta = svc.create_backup().metadata
        SettingsRepo(live).set("marker", "after")
        _audit(live, 1)

        result = svc.restore(meta, confirm=True, actor="admin")
        assert result.success, result.error
        assert result.warnings == []
        assert SettingsRepo(live).get("marker") == "before"
        assert result.pre_restore_backup is not None
        assert len(svc.list_backups()) == 2  # original + safety backup
        log = RemediationRepo(live).list()
        assert log[0]["action"] == "restore_backup" and log[0]["actor"] == "admin"
        assert log[0]["target"] == meta.backup_id
        assert verify_audit_chain(live) == (True, [])

    def test_safety_backup_holds_the_pre_restore_state(self, live, tmp_path):
        svc = _service(live, tmp_path)
        meta = svc.create_backup().metadata
        SettingsRepo(live).set("marker", "precious")
        result = svc.restore(meta, confirm=True)
        safety = result.pre_restore_backup
        con = sqlite3.connect(safety.archive_path)
        try:
            row = con.execute("SELECT value FROM app_settings WHERE key='marker'").fetchone()
        finally:
            con.close()
        assert "precious" in row[0]

    def test_encrypted_round_trip(self, live, tmp_path):
        SettingsRepo(live).set("marker", "enc-before")
        svc = _service(live, tmp_path, encryption_key=PASSPHRASE)
        meta = svc.create_backup().metadata
        SettingsRepo(live).set("marker", "enc-after")
        assert svc.restore(meta, confirm=True).success
        assert SettingsRepo(live).get("marker") == "enc-before"

    def test_newer_schema_is_refused_and_live_db_untouched(self, live, tmp_path):
        svc = _service(live, tmp_path)
        meta = svc.create_backup().metadata
        con = sqlite3.connect(meta.archive_path)
        con.execute("INSERT INTO schema_version VALUES (999, 0)")
        con.commit()
        con.close()
        meta.sha256 = ""
        SettingsRepo(live).set("marker", "keep-me")
        result = svc.restore(meta, confirm=True)
        assert not result.success and "newer than this build" in result.error
        assert SettingsRepo(live).get("marker") == "keep-me"

    def test_tampered_backup_is_never_restored(self, live, tmp_path):
        svc = _service(live, tmp_path)
        meta = svc.create_backup().metadata
        Path(meta.archive_path).write_bytes(b"x" * 4096)
        result = svc.restore(meta, confirm=True)
        assert not result.success and "verification" in result.error
        assert len(svc.list_backups()) == 1  # no safety backup either


# ---------------------------------------------------------------------------
class TestRetention:
    def test_old_backups_are_pruned_but_never_the_new_one(self, live, tmp_path):
        svc = _service(live, tmp_path, retention_days=7)
        old = svc.create_backup().metadata
        sidecar = tmp_path / "backups" / f"{old.backup_id}.json"
        data = json.loads(sidecar.read_text())
        data["timestamp"] = time.time() - 30 * 86400
        sidecar.write_text(json.dumps(data))
        new = svc.create_backup().metadata
        assert [m.backup_id for m in svc.list_backups()] == [new.backup_id]
        assert not Path(old.archive_path).exists() and not sidecar.exists()

    def test_no_retention_keeps_everything(self, live, tmp_path):
        svc = _service(live, tmp_path)
        svc.create_backup()
        svc.create_backup()
        assert len(svc.list_backups()) == 2

    def test_restoring_a_backup_older_than_retention_keeps_it(self, live, tmp_path):
        """Regression: the pre-restore safety backup ran retention, which deleted the
        backup being restored, so the restore failed and the backup was lost."""
        svc = _service(live, tmp_path, retention_days=7)
        old = svc.create_backup().metadata
        sidecar = tmp_path / "backups" / f"{old.backup_id}.json"
        data = json.loads(sidecar.read_text())
        data["timestamp"] = time.time() - 30 * 86400
        sidecar.write_text(json.dumps(data))
        meta = svc.get(old.backup_id)
        assert meta is not None
        result = svc.restore(meta, confirm=True)
        assert result.success, result.error
        assert Path(meta.archive_path).exists() and sidecar.exists()
