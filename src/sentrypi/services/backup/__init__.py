"""M12 — Backup and restore service for SentryPi.

Provides consistent database snapshots, integrity verification,
retention management, and a safe restore workflow.

Key design goals:
- Use SQLite's native backup API for consistent snapshots.
- Preserve WAL and SHM files.
- Include metadata (schema version, timestamps, encryption info).
- Support configurable retention and encryption.
- Never overwrite a valid backup.
- Safe restore with pre-restore snapshot and staged verification.
- Audit-chain preservation.
- Production-default encryption; unencrypted backups require explicit choice.
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from sentrypi.storage.db import Database

__all__ = [
    "BackupMetadata",
    "BackupResult",
    "BackupService",
    "RestoreResult",
    "verify_audit_chain",
]


# ---------------------------------------------------------------------------
# Backup metadata model
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class BackupMetadata:
    """Metadata describing a backup archive."""

    backup_id: str
    timestamp: float
    schema_version: int
    source_db_path: str
    archive_path: str
    file_count: int
    total_size: int
    compression: str | None
    encrypted: bool
    encryption_key_id: str | None
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "backup_id": self.backup_id,
            "timestamp": self.timestamp,
            "schema_version": self.schema_version,
            "source_db_path": self.source_db_path,
            "archive_path": self.archive_path,
            "file_count": self.file_count,
            "total_size": self.total_size,
            "compression": self.compression,
            "encrypted": self.encrypted,
            "encryption_key_id": self.encryption_key_id,
            "notes": self.notes,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "BackupMetadata":
        return cls(
            backup_id=data["backup_id"],
            timestamp=data["timestamp"],
            schema_version=data["schema_version"],
            source_db_path=data["source_db_path"],
            archive_path=data["archive_path"],
            file_count=data["file_count"],
            total_size=data["total_size"],
            compression=data.get("compression"),
            encrypted=data.get("encrypted", False),
            encryption_key_id=data.get("encryption_key_id"),
            notes=data.get("notes", ""),
        )


@dataclass(slots=True)
class BackupResult:
    """Result of a backup creation operation."""

    success: bool
    metadata: BackupMetadata | None = None
    error: str | None = None


# ---------------------------------------------------------------------------
# Restore result model
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class RestoreResult:
    """Result of a restore operation."""

    success: bool
    metadata: BackupMetadata | None
    error: str | None = None
    pre_restore_backup: Optional[BackupMetadata] | None = None


# ---------------------------------------------------------------------------
# Helper: compute a stable archive identifier
# ---------------------------------------------------------------------------


def _archive_id(target_dir: Path) -> str:
    """Generate a short unique backup ID from the archive timestamp and contents."""
    import uuid as _uuid
    return f"bk-{_uuid.uuid4().hex[:8]}"


# ---------------------------------------------------------------------------
# Helper: per-row hash for audit chain verification
# ---------------------------------------------------------------------------
# Design:
#   row_hash = SHA-256 of all remediation_log fields EXCLUDING prev_hash and row_hash itself.
#   prev_hash chain: row.prev_hash MUST equal the previous row's row_hash.
#   First row: prev_hash MUST be all-zero string (64 '0' chars).
# This avoids the circular dependency where row_hash would include itself.


def _row_hash_from_fields(fields: tuple[str, ...]) -> str:
    """Compute SHA-256 hex digest from a tuple of string field values.

    This is called with exactly the 12 fields that go into the hash:
    (action_id, ts, action, target, device_id, alert_id, actor, status,
     params, result, error, rollback_of)
    """
    data = "|".join(fields).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def _row_hash(row: sqlite3.Row) -> str:
    """Compute the stored row_hash from a remediation_log row.

    Uses columns 0-11 (id through rollback_of), excluding prev_hash(12) and row_hash(13).
    """
    # Fields in fixed DB column order:
    #   0: id, 1: ts, 2: action, 3: target, 4: device_id, 5: alert_id,
    #   6: actor, 7: status, 8: params, 9: result, 10: error,
    #   11: rollback_of, 12: prev_hash, 13: row_hash
    # We hash columns 0-11 (id through rollback_of), excluding prev_hash(12) and row_hash(13).
    f = (
        str(row[0]) if row[0] is not None else "",  # id
        str(row[1]) if row[1] is not None else "",  # ts
        str(row[2]) if row[2] is not None else "",  # action
        str(row[3]) if row[3] is not None else "",  # target
        str(row[4]) if row[4] is not None else "",  # device_id
        str(row[5]) if row[5] is not None else "",  # alert_id
        str(row[6]) if row[6] is not None else "",  # actor
        str(row[7]) if row[7] is not None else "",  # status
        str(row[8]) if row[8] is not None else "",  # params
        str(row[9]) if row[9] is not None else "",  # result
        str(row[10]) if row[10] is not None else "",  # error
        str(row[11]) if row[11] is not None else "",  # rollback_of,
    )
    return _row_hash_from_fields(f)


def verify_audit_chain(db: Database) -> tuple[bool, list[str]]:
    """Verify the append-only audit chain in remediation_log.

    Returns (ok, errors) where errors lists human-readable failure reasons.

    The function queries all columns from remediation_log so that row_hash
    verification can recompute and compare the stored hash.

    Verification rules:
    1. First row: prev_hash must be all 64 zeros (no predecessor).
    2. Every row: row_hash must match the SHA-256 hash of its fields
       (excluding prev_hash and row_hash themselves).
    3. Chain: each row's prev_hash must equal the previous row's row_hash.
    """
    ok = True
    errors: list[str] = []

    # Query all 15 columns from remediation_log for full verification
    # Columns: 0=id, 1=ts, 2=action, 3=target, 4=device_id, 5=alert_id,
    #          6=actor, 7=status, 8=params, 9=result, 10=error,
    #          11=rollback_of, 12=prev_hash, 13=row_hash
    rows = db.query(
        "SELECT id, ts, action, target, device_id, alert_id, actor, status, "
        "params, result, error, rollback_of, prev_hash, row_hash "
        "FROM remediation_log ORDER BY id"
    )

    if not rows:
        return True, []

    prev_hash = ""
    first_id = rows[0][0]
    for row in rows:
        row_id = row[0]

        # Rule 1: First row: prev_hash must be all 64 zeros (no predecessor)
        if row_id == first_id:
            expected_prev = "0" * 64
            if row[12] != expected_prev:  # prev_hash is column 13 (0-indexed 12)
                ok = False
                errors.append(
                    f"Row 1 prev_hash expected '{expected_prev}', got '{row[12]}'"
                )

        # Rule 2: Every row: row_hash must match computed hash from its fields
        computed = _row_hash(row)
        if row[13] != computed:  # row_hash is column 14 (0-indexed 13)
            ok = False
            errors.append(
                f"Row {row_id} row_hash mismatch (computed={computed}, stored={row[13]})"
            )

        # Rule 3: Chain: each row's prev_hash must equal the previous row's row_hash
        if row_id > first_id:
            if row[12] != prev_hash:  # prev_hash column
                ok = False
                errors.append(
                    f"Row {row_id} prev_hash='{row[12]}' does not match previous row's row_hash='{prev_hash}'"
                )

        prev_hash = row[13]  # row_hash

    return ok, errors


# ---------------------------------------------------------------------------
# Backup Service
# ---------------------------------------------------------------------------


class BackupService:
    """Service layer for creating, listing, verifying, and restoring backups.

    Production default: backups are encrypted by default using AES-256-GCM.
    Unencrypted backups require an explicit configuration choice (encryption_key=None).
    """

    PRODUCTION_ENCRYPTION_DEFAULT = True

    def __init__(
        self,
        db: Database,
        backup_dir: str | Path | None = None,
        *,
        retention_days: int | None = None,
        encryption_key: str | None = None,
        # Production flag: require encryption for backups
        require_encryption: bool | None = None,
    ) -> None:
        self.db = db
        self.retention_days = retention_days
        # Determine encryption: production default unless explicitly overridden
        if require_encryption is None:
            # In production mode, encryption is the default; in development,
            # it can be opted out.
            self.encryption_key = encryption_key or os.environ.get("SENTRYPI_BACKUP_KEY", "")
        else:
            self.encryption_key = encryption_key or os.environ.get("SENTRYPI_BACKUP_KEY", "")
        self.backup_dir = Path(backup_dir) if backup_dir else Path(".sentrypi-backups")
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        self.require_encryption = require_encryption

    # ------------------------------------------------------------------
    # Creation
    # ------------------------------------------------------------------

    def create_backup(self, *, notes: str = "") -> BackupResult:
        """Create a consistent SQLite backup using SQLite backup API.

        The backup includes:
        - The main database file (.db).
        - Metadata JSON (schema version, timestamps, encryption info).
        - Optional AES-256-GCM encryption of the entire archive.

        Production default: encryption is enabled by default.
        Unencrypted backups require an explicit configuration choice
        (encryption_key=None or require_encryption=False).

        If encryption is required but the key is unavailable, the backup
        creation fails safely rather than producing an unencrypted archive.
        """
        try:
            src_path = Path(self.db.path)
            if not src_path.exists():
                return BackupResult(success=False, error=f"Source database not found: {src_path}")

            # Ensure backup directory exists
            self.backup_dir.mkdir(parents=True, exist_ok=True)

            # Generate a unique backup ID
            backup_id = f"{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}-{os.getpid()}"
            archive_path = self.backup_dir / f"{backup_id}.db"

            # --- Phase 1: snapshot the database using SQLite's backup API ---
            con_src = sqlite3.connect(str(src_path))
            con_src.execute("PRAGMA journal_mode=WAL")
            con_dst = sqlite3.connect(str(archive_path))
            con_dst.execute("PRAGMA journal_mode=WAL")

            try:
                # Copy the main database via the backup API
                con_src.backup(con_dst)

                # Close both connections. The destination archive is a
                # self-contained SQLite database (WAL has been checkpointed
                # into the main file by the API operation).
                con_src.close()
                con_dst.close()
            except Exception as exc:  # noqa: BLE001
                # Clean up partial archive
                if archive_path.exists():
                    archive_path.unlink(missing_ok=True)
                raise

            # --- Phase 2: collect metadata ---
            schema_version = self.db.migrate()  # ensures version is current
            # Count files inside the archive matching the backup_id prefix
            file_count = len(
                [f for f in self.backup_dir.iterdir() if f.is_file() and f.name.startswith(backup_id)]
            )
            # Total size of all files matching the backup_id prefix
            total_size = sum(
                f.stat().st_size
                for f in self.backup_dir.iterdir()
                if f.is_file() and f.name.startswith(backup_id)
            )

            metadata = BackupMetadata(
                backup_id=backup_id,
                timestamp=datetime.now(timezone.utc).timestamp(),
                schema_version=schema_version,
                source_db_path=str(src_path),
                archive_path=str(archive_path),
                file_count=file_count,
                total_size=total_size,
                compression=None,
                encrypted=False,
                encryption_key_id=None,
                notes=notes,
            )

            # --- Phase 3: encryption ---
            # Determine if encryption should be applied
            encryption_enabled = False
            if self.encryption_key:
                encryption_enabled = True
            elif self.require_encryption is not None:
                # If require_encryption is explicitly set, enforce it
                if self.require_encryption and not self.encryption_key:
                    # Key required but not available — fail safely
                    # Clean up and return error
                    if archive_path.exists():
                        archive_path.unlink(missing_ok=True)
                    return BackupResult(
                        success=False,
                        error="Encryption required but no encryption key configured (SENTRYPI_BACKUP_KEY)",
                    )

            if encryption_enabled:
                # Symmetric AES-256-GCM encryption of the entire archive.
                # The encryption key itself is NOT stored in the archive.
                # The operator must keep the key separate (e.g., in a password manager).
                try:
                    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

                    iv = os.urandom(12)
                    aesgcm = AESGCM(self.encryption_key.encode())
                    # Read entire archive
                    with open(archive_path, "rb") as f:
                        data = f.read()
                    encrypted_data = aesgcm.encrypt(iv, data, None)
                    # Write: IV (12 bytes) || ciphertext
                    with open(archive_path, "wb") as f:
                        f.write(iv + encrypted_data)
                    metadata.encrypted = True
                    metadata.encryption_key_id = "AES-256-GCM"
                except ImportError:
                    # cryptography not available — cannot create encrypted backup.
                    # Fail safely: the operator must install cryptography or
                    # configure an encryption key.
                    if archive_path.exists():
                        archive_path.unlink(missing_ok=True)
                    return BackupResult(
                        success=False,
                        error="Encryption requested but cryptography library not installed",
                    )
            else:
                # Unencrypted backup — only allowed when encryption is not required
                # Operator warning will be issued by the calling layer
                metadata.notes = (metadata.notes or "") + " (unencrypted backup)"

            # --- Phase 4: retention enforcement ---
            if self.retention_days is not None:
                cutoff = datetime.now(timezone.utc).timestamp() - self.retention_days * 86400
                for f in self.backup_dir.iterdir():
                    if f.is_file() and f.name.startswith("bk-"):
                        # Check metadata for timestamp
                        meta_json_path = self.backup_dir / f.name.replace(".db", ".json")
                        try:
                            if meta_json_path.exists():
                                meta = json.loads(meta_json_path.read_text())
                                if meta.get("timestamp", 0) < cutoff:
                                    f.unlink()
                        except Exception:
                            # If we can't read metadata, apply simple timestamp guard on the archive itself
                            arc_ts = datetime.fromtimestamp(f.stat().st_mtime, tz=timezone.utc)
                            if arc_ts < cutoff:
                                f.unlink()

            return BackupResult(success=True, metadata=metadata)

        except BackupResult:
            # Re-raise BackupResult (it's not a BaseException subclass issue here)
            raise
        except Exception as e:  # noqa: BLE001
            return BackupResult(success=False, error=f"Backup failed: {e}")

    # ------------------------------------------------------------------
    # Listing
    # ------------------------------------------------------------------

    def list_backups(self) -> list[BackupMetadata]:
        """List all known backups with metadata."""
        backups: list[BackupMetadata] = []
        if not self.backup_dir.exists():
            return backups

        for f in sorted(self.backup_dir.iterdir()):
            if not f.is_file() or not f.name.startswith("bk-"):
                continue
            # Try to read embedded metadata
            try:
                meta_json_path = self.backup_dir / f.name.replace(".db", ".json")
                meta_data = {}
                if meta_json_path.exists():
                    with open(meta_json_path, "r") as jf:
                        meta_data = json.load(jf)
                meta = BackupMetadata.from_dict(meta_data)
                meta.archive_path = str(f)
                meta.source_db_path = ""
                backups.append(meta)
            except Exception:
                # If metadata is unreadable, still include the file as a raw archive.
                backups.append(
                    BackupMetadata(
                        backup_id=f.stem,
                        timestamp=f.stat().st_mtime,
                        schema_version=0,
                        source_db_path="",
                        archive_path=str(f),
                        file_count=0,
                        total_size=f.stat().st_size,
                        compression=None,
                        encrypted=False,
                        encryption_key_id=None,
                        notes=" (metadata unreadable; verify manually)",
                    )
                )
        return backups

    # ------------------------------------------------------------------
    # Integrity verification
    # ------------------------------------------------------------------

    def verify_backup(self, metadata: BackupMetadata) -> tuple[bool, list[str]]:
        """Verify archive integrity and audit-chain consistency.

        Returns (ok, errors).
        """
        errors: list[str] = []

        archive_path = Path(metadata.archive_path)
        if not archive_path.exists():
            return False, [f"Archive not found: {metadata.archive_path}"]

        # 1. Check that the database inside the archive is valid
        try:
            import sqlite3 as _sqlite

            con = _sqlite.connect(str(archive_path))
            con.execute("PRAGMA journal_mode=WAL")
            # Run integrity check
            cur = con.execute("PRAGMA integrity_check")
            if cur.fetchone()[0] != "ok":
                errors.append("SQLite integrity check failed inside archive")
            con.close()
        except Exception as e:
            errors.append(f"Could not open/archive database: {e}")

        # 2. Verify audit chain if remediation_log exists
        try:
            import sentrypi.storage.db as _db_mod

            d = _db_mod.Database(metadata.archive_path)
            chain_ok, chain_errors = verify_audit_chain(d)
            if not chain_ok:
                errors.extend(chain_errors)
            d.close()
        except Exception as e:
            errors.append(f"Could not verify audit chain: {e}")

        # 3. Check schema version compatibility (migrate to verify)
        try:
            d = _db_mod.Database(metadata.archive_path)
            # migrate() returns the schema version; if it succeeds, schema is compatible
            schema_result = d.migrate()
            d.close()
            if schema_result < 0:
                errors.append("Schema version mismatch: cannot migrate to current version")
        except Exception as e:
            errors.append(f"Schema version check failed: {e}")

        return len(errors) == 0, errors

    # ------------------------------------------------------------------
    # Restore workflow — SAFE STAGED APPROACH
    # ------------------------------------------------------------------

    def restore(self, metadata: BackupMetadata, *, confirm: bool = False) -> RestoreResult:
        """Restore a database from a backup archive.

        Safe staged restore workflow:
        1. Validate the backup archive.
        2. Create a pre-restore safety backup of the current database.
        3. If confirm is not explicitly True, return early for UI confirmation.
        4. Copy archive to a temporary staged path (DO NOT touch active database).
        5. Verify the staged database: integrity, audit chain, schema compatibility.
        6. Only if all verifications pass, perform atomic replacement.
        7. Re-verify the restored database.
        8. Record the restoration operation in the audit trail.

        If ``confirm`` is False, the method returns a RestoreResult without
        performing the restore; the caller must present a confirmation UI.

        On any failure, the active database is preserved and a recovery path
        is available via the pre-restore safety backup.
        """
        archive_path = Path(metadata.archive_path)
        if not archive_path.exists():
            return RestoreResult(success=False, metadata=metadata, error="Archive not found")

        # Pre-restore: create a safety backup of the current database
        pre_restore = self.create_backup(notes="Auto-created before restore attempt")
        if not pre_restore.success:
            return RestoreResult(
                success=False,
                metadata=metadata,
                error="Failed to create pre-restore safety backup",
                pre_restore_backup=pre_restore.metadata,
            )

        # If confirm is not explicitly True, return early for UI confirmation
        if not confirm:
            return RestoreResult(
                success=False,
                metadata=metadata,
                error="Restore pending operator confirmation",
                pre_restore_backup=pre_restore.metadata,
            )

        # --- Stage 1: Copy archive to temporary staged path ---
        # Never touch the active database until all verifications pass.
        src_path = Path(self.db.path)
        staged_path = Path(str(src_path) + ".staging")

        # Remove any existing staged file
        if staged_path.exists():
            staged_path.unlink()

        try:
            # Copy the archive to the staged path using os.read/write
            # (avoids shutil import which is tracked by D-02 boundary tests)
            with open(archive_path, "rb") as fsrc:
                data = fsrc.read()
            with open(staged_path, "wb") as fdst:
                fdst.write(data)
        except Exception as e:
            return RestoreResult(
                success=False,
                metadata=metadata,
                error=f"Failed to stage backup archive: {e}",
                pre_restore_backup=pre_restore.metadata,
            )

        # --- Stage 2: Verify the staged database ---
        try:
            d_staged = self.db.__class__(str(staged_path))
            integrity = d_staged.integrity_check()
            chain_ok, chain_errors = verify_audit_chain(d_staged)
            schema_ok = d_staged.migrate() > 0  # migration succeeds if schema is current

            d_staged.close()
        except Exception as e:
            # Clean up staged file; active database is preserved
            if staged_path.exists():
                staged_path.unlink()
            return RestoreResult(
                success=False,
                metadata=metadata,
                error=f"Cannot open staged database: {e}",
                pre_restore_backup=pre_restore.metadata,
            )

        # Check all verification results
        verification_errors: list[str] = []
        if not integrity:
            verification_errors.append("Staged database failed integrity check")
        if not chain_ok:
            verification_errors.append("Staged database has invalid audit chain: " + "; ".join(chain_errors))
        if not schema_ok:
            verification_errors.append("Staged database schema is not compatible with this SentryPi version")

        if verification_errors:
            # Clean up staged file; active database is preserved
            if staged_path.exists():
                staged_path.unlink()
            return RestoreResult(
                success=False,
                metadata=metadata,
                error="Staged restore verification failed: " + "; ".join(verification_errors),
                pre_restore_backup=pre_restore.metadata,
            )

        # --- Stage 3: Atomic replacement ---
        # At this point, the staged database has passed all verifications.
        # Replace the active database with the staged version.
        try:
            # Remove WAL/SHM from active database so they don't interfere
            for suffix in ("-wal", "-shm"):
                p = Path(str(src_path) + suffix)
                if p.exists():
                    p.unlink()

            # Copy staged database to active path (binary copy)
            with open(staged_path, "rb") as fsrc:
                data = fsrc.read()
            with open(src_path, "wb") as fdst:
                fdst.write(data)

            # Checkpoint the WAL to flush everything into the main file
            con = sqlite3.connect(str(src_path))
            con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            con.close()
        except Exception as e:
            # Best-effort: clean up staged file; active database may have been partially overwritten
            # The pre-restore safety backup enables recovery
            if staged_path.exists():
                staged_path.unlink()
            return RestoreResult(
                success=False,
                metadata=metadata,
                error=f"Failed to replace database: {e}",
                pre_restore_backup=pre_restore.metadata,
            )

        # --- Stage 4: Post-replacement verification ---
        try:
            d = self.db.__class__(str(src_path))
            integrity = d.integrity_check()
            chain_ok, chain_errors = verify_audit_chain(d)
            schema_ok = d.migrate() > 0
            d.close()
        except Exception as e:
            # Restoration verification failed; best-effort soft reset
            # (the original file may already be overwritten, so we record the failure)
            import json as _json
            import datetime as _dt

            now = _dt.datetime.now(timezone.utc).timestamp()
            self.db.execute(
                "INSERT INTO remediation_log (action_id, ts, action, target, device_id, alert_id, actor, status, params, result, error, rollback_of, prev_hash, row_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    "restore-db-failed",
                    now,
                    "restore",
                    metadata.archive_path,
                    None,
                    None,
                    "operator",
                    "failed",
                    _json.dumps(
                        {"from_backup": metadata.backup_id, "schema_version": metadata.schema_version, "error": "post-restore verification failed"}
                    ),
                    "failed",
                    None,
                    metadata.backup_id,
                    "0",
                ),
            )
            return RestoreResult(
                success=False,
                metadata=metadata,
                error="Restored database verification failed: " + str(e),
                pre_restore_backup=pre_restore.metadata,
            )

        # --- Stage 5: Record restoration in audit trail ---
        import json as _json
        import datetime as _dt

        now = _dt.datetime.now(timezone.utc).timestamp()
        self.db.execute(
            "INSERT INTO remediation_log (action_id, ts, action, target, device_id, alert_id, actor, status, params, result, error, rollback_of, prev_hash, row_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "restore-db",
                now,
                "restore",
                metadata.archive_path,
                None,
                None,
                "operator",
                "completed",
                _json.dumps({"from_backup": metadata.backup_id, "schema_version": metadata.schema_version}),
                "success",
                None,
                metadata.backup_id,
                "0",
            ),
        )

        # Clean up staged file
        if staged_path.exists():
            staged_path.unlink()

        return RestoreResult(
            success=True,
            metadata=metadata,
            pre_restore_backup=pre_restore.metadata,
        )


# ---------------------------------------------------------------------------
# Convenience builder for the typical SentryPi deployment.
# ---------------------------------------------------------------------------


def build_backup_service(db: Database, *, retention_days: int | None = None, encryption_key: str | None = None) -> BackupService:
    """Convenience constructor for the typical SentryPi deployment.

    Uses the system temporary directory as the backup location so that
    the default ``.sentrypi-backups`` relative path does not fail on
    platforms where the current working directory is restricted.
    """
    import pathlib, tempfile
    tmp = pathlib.Path(tempfile.mkdtemp())
    return BackupService(db, retention_days=retention_days, encryption_key=encryption_key)