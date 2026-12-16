"""Backup and restore for the appliance database.

Design
------
* **Consistent snapshots.** A backup is taken with SQLite's online backup API through
  :meth:`Database.backup_to`, under the database write lock, so it contains every
  committed page (including what is still in the WAL) and no writer can interleave.
* **Self-describing archives.** Each backup is an archive file plus a JSON sidecar
  (``<backup_id>.json``) holding the schema version, timestamps and the archive's
  SHA-256, so a truncated or altered archive is detected before it is opened.
* **Optional authenticated encryption.** With a passphrase (``encryption_key`` or
  ``SENTRYPI_BACKUP_KEY``) the archive is encrypted with AES-256-GCM under a key
  derived by scrypt from the passphrase and a random per-archive salt. The backup ID
  is bound as associated data, so archives cannot be swapped between sidecars. The
  passphrase is never stored; losing it means losing the backup.
* **Audit-chain aware.** Verification recomputes the remediation log's hash chain with
  the same algorithm :class:`~sentrypi.storage.repos.RemediationRepo` writes, so a
  backup whose audit trail was edited is refused.
* **Safe restore.** ``restore(confirm=False)`` is a side-effect-free preview. With
  ``confirm=True`` the archive is verified, a pre-restore safety backup of the current
  database is taken, the archive is staged and verified again, and only then copied
  into the live database in place (:meth:`Database.restore_from`). Older schemas are
  migrated forward; newer ones are refused. The restore itself is appended to the
  audit log.

This module is a library: it is not exposed through the HTTP API or the dashboard.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import sqlite3
import tempfile
import time
import uuid
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sentrypi.core.ids import new_id
from sentrypi.storage.db import Database
from sentrypi.storage.repos import RemediationRepo

__all__ = [
    "BackupError",
    "BackupMetadata",
    "BackupResult",
    "BackupService",
    "RestoreResult",
    "build_backup_service",
    "verify_audit_chain",
]

log = logging.getLogger(__name__)

MAGIC = b"SPBK\x01"  # format marker + version for encrypted archives
SALT_LEN = 16
NONCE_LEN = 12
# scrypt cost: ~16 MiB and well under a second on a Pi 5; parameters are fixed per
# format version so old archives stay decryptable.
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2**14, 8, 1
BACKUP_ENV_KEY = "SENTRYPI_BACKUP_KEY"


class BackupError(Exception):
    """A backup could not be created, read or verified."""


@dataclass(slots=True)
class BackupMetadata:
    """Sidecar metadata describing one backup archive."""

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
    sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> BackupMetadata:
        return cls(
            backup_id=str(data["backup_id"]),
            timestamp=float(data["timestamp"]),
            schema_version=int(data["schema_version"]),
            source_db_path=str(data.get("source_db_path", "")),
            archive_path=str(data["archive_path"]),
            file_count=int(data.get("file_count", 1)),
            total_size=int(data.get("total_size", 0)),
            compression=data.get("compression"),
            encrypted=bool(data.get("encrypted", False)),
            encryption_key_id=data.get("encryption_key_id"),
            notes=str(data.get("notes", "")),
            sha256=str(data.get("sha256", "")),
        )


@dataclass(slots=True)
class BackupResult:
    """Result of a backup creation operation."""

    success: bool
    metadata: BackupMetadata | None = None
    error: str | None = None


@dataclass(slots=True)
class RestoreResult:
    """Result of a restore operation (or of a restore preview)."""

    success: bool
    metadata: BackupMetadata | None
    error: str | None = None
    pre_restore_backup: BackupMetadata | None = None
    pending_confirmation: bool = False
    warnings: list[str] = field(default_factory=list)


def verify_audit_chain(db: Database) -> tuple[bool, list[str]]:
    """Verify the remediation log's hash chain.

    Delegates to :meth:`RemediationRepo.verify_chain` so verification uses exactly the
    algorithm the log is written with. (An earlier implementation used a different
    hash and would have rejected every real audit log.) Returns ``(ok, errors)``.
    """
    try:
        ok, bad_id = RemediationRepo(db).verify_chain()
    except sqlite3.Error as exc:
        return False, [f"audit log unreadable: {exc}"]
    if ok:
        return True, []
    return False, [f"audit chain broken at remediation_log row {bad_id}"]


# ---------------------------------------------------------------------------
# encryption helpers
# ---------------------------------------------------------------------------
def _derive_key(passphrase: str, salt: bytes) -> bytes:
    return hashlib.scrypt(
        passphrase.encode("utf-8"), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=32
    )


def _encrypt(plaintext: bytes, passphrase: str, backup_id: str) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    salt, nonce = os.urandom(SALT_LEN), os.urandom(NONCE_LEN)
    aad = MAGIC + backup_id.encode("utf-8")
    return MAGIC + salt + nonce + AESGCM(_derive_key(passphrase, salt)).encrypt(nonce, plaintext, aad)


def _decrypt(blob: bytes, passphrase: str, backup_id: str) -> bytes:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    header = len(MAGIC) + SALT_LEN + NONCE_LEN
    if len(blob) <= header or not blob.startswith(MAGIC):
        raise BackupError("not a SentryPi encrypted backup (bad header)")
    salt = blob[len(MAGIC) : len(MAGIC) + SALT_LEN]
    nonce = blob[len(MAGIC) + SALT_LEN : header]
    aad = MAGIC + backup_id.encode("utf-8")
    try:
        return AESGCM(_derive_key(passphrase, salt)).decrypt(nonce, blob[header:], aad)
    except InvalidTag as exc:
        raise BackupError("decryption failed: wrong passphrase or tampered archive") from exc


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _write_atomic(path: Path, data: bytes) -> None:
    """Write ``data`` to ``path`` via a temp file and rename, so a crash leaves no half file."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise


# ---------------------------------------------------------------------------
class BackupService:
    """Create, list, verify and restore database backups.

    ``encryption_key`` (or ``SENTRYPI_BACKUP_KEY``) is a passphrase. When
    ``require_encryption`` is true, creating a backup without a passphrase fails
    instead of silently writing plaintext. When it is ``None`` (the default), backups
    are encrypted exactly when a passphrase is available.
    """

    def __init__(
        self,
        db: Database,
        backup_dir: str | Path | None = None,
        *,
        retention_days: int | None = None,
        encryption_key: str | None = None,
        require_encryption: bool | None = None,
    ) -> None:
        if db.path == ":memory:":
            raise BackupError("an in-memory database cannot be backed up to disk")
        self.db = db
        self.retention_days = retention_days
        self.encryption_key = encryption_key or os.environ.get(BACKUP_ENV_KEY, "") or ""
        self.require_encryption = require_encryption
        self.backup_dir = Path(backup_dir) if backup_dir else Path(db.path).parent / "backups"
        self.backup_dir.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------ paths
    def _sidecar(self, backup_id: str) -> Path:
        return self.backup_dir / f"{backup_id}.json"

    @contextlib.contextmanager
    def _plain_copy(self, metadata: BackupMetadata) -> Iterator[Path]:
        """Yield a temporary plaintext copy of the archive, removed afterwards."""
        archive = Path(metadata.archive_path)
        fd, tmp = tempfile.mkstemp(dir=self.backup_dir, prefix=".stage-", suffix=".db")
        os.close(fd)
        try:
            data = archive.read_bytes()
            if metadata.encrypted:
                if not self.encryption_key:
                    raise BackupError(f"backup is encrypted; set {BACKUP_ENV_KEY} to read it")
                data = _decrypt(data, self.encryption_key, metadata.backup_id)
            Path(tmp).write_bytes(data)
            yield Path(tmp)
        finally:
            for suffix in ("", "-wal", "-shm", "-journal"):
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(tmp + suffix)

    # ------------------------------------------------------------------ create
    def create_backup(self, *, notes: str = "", protect: frozenset[str] = frozenset()) -> BackupResult:
        """Snapshot the live database into a new archive plus sidecar.

        Retention then prunes old backups, except the new one and any in ``protect``.
        """
        if self.require_encryption and not self.encryption_key:
            return BackupResult(
                success=False,
                error=f"encryption is required but no passphrase is configured ({BACKUP_ENV_KEY})",
            )
        now = time.time()
        stamp = datetime.fromtimestamp(now, tz=UTC).strftime("%Y%m%dT%H%M%SZ")
        backup_id = f"bk-{stamp}-{uuid.uuid4().hex[:8]}"
        encrypted = bool(self.encryption_key)
        archive = self.backup_dir / f"{backup_id}.db{'.enc' if encrypted else ''}"
        fd, snap = tempfile.mkstemp(dir=self.backup_dir, prefix=".snap-", suffix=".db")
        os.close(fd)
        try:
            dst = sqlite3.connect(snap)
            try:
                self.db.backup_to(dst)
                # A self-contained file: no WAL sidecar to lose.
                dst.execute("PRAGMA journal_mode=DELETE")
            finally:
                dst.close()
            data = Path(snap).read_bytes()
            if encrypted:
                data = _encrypt(data, self.encryption_key, backup_id)
            _write_atomic(archive, data)
            metadata = BackupMetadata(
                backup_id=backup_id,
                timestamp=now,
                schema_version=self.db.schema_version(),
                source_db_path=self.db.path,
                archive_path=str(archive),
                file_count=1,
                total_size=archive.stat().st_size,
                compression=None,
                encrypted=encrypted,
                encryption_key_id="scrypt+AES-256-GCM" if encrypted else None,
                notes=notes if encrypted else (notes + " (unencrypted backup)").strip(),
                sha256=_sha256_file(archive),
            )
            _write_atomic(
                self._sidecar(backup_id), json.dumps(metadata.to_dict(), indent=2).encode("utf-8")
            )
        except Exception as exc:  # noqa: BLE001 - report, never leave a partial archive
            with contextlib.suppress(FileNotFoundError):
                archive.unlink()
            log.exception("backup failed")
            return BackupResult(success=False, error=f"backup failed: {exc}")
        finally:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(snap)
        self._enforce_retention(keep=protect | {backup_id}, now=now)
        log.info("backup %s written (%d bytes, encrypted=%s)", backup_id, metadata.total_size, encrypted)
        return BackupResult(success=True, metadata=metadata)

    def _enforce_retention(self, *, keep: frozenset[str], now: float) -> list[str]:
        """Delete backups older than ``retention_days``, except those in ``keep``."""
        if self.retention_days is None:
            return []
        cutoff = now - self.retention_days * 86400
        removed = []
        for meta in self.list_backups():
            if meta.backup_id in keep or meta.timestamp >= cutoff:
                continue
            for path in (Path(meta.archive_path), self._sidecar(meta.backup_id)):
                with contextlib.suppress(FileNotFoundError):
                    path.unlink()
            removed.append(meta.backup_id)
        if removed:
            log.info("retention removed %d backup(s): %s", len(removed), ", ".join(removed))
        return removed

    # ------------------------------------------------------------------ list
    def list_backups(self) -> list[BackupMetadata]:
        """Backups with a readable sidecar, oldest first."""
        backups: list[BackupMetadata] = []
        for sidecar in self.backup_dir.glob("bk-*.json"):
            try:
                meta = BackupMetadata.from_dict(json.loads(sidecar.read_text(encoding="utf-8")))
            except (OSError, ValueError, KeyError, TypeError):
                log.warning("unreadable backup sidecar %s; skipping", sidecar.name)
                continue
            # Archives are located relative to the sidecar so a moved directory still works.
            meta.archive_path = str(self.backup_dir / Path(meta.archive_path).name)
            backups.append(meta)
        return sorted(backups, key=lambda m: m.timestamp)

    def get(self, backup_id: str) -> BackupMetadata | None:
        return next((m for m in self.list_backups() if m.backup_id == backup_id), None)

    # ------------------------------------------------------------------ verify
    def _verify_plain(self, path: Path) -> tuple[list[str], int]:
        """Integrity, audit chain and schema checks on a plaintext snapshot."""
        errors: list[str] = []
        with path.open("rb") as fh:
            if fh.read(16) != b"SQLite format 3\x00":
                return ["archive is not a SQLite database (bad header)"], 0
        try:
            snap = Database(path)
        except sqlite3.Error as exc:
            return [f"archive is not a readable SQLite database: {exc}"], 0
        try:
            try:
                if not snap.integrity_check():
                    errors.append("SQLite integrity check failed")
            except sqlite3.DatabaseError as exc:
                return [f"archive is not a readable SQLite database: {exc}"], 0
            version = snap.schema_version()
            latest = Database.latest_schema_version()
            if version == 0:
                errors.append("archive has no schema_version table; not a SentryPi database")
            elif version > latest:
                errors.append(
                    f"archive schema v{version} is newer than this build supports (v{latest})"
                )
            chain_ok, chain_errors = verify_audit_chain(snap)
            if not chain_ok:
                errors.extend(chain_errors)
            return errors, version
        finally:
            snap.close()

    def verify_backup(self, metadata: BackupMetadata) -> tuple[bool, list[str]]:
        """Check digest, decryptability, integrity, audit chain and schema version."""
        archive = Path(metadata.archive_path)
        if not archive.is_file():
            return False, [f"archive not found: {archive}"]
        if metadata.sha256 and _sha256_file(archive) != metadata.sha256:
            return False, ["archive SHA-256 does not match its sidecar (corrupted or altered)"]
        try:
            with self._plain_copy(metadata) as plain:
                errors, _version = self._verify_plain(plain)
        except BackupError as exc:
            return False, [str(exc)]
        return not errors, errors

    # ------------------------------------------------------------------ restore
    def restore(
        self, metadata: BackupMetadata, *, confirm: bool = False, actor: str = "operator"
    ) -> RestoreResult:
        """Restore the live database from ``metadata``'s archive.

        ``confirm=False`` verifies the archive and returns ``pending_confirmation`` without
        touching anything, so a UI can show what would happen. ``confirm=True`` performs
        the restore; on any failure before the copy, the live database is untouched.
        """
        ok, errors = self.verify_backup(metadata)
        if not ok:
            return RestoreResult(
                success=False, metadata=metadata, error="backup failed verification: " + "; ".join(errors)
            )
        if not confirm:
            return RestoreResult(
                success=False,
                metadata=metadata,
                error="restore pending operator confirmation",
                pending_confirmation=True,
            )

        # The safety backup runs retention; it must not prune the backup being restored
        # (an old one would otherwise be deleted and the restore would fail).
        safety = self.create_backup(
            notes=f"automatic safety backup before restoring {metadata.backup_id}",
            protect=frozenset({metadata.backup_id}),
        )
        if not safety.success:
            return RestoreResult(
                success=False,
                metadata=metadata,
                error=f"could not create the pre-restore safety backup: {safety.error}",
            )

        try:
            with self._plain_copy(metadata) as plain:
                # Verify the exact bytes that will be copied, not just the archive.
                errors, version = self._verify_plain(plain)
                if errors:
                    return RestoreResult(
                        success=False,
                        metadata=metadata,
                        error="staged copy failed verification: " + "; ".join(errors),
                        pre_restore_backup=safety.metadata,
                    )
                src = sqlite3.connect(plain)
                try:
                    self.db.restore_from(src)
                finally:
                    src.close()
        except (BackupError, sqlite3.Error, OSError) as exc:
            log.exception("restore of %s failed", metadata.backup_id)
            return RestoreResult(
                success=False,
                metadata=metadata,
                error=f"restore failed: {exc}; safety backup {safety.metadata.backup_id if safety.metadata else '?'} is available",
                pre_restore_backup=safety.metadata,
            )

        warnings: list[str] = []
        migrated_to = self.db.migrate()  # bring an older schema forward
        if migrated_to != version:
            warnings.append(f"schema migrated from v{version} to v{migrated_to}")
        if not self.db.integrity_check():
            warnings.append("post-restore integrity check failed; restore the safety backup")
        chain_ok, chain_errors = verify_audit_chain(self.db)
        if not chain_ok:
            warnings.extend(chain_errors)

        RemediationRepo(self.db).append(
            action_id=new_id("rst-"),
            action="restore_backup",
            target=metadata.backup_id,
            actor=actor,
            status="completed" if not warnings else "completed_with_warnings",
            params={
                "backup_id": metadata.backup_id,
                "backup_timestamp": metadata.timestamp,
                "schema_version": version,
                "safety_backup": safety.metadata.backup_id if safety.metadata else None,
            },
            result="; ".join(warnings) or "ok",
        )
        log.warning("database restored from backup %s by %s", metadata.backup_id, actor)
        return RestoreResult(
            success=True, metadata=metadata, pre_restore_backup=safety.metadata, warnings=warnings
        )


def build_backup_service(
    db: Database,
    *,
    backup_dir: str | Path | None = None,
    retention_days: int | None = None,
    encryption_key: str | None = None,
    require_encryption: bool | None = None,
) -> BackupService:
    """Convenience constructor; backups default to ``<db directory>/backups``."""
    return BackupService(
        db,
        backup_dir,
        retention_days=retention_days,
        encryption_key=encryption_key,
        require_encryption=require_encryption,
    )
