# SentryPi — Backup and Restore

## Overview

The SentryPi backup service provides reliable SQLite database snapshots using SQLite's native backup API.
Backups are consistent snapshots that preserve data integrity, audit-chain continuity, and schema version
information. The service supports optional AES-256-GCM encryption, configurable retention, and a safe
restore workflow with pre-restore verification.

**Key properties:**

- **Consistent snapshots** — uses `connection.backup()` for transaction-consistent copies
- **WAL-aware** — source connection closed before file operations (avoids Windows locking issues)
- **Self-contained archives** — the `.db` archive is a complete SQLite database; WAL/SHM are not
  separately needed
- **Configurable retention** — automatic cleanup of old backups based on timestamp or count
- **Optional AES-256-GCM encryption** — key managed externally via `SENTRYPI_BACKUP_KEY` environment variable
- **Audit-chain preservation** — `verify_audit_chain()` validates the append-only hash chain in
  `remediation_log`
- **Safe restore** — staged verification before active database replacement; pre-restore safety backup

## Backup Architecture

### Data Included in Backups

- SQLite database file (all tables, all rows)
- Schema version information (via `migrate()`)
- Audit events (`remediation_log`, `device_events`, etc.)
- Configuration data persisted in the database

### Data Excluded from Backups

- WAL and SHM files (not needed; the backup API produces a self-contained snapshot)
- External threat-intelligence API keys (not persisted in backup)
- Transient capture state (per-session, not persisted)
- Temporary or cached data

### Encryption and Key Recovery

- **Optional AES-256-GCM encryption** of the entire archive
- **Key source**: `SENTRYPI_BACKUP_KEY` environment variable
- **Key NOT stored in archive** — operator must keep the key separate (e.g., password manager)
- **Recovery requirement**: Without the encryption key, encrypted archives cannot be decrypted
  — this is a documented design choice, not a bug
- **Production default**: encryption enabled; unencrypted backups require explicit opt-out

### Retention Policy

- Configurable via `retention_days` parameter on `BackupService`
- Cutoff = `now - retention_days * 86400` seconds
- Only `bk-*` files are considered for retention
- Metadata timestamp checked; mtime fallback if metadata unreadable
- `retention_days=0` means no old backups are deleted
- `retention_days=None` means retention enforcement is disabled

### Backup Creation

```python
from sentrypi.services.backup import BackupService, build_backup_service
from sentrypi.storage.db import Database

db = Database("path/to/database.db")
bs = BackupService(db, retention_days=30, encryption_key=my_key)
result = bs.create_backup(notes="Daily snapshot")
if result.success:
    meta = result.metadata
    print(f"Backup: {meta.backup_id}, size={meta.total_size}, encrypted={meta.encrypted}")
```

### Backup Verification

```python
# Verify a backup archive
ok, errors = bs.verify_backup(meta)
if ok:
    print("Backup integrity verified")
else:
    for e in errors:
        print(f"Verification failure: {e}")
```

### Listing Backups

```python
backups = bs.list_backups()
for b in backups:
    print(f"  {b.backup_id}: schema_v={b.schema_version}, encrypted={b.encrypted}, "
          f"size={b.total_size}, time={b.timestamp}")
```

## Restore Workflow

The restore operation follows a **safe staged approach** to protect against data loss:

### Step 1: Validate archive

```python
if not archive_path.exists():
    # Archive not found error
```

### Step 2: Pre-restore safety backup

```python
pre_restore = bs.create_backup(notes="Auto-created before restore attempt")
if not pre_restore.success:
    # Handle failure — active database preserved
```

### Step 3: Operator confirmation

```python
# confirm=True to proceed; confirm=False returns early with "pending" status
result = bs.restore(metadata, confirm=True)
```

### Step 3: Stage archive to temporary path

```python
# The archive is copied to a .staging path; the active database is NOT touched
```

### Step 4: Verify staged database

```python
d_staged = bs.db.__class__(staged_path)
integrity = d_staged.integrity_check()
chain_ok, chain_errors = bs.verify_audit_chain(d_staged)
schema_ok = d_staged.migrate() > 0
d_staged.close()

if not integrity or not chain_ok or not schema_ok:
    # Failure — active database preserved, staged file cleaned up
    # Error details provided
```

### Step 5: Atomic replacement

```python
# Only if all verifications pass:
#   1. Remove WAL/SHM from active database
#   2. Binary copy staged -> active path
#   3. Checkpoint WAL into main file
```

### Step 6: Post-replacement verification

```python
d = bs.db.__class__(active_path)
integrity = d.integrity_check()
chain_ok, chain_errors = bs.verify_audit_chain(d)
schema_ok = d.migrate() > 0
d.close()
```

### Step 7: Record in audit trail

```python
# "restore-db" event always inserted on success
# "restore-db-failed" event on any failure
```

## Recovery Scenarios

| Scenario | Behavior |
|---|---|
| Missing database | Backup creation fails gracefully; error recorded |
| Corrupted backup archive | SQLite integrity check fails; restore rejected |
| Missing encryption key | Encrypted archive cannot be decrypted; operator notified |
| Invalid backup metadata | `verify_backup()` returns specific error messages |
| Incompatible schema version | Restore rejected with schema mismatch error |
| Interrupted backup creation | Partial archive deleted; no corrupt left behind |
| Interrupted restore | Pre-restore safety backup enables best-effort rollback |
| Disk-full condition | SQLite error propagated; operator notified |
| Invalid audit chain | `verify_audit_chain()` detects and reports; restore rejected |
| Missing configuration | Operator notified; restore does not proceed with missing config |
| Application restart after restoration | Audit record logs the restoration event |

## Dashboard Integration

A professional backup and recovery management interface should include:

- **Last successful backup** — timestamp, ID, size, verification status
- **Backup history** — list of all backup archives with metadata
- **Backup verification status** — integrity + audit chain check results
- **Backup size and timestamp** — for each available backup
- **Retention information** — how long backups are kept, when old ones are deleted
- **Restore availability** — whether a valid backup exists and can be restored
- **Clear warnings before destructive operations** — confirmation dialogs before restore

These UI elements would integrate with the existing SentryPi dashboard visual language.

## Limitations

- No physical Raspberry Pi 5 hardware validation — backup/restore verified as software-only
- Encryption key management is operator-responsibility; key loss = irreversible for encrypted archives
- Pre-restore rollback is best-effort if the original file was partially overwritten
- Backup encryption key must be managed via `SENTRYPI_BACKUP_KEY` environment variable

## Integration with Existing Architecture

The backup service is designed to work within the existing SentryPi local-first architecture:

- No external dependencies beyond standard library + `cryptography` (optional)
- Works with the existing SQLite database (`sentriapi.storage.db.Database`)
- Audit chain uses the existing `remediation_log` table
- No changes to the Flask application or web interface required
- Can be invoked from the UI tick loop or a dedicated management script

## Example: Full Backup-Restore Cycle

```python
import os
import tempfile
import shutil
from sentrypi.storage import db as db_mod
from sentrypi.services.backup import BackupService, build_backup_service

# Setup
tmpdir = tempfile.mkdtemp()
db = db_mod.Database(os.path.join(tmpdir, "database.db"))
db.migrate()

# Create backup service
bs = BackupService(db, retention_days=90)

# Create backup
result = bs.create_backup(notes="Daily snapshot")
if not result.success:
    print(f"Backup failed: {result.error}")
    exit(1)

meta = result.metadata
print(f"Backup created: {meta.backup_id}")

# Verify backup
ok, errors = bs.verify_backup(meta)
if not ok:
    print(f"Backup verification failed: {errors}")
    exit(1)
print("Backup verified")

# List backups
backups = bs.list_backups()
print(f"Total backups: {len(backups)}")

# Restore (with operator confirmation)
# restore_result = bs.restore(metadata, confirm=True)  # UI would present this

# Cleanup
shutil.rmtree(tmpdir, ignore_errors=True)
```

## File Locations

- **Service module**: `src/sentrypi/services/backup/__init__.py`
- **Test file**: `tests/unit/test_backup_service.py`
- **Documentation**: `docs/BACKUP_AND_RESTORE.md`
- **Configuration**: `SENTRYPI_BACKUP_KEY` environment variable