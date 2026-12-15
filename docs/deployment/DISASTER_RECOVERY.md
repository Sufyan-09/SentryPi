# SentryPi — Disaster Recovery Guide

## Purpose

This document describes realistic recovery scenarios for the SentryPi home-network SOC appliance.
It covers database loss, corrupted backups, missing keys, and other failure modes. All recovery
procedures are designed to be performed on a Windows development workstation using temporary
databases — never on the production appliance without a full understanding of the risks.

**Important**: These procedures are software-level only. Physical Raspberry Pi 5 validation
requires actual hardware and is not covered by this guide.

## Recovery Scenarios

### 1. Missing Database

**Symptom**: The SQLite database file (`sentrypi.db`) is deleted or missing.

**Recovery**:

1. Check for available backups:

   ```python
   from sentrypi.services.backup import BackupService
   bs = BackupService(...)  # initialize with correct db path
   backups = bs.list_backups()
   if not backups:
       print("No backups available — data is lost")
   else:
       print(f"Found {len(backups)} backup(s)")
   ```

2. Restore from the most recent backup:

   ```python
   # Assume the most recent backup metadata is available
   meta = backups[0]  # or select by date/other criteria
   result = bs.restore(meta, confirm=True)  # UI confirmation required
   if result.success:
       print("Database restored successfully")
   else:
       print(f"Restore failed: {result.error}")
   ```

3. If the backup is encrypted and the key is unknown:

   - The archive cannot be decrypted; recovery is impossible without the `SENTRYPI_BACKUP_KEY`
   - This is a documented design choice, not a bug

### 2. Corrupted Backup Archive

**Symptom**: Backup file is suspected of being corrupted (partial write, disk error).

**Recovery**:

1. Verify the archive:

   ```python
   from sentrypi.services.backup import BackupService, verify_audit_chain
   from sentrypi.storage import db as db_mod
   
   bs = BackupService(...)
   ok, errors = bs.verify_backup(meta)
   if ok:
       print("Backup integrity verified")
   else:
       for e in errors:
           print(f"  Verification failure: {e}")
   ```

2. Run SQLite integrity check:

   ```python
   import sqlite3
   con = sqlite3.connect(meta.archive_path)
   cur = con.execute("PRAGMA integrity_check")
   result = cur.fetchone()[0]
   con.close()
   if result == "ok":
       print("SQLite integrity check passed")
   else:
       print(f"SQLite integrity check failed: {result}")
   ```

3. If both checks fail, the backup is irrecoverable; try an older backup.

### 3. Missing Encryption Key

**Symptom**: An encrypted backup archive cannot be opened.

**Recovery**:

- If the `SENTRYPI_BACKUP_KEY` environment variable is set, the archive can be decrypted.
- If the key is unknown or lost, the archive cannot be decrypted — this is an intentional
  security feature, not a bug.
- **Prevention**: Store the encryption key in a password manager or other secure location.
  Do not rely on memory alone.

### 4. Incompatible Schema Version

**Symptom**: Restore is attempted between different SentryPi versions (e.g., after an upgrade).

**Recovery**:

1. The restore workflow checks schema compatibility via `migrate()`:
   - If `migrate()` returns `>= 0`, the schema is compatible
   - If `migrate()` returns `< 0`, the schema is not compatible

2. If the schema is incompatible:

   - The restore is rejected
   - Error message: `"Restored database schema is not compatible with this SentryPi version"`
   - Use a backup created with the same SentryPi version, or upgrade the source database first

### 5. Invalid Audit Chain

**Symptom**: The backup's `remediation_log` hash chain is broken or corrupted.

**Recovery**:

1. `verify_audit_chain()` detects the specific failure:

   - First row: `prev_hash` not all zeros
   - Any row: `row_hash` mismatch
   - Chain break: `prev_hash` does not match previous row's `row_hash`

2. If the audit chain is invalid:

   - The restore is rejected
   - Error messages detail the specific failure
   - Consider using an older backup with a valid chain

### 6. Disk-Full Condition

**Symptom**: Backup creation or restore fails due to full storage.

**Recovery**:

1. Free disk space
2. Retry the operation
3. If the backup was partially created, it was cleaned up on failure (no corrupt left behind)
3. The pre-restore safety backup (created before any restore attempt) is available for recovery

## Audit Durability

The append-only audit chain in `remediation_log` ensures that:

- **Restore success/failure are durably recorded**: Every restore operation inserts an event
  into `remediation_log` with `action_id="restore-db"` (success) or `"restore-db-failed"` (failure).
- **Restore events cannot silently disappear**: The audit insert uses its own database connection
  and is committed before the restore function returns. Even if the active database is replaced,
  the failure/success event remains in the audit log.
- **Hash verification uses canonical serialization**: `_row_hash()` uses a fixed column order
  and `str()` coercion for all values. The stored `row_hash` is verified against recomputed values.
- **Corrupt/truncated/reordered records are rejected**: All three verification rules detect and
  report issues; the restore workflow never silently accepts a broken chain.

## Known Limitations

| Limitation | Impact | Mitigation |
|---|---|---|
| No Pi 5 hardware validation | Cannot verify power-loss recovery, SD card durability | Documented; hardware required for physical validation |
| Encryption key external | Key loss = irreversible for encrypted archives | Operator must manage `SENTRYPI_BACKUP_KEY` |
| Pre-restore rollback best-effort | Original file may already be partially overwritten | Pre-restore safety backup always created |
| Unencrypted backups | No protection if storage is compromised | Use encryption by default (`SENTRYPI_BACKUP_KEY`) |

## Recovery Checklist

Before attempting any recovery:

- [ ] Verify the problem is not a transient issue (restart, network, etc.)
- [ ] Check available backups with `bs.list_backups()`
- [ ] Verify backup integrity with `bs.verify_backup(meta)`
- [ ] Confirm the encryption key is available (if backup is encrypted)
- [ ] Review the specific failure mode against the scenarios above
- [ ] Create a pre-restore safety backup before any destructive operation
- [ ] Have a rollback plan (revert to pre-restore backup if needed)
- [ ] Document the recovery operation in the audit log

## Documentation References

- `docs/deployment/BACKUP_AND_RESTORE.md` — Backup architecture, data inclusion/exclusion, encryption
- `docs/planning/SESSION_HANDOFF.md` — Current state, verified status, next actions
- `src/sentrypi/services/backup/__init__.py` — Full service implementation
- `tests/unit/test_backup.py` — unit tests (the earlier `test_backup_service.py` named here never existed in `tests/`)

**Never perform recovery operations on the production database without a verified safety backup.**
Always test recovery procedures on temporary databases first.