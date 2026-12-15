# SentryPi — Backup and Restore

> **Status: implemented and unit-tested as a Python library
> (`sentrypi.services.backup`). It is not exposed through the HTTP API, the dashboard,
> or a CLI yet.** Run it from a Python shell on the appliance, as shown below. It has
> not been validated on Raspberry Pi hardware.

## What a backup is

Each backup is two files in the backup directory (by default `<database dir>/backups`):

| File | Contents |
|------|----------|
| `bk-<UTC timestamp>-<8 hex>.db` | A self-contained SQLite snapshot (rollback-journal mode, no WAL needed) |
| `bk-<UTC timestamp>-<8 hex>.db.enc` | The same snapshot, encrypted (when a passphrase is configured) |
| `bk-<UTC timestamp>-<8 hex>.json` | Sidecar metadata: schema version, timestamp, size, **SHA-256 of the archive**, encryption scheme, notes |

The snapshot is taken with SQLite's online backup API through `Database.backup_to()`.
That call holds the database write lock, so the snapshot includes every committed row,
including rows still in the WAL, and no writer can interleave.

Everything in the database is included: devices, alerts, metrics, settings, users and
sessions (password hashes, and TOTP secrets as stored), and the append-only remediation
audit log. Nothing outside the database is included: threat-feed caches, models, and
the `.env` file.

## Encryption

* Set a passphrase with `encryption_key=` or the `SENTRYPI_BACKUP_KEY` environment
  variable.
* The archive is encrypted with **AES-256-GCM**, using a key derived from the
  passphrase with **scrypt** (N=2^14, r=8, p=1) and a random 16-byte salt per archive.
  The backup ID is bound as associated data, so an archive cannot be swapped under
  another backup's sidecar.
* The passphrase is never written anywhere. **If you lose it, the encrypted backups
  cannot be recovered.** This is by design.
* `require_encryption=True` makes `create_backup()` fail, writing nothing, if no
  passphrase is available. With the default (`None`), backups are encrypted exactly when
  a passphrase is available, and unencrypted backups are labelled
  "(unencrypted backup)" in their notes.

## Verification

`verify_backup(metadata)` refuses a backup unless all of these hold:

1. The archive exists and its SHA-256 matches the sidecar.
2. It decrypts with the configured passphrase (encrypted backups).
3. `PRAGMA integrity_check` returns `ok`.
4. It has a SentryPi `schema_version`, and the version is not newer than this build supports.
5. The remediation audit log's hash chain verifies, using the same algorithm
   `RemediationRepo` writes with (`verify_audit_chain()` delegates to
   `RemediationRepo.verify_chain()`).

## Restore

```python
svc.restore(meta)                                # preview: verifies, changes nothing
svc.restore(meta, confirm=True, actor="admin")   # performs the restore
```

With `confirm=True`:

1. The archive is verified (above). If it fails, nothing happens.
2. A **pre-restore safety backup** of the current database is created. If that fails,
   nothing happens.
3. The archive is decrypted into a temporary staged copy, and that staged copy is
   verified again.
4. The staged copy is copied **into the live database in place** through
   `Database.restore_from()` (SQLite backup API, under the write lock). No file is
   swapped under an open connection.
5. Older schemas are migrated forward with `Database.migrate()`.
6. Integrity and the audit chain are re-checked. Any problem is returned in
   `RestoreResult.warnings`.
7. A `restore_backup` entry is appended to the remediation audit log, naming the
   backup, the actor and the safety backup.

If anything fails before step 4, the live database is untouched. If you need to undo a
completed restore, restore the safety backup named in `RestoreResult.pre_restore_backup`.

Stop the SentryPi service before restoring on a running appliance. The copy itself is
safe under concurrent readers, but in-memory state (pipeline caches, sessions in use)
should be reloaded from the restored data.

## Retention

`retention_days=N` deletes backups (archive and sidecar) whose timestamp is older than N
days. Retention runs after each successful `create_backup()` and never deletes the
backup just written. `None` (the default) keeps everything.

## Example

```python
from sentrypi.services.backup import build_backup_service
from sentrypi.storage.db import Database

db = Database("/var/lib/sentrypi/sentrypi.db")
svc = build_backup_service(db, retention_days=30, require_encryption=True)
# passphrase from SENTRYPI_BACKUP_KEY

result = svc.create_backup(notes="before firmware update")
assert result.success, result.error

for meta in svc.list_backups():
    ok, errors = svc.verify_backup(meta)
    print(meta.backup_id, meta.total_size, "OK" if ok else errors)

preview = svc.restore(result.metadata)          # pending_confirmation=True
done = svc.restore(result.metadata, confirm=True, actor="admin")
print(done.success, done.warnings, done.pre_restore_backup.backup_id)
```

## Tests

`tests/unit/test_backup.py` covers:

* creation, listing and sidecars;
* snapshots of rows still in the WAL;
* encryption: wrong or missing passphrase, ID binding, required encryption;
* digest tampering, audit-trail tampering, and non-SQLite archives;
* restore preview, confirmed restore, the safety backup, and the encrypted round trip;
* refusal of a newer schema;
* retention.

## Limitations

* **Library only.** There is no API endpoint, dashboard screen or CLI yet. Any future
  endpoint must keep the two-phase preview/confirm flow and require an authenticated,
  CSRF-protected session.
* **No hardware validation** on a Raspberry Pi 5 (SD/NVMe write behaviour, timing).
* Restoring rolls the remediation audit log back to the backup's state, and then
  appends the restore entry. Entries made after the backup survive only in the safety
  backup.
* Only the database is backed up. Configuration files and `.env` must be backed up
  separately.

## History

The first version of this module (commit `31b3bb8`) was not covered by the test suite
and could not work:

* archive names did not match the `bk-*` pattern that listing searched for;
* its metadata was never written;
* its audit check used a different hash from the log, so it would reject every real log;
* the restore audit `INSERT` had 14 columns and 13 placeholders.

It was rewritten as described above. The public names (`BackupService`,
`BackupMetadata`, `BackupResult`, `RestoreResult`, `verify_audit_chain`,
`build_backup_service`) are preserved.
