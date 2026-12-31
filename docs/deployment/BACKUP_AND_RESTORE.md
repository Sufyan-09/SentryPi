# SentryPi — Backup and Restore

> **Status: wired into the appliance.** The dashboard's System tab lists backups and
> has *Back up now*, *Check* and *Restore…* buttons; the same actions are in the HTTP API
> (below). A daily backup runs after `SENTRYPI_BACKUP_HOUR` (default 03:00 local) when
> `SENTRYPI_BACKUP_SCHEDULE_ENABLED` is on (default: on when `env=prod`). The library
> (`sentrypi.services.backup`) can still be used from a Python shell, as shown below. It
> has not been validated on Raspberry Pi hardware.

## From the dashboard and the API

| Action | Endpoint | Notes |
|--------|----------|-------|
| List backups and the schedule | `GET /api/v1/backups` | Server paths are not returned |
| Back up now | `POST /api/v1/backups` | Optional `{"notes": "..."}` (200 characters) |
| Check a backup | `POST /api/v1/backups/<id>/verify` | Checksum, schema and audit chain |
| Preview a restore | `POST /api/v1/backups/<id>/restore` with `{}` | Verifies only; changes nothing |
| Restore | `POST /api/v1/backups/<id>/restore` with `{"confirm": true, "password": "..."}` | The owner's password is required. A safety backup of the current database is taken first |

Backups are kept for `SENTRYPI_BACKUP_RETENTION_DAYS` (default 14) in `SENTRYPI_BACKUP_DIR`
(default `<data dir>/backups`). The daily backup catches up: an appliance that was off at
03:00 takes that day's backup when it is next running after that hour, and the day of the
last scheduled backup is stored, so a restart does not take a second one.

A backup is also made before an existing database is migrated to a newer schema. If it fails, the
migration does not happen and SentryPi does not start (see [Releases](RELEASES.md)).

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
3. `PRAGMA integrity_check` returns `ok` and `PRAGMA foreign_key_check` finds nothing.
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
3. The archive is decrypted into a temporary staged copy. **Everything else happens to this copy:** an
   older schema is migrated forward, what must not come back is taken out (below), and a
   `restore_backup` entry naming the backup, the actor and the safety backup is appended to its audit log.
4. The staged copy is verified again.
5. It is copied into the live database in one transaction through `Database.restore_from()` (SQLite backup
   API, under the write lock). No file is swapped under an open connection.

A failure before step 5 leaves the live database untouched. To undo a completed restore, restore the safety
backup named in `RestoreResult.pre_restore_backup`.

### What does not come back

| | |
|---|---|
| Consent to monitoring | Today's answer stays, given or withdrawn |
| Permissions to scan a device | Today's stay |
| Sessions | All end, except that of the person who restores, if the backup knows it |
| Confirmations of blocks that were still open | Expired |
| Places in the engines' logs | Forgotten; reading goes on from the end |

Passwords, recovery codes, two-factor secrets and settings **are** those of the backup.

The folder `permits/` next to the database is not in a backup. It ties consent and permissions to scan to this
installation, so on another machine, or when only the database file is copied back by hand, both have to be given again. A copy of the
whole disk or virtual machine holds both halves: after putting one back, delete `permits/monitoring` before SentryPi starts, or withdraw the
consent in the console, if it was withdrawn since.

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

* **No CLI.** Backups are taken and restored from the dashboard, the API or a Python shell.
* **Backups stay on the appliance's own disk.** Copy them elsewhere (with their `.json`
  sidecars) to survive a failed SD card or SSD.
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
