"""Test audit durability."""
import sys
import os
import tempfile
import shutil

sys.path.insert(0, r"C:\Users\User\Documents\GitHub\SentryPi/src")

from sentrypi.storage import db as db_mod
from sentrypi.services.backup import BackupService, verify_audit_chain


def main():
    tmpdir = tempfile.mkdtemp()
    db_path = os.path.join(tmpdir, "audit_test.db")
    d = db_mod.Database(db_path)
    d.migrate()

    # Insert audit entries
    d.execute(
        "INSERT INTO remediation_log (action_id, ts, action, target, device_id, alert_id, actor, status, params, result, error, rollback_of, prev_hash, row_hash) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ("test-1", 1000.0, "block_ip", "1.2.3.4", "dev-001", "alert-001", "operator", "completed", "{}", "success", "", "0",
         "0" + "0" * 63),
    )

    d.execute(
        "INSERT INTO remediation_log (action_id, ts, action, target, device_id, alert_id, actor, status, params, result, error, rollback_of, prev_hash, row_hash) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ("test-2", 1001.0, "block_ip", "1.2.3.5", "dev-002", "alert-002", "operator", "completed", "{}", "success", "", "1",
         "0" * 64 + "1"),
    )

    # Verify chain
    ok, errors = verify_audit_chain(d)
    print(f"Chain valid: {ok}")
    if errors:
        for e in errors:
            print(f"  ERROR: {e}")

    # Create backup and test restore durability
    bs = BackupService(d, backup_dir=os.path.join(tmpdir, "backups"))
    result = bs.create_backup(notes="test")
    print(f"\nBackup: {result.success}")

    # Verify the backup has valid chain
    verify_ok, verify_errors = bs.verify_backup(result.metadata)
    print(f"Backup verification: {verify_ok}")
    if verify_errors:
        for e in verify_errors:
            print(f"  verify ERROR: {e}")

    # Test restore (without confirm)
    restore_result = bs.restore(result.metadata, confirm=False)
    print(f"\nRestore (no confirm): {restore_result.success}, error: {restore_result.error}")

    # The restore was pending confirmation, so the active DB should be unchanged
    print(f"Active DB chain after pending restore: {verify_audit_chain(d)[0]}")

    shutil.rmtree(tmpdir, ignore_errors=True)
    print("\nAudit durability test complete")


if __name__ == "__main__":
    main()