"""Minimal test script for BackupService core functionality."""
import sys
import os
import tempfile
import shutil

sys.path.insert(0, r"C:\Users\User\Documents\GitHub\SentryPi/src")

from sentrypi.storage import db as db_mod
from sentrypi.services.backup import (
    BackupService,
    BackupResult,
    BackupMetadata,
    build_backup_service,
)


def make_test_db(path_suffix="test"):
    """Create a temporary database with the default schema."""
    tmpdir = tempfile.mkdtemp()
    db_path = os.path.join(tmpdir, f"{path_suffix}.db")
    d = db_mod.Database(db_path)
    d.migrate()
    return d, tmpdir


def main():
    all_passed = True

    # ==================================================================
    # Test 1: Backup creation on a database with no audit data
    # ==================================================================
    print("=" * 60)
    print("Test 1: Backup creation on clean database")
    print("=" * 60)

    d1, tmpdir1 = make_test_db("test1")
    # Always use explicit absolute backup dir
    backup_dir_1 = os.path.join(tmpdir1, "backups")
    bs = BackupService(d1, backup_dir=backup_dir_1)
    result = bs.create_backup(notes="Test backup of clean schema")
    print(f"\nBackup result: success={result.success}")
    if result.success:
        meta = result.metadata
        print(f"  backup_id: {meta.backup_id}")
        print(f"  schema_version: {meta.schema_version}")
        print(f"  archive_path: {meta.archive_path}")
        print(f"  file_count: {meta.file_count}")
        print(f"  total_size: {meta.total_size} bytes")
        print(f"  encrypted: {meta.encrypted}")

        # Verify the backup
        verify_ok, verify_errors = bs.verify_backup(meta)
        print(f"  backup verify ok: {verify_ok}")
        if verify_errors:
            for e in verify_errors:
                print(f"  verify ERROR: {e}")
                all_passed = False
        else:
            print("  backup verify: no errors")

        # List backups
        backups = bs.list_backups()
        print(f"  listed backups count: {len(backups)}")
        for b in backups:
            print(f"    - {b.backup_id}")

        # Test restore (without confirm - should return pending)
        restore_result = bs.restore(meta, confirm=False)
        print(f"  restore (no confirm): success={restore_result.success}, error={restore_result.error}")

        # Cleanup archive and temp dir
        if os.path.exists(meta.archive_path):
            os.unlink(meta.archive_path)
        shutil.rmtree(tmpdir1, ignore_errors=True)
    else:
        print(f"  Backup FAILED: {result.error}")
        all_passed = False
        shutil.rmtree(tmpdir1, ignore_errors=True)

    # ==================================================================
    # Test 2: List backups on empty directory
    # ==================================================================
    print("\n" + "=" * 60)
    print("Test 2: List backups on empty directory")
    print("=" * 60)

    d2, tmpdir2 = make_test_db("test2")
    backup_dir_2 = os.path.join(tmpdir2, "backups")
    bs2 = BackupService(d2, backup_dir=backup_dir_2)
    backups = bs2.list_backups()
    print(f"Listed backups count: {len(backups)} (expected 0)")
    if len(backups) == 0:
        print("  PASS: empty directory returns no backups")
    else:
        print("  FAIL: expected 0 backups")
        all_passed = False
    shutil.rmtree(tmpdir2, ignore_errors=True)

    # ==================================================================
    # Test 4: build_backup_service convenience function
    # ==================================================================
    print("\n" + "=" * 60)
    print("Test 4: build_backup_service convenience function")
    print("=" * 60)

    d4, tmpdir4 = make_test_db("test4")
    bs4 = build_backup_service(d4)
    # Set backup_dir explicitly since the default ".sentrypi-backups" may fail on Windows
    bs4.backup_dir = os.path.join(tmpdir4, "backups")
    print(f"build_backup_service created: {type(bs4).__name__}")
    print(f"  retention_days: {bs4.retention_days}")
    print(f"  encryption_key set: {bool(bs4.encryption_key)}")

    # Test create backup with the built service
    result4 = bs4.create_backup(notes="Test via builder")
    print(f"  create_backup success: {result4.success}")
    if result4.success:
        print(f"  metadata: {result4.metadata.backup_id}")

    # Cleanup
    shutil.rmtree(tmpdir4, ignore_errors=True)

    # ==================================================================
    # Test 5: Backup with retention enforcement
    # ==================================================================
    print("\n" + "=" * 60)
    print("Test 5: Retention enforcement")
    print("=" * 60)

    d5, tmpdir5 = make_test_db("test5")
    backup_dir_5 = os.path.join(tmpdir5, "backups")
    bs5 = BackupService(d5, backup_dir=backup_dir_5, retention_days=0)
    result5 = bs5.create_backup(notes="Test retention backup")
    print(f"  Retention backup success: {result5.success}")
    if result5.success:
        print(f"  metadata: {result5.metadata.backup_id}")

        # List backups
        backups_ret = bs5.list_backups()
        print(f"  listed backups after retention: {len(backups_ret)}")

    # Cleanup
    shutil.rmtree(tmpdir5, ignore_errors=True)

    # ==================================================================
    # Summary
    # ==================================================================
    print("\n" + "=" * 60)
    if all_passed:
        print("ALL TESTS PASSED")
    else:
        print("SOME TESTS FAILED")
    print("=" * 60)


if __name__ == "__main__":
    main()