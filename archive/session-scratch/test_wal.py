"""Test WAL file behavior."""
import sys
sys.path.insert(0, r"C:\Users\User\Documents\GitHub\SentryPi/src")
import os
import tempfile
import shutil
import sqlite3

# Create a test database
tmpdir = tempfile.mkdtemp()
db_path = os.path.join(tmpdir, "test.db")
conn = sqlite3.connect(db_path)
conn.execute("PRAGMA journal_mode=WAL")

print("DB path:", db_path)
print("WAL exists:", os.path.exists(db_path + "-wal"))
print("SHM exists:", os.path.exists(db_path + "-shm"))

# List files
print("Directory contents:")
for f in os.listdir(tmpdir):
    full = os.path.join(tmpdir, f)
    print(f"  {f}: size={os.path.getsize(full)}")

# Try backup
con_dst_path = os.path.join(tempfile.mkdtemp(), "backup.db")
con_dst = sqlite3.connect(con_dst_path)
try:
    conn.backup(con_dst)
    print("Backup succeeded")
    # Check destination
    print("Dst WAL exists:", os.path.exists(con_dst_path + "-wal"))
    print("Dst SHM exists:", os.path.exists(con_dst_path + "-shm"))
except Exception as e:
    print(f"Backup failed: {e}")

# Close and try to access WAL
conn.close()
con_dst.close()

# Now try to copy the WAL
print("\nAfter close:")
print("Src WAL exists:", os.path.exists(db_path + "-wal"))
print("Dst WAL exists:", os.path.exists(con_dst_path + "-wal"))

# Try shutil.copy2
try:
    shutil.copy2(db_path + "-wal", con_dst_path + "-wal")
    print("WAL copy succeeded")
except Exception as e:
    print(f"WAL copy failed: {e}")

shutil.rmtree(tmpdir, ignore_errors=True)