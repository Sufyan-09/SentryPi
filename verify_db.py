import sys
import os
import tempfile
import shutil

sys.path.insert(0, r'C:\Users\User\Documents\GitHub\SentryPi/src')
from sentrypi.storage.db import Database

tmpdir = tempfile.mkdtemp()
db_path = os.path.join(tmpdir, 'audit.db')
d = Database(db_path)
d.migrate()

# Check tables
cur = d._conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
tables = cur.fetchall()
print('Tables:', tables)

# Check remediation_log columns
cur = d._conn.execute("PRAGMA table_info(remediation_log)")
cols = cur.fetchall()
print('remediation_log columns:')
for c in cols:
    print(f'  {c}')

# Check schema version
print(f'Schema version: {d.migrate()}')

d.close()
shutil.rmtree(tmpdir)
print('Done')