import sys
sys.path.insert(0, r"C:\Users\User\Documents\GitHub\SentryPi/src")

from sentrypi.storage import db as db_mod
import os, tempfile

tmpdir = tempfile.mkdtemp()
db_path = os.path.join(tmpdir, "test.db")
d = db_mod.Database(db_path)
d.migrate()

# Check the remediation_log schema
cur = d._conn.execute("SELECT sql FROM sqlite_master WHERE name='remediation_log'")
schema = cur.fetchone()[0]
print("remediation_log schema:")
print(schema)

# Count columns
if "(" in schema and ")" in schema:
    cols_part = schema.split("(")[1].split(")")[0]
    cols = [c.strip() for c in cols_part.split(",")]
    print(f"\nColumn count: {len(cols)}")
    for i, c in enumerate(cols):
        print(f"  {i}: {c}")