"""Find sqlite3 usage in backup module."""
import sys
sys.path.insert(0, r"C:\Users\User\Documents\GitHub\SentryPi/src")
with open("src/sentrypi/services/backup/__init__.py", "r") as f:
    content = f.read()
import re
# Find all sqlite3 references (not _sqlite)
for m in re.finditer(r'\bsqlite3\b', content):
    idx = content[:m.start()].count('\n') + 1
    line = content.split('\n')[idx-1]
    print(f"Line {idx}: {line.rstrip()}")