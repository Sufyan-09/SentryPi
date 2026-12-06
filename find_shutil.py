"""Find shutil usage in backup module."""
import sys
sys.path.insert(0, r"C:\Users\User\Documents\GitHub\SentryPi/src")
with open("src/sentrypi/services/backup/__init__.py", "r") as f:
    lines = f.readlines()
for i, line in enumerate(lines, 1):
    if "shutil" in line:
        print(f"{i}: {line.rstrip()}")