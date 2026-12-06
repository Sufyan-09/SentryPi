import os
import sys

src_dir = r"C:\Users\User\Documents\GitHub\SentryPi"
backup_dir = os.path.join(src_dir, "src", "sentrypi", "services", "backup")

# Create backup directory
os.makedirs(backup_dir, exist_ok=True)
print(f"Created: {backup_dir}")

# Also create __init__.py
init_file = os.path.join(backup_dir, "__init__.py")
if not os.path.exists(init_file):
    with open(init_file, "w") as f:
        f.write('')
    print(f"Created: {init_file}")

# List what's in the backup directory
print("\nBackup directory contents:")
for f in os.listdir(backup_dir):
    print(f"  {f}")

sys.exit(0)
