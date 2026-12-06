"""Find shutil.rmtree usage in backup module."""
import sys
sys.path.insert(0, r"C:\Users\User\Documents\GitHub\SentryPi/src")
with open("src/sentrypi/services/backup/__init__.py", "r") as f:
    content = f.read()
if "rmtree" in content:
    print("rmtree found in backup module")
    # find line numbers
    import re
    for m in re.finditer(r'rmtree', content):
        # get line number
        idx = content[:m.start()].count('\n') + 1
        # get the line
        lines = content[:m.start()].split('\n')
        print(f"Line approx {idx}: ...{lines[-1][-50:]}...")
else:
    print("no rmtree found")