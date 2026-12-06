"""Review Git state - report branch, commits, working tree."""
import subprocess
import sys

def run(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True, shell=True)
    return r.returncode, r.stdout, r.stderr

print("=" * 60)
print("GIT STATE REVIEW")
print("=" * 60)

rc, out, err = run("git status")
print("\n--- git status ---")
print(out)

rc, out, err = run("git log --oneline -5")
print("\n--- git log --oneline -5 ---")
print(out)

rc, out, err = run("git branch -a")
print("\n--- git branch -a ---")
print(out)

rc, out, err = run("git log --format='%H %P %s' -3")
print("\n--- git log --format='%H %P %s' -3 ---")
print(out)

rc, out, err = run("git diff --name-only")
print("\n--- git diff --name-only (modified, tracked) ---")
print(out)

rc, out, err = run("git diff --cached --name-only")
print("\n--- git diff --cached --name-only (staged) ---")
print(out)

rc, out, err = run("git ls-files --others --exclude-standard")
print("\n--- git ls-files --others --exclude-standard (untracked) ---")
print(out)

print("\n" + "=" * 60)
print("END GIT STATE REVIEW")
print("=" * 60)