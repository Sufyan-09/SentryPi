#!/usr/bin/env python3
import os

for script in ['lint_ratchet.py', 'mypy_ratchet.py', 'check_dist.py', 'junit_report.py', 'sbom_fallback.py', 'smoke_installed.py']:
    path = os.path.join('.github/scripts', script)
    if os.path.exists(path):
        with open(path, 'r') as f:
            content = f.read()
        print(f"=== {script} ===")
        print(content[:2000])
        print()
    else:
        print(f"=== {script}: NOT FOUND ===")
        print()