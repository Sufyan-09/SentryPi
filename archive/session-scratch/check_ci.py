#!/usr/bin/env python3
import re
with open('.github/workflows/ci.yml', 'r') as f:
    content = f.read()

# Find RUFF_BASELINE
m = re.search(r'RUFF_BASELINE:\s*"(\d+)"', content)
if m: print(f'RUFF_BASELINE: {m.group(1)}')

# Find MYPY_BASELINE
m = re.search(r'MYPY_BASELINE:\s*"(\d+)"', content)
if m: print(f'MYPY_BASELINE: {m.group(1)}')

# Find PIP_AUDIT_VERSION
m = re.search(r'PIP_AUDIT_VERSION:\s*"([^"]+)"', content)
if m: print(f'PIP_AUDIT_VERSION: {m.group(1)}')

# Find coverage floor
m = re.search(r'COVERAGE_FLOOR:\s*"(\d+)"', content)
if m: print(f'COVERAGE_FLOOR: {m.group(1)}')

# Find the lint job ruff command baseline
m = re.search(r'--baseline "\$?(\d+)"', content)
if m: print(f'ruff baseline found: {m.group(1)}')

# Show relevant sections
for line in content.split('\n'):
    if any(kw in line for kw in ['RUFF_BASELINE', 'MYPY_BASELINE', 'COVERAGE_FLOOR', 'PIP_AUDIT_VERSION', 'ruff check', 'mypy']):
        print(line.rstrip())