#!/usr/bin/env python3
import os

with open('.github/workflows/ci.yml', 'r') as f:
    content = f.read()

old = 'PIP_AUDIT_VERSION: "2.8.2"'
new = 'PIP_AUDIT_VERSION: "2.10.1"'

if old in content:
    content = content.replace(old, new)
    with open('.github/workflows/ci.yml', 'w') as f:
        f.write(content)
    print('Updated PIP_AUDIT_VERSION to 2.10.1')
else:
    print('Old version not found in file')
    # Debug: show lines with PIP_AUDIT
    for line in content.split('\n'):
        if 'PIP_AUDIT' in line:
            print('Found line:', line)