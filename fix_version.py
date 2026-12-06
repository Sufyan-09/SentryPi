#!/usr/bin/env python3
import os

# Read the file as bytes
with open('.github/workflows/ci.yml', 'rb') as f:
    content = f.read()

# Replace the version
old = b'PIP_AUDIT_VERSION: "2.8.2"'
new = b'PIP_AUDIT_VERSION: "2.10.1"'

if old in content:
    content = content.replace(old, new)
    with open('.github/workflows/ci.yml', 'wb') as f:
        f.write(content)
    print('Updated PIP_AUDIT_VERSION to 2.10.1')
else:
    print('Old version not found in file')
    # Debug: show lines with PIP_AUDIT
    for line in content.split(b'\n'):
        if b'PIP_AUDIT' in line:
            print('Found bytes:', line)