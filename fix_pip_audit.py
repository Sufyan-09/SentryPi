#!/usr/bin/env python3
with open('.github/workflows/ci.yml', 'r') as f:
    content = f.read()
# Replace the version
old_text = 'PIP_AUDIT_VERSION: "2.8.2"'
new_text = 'PIP_AUDIT_VERSION: "2.10.1"'
if old_text in content:
    content = content.replace(old_text, new_text)
    with open('.github/workflows/ci.yml', 'w') as f:
        f.write(content)
    print('PIP_AUDIT_VERSION updated to 2.10.1')
else:
    print('PIP_AUDIT_VERSION 2.8.2 not found in ci.yml')
    # Show what's there
    for line in content.split('\n'):
        if 'PIP_AUDIT' in line:
            print('Found:', line)