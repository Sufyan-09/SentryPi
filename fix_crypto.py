#!/usr/bin/env python3
with open('pyproject.toml', 'r') as f:
    content = f.read()
old = 'requests>=2.31'
new = 'requests>=2.31\ncryptography>=42.0.0'
if old in content:
    content = content.replace(old, new)
    with open('pyproject.toml', 'w') as f:
        f.write(content)
    print('Added cryptography>=42.0.0 to dependencies')
else:
    print('old not found')
    for line in content.split('\n'):
        if 'requests' in line.lower():
            print('Found:', line)