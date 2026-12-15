#!/usr/bin/env python3
with open('config/static_rules.yaml', 'r') as f:
    content = f.read()

# Print the full definitions for SR-17, SR-05, SR-21
import re

# Find SR-17
idx = content.find('- id: SR-17')
if idx >= 0:
    print('=== SR-17 ===')
    print(content[idx:idx+500])
    print()

# Find SR-05
idx = content.find('- id: SR-05')
if idx >= 0:
    print('=== SR-05 ===')
    print(content[idx:idx+500])
    print()

# Find SR-21
idx = content.find('- id: SR-21')
if idx >= 0:
    print('=== SR-21 ===')
    print(content[idx:idx+500])
    print()
"