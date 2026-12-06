#!/usr/bin/env python3
import re
with open('tests/integration/test_pipeline.py', 'r') as f:
    content = f.read()

# Search for 'bulb_exfil' in the file
for m in re.finditer('bulb_exfil', content):
    start = m.start()
    ctx = content[max(0, start-50):start+100]
    print(f'Position {start}: ...{ctx}...')
    print()