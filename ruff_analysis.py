#!/usr/bin/env python3
import subprocess, os, json, tempfile
from collections import Counter

env = {**os.environ, 'RUFF_CACHE_DIR': tempfile.mkdtemp(prefix='ruff_')}
r = subprocess.run(
    ['python', '-m', 'ruff', 'check', '.', '--output-format=json', '--exit-zero'],
    capture_output=True, text=True, env=env, cwd='C:\\Users\\User\\Documents\\GitHub\\SentryPi'
)
findings = json.loads(r.stdout)
print('Number of findings:', len(findings))
codes = Counter(f.get('code','') for f in findings)
for k,v in sorted(codes.items()):
    if k:
        print(f'  {k}: {v}')
print()
print('Sample findings (first 10):')
for f in findings[:10]:
    fname = f['filename'].replace('C:\\\\Users\\\\User\\\\Documents\\\\GitHub\\\\SentryPi\\\\', '')
    print(f'  {fname}: line={f.get("line", "N/A")} - code={f.get("code","N/A")} - msg={f.get("message","")[:120]}')