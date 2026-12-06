#!/usr/bin/env python3
import subprocess, os, json, tempfile
from collections import Counter

env = {**os.environ, 'RUFF_CACHE_DIR': tempfile.mkdtemp(prefix='ruff_')}
r = subprocess.run(
    ['python', '-m', 'ruff', 'check', '.', '--output-format=json', '--exit-zero'],
    capture_output=True, text=True, env=env, cwd='C:\\Users\\User\\Documents\\GitHub\\SentryPi'
)
findings = json.loads(r.stdout)
print('Total findings:', len(findings))
codes = Counter(f.get('code','') for f in findings)
for k,v in sorted(codes.items()):
    if k:
        print(f'  {k}: {v}')