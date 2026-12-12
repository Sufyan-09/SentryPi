#!/usr/bin/env python3
import subprocess, os, json, tempfile

env = {**os.environ, 'RUFF_CACHE_DIR': tempfile.mkdtemp(prefix='ruff_')}
r = subprocess.run(
    ['python', '-m', 'ruff', 'check', '.', '--output-format=json', '--exit-zero', '--select=invalid-syntax'],
    capture_output=True, text=True, env=env, cwd='/c/Users/User/Documents/GitHub/SentryPi'
)
findings = json.loads(r.stdout)
for f in findings:
    fname = f['filename'].replace('C:\\\\Users\\\\User\\\\Documents\\\\GitHub\\\\SentryPi\\\\', '')
    print(f'File: {fname}')
    print(f'Line: {f["location"]["row"]}')
    print(f'Code: {f["code"]}')
    print(f'Message: {f["message"]}')
    print()