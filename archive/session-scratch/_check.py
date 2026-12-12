#!/usr/bin/env python3
import subprocess, os, json, tempfile

env = {**os.environ, 'RUFF_CACHE_DIR': tempfile.mkdtemp(prefix='ruff_')}
r = subprocess.run(
    ['python', '-m', 'ruff', 'check', '.', '--output-format=json', '--exit-zero', '--select=invalid-syntax'],
    capture_output=True, text=True, env=env
)
findings = json.loads(r.stdout)
for f in findings:
    fname = f['filename'].replace('C:\\Users\\User\\Documents\\GitHub\\SentryPi\\', '')
    print(f'File: {fname}, Line: {f["location"]["row"]}, Message: {f["message"]}')