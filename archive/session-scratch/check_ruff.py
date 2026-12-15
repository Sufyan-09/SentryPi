#!/usr/bin/env python3
import subprocess, os, json, tempfile

env = {**os.environ, 'RUFF_CACHE_DIR': tempfile.mkdtemp(prefix='ruff_')}
r = subprocess.run(
    ['python', '-m', 'ruff', 'check', 'src/sentrypi/services/nmap/__init__.py', '--output-format=json', '--exit-zero'],
    capture_output=True, text=True, env=env, cwd='C:\\Users\\User\\Documents\\GitHub\\SentryPi'
)
findings = json.loads(r.stdout)
for f in findings:
    print(f'File: {f["filename"]}')
    print(f'  Line: {f["location"]["row"]}')
    print(f'  Code: {f["code"]}')
    print(f'  Message: {f["message"]}')
    print()