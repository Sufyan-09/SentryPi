#!/usr/bin/env python3
import subprocess, os, json, tempfile

env = {**os.environ, 'RUFF_CACHE_DIR': tempfile.mkdtemp(prefix='ruff_')}
r = subprocess.run(
    ['python', '-m', 'ruff', 'check', 'src/', '--output-format=json', '--exit-zero'],
    capture_output=True, text=True, env=env, cwd='C:\\Users\\User\\Documents\\GitHub\\SentryPi'
)
findings = json.loads(r.stdout)
# Print each finding with file and line
for f in findings:
    fname = f['filename'].replace('C:\\\\Users\\\\User\\\\Documents\\\\GitHub\\\\SentryPi\\\\src\\\\', '')
    line = f['location']['row']
    msg = f['message'][:100]
    print(f'{fname}:{line} - {f["code"]} - {msg}')