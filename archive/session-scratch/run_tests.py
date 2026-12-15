#!/usr/bin/env python3
import subprocess, os, sys

# Set up the environment
env = dict(os.environ)
env['RUFF_CACHE_DIR'] = ''

# Run pytest
result = subprocess.run(
    [sys.executable, '-m', 'pytest', 'tests/', '-x', '-q'],
    capture_output=True,
    text=True,
    env=env
)

print('Return code:', result.returncode)
print('stdout:')
print(result.stdout)
print('stderr:')
print(result.stderr)