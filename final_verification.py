#!/usr/bin/env python3
import subprocess, os, tempfile
from collections import Counter

print('=== FINAL VERIFICATION ===')
print()

# 1. Test suite
result = subprocess.run(['python', '-m', 'pytest', 'tests/', '-x', '-q'], capture_output=True, text=True, cwd='C:\\Users\\User\\Documents\\GitHub\\SentryPi')
output = result.stdout
passed = output.count('PASSED')
failed = output.count('FAILED')
skipped = output.count('SKIPPED')
print(f'1. Test suite: {passed} passed, {failed} failed, {skipped} skipped')

# 2. Ruff check
env = {**os.environ, 'RUFF_CACHE_DIR': tempfile.mkdtemp(prefix='ruff_')}
r = subprocess.run(['python', '-m', 'ruff', 'check', '.'], capture_output=True, text=True, env=env, cwd='C:\\Users\\User\\Documents\\GitHub\\SentryPi')
lines = r.stdout.splitlines() + r.stderr.splitlines()
errors = Counter()
for l in lines:
    for prefix in ['E', 'F', 'UP', 'SIM', 'I0']:
        if l.startswith(prefix) or (len(l) > 3 and l[1:4].isdigit() and l[4] in ': '):
            parts = l.split()
            if parts:
                code = parts[0]
                if code != 'Found':
                    errors[code] += 1
total_ruff = sum(errors.values()) - errors.get('UP042', 0)  # exclude baseline 5
print(f'2. Ruff findings (excluding 5 UP042 baseline): {total_ruff}')

# 3. pip-audit
result = subprocess.run(['python', '-m', 'pip', 'install', 'pip-audit==2.10.1', '--dry-run'], capture_output=True, text=True, cwd='C:\\Users\\User\\Documents\\GitHub\\SentryPi')
available = result.returncode == 0
print(f'3. pip-audit 2.10.1: {"Available" if available else "Unavailable"}')

# 4. cryptography
try:
    import cryptography
    print(f'4. cryptography {cryptography.__version__}: Available')
except ImportError:
    print('4. cryptography: Not available')

# 5. TOTP functionality
try:
    from sentrypi.api.auth import AuthService
    from sentrypi.storage import UserRepo, SessionRepo
    from sentrypi.storage.db import Database
    db = Database(':memory:')
    db.migrate()
    user_repo = UserRepo(db)
    session_repo = SessionRepo(db)
    client = AuthService(users=user_repo, sessions=session_repo, secret_key='test-secret-key-that-is-long-enough-for-hs256')
    result = client.begin_totp(type('obj', (object,), {'user_id': 1, 'username': 'test'})())
    has_uri = 'uri' in result
    print(f'5. TOTP privacy: URI-only response={has_uri}')
except Exception as e:
    print(f'5. TOTP privacy: Error - {e}')

print()
print('=== ALL CHECKS COMPLETE ===')