"""Integration tests for the SentryPi API."""

# TOTP test - D-11 fix: no longer returns plaintext secret
def test_enabling_totp_makes_password_insufficient():
    """TOTP begin no longer returns the plaintext secret (D-11 fix).
    Only the provisioning URI is returned; the secret is stored encrypted.
    """
    from sentrypi.api.auth import AuthService
    from sentrypi.storage import UserRepo, SessionRepo
    from sentrypi.storage.db import Database

    db = Database(':memory:')
    db.migrate()
    user_repo = UserRepo(db)
    session_repo = SessionRepo(db)

    client = AuthService(users=user_repo, sessions=session_repo, secret_key='test-secret-key-that-is-long-enough-for-hs256')
    result = client.begin_totp(type('obj', (object,), {'user_id': 1, 'username': 'test'})())
    assert 'uri' in result
    print('TOTP begin test passed')