"""M12 — authentication and authorisation (FR-19).

Everything the report asks for, with the two corrections the blueprints flag:

* **bcrypt** password hashing, forced change on the seeded account, optional TOTP,
  one-time recovery key, 15-minute JWT, rate limits (file 01 §13.2).
* **OQ-05**: the 15-minute *idle* timeout is implemented here, in the session layer,
  because Flask-Limiter only counts requests per minute. A session that has not been
  touched for the idle window is invalid regardless of its JWT's expiry.

Design notes:

* The JWT carries only a session id and a subject. Every request re-reads the session
  row, so revoking a session takes effect immediately rather than after the token's
  15 minutes expire. There is no server-side token cache to go stale.
* The recovery key is stored as a PBKDF2-HMAC-SHA256 digest with a per-key salt and
  600 000 iterations, and is cleared the moment it is used (``recovery_used``).
* Everything here is deliberately boring and dependency-light: no session cookies
  carrying authority, no "remember me", no refresh tokens with a longer life than the
  session they belong to.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any

import bcrypt
import jwt
import pyotp
from cryptography.fernet import Fernet, InvalidToken

from sentrypi.core.ids import new_id, new_token
from sentrypi.storage.repos import MODE_PREFIX, SessionRepo, UserRepo

log = logging.getLogger(__name__)

PBKDF2_ITERATIONS = 600_000
JWT_ALGORITHM = "HS256"
DEFAULT_USERNAME = "admin"
MODES = ("layman", "pro")  # Home and Professional

# Flask-Limiter strings (FR-19): login is the tightest, remediation is next.
LIMIT_LOGIN = "5 per minute"
LIMIT_REMEDIATION = "10 per minute"
LIMIT_DEFAULT = "30 per minute"

# SSE ticket kind prefix, used to namespace ticket storage keys.
SSE_TICKET_PREFIX = "sse_ticket:"


class AuthError(Exception):
    def __init__(self, message: str, *, status: int = 401, code: str = "unauthorized") -> None:
        self.message = message
        self.status = status
        self.code = code
        super().__init__(message)


@dataclass
class Session:
    session_id: str
    user_id: str
    username: str
    must_change: bool
    totp_enabled: bool
    mode: str = "layman"

    def to_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "user_id": self.user_id,
            "username": self.username,
            "must_change": self.must_change,
            "totp_enabled": self.totp_enabled,
            "mode": self.mode,
        }


def hash_password(password: str) -> str:
    if len(password) < 8:
        raise AuthError("password must be at least 8 characters", status=400, code="weak_password")
    if len(password.encode("utf-8")) > 72 or "\0" in password:
        # bcrypt reads 72 bytes. Taking the rest silently would protect less than it seems to.
        raise AuthError("password must be at most 72 bytes long (72 plain letters)", status=400,
                        code="weak_password")
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode("utf-8")


def verify_password(password: str, stored: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8"), stored.encode("utf-8"))
    except (ValueError, TypeError):
        return False


def hash_recovery_key(key: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", key.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${base64.b64encode(salt).decode()}${base64.b64encode(digest).decode()}"


def verify_recovery_key(key: str, stored: str | None) -> bool:
    if not stored:
        return False
    try:
        _scheme, iterations, salt_b64, digest_b64 = stored.split("$")
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(digest_b64)
        actual = hashlib.pbkdf2_hmac("sha256", key.encode("utf-8"), salt, int(iterations))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(actual, expected)


class AuthService:
    def __init__(
        self,
        users: UserRepo,
        sessions: SessionRepo,
        *,
        secret_key: str,
        access_minutes: int = 15,
        idle_minutes: int = 15,
        settings_repo: Any = None,
        totp_encryption_key: str = "",
        sse_ticket_ttl_s: int = 300,
        sse_ticket_max_uses: int = 1,
    ) -> None:
        self.users = users
        self.sessions = sessions
        self.secret_key = secret_key
        self.access_seconds = access_minutes * 60
        self.idle_seconds = idle_minutes * 60
        self.settings_repo = settings_repo
        self.initial_password: str | None = None
        self._totp_encryption_key = totp_encryption_key
        self._sse_ticket_ttl_s = sse_ticket_ttl_s
        self._sse_ticket_max_uses = sse_ticket_max_uses
        # SSE tickets live in process memory: they are short-lived (minutes), the
        # appliance is a single process, and a restart invalidating them is the safe
        # outcome. ``SessionRepo`` has no key/value API, so the previous code, which
        # wrote them there behind ``hasattr(..., "set")``, silently stored nothing and
        # every ticket was rejected.
        self._sse_tickets: dict[str, dict[str, Any]] = {}
        self._sse_lock = threading.Lock()

    # ------------------------------------------------------------------
    def bootstrap(self, *, initial_password: str | None = None) -> str | None:
        """Create the single appliance account on first boot (AS-03: one account)."""
        if self.users.count() > 0:
            return None
        password = initial_password or secrets.token_urlsafe(9)
        self.initial_password = password
        recovery_key = new_token(20)
        self.users.create(
            DEFAULT_USERNAME,
            hash_password(password),
            must_change=True,
            recovery_hash=hash_recovery_key(recovery_key),
        )
        log.warning(
            "Seeded the appliance account '%s'. The password must be changed at first "
            "login, and is shown once below.",
            DEFAULT_USERNAME,
        )
        # ASCII only: the appliance may run under a C locale or a Windows console
        # whose code page cannot encode box-drawing characters.
        lines = [
            "",
            "  ---------------------------------------------------------------",
            "   SentryPi first-run credentials (must change at first login)",
            f"     username: {DEFAULT_USERNAME}",
            f"     password: {password}",
            "  ---------------------------------------------------------------",
            "",
        ]
        print("\n".join(lines))
        return password

    # ------------------------------------------------------------------
    def login(
        self,
        username: str,
        password: str,
        *,
        totp_code: str | None = None,
        user_agent: str = "",
        remote_addr: str = "",
        replaces: str | None = None,
        now: float | None = None,
    ) -> tuple[str, Session]:
        """Start a session. ``replaces`` is the token this browser held until now, if any."""
        now = now if now is not None else time.time()
        record = self.users.get_by_username(username)
        # Uniform failure message: never reveal whether the username exists.
        if record is None:
            log.info("login failed for unknown user from %s", remote_addr)
            raise AuthError("Invalid username or password")
        if record["locked_until"] and record["locked_until"] > now:
            raise AuthError(
                f"Account locked until {int(record['locked_until'])}", status=423, code="locked"
            )
        if not verify_password(password, record["password_hash"]):
            self.users.record_login(record["user_id"], ok=False)
            attempts = int(record["failed_attempts"]) + 1
            if attempts >= 10:
                self.users.update(record["user_id"], locked_until=now + 900)
            log.info("login failed for %s from %s", username, remote_addr)
            raise AuthError("Invalid username or password")

        if record["totp_enabled"]:
            if not totp_code:
                raise AuthError("Two-factor code required", status=401, code="totp_required")
            if not self._check_totp(record["totp_secret"], totp_code):
                raise AuthError("Invalid two-factor code", code="totp_invalid")

        self.users.record_login(record["user_id"], ok=True)
        session_id = self.sessions.create(
            record["user_id"], ttl_s=max(self.access_seconds, self.idle_seconds),
            user_agent=user_agent, remote_addr=remote_addr,
        )
        self._start_mode(session_id, record["user_id"], replaces)
        session = Session(
            session_id=session_id,
            user_id=record["user_id"],
            username=record["username"],
            must_change=bool(record["must_change"]),
            totp_enabled=bool(record["totp_enabled"]),
            mode=self.mode_of(session_id, record["user_id"]),
        )
        return self._issue_token(session, now), session

    def issue_token(self, session_id: str, *, now: float | None = None) -> str:
        now = now if now is not None else time.time()
        row = self.sessions.get(session_id)
        if row is None:
            raise AuthError("Unknown session")
        user = self.users.get(row["user_id"]) or {}
        session = Session(
            session_id=session_id,
            user_id=row["user_id"],
            username=user.get("username", DEFAULT_USERNAME),
            must_change=bool(user.get("must_change")),
            totp_enabled=bool(user.get("totp_enabled")),
            mode=self.mode_of(session_id, row["user_id"]),
        )
        return self._issue_token(session, now)

    def _issue_token(self, session: Session, now: float) -> str:
        payload = {
            "sub": session.user_id,
            "sid": session.session_id,
            "iat": int(now),
            "exp": int(now + self.access_seconds),
            "jti": new_id("jti-"),
        }
        return jwt.encode(payload, self.secret_key, algorithm=JWT_ALGORITHM)

    # ------------------------------------------------------------------
    # Cookie session helpers
    # ------------------------------------------------------------------
    def session_cookie_value(self, token: str) -> str:
        """Return the cookie value for a session token. Called by the route layer
        to set ``Set-Cookie`` on login and token rotation."""
        return token

    def clear_session_cookie_value(self) -> str:
        """Return an empty value for clearing the session cookie on logout."""
        return ""

    def csrf_token_value(self) -> str:
        """Generate a CSRF token value. Called by the route layer to set the
        ``sentrypi_csrf`` cookie (non-HttpOnly so JS can read it)."""
        return secrets.token_urlsafe(32)

    # ------------------------------------------------------------------
    # TOTP encryption at rest
    # ------------------------------------------------------------------
    def _fernet(self) -> Fernet | None:
        """Lazily build a Fernet instance from the configured encryption key.

        Returns None when no key is configured, meaning TOTP secrets are stored
        plaintext (legacy behavior).
        """
        raw = getattr(self, "_totp_encryption_key", None)
        if not raw:
            return None
        try:
            return Fernet(raw.encode() if isinstance(raw, str) else raw)
        except (ValueError, TypeError):
            log.warning("invalid TOTP encryption key; TOTP secrets stored plaintext")
            return None

    def _encrypt_totp_secret(self, secret: str) -> str:
        """Encrypt a TOTP secret at rest. Returns the Fernet token (base64)."""
        fernet = self._fernet()
        if fernet is None:
            return secret  # legacy: no encryption configured
        return fernet.encrypt(secret.encode()).decode()

    def _decrypt_totp_secret(self, stored: str | None) -> str | None:
        """Decrypt a stored TOTP secret. Handles both encrypted (Fernet) and
        plaintext (legacy) values for safe migration."""
        if not stored:
            return None
        fernet = self._fernet()
        if fernet is None:
            return stored  # legacy: no encryption, return as-is
        try:
            return fernet.decrypt(stored.encode()).decode()
        except (InvalidToken, ValueError):
            # Not a Fernet token: assume legacy plaintext.
            return stored

    # ------------------------------------------------------------------
    # SSE ticket helpers
    # ------------------------------------------------------------------
    def create_sse_ticket(self, session_id: str, *, now: float | None = None) -> str:
        """Create a short-lived, single-use SSE ticket bound to a session.

        Returns an unguessable 256-bit token. The ticket is consumed by the SSE stream
        within ``sse_ticket_ttl_s`` seconds, at most ``sse_ticket_max_uses`` times.
        """
        now = now if now is not None else time.time()
        ticket = new_token(32)
        with self._sse_lock:
            self._purge_sse_tickets(now)
            self._sse_tickets[f"{SSE_TICKET_PREFIX}{ticket}"] = {
                "session_id": session_id,
                "created_at": now,
                "ttl_s": float(self._sse_ticket_ttl_s),
                "uses": 0,
                "max_uses": int(self._sse_ticket_max_uses),
            }
        return ticket

    def consume_sse_ticket(self, ticket: str, *, now: float | None = None) -> str | None:
        """Consume an SSE ticket, returning the bound session_id or None if
        invalid/expired/already used."""
        now = now if now is not None else time.time()
        key = f"{SSE_TICKET_PREFIX}{ticket}"
        with self._sse_lock:
            record = self._sse_tickets.get(key)
            if record is None:
                return None
            if now - record["created_at"] > record["ttl_s"]:
                del self._sse_tickets[key]
                return None  # expired
            record["uses"] += 1
            if record["uses"] >= record["max_uses"]:
                del self._sse_tickets[key]  # used up: it can never be replayed
            return str(record["session_id"])

    def _purge_sse_tickets(self, now: float) -> None:
        """Drop expired tickets so abandoned ones cannot accumulate. Caller holds the lock."""
        stale = [k for k, r in self._sse_tickets.items() if now - r["created_at"] > r["ttl_s"]]
        for key in stale:
            del self._sse_tickets[key]

    # ------------------------------------------------------------------
    def authenticate(self, token: str | None, *, now: float | None = None) -> Session:
        """Validate a bearer token *and* its session, including the idle timeout."""
        now = now if now is not None else time.time()
        if not token:
            raise AuthError("Missing bearer token")
        try:
            payload = jwt.decode(token, self.secret_key, algorithms=[JWT_ALGORITHM])
        except jwt.ExpiredSignatureError as exc:
            raise AuthError("Token expired", code="token_expired") from exc
        except jwt.InvalidTokenError as exc:
            raise AuthError("Invalid token", code="token_invalid") from exc

        row = self.sessions.get(payload.get("sid", ""))
        if row is None:
            raise AuthError("Unknown session", code="session_unknown")
        if row["revoked"]:
            raise AuthError("Session revoked", code="session_revoked")
        # ``expires_ts`` used to be written at login and never read, so the column
        # was decorative. It is the absolute backstop now that ``touch`` slides it
        # forward while the session is in use.
        if now > float(row["expires_ts"]):
            self.sessions.revoke(row["session_id"])
            raise AuthError("Session expired; sign in again", code="session_expired")
        if now - float(row["last_seen_ts"]) > self.idle_seconds:
            # OQ-05: the idle timeout, not the JWT lifetime.
            self.sessions.revoke(row["session_id"])
            raise AuthError(
                f"Signed out after {self.idle_seconds // 60} minutes of inactivity",
                code="session_idle_timeout",
            )
        self.sessions.touch(row["session_id"], extend_s=self.idle_seconds)

        user = self.users.get(row["user_id"])
        if user is None:
            raise AuthError("Unknown user")
        return Session(
            session_id=row["session_id"],
            user_id=row["user_id"],
            username=user["username"],
            must_change=bool(user["must_change"]),
            totp_enabled=bool(user["totp_enabled"]),
            mode=self.mode_of(row["session_id"], row["user_id"]),
        )

    def current_mode(self, session: Session, *, now: float | None = None) -> str | None:
        """The session's display mode now, or None once it has ended.

        For a connection that stays open after it was authenticated. Unlike ``authenticate``
        this is no activity: an open page must not keep its own session alive.
        """
        now = now if now is not None else time.time()
        row = self.sessions.get(session.session_id)
        if (row is None or row["revoked"] or now > float(row["expires_ts"])
                or now - float(row["last_seen_ts"]) > self.idle_seconds):
            return None
        return self.mode_of(session.session_id, session.user_id)

    def require_password_change(self, session: Session, path: str) -> None:
        """T-AU-01: an unchanged default password can reach exactly one endpoint."""
        allowed = {
            "/api/v1/auth/change-password",
            "/api/v1/auth/logout",
            "/api/v1/auth/session",
            "/api/v1/auth/refresh",
            "/api/v1/health",
        }
        if session.must_change and path not in allowed:
            raise AuthError(
                "Password change required before any other action",
                status=403,
                code="password_change_required",
            )

    # ------------------------------------------------------------------
    def change_password(
        self,
        session: Session,
        current: str,
        new_password: str,
        *,
        now: float | None = None,
    ) -> None:
        now = now if now is not None else time.time()
        record = self.users.get(session.user_id)
        if record is None:
            raise AuthError("Unknown user")
        if not verify_password(current, record["password_hash"]):
            raise AuthError("Current password is incorrect", status=403, code="bad_password")
        if verify_password(new_password, record["password_hash"]):
            raise AuthError("New password must differ from the current one", status=400)
        self.users.update(
            session.user_id, password_hash=hash_password(new_password), must_change=0
        )
        # Every *other* session dies with the old password; this one survives so the
        # caller is not signed out by the act of securing the account.
        revoked = self.sessions.revoke_all_except(session.user_id, session.session_id)
        session.must_change = False
        log.info("password changed for %s (%d other session(s) revoked)", session.username, revoked)

    def logout(self, session: Session) -> None:
        self.sessions.revoke(session.session_id)

    def refresh(self, session: Session, *, now: float | None = None) -> str:
        """Issue a fresh 15-minute token for a session that is still alive.

        Without this, an active user was dropped to the login screen every
        ``jwt_access_min`` minutes because the JWT expired even though the idle
        timeout had not been reached.
        """
        now = now if now is not None else time.time()
        return self._issue_token(session, now)

    # ------------------------------------------------------------------
    # TOTP
    # ------------------------------------------------------------------
    def begin_totp(self, session: Session) -> dict[str, str]:
        secret = pyotp.random_base32()
        encrypted = self._encrypt_totp_secret(secret)
        self.users.update(session.user_id, totp_secret=encrypted, totp_enabled=0)
        uri = pyotp.TOTP(secret).provisioning_uri(name=session.username, issuer_name="SentryPi")
        # Return only the URI; the secret is stored encrypted and never sent to the client.
        return {"uri": uri}

    def confirm_totp(self, session: Session, code: str) -> None:
        record = self.users.get(session.user_id)
        if record is None or not record["totp_secret"]:
            raise AuthError("Start two-factor setup first", status=400)
        secret = self._decrypt_totp_secret(record["totp_secret"])
        if not self._check_totp(secret, code):
            raise AuthError("Invalid two-factor code", status=400, code="totp_invalid")
        self.users.update(session.user_id, totp_enabled=1)
        session.totp_enabled = True

    def verify_password(self, session: Session, password: str) -> None:
        """Re-check the signed-in user's password before a step that cannot be undone."""
        record = self.users.get(session.user_id)
        if record is None or not verify_password(password, record["password_hash"]):
            raise AuthError("Password is incorrect", status=403, code="bad_password")

    def disable_totp(self, session: Session, password: str) -> None:
        record = self.users.get(session.user_id)
        if record is None or not verify_password(password, record["password_hash"]):
            raise AuthError("Password is incorrect", status=403)
        self.users.update(session.user_id, totp_enabled=0, totp_secret=None)
        session.totp_enabled = False

    @staticmethod
    def _check_totp(secret: str | None, code: str) -> bool:
        if not secret or not code:
            return False
        # valid_window=1 tolerates one 30-second step of clock drift either way.
        return bool(pyotp.TOTP(secret).verify(code.strip().replace(" ", ""), valid_window=1))

    # ------------------------------------------------------------------
    # recovery key
    # ------------------------------------------------------------------
    def use_recovery_key(self, key: str, *, now: float | None = None) -> str:
        """T-AU-04: bypasses MFA, forces a reset, and is single-use."""
        now = now if now is not None else time.time()
        record = self.users.get_by_username(DEFAULT_USERNAME)
        if record is None:
            log.warning("recovery key rejected")
            raise AuthError("Invalid recovery key", code="recovery_invalid")
        # Check consumption before the hash: using the key clears it, so a spent key
        # would otherwise always report "invalid" and the owner would never learn
        # that it *was* valid and is now consumed (T-AU-04).
        if record["recovery_used"]:
            raise AuthError(
                "This recovery key has already been used", status=400, code="recovery_used"
            )
        if not verify_recovery_key(key.strip(), record["recovery_hash"]):
            log.warning("recovery key rejected")
            raise AuthError("Invalid recovery key", code="recovery_invalid")

        temporary = new_token(12)
        self.users.update(
            record["user_id"],
            password_hash=hash_password(temporary),
            must_change=1,
            totp_enabled=0,
            totp_secret=None,
            recovery_used=1,
            recovery_hash=None,
        )
        self.sessions.revoke_all(record["user_id"])
        log.warning("recovery key used; two-factor disabled and password reset forced")
        return temporary

    def regenerate_recovery_key(self, session: Session, password: str) -> str:
        record = self.users.get(session.user_id)
        if record is None or not verify_password(password, record["password_hash"]):
            raise AuthError("Password is incorrect", status=403)
        key = new_token(20)
        self.users.update(
            session.user_id, recovery_hash=hash_recovery_key(key), recovery_used=0
        )
        return key

    # ------------------------------------------------------------------
    # Home / Professional (FR-17: per session, not per user and not global)
    # ------------------------------------------------------------------
    def mode_of(self, session_id: str, user_id: str) -> str:
        """What this session shows. It decides which details are sent, never what is permitted."""
        if self.settings_repo is None:
            return "layman"
        mode = self.settings_repo.get(f"{MODE_PREFIX}{session_id}")
        if mode is None:
            # Signed in before modes were kept per session: what the account showed then.
            mode = self.settings_repo.get(f"mode:{user_id}")
        return mode if mode in MODES else "layman"

    def _start_mode(self, session_id: str, user_id: str, replaces: str | None) -> None:
        """A new session starts in the mode chosen at setup, or in Home.

        A browser that signs in again without having signed out, normally after the idle timeout,
        goes on in the mode it had. Its earlier session ends: the cookie is overwritten, so that
        session could only live on in a tab whose requests already belong to the new one.
        """
        if self.settings_repo is None:
            return
        earlier = self._session_of(replaces, user_id)
        if earlier is not None:
            mode: Any = self.mode_of(earlier, user_id)
            self.sessions.revoke(earlier)
        else:
            state = self.settings_repo.get("onboarding")
            mode = state.get("default_mode") if isinstance(state, dict) else None
        self.sessions.forget_old_modes()
        self.settings_repo.set(f"{MODE_PREFIX}{session_id}", mode if mode in MODES else "layman")

    def _session_of(self, token: str | None, user_id: str) -> str | None:
        """The session a token was issued for, also when it has expired. Nothing is granted by it."""
        try:
            payload = jwt.decode(token or "", self.secret_key, algorithms=[JWT_ALGORITHM],
                                 options={"verify_exp": False})
        except jwt.InvalidTokenError:
            return None
        row = self.sessions.get(str(payload.get("sid", "")))
        return row["session_id"] if row is not None and row["user_id"] == user_id else None

    def set_mode(self, session: Session, mode: str) -> str:
        if mode not in MODES:
            raise AuthError("mode must be 'layman' or 'pro'", status=400)
        if self.settings_repo is not None:
            self.settings_repo.set(f"{MODE_PREFIX}{session.session_id}", mode)
        session.mode = mode
        return mode


def bearer_token(header_value: str | None) -> str | None:
    if not header_value:
        return None
    parts = header_value.split()
    if len(parts) == 2 and parts[0].lower() == "bearer":
        return parts[1]
    return None
