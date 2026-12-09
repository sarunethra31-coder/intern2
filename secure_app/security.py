import hmac
import logging
import re
import secrets
import time
from collections import defaultdict
from pathlib import Path

from secure_app.db import get_connection

security_logger = logging.getLogger("secure_app.audit")

SAFE_FILENAME_RE = re.compile(r"^[a-zA-Z0-9_.-]+$")
USERNAME_RE = re.compile(r"^[a-zA-Z0-9_.-]{3,32}$")


def validate_username(username: str) -> tuple[bool, str | None]:
    """Validate username length and allowed characters."""
    if not USERNAME_RE.fullmatch(username):
        return False, "Username must be 3-32 characters (letters, numbers, _, ., or -)."
    return True, None


class LoginRateLimiter:
    """In-memory sliding-window rate limiter for authentication attempts."""

    def __init__(self, max_attempts: int = 5, window_seconds: int = 300):
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._failures: dict[str, list[float]] = defaultdict(list)

    def _prune(self, key: str, now: float) -> None:
        cutoff = now - self.window_seconds
        self._failures[key] = [ts for ts in self._failures[key] if ts > cutoff]

    def is_blocked(self, key: str) -> bool:
        now = time.monotonic()
        self._prune(key, now)
        return len(self._failures[key]) >= self.max_attempts

    def record_failure(self, key: str) -> None:
        now = time.monotonic()
        self._prune(key, now)
        self._failures[key].append(now)

    def reset(self, key: str) -> None:
        self._failures.pop(key, None)


def validate_password_strength(password: str) -> tuple[bool, str | None]:
    """Enforce baseline password complexity policy."""
    if len(password) < 10:
        return False, "Password must be at least 10 characters long."
    if not re.search(r"[A-Z]", password):
        return False, "Password must include at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return False, "Password must include at least one lowercase letter."
    if not re.search(r"\d", password):
        return False, "Password must include at least one digit."
    if not re.search(r"[^A-Za-z0-9]", password):
        return False, "Password must include at least one special character."
    return True, None


def get_or_create_csrf_token(session_obj: dict) -> str:
    token = session_obj.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session_obj["_csrf_token"] = token
    return token


def verify_csrf_token(session_obj: dict, submitted_token: str | None) -> bool:
    expected = session_obj.get("_csrf_token")
    if not expected or not submitted_token:
        return False
    return hmac.compare_digest(expected, submitted_token)


def resolve_safe_receipt_path(receipts_dir: str, filename: str) -> Path | None:
    """Resolve a receipt path safely inside receipts_dir, rejecting traversal attempts."""
    if not filename or not SAFE_FILENAME_RE.fullmatch(filename):
        return None
    base_dir = Path(receipts_dir).resolve()
    candidate = (base_dir / filename).resolve()
    if not candidate.is_relative_to(base_dir) or not candidate.is_file():
        return None
    return candidate


def escape_like_term(term: str) -> str:
    """Escape SQL LIKE wildcards before binding as a parameter."""
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def record_audit_event(
    db_path: str,
    event_type: str,
    username: str | None,
    ip_address: str | None,
    detail: str,
) -> None:
    """Persist structured security audit events to SQLite and standard logging."""
    security_logger.info(
        "event=%s user=%s ip=%s detail=%s",
        event_type,
        username or "anonymous",
        ip_address or "unknown",
        detail,
    )
    conn = get_connection(db_path)
    try:
        conn.execute(
            "INSERT INTO security_audit_logs (event_type, username, ip_address, detail) "
            "VALUES (?, ?, ?, ?)",
            (event_type, username, ip_address, detail),
        )
        conn.commit()
    finally:
        conn.close()

