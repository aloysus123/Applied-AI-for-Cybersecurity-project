"""
Authentication, password hashing (bcrypt), and signed session tokens.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path
from typing import Any, Optional

import bcrypt

SESSION_COOKIE_NAME = "sentinelcode_session"
DEFAULT_SESSION_TTL_SECONDS = 60 * 60 * 24 * 7  # 7 days

_AI_SCANNER_ROOT = Path(__file__).resolve().parents[2]
_SECRET_FILE = _AI_SCANNER_ROOT / "data" / ".session_secret"
_CACHED_SECRET: Optional[bytes] = None


def _get_signing_secret() -> bytes:
    """
    Resolve the HMAC signing secret from SENTINEL_SECRET_KEY or a persisted
    local random key file inside `ai_scanner/data/.session_secret`.
    """
    global _CACHED_SECRET
    env_secret = os.environ.get("SENTINEL_SECRET_KEY", "").strip()
    if env_secret:
        return env_secret.encode("utf-8")

    if _CACHED_SECRET is not None:
        return _CACHED_SECRET

    try:
        _SECRET_FILE.parent.mkdir(parents=True, exist_ok=True)
        if _SECRET_FILE.is_file():
            raw = _SECRET_FILE.read_text(encoding="utf-8").strip()
            if len(raw) >= 32:
                _CACHED_SECRET = raw.encode("utf-8")
                return _CACHED_SECRET
        generated = secrets.token_hex(32)
        _SECRET_FILE.write_text(generated, encoding="utf-8")
        try:
            os.chmod(_SECRET_FILE, 0o600)
        except OSError:
            pass
        _CACHED_SECRET = generated.encode("utf-8")
        return _CACHED_SECRET
    except OSError:
        _CACHED_SECRET = secrets.token_bytes(32)
        return _CACHED_SECRET


def hash_password(password: str) -> str:
    """Hash a plaintext password using bcrypt with a random salt."""
    if not password or len(password) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    if len(password.encode("utf-8")) > 72:
        raise ValueError("Password must be at most 72 bytes.")
    hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12))
    return hashed.decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored bcrypt hash."""
    if not password or not password_hash:
        return False
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
    except (ValueError, TypeError):
        return False


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode((data + padding).encode("ascii"))


def create_session_token(
    user_id: int,
    role: str = "developer",
    ttl_seconds: int = DEFAULT_SESSION_TTL_SECONDS,
) -> str:
    """Create a signed HMAC-SHA256 session token containing user_id, role, and expiry."""
    now = int(time.time())
    payload = {
        "uid": int(user_id),
        "role": str(role),
        "iat": now,
        "exp": now + max(60, int(ttl_seconds)),
    }
    encoded_payload = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    sig = hmac.new(
        _get_signing_secret(),
        encoded_payload.encode("ascii"),
        hashlib.sha256,
    ).digest()
    return f"{encoded_payload}.{_b64url_encode(sig)}"


def verify_session_token(token: Optional[str]) -> Optional[dict[str, Any]]:
    """Verify token signature and expiration. Returns payload dict or None."""
    if not token or "." not in token:
        return None
    parts = token.split(".", 1)
    if len(parts) != 2:
        return None
    encoded_payload, encoded_sig = parts
    try:
        expected_sig = hmac.new(
            _get_signing_secret(),
            encoded_payload.encode("ascii"),
            hashlib.sha256,
        ).digest()
        provided_sig = _b64url_decode(encoded_sig)
        if not hmac.compare_digest(expected_sig, provided_sig):
            return None
        payload = json.loads(_b64url_decode(encoded_payload).decode("utf-8"))
        if not isinstance(payload, dict):
            return None
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        if "uid" not in payload:
            return None
        return payload
    except Exception:
        return None
