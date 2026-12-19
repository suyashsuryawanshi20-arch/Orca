"""Authentication for ORCA Phase 1.5b: PyJWT (15-min HS256) + device-bound refresh tokens + RFC 8628.

- Item 7: Uses PyJWT (`jwt.encode` / `jwt.decode`); secret read from `ORCA_AUTH_SECRET` env var (>= 32 bytes).
- Item 6: 15-minute (900s) access JWTs; opaque device-bound revocable refresh tokens (SHA-256 hashed);
          RFC 8628 device flow with `slow_down` backoff and sliding-window polling rate limiting.
"""

from __future__ import annotations

import hashlib
import os
import secrets
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass
from typing import Literal

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

_bearer = HTTPBearer(auto_error=False)
_USER_CODE_ALPHABET = "BCDFGHJKLMNPQRSTVWXZ23456789"
ACCESS_TOKEN_TTL_SECONDS = 900  # 15 minutes
REFRESH_TOKEN_TTL_SECONDS = 30 * 24 * 3600  # 30 days
MIN_SECRET_BYTES = 32


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _validate_secret(secret: str) -> str:
    if not secret or len(secret.encode("utf-8")) < MIN_SECRET_BYTES:
        raise RuntimeError(f"ORCA_AUTH_SECRET must be set and at least {MIN_SECRET_BYTES} bytes long")
    return secret


def issue_access_token(
    user_id: str,
    secret: str,
    *,
    device_id: str = "default",
    ttl_seconds: int = ACCESS_TOKEN_TTL_SECONDS,
    now: float | None = None,
) -> str:
    if not user_id or not isinstance(user_id, str):
        raise ValueError("user_id must be a non-empty string")
    key = _validate_secret(secret)
    iat = int(now if now is not None else time.time())
    payload = {
        "sub": user_id,
        "did": device_id,
        "iat": iat,
        "exp": iat + ttl_seconds,
        "jti": str(uuid.uuid4()),
        "token_use": "access",
    }
    return jwt.encode(payload, key, algorithm="HS256")


def verify_access_token(token: str, secret: str, now: float | None = None) -> dict[str, object]:
    try:
        key = _validate_secret(secret)
    except RuntimeError as exc:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(exc)) from exc
    options = {
        "require": ["sub", "iat", "exp", "jti", "token_use"],
        "verify_signature": True,
        "verify_exp": now is None,
    }
    try:
        claims = jwt.decode(token, key, algorithms=["HS256"], options=options)
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token expired") from exc
    except jwt.InvalidTokenError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid bearer token") from exc

    if now is not None and int(claims["exp"]) <= int(now):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token expired")
    if claims.get("token_use") != "access":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token type")
    sub = claims.get("sub")
    if not isinstance(sub, str) or not sub.strip():
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing subject claim")
    return claims


def generate_refresh_token() -> tuple[str, str]:
    raw = secrets.token_urlsafe(48)
    return raw, hash_token(raw)


class SlidingWindowRateLimiter:
    """In-memory per-key sliding-window rate limiter for auth endpoints."""

    def __init__(self, max_requests: int = 20, window_seconds: float = 60.0) -> None:
        self._max_requests = max_requests
        self._window_seconds = window_seconds
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def allow(self, key: str, now: float | None = None) -> bool:
        ts = float(now if now is not None else time.time())
        cutoff = ts - self._window_seconds
        with self._lock:
            dq = self._buckets.setdefault(key, deque())
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= self._max_requests:
                return False
            dq.append(ts)
            return True


@dataclass
class _DeviceSession:
    device_code_hash: str
    user_code: str
    device_id: str
    created_at: float
    expires_at: float
    interval: int
    last_polled_at: float | None = None
    status: Literal["pending", "approved", "denied", "consumed"] = "pending"
    approved_user_id: str | None = None


class DeviceFlowStore:
    """RFC 8628 device authorization store with single-use exchange and `slow_down` backoff."""

    def __init__(self, ttl_seconds: int = 300, poll_interval: int = 5) -> None:
        self._lock = threading.Lock()
        self._by_hash: dict[str, _DeviceSession] = {}
        self._by_user_code: dict[str, str] = {}
        self._ttl_seconds = ttl_seconds
        self._poll_interval = poll_interval

    @staticmethod
    def _generate_user_code() -> str:
        raw = "".join(secrets.choice(_USER_CODE_ALPHABET) for _ in range(8))
        return f"{raw[:4]}-{raw[4:]}"

    def start(self, verification_uri: str, device_id: str, now: float | None = None) -> dict[str, object]:
        current = float(now if now is not None else time.time())
        device_code = secrets.token_urlsafe(32)
        code_hash = hash_token(device_code)
        with self._lock:
            user_code = self._generate_user_code()
            while user_code in self._by_user_code:
                user_code = self._generate_user_code()
            session = _DeviceSession(
                device_code_hash=code_hash,
                user_code=user_code,
                device_id=device_id,
                created_at=current,
                expires_at=current + self._ttl_seconds,
                interval=self._poll_interval,
            )
            self._by_hash[code_hash] = session
            self._by_user_code[user_code] = code_hash
        return {
            "device_code": device_code,
            "user_code": user_code,
            "verification_uri": verification_uri,
            "expires_in": self._ttl_seconds,
            "interval": self._poll_interval,
        }

    def lookup(self, user_code: str, now: float | None = None) -> dict[str, object] | None:
        """Return non-secret session metadata so the user can verify device_id & time before approving."""
        current = float(now if now is not None else time.time())
        normalized = user_code.strip().upper()
        with self._lock:
            code_hash = self._by_user_code.get(normalized)
            if not code_hash:
                return None
            session = self._by_hash.get(code_hash)
            if not session or session.expires_at <= current or session.status != "pending":
                return None
            return {
                "user_code": session.user_code,
                "device_id": session.device_id,
                "created_at": session.created_at,
                "expires_at": session.expires_at,
            }

    def decide(self, user_code: str, user_id: str, approve: bool, now: float | None = None) -> bool:
        current = float(now if now is not None else time.time())
        normalized = user_code.strip().upper()
        with self._lock:
            code_hash = self._by_user_code.get(normalized)
            if not code_hash:
                return False
            session = self._by_hash.get(code_hash)
            if not session or session.expires_at <= current or session.status != "pending":
                return False
            if approve:
                session.status = "approved"
                session.approved_user_id = user_id
            else:
                session.status = "denied"
            return True

    def exchange(self, device_code: str, now: float | None = None) -> tuple[str, str]:
        """Validate & consume RFC 8628 device code; returns `(user_id, device_id)`."""
        current = float(now if now is not None else time.time())
        code_hash = hash_token(device_code)
        with self._lock:
            session = self._by_hash.get(code_hash)
            if session is None or session.status == "consumed":
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail={"error": "invalid_grant"},
                )
            if session.expires_at <= current:
                session.status = "consumed"
                self._by_user_code.pop(session.user_code, None)
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail={"error": "expired_token"},
                )
            # RFC 8628 Section 3.5: polling faster than `interval` returns `slow_down` and adds 5s.
            if session.last_polled_at is not None and (current - session.last_polled_at) < session.interval:
                session.interval += 5
                session.last_polled_at = current
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail={"error": "slow_down", "interval": session.interval},
                )
            session.last_polled_at = current
            if session.status == "pending":
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail={"error": "authorization_pending"},
                )
            if session.status == "denied":
                session.status = "consumed"
                self._by_user_code.pop(session.user_code, None)
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail={"error": "access_denied"},
                )
            assert session.approved_user_id is not None
            user_id = session.approved_user_id
            device_id = session.device_id
            session.status = "consumed"
            self._by_user_code.pop(session.user_code, None)
            return user_id, device_id


def get_auth_secret(request: Request) -> str:
    secret = getattr(request.app.state, "auth_secret", None) or os.environ.get("ORCA_AUTH_SECRET", "")
    try:
        return _validate_secret(secret)
    except RuntimeError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(exc),
        ) from exc


def get_current_claims(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> dict[str, object]:
    if credentials is None or credentials.scheme.lower() != "bearer" or not credentials.credentials:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
    secret = get_auth_secret(request)
    return verify_access_token(credentials.credentials, secret)


def get_current_user_id(
    claims: dict[str, object] = Depends(get_current_claims),
) -> str:
    return str(claims["sub"])
