"""Production OIDC Authorization Code + PKCE (S256) helpers & replay store (ORCA Phase 5).

Prepared for plugging in Google Workspace, Microsoft Entra ID, Okta, or Auth0
without ever putting client secrets or long-lived tokens in browser JS or URLs.
No fake provider integration is included; tests use an explicit mock harness.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import threading
import time
import urllib.parse
from dataclasses import dataclass
from typing import Any


class OidcValidationError(ValueError):
    """Raised when OIDC parameters or ID-token claims fail security checks."""


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _is_https_or_loopback(url: str) -> bool:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme == "https" and bool(parsed.netloc):
        return True
    if parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "localhost", "::1"}:
        return True
    return False


def validate_redirect_uri(redirect_uri: str, allowed_redirect_uris: set[str] | frozenset[str]) -> str:
    """Strictly allow-list redirect URIs and forbid non-TLS remote destinations."""
    if not _is_https_or_loopback(redirect_uri):
        raise OidcValidationError("OIDC redirect_uri must use HTTPS (or loopback HTTP in local dev)")
    if redirect_uri not in allowed_redirect_uris:
        raise OidcValidationError("OIDC redirect_uri is not in the configured allow-list")
    return redirect_uri


def verify_state(expected_state: str, received_state: str) -> bool:
    """Constant-time CSRF `state` verification."""
    if not expected_state or not received_state:
        return False
    return hmac.compare_digest(expected_state.encode("utf-8"), received_state.encode("utf-8"))


def generate_pkce_pair() -> tuple[str, str]:
    """Return `(code_verifier, code_challenge)` using RFC 7636 S256."""
    verifier = _b64url(secrets.token_bytes(32))
    challenge = _b64url(hashlib.sha256(verifier.encode("ascii")).digest())
    return verifier, challenge


def build_authorize_url(
    *,
    authorization_endpoint: str,
    client_id: str,
    redirect_uri: str,
    state: str,
    code_challenge: str,
    nonce: str,
    allowed_redirect_uris: set[str] | frozenset[str] | None = None,
    scope: str = "openid email profile",
) -> str:
    if not _is_https_or_loopback(authorization_endpoint):
        raise OidcValidationError("OIDC authorization_endpoint must use HTTPS (or loopback HTTP in local dev)")
    if allowed_redirect_uris is not None:
        validate_redirect_uri(redirect_uri, allowed_redirect_uris)
    elif not _is_https_or_loopback(redirect_uri):
        raise OidcValidationError("OIDC redirect_uri must use HTTPS (or loopback HTTP in local dev)")
    if not state or not nonce or not code_challenge or not client_id:
        raise OidcValidationError("client_id, state, nonce, and code_challenge are required")
    params = {
        "response_type": "code",
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": scope,
        "state": state,
        "nonce": nonce,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
    }
    return f"{authorization_endpoint}?{urllib.parse.urlencode(params)}"


@dataclass
class _PendingOidcFlow:
    state_hash: str
    nonce: str
    code_verifier: str
    redirect_uri: str
    expires_at: float
    consumed: bool = False


class OidcFlowStore:
    """Single-use, TTL-limited store preventing CSRF `state` & `nonce` replay attacks."""

    def __init__(self, ttl_seconds: int = 300) -> None:
        self._ttl_seconds = ttl_seconds
        self._lock = threading.Lock()
        self._flows: dict[str, _PendingOidcFlow] = {}

    @staticmethod
    def _hash_state(state: str) -> str:
        return hashlib.sha256(state.encode("utf-8")).hexdigest()

    def create(self, redirect_uri: str, allowed_redirect_uris: set[str] | frozenset[str], now: float | None = None) -> dict[str, str]:
        validate_redirect_uri(redirect_uri, allowed_redirect_uris)
        current = float(now if now is not None else time.time())
        state = _b64url(secrets.token_bytes(32))
        nonce = _b64url(secrets.token_bytes(32))
        verifier, challenge = generate_pkce_pair()
        sh = self._hash_state(state)
        with self._lock:
            self._flows[sh] = _PendingOidcFlow(
                state_hash=sh,
                nonce=nonce,
                code_verifier=verifier,
                redirect_uri=redirect_uri,
                expires_at=current + self._ttl_seconds,
            )
        return {
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "redirect_uri": redirect_uri,
        }

    def consume(self, state: str, redirect_uri: str, now: float | None = None) -> dict[str, str]:
        if not state:
            raise OidcValidationError("OIDC state missing")
        current = float(now if now is not None else time.time())
        sh = self._hash_state(state)
        with self._lock:
            flow = self._flows.get(sh)
            if flow is None or flow.consumed:
                raise OidcValidationError("OIDC state invalid or already consumed (replay rejected)")
            if not hmac.compare_digest(flow.state_hash, sh):
                raise OidcValidationError("OIDC state mismatch")
            if flow.expires_at <= current:
                flow.consumed = True
                raise OidcValidationError("OIDC flow expired")
            if flow.redirect_uri != redirect_uri:
                flow.consumed = True
                raise OidcValidationError("OIDC redirect_uri mismatch")
            flow.consumed = True
            return {
                "nonce": flow.nonce,
                "code_verifier": flow.code_verifier,
                "redirect_uri": flow.redirect_uri,
            }


def validate_oidc_claims(
    claims: dict[str, Any],
    *,
    expected_issuer: str,
    expected_audience: str,
    expected_nonce: str | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Validate decoded OIDC ID-token claims strictly (fail-closed)."""
    current = float(now if now is not None else time.time())
    if claims.get("iss") != expected_issuer:
        raise OidcValidationError("OIDC issuer mismatch")
    aud = claims.get("aud")
    if isinstance(aud, list):
        if expected_audience not in aud:
            raise OidcValidationError("OIDC audience mismatch")
    elif aud != expected_audience:
        raise OidcValidationError("OIDC audience mismatch")
    exp = claims.get("exp")
    if not isinstance(exp, (int, float)) or float(exp) <= current:
        raise OidcValidationError("OIDC token expired")
    if expected_nonce is not None and not hmac.compare_digest(
        str(claims.get("nonce", "")), expected_nonce
    ):
        raise OidcValidationError("OIDC nonce mismatch")
    if claims.get("email_verified") is not True:
        raise OidcValidationError("OIDC email must be verified")
    sub = claims.get("sub")
    if not isinstance(sub, str) or not sub.strip():
        raise OidcValidationError("OIDC subject claim missing")
    return {"sub": sub.strip(), "email": str(claims.get("email", "")).strip().lower()}
