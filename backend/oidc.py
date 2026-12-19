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


@dataclass(frozen=True)
class OidcConfig:
    """Environment-driven OIDC configuration (fails closed if missing or non-HTTPS)."""

    issuer: str
    client_id: str
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str
    allowed_redirect_uris: frozenset[str]

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "OidcConfig":
        import os

        source = env if env is not None else dict(os.environ)
        issuer = source.get("ORCA_OIDC_ISSUER", "").strip().rstrip("/")
        client_id = source.get("ORCA_OIDC_CLIENT_ID", "").strip()
        auth_ep = source.get("ORCA_OIDC_AUTH_ENDPOINT", "").strip()
        token_ep = source.get("ORCA_OIDC_TOKEN_ENDPOINT", "").strip()
        jwks_uri = source.get("ORCA_OIDC_JWKS_URI", "").strip()
        raw_redirects = source.get("ORCA_OIDC_REDIRECT_URIS", "").strip()
        redirects = frozenset(r.strip() for r in raw_redirects.split(",") if r.strip())

        if not all((issuer, client_id, auth_ep, token_ep, jwks_uri)) or not redirects:
            raise OidcValidationError("Missing required ORCA_OIDC_* environment variables")
        for label, url in (
            ("issuer", issuer),
            ("authorization_endpoint", auth_ep),
            ("token_endpoint", token_ep),
            ("jwks_uri", jwks_uri),
        ):
            if not _is_https_or_loopback(url):
                raise OidcValidationError(f"OIDC {label} must use HTTPS (or loopback HTTP in local dev)")
        for uri in redirects:
            if not _is_https_or_loopback(uri):
                raise OidcValidationError("All ORCA_OIDC_REDIRECT_URIS must use HTTPS (or loopback HTTP)")
        return cls(
            issuer=issuer,
            client_id=client_id,
            authorization_endpoint=auth_ep,
            token_endpoint=token_ep,
            jwks_uri=jwks_uri,
            allowed_redirect_uris=redirects,
        )


class JwksCache:
    """TTL-cached JWKS lookup with forced refresh on unknown `kid` (supports key rotation)."""

    def __init__(self, fetcher: Any, ttl_seconds: int = 3600) -> None:
        self._fetcher = fetcher
        self._ttl_seconds = ttl_seconds
        self._lock = threading.Lock()
        self._keys_by_kid: dict[str, dict[str, Any]] = {}
        self._fetched_at: float = 0.0

    def _refresh(self, now: float) -> None:
        doc = self._fetcher() or {}
        keys = doc.get("keys", [])
        self._keys_by_kid = {str(k["kid"]): k for k in keys if isinstance(k, dict) and k.get("kid")}
        self._fetched_at = now

    def get_key(self, kid: str, now: float | None = None) -> dict[str, Any]:
        if not kid:
            raise OidcValidationError("OIDC token missing key id (kid)")
        current = float(now if now is not None else time.time())
        with self._lock:
            stale = (current - self._fetched_at) >= self._ttl_seconds
            if stale or not self._keys_by_kid:
                self._refresh(current)
            key = self._keys_by_kid.get(kid)
            if key is None:
                # Key rotation: force one immediate refresh before rejecting.
                self._refresh(current)
                key = self._keys_by_kid.get(kid)
            if key is None:
                raise OidcValidationError(f"Unknown OIDC signing key id: {kid}")
            return dict(key)
