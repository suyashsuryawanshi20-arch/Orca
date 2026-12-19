"""Production OIDC Authorization Code + PKCE (S256) helpers for ORCA Phase 4.

Prepared for plugging in Google Workspace, Microsoft Entra ID, Okta, or Auth0
without ever putting client secrets or long-lived tokens in browser JS or URLs.
"""

from __future__ import annotations

import base64
import hashlib
import secrets
import time
import urllib.parse
from typing import Any


class OidcValidationError(ValueError):
    """Raised when OIDC ID-token claims fail issuer, audience, expiry, or verification checks."""


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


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
    scope: str = "openid email profile",
) -> str:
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
    if expected_nonce is not None and claims.get("nonce") != expected_nonce:
        raise OidcValidationError("OIDC nonce mismatch")
    if claims.get("email_verified") is not True:
        raise OidcValidationError("OIDC email must be verified")
    sub = claims.get("sub")
    if not isinstance(sub, str) or not sub.strip():
        raise OidcValidationError("OIDC subject claim missing")
    return {"sub": sub.strip(), "email": str(claims.get("email", "")).strip().lower()}
