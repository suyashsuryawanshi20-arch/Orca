# ORCA Phase 5.2 — Live OIDC Provider Verification

## Status: **BLOCKED** (real external IdP credentials unavailable)

## What Is Verified (Mock / Unit Only — NOT Live Provider)
- PKCE `S256` generation & challenge verification — **VERIFIED** (unit test).
- HTTPS / loopback enforcement & `redirect_uri` allow-list — **VERIFIED** (unit test).
- Constant-time CSRF `state` verification & single-use `OidcFlowStore` replay defense — **VERIFIED** (mock test).
- `OidcConfig.from_env()` fail-closed env validation — **VERIFIED** (unit test).
- `JwksCache` TTL cache & forced refresh on unknown `kid` (key rotation) — **VERIFIED** (mock test).
- `validate_oidc_claims()` (`iss`, `aud`, `exp`, `nonce`, `email_verified=True`) — **VERIFIED** (mock test).
- Local demo sign-in disabled when `ORCA_ENABLE_LOCAL_LOGIN=0` (`403`) — **VERIFIED**.

## What Remains Blocked (Requires Real Auth0 / Keycloak / Entra / Google Dev Tenant)
1. Live browser authorization redirect over TLS.
2. Live authorization-code exchange at provider token endpoint.
3. Live JWKS fetch and RS256/ES256 ID-token signature verification.
4. Live key rotation test against real rotating JWKS endpoint.
5. Real session expiration & IdP-side logout verification.

See [PHASE51_OIDC_PROVIDER_SETUP.md](file:///C:/Users/Netizens/.gemini/antigravity/scratch/orca/PHASE51_OIDC_PROVIDER_SETUP.md) and [deploy/.env.staging.example](file:///C:/Users/Netizens/.gemini/antigravity/scratch/orca/deploy/.env.staging.example) for exact environment variable setup.
