# ORCA Phase 5.1 — OIDC Integration Report

## Status Summary
- **PKCE `S256`, HTTPS/loopback check, `redirect_uri` allow-list, constant-time `state`, single-use replay store (`OidcFlowStore`):** **VERIFIED** (unit/mock tests).
- **`OidcConfig.from_env()` fail-closed env loader & `JwksCache` TTL/rotation refresh:** **VERIFIED** (unit/mock tests in `tests/test_phase51.py`).
- **Live external OIDC provider authorization-code exchange & RS256/ES256 JWKS verification:** **BLOCKED** (no real IdP tenant/credentials available).
- **Local demo sign-in (`POST /v1/auth/session`):** **VERIFIED** (disabled by default; returns `403` when `ORCA_ENABLE_LOCAL_LOGIN=0`, as enforced in `Dockerfile`).

## Controls Checked
- Zero hardcoded client secrets (`ORCA_OIDC_*` strictly environment-driven).
- Fails closed on missing env vars, non-HTTPS remote URLs, mismatched `iss`/`aud`/`nonce`, expired tokens, unverified email (`email_verified != True`), replayed `state`, or unknown signing `kid` after forced refresh.
- Bearer JWT kept in JS memory only (no cookies, no `localStorage`, no tokens in URL query/hash).
- Logout revokes refresh token family (`POST /v1/auth/revoke`).

## Tests Executed
- `test_oidc_pkce_s256_and_claim_validation` (`test_phase4_prod.py`) — PASS
- `test_oidc_redirect_allowlist_https_state_and_mock_replay_defense` (`test_phase5_security.py`) — PASS (explicitly mock)
- `test_oidc_config_from_env_and_jwks_rotation_MOCK` (`test_phase51.py`) — PASS (explicitly mock)
