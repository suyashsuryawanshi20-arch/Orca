# ORCA Phase 5 — Authentication Readiness Report

## Control Matrix
| Requirement | Status | Evidence |
| --- | --- | --- |
| PKCE `S256` | **Verified (unit/mock)** | `backend/oidc.py:generate_pkce_pair`, `test_oidc_pkce_s256_and_claim_validation` |
| Issuer, audience, expiry, nonce, `email_verified` | **Verified (unit/mock)** | `backend/oidc.py:validate_oidc_claims`, `test_oidc_pkce_s256_and_claim_validation`, `test_oidc_redirect_allowlist_https_state_and_mock_replay_defense` |
| `state` & `redirect_uri` validation | **Verified (unit/mock)** | `validate_redirect_uri()` allow-list + HTTPS/loopback check; constant-time `verify_state()` |
| Replay prevention (`state` / `nonce` / `device_code` / `refresh_token`) | **Verified (unit/mock)** | `OidcFlowStore` single-use TTL store; `DeviceFlowStore` single-use exchange + `slow_down`; `refresh_tokens` family revocation on reuse |
| Session cookie protection | **Verified (N/A — no cookies used)** | API uses Bearer JWT in `Authorization` header kept in JS memory only (`app/static/app.js`, `console/static/app.js`). If future web OIDC sets cookies, enforce `HttpOnly; Secure; SameSite=Lax`. |
| Fail-closed on auth errors | **Verified** | Missing/invalid/expired tokens return `401`; missing/short `< 32`-byte `ORCA_AUTH_SECRET` raises `RuntimeError` / `500`; `ORCA_ENABLE_LOCAL_LOGIN=0` in `Dockerfile` returns `403` on `/v1/auth/session` and `/v1/demo/seed` |
| No hardcoded client secrets | **Verified** | Pre-commit secret scan passed; `ORCA_AUTH_SECRET` read from environment |
| Real OIDC provider token exchange + JWKS signature verification | **Blocked by external requirements** | Requires live IdP tenant (`client_id`, discovery URL, JWKS endpoint, registered redirect URI) |

## Mock vs. Real Provider Distinction
- **Mock-tested in Phase 5:** `test_oidc_redirect_allowlist_https_state_and_mock_replay_defense` validates PKCE, HTTPS enforcement, `redirect_uri` allow-list, replay rejection, expiry, and mock ID-token claim validation without contacting any external IdP.
- **Not yet tested:** live IdP authorization-code exchange over TLS, RS256/ES256 JWKS key rotation, and real browser redirect callback UX.
