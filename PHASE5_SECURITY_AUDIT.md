# ORCA Phase 5 — Security Audit

**Baseline commit before Phase 5:** `3f52591`  
**Audit scope:** Auth, authorization, multi-user isolation, Postgres RLS, SQLi, CSRF, XSS, SSRF, CORS, secrets, tokens, input/file handling, rate limiting, logging, prompt injection, LLM verification, desktop capture permissions.  
**Read-only boundary:** Preserved (`C11`). Zero Phase 6 action execution or unrestricted LLM tool access introduced.

## Domain Status Summary
| Domain | Status | Evidence / Key Finding |
| --- | --- | --- |
| Auth & session management | **Partially verified** | PyJWT 15-min HS256 (`backend/auth.py`), rotating device-bound refresh tokens, RFC 8628 `slow_down` + lookup + rate limit, OIDC PKCE `S256` (`backend/oidc.py`). Live IdP integration **Blocked by external requirements**. |
| Authorization boundaries | **Verified (SQLite) / Verified (CI Postgres)** | `sources` is auth unit (`C12`); cross-user access returns `404` (`test_T4_idor_returns_404_not_403_using_S6`). |
| Multi-user DB isolation & RLS | **Partially verified** | Local tests run SQLite (`WHERE user_id = ?`); Postgres `FORCE ROW LEVEL SECURITY` under `orca_app` passed in CI run `50486195587` (`db/001_schema.sql`), skipped locally (no Postgres/Docker). |
| SQL injection | **Verified** | Zero f-string/interpolated SQL (`execute(f"...")` scan = 0 hits). All queries use bound parameters; verified by `test_sql_injection_payloads_cannot_bypass_user_scoping`. |
| CSRF | **Verified** | API uses Bearer JWT in `Authorization` header (no cookie-based session auth). OIDC `state` verified constant-time via `verify_state()` and single-use `OidcFlowStore`. |
| XSS | **Partially verified** | Strict CSP (`default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`) on `/`, `/console`, and `/app/static/*`; inert `createElement`/`textContent` rendering; `ci_grep_gate.py` bans `.innerHTML`/`.outerHTML`/`eval(`/etc. Live manual DevTools browser smoke test remains **Not verified**. |
| SSRF | **Verified** | Backend makes zero user-controlled outbound HTTP calls (`httpx`/`urllib`/`requests` absent from route handlers). Extension `popup.js` hardened to allow only `https://` or loopback `http://127.0.0.1` / `localhost`. |
| CORS | **Verified** | No `CORSMiddleware` / wildcard `Access-Control-Allow-Origin` configured (same-origin default). Verified by `test_global_security_headers_no_wildcard_cors_and_hsts_opt_in`. |
| Secrets management | **Verified (local repo)** | Zero real secrets committed; `ORCA_AUTH_SECRET` loaded from env and fails closed if `< 32` bytes. Production KMS/Secret Manager **Blocked by external requirements**. |
| Input & file handling | **Verified** | Pydantic `extra="forbid"` rejects raw image payloads (`D2`). Office parser (`backend/office_parser.py`) is in-memory only, rejects macros (`.xlsm`/`.docm`/`vbaProject.bin`), XXE (`DOCTYPE`/`ENTITY`), zip-bombs (5 MB / 25 MB / 500 entries), and path traversal. |
| API rate limiting | **Verified (in-memory)** | `SlidingWindowRateLimiter` on `/v1/auth/session`, `/v1/auth/device/code`, `/v1/auth/device/lookup`, `/v1/auth/device/verify`, `/v1/auth/device/token`, and `/v1/ask`. Distributed Redis rate limiting **Not verified**. |
| Logging & sensitive-data exposure | **Verified** | **Fixed in Phase 5:** expanded `forbidden_keys` in `backend/security.py` to strip `authorization`, `token`, `access_token`, `refresh_token`, `device_code`, `user_code`, `password`, `secret`, `api_key`, `email`, `title`, `quote`. Verified by `test_logger_redacts_secrets_tokens_emails_titles_and_content`. |
| Prompt injection & untrusted content | **Verified** | All source text wrapped in `<untrusted_content>` with embedded delimiter tags escaped (`backend/security.py`); injection phrases flagged (`backend/qa.py`); zero tools/actions exist. |
| LLM output verification | **Verified (mock callable)** | `verify_llm_citations()` drops non-verbatim quotes and fails closed to deterministic extractive answer (`test_llm_citation_verifier_and_fail_closed_fallback`). Live LLM provider **Blocked by external requirements**. |
| Desktop capture permissions | **Partially verified** | Rust source compiled & unit-tested on `windows-latest` CI; hardened in Phase 5 with `MapGuard` RAII `Unmap`, `checked_mul`, `MAX_FRAME_BYTES` (64 MiB), and `RowPitch >= row_bytes`. Interactive Notepad test **Blocked by external requirements**. |

## Phase 5 Fixes Applied
1. `backend/oidc.py` — added HTTPS/loopback check, `redirect_uri` allow-list, constant-time `verify_state()`, and single-use `OidcFlowStore` (replay defense).
2. `backend/pg_repository.py` — added per-checkout role check fallback and explicit `set_config('app.current_user_id', '', true)` scrub in `finally`.
3. `backend/security.py` — expanded `log_security_event()` redaction list for secrets, tokens, emails, titles, and quotes.
4. `backend/app.py` — added global security headers middleware (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, opt-in `ORCA_ENABLE_HSTS=1`) + rate limiting on `/v1/auth/session` and `/v1/ask`.
5. `companion/src-tauri/src/capture_window.rs` — added `MapGuard` RAII `Unmap`, `checked_mul` overflow checks, 64 MiB frame cap, and `pitch >= row_bytes` validation.
6. `extension/popup.js` — added `isAllowedBackendUrl()` blocking non-TLS remote HTTP URLs.
7. `.github/workflows/phase15b-ci.yml` — added `security-audit` job (`bandit`, strict `pip-audit` with zero `|| true`, Docker build & non-root user check, `test_phase5_security.py`).

## Executed Verification Evidence
```text
JS_OK: app/static/app.js
JS_OK: console/static/app.js
JS_OK: extension/popup.js
CI GREP GATE PASSED: 0 matches across 25 forbidden patterns, 6 console static bans, and 8 allow-listed capture APIs (allow-list: ['companion/src-tauri/src/capture_window.rs']).
Ran 41 tests in 3.853s
OK (skipped=3)
```
*(3 skipped locally: `tests/test_postgres_rls.py` requires live Postgres via `ORCA_POSTGRES_DSN` + `psycopg`.)*
