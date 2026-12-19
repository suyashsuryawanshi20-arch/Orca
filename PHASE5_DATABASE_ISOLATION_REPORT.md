# ORCA Phase 5 — Database Isolation Report

## Architecture & Review (`backend/pg_repository.py` + `db/001_schema.sql`)
- **All 7 tenant tables enforce `ENABLE` + `FORCE ROW LEVEL SECURITY`:** `user_retention_policies`, `refresh_tokens`, `sources`, `source_grants`, `extractions`, `spans`, `audit_events`.
- **Policy expression:** `user_id = NULLIF(current_setting('app.current_user_id', true), '')` for both `USING` and `WITH CHECK` — fails closed for both never-set (`NULL`) and post-reset (`''`).
- **Schema guard against empty tenant IDs:** `CHECK (btrim(user_id) <> '')` (Postgres) and `CHECK (trim(user_id) <> '')` (SQLite) on all 7 tables.
- **Non-superuser, non-owner, `NOBYPASSRLS` role:** `orca_app` defined in `db/001_schema.sql`; `GRANT orca_app TO ...` kept out of production migrations and run only in CI setup.
- **Startup & checkout guard:** `assert_postgres_rls_role(conn)` wired into FastAPI `lifespan` (`backend/app.py`) AND `PostgresRlsSessionManager.verify_startup_role()` / `tenant_cursor()` (`backend/pg_repository.py`). Rejects `rolsuper=True`, `rolbypassrls=True`, or `owns_sources=True`.
- **Pool-leak prevention (Phase 5 fix):** `PostgresRlsSessionManager.tenant_cursor()` now scrubs `app.current_user_id` back to `''` inside a `finally` block AND rolls back on exception before closing/returning the connection (`test_pg_pool_scrubs_tenant_context_even_on_exception`).

## Verification Status
| Check | Status | Evidence |
| --- | --- | --- |
| App-level `WHERE user_id = ?` scoping + `404` IDOR | **Verified (SQLite)** | `test_T4_idor_returns_404_not_403_using_S6`, `test_list_sources_requires_auth_and_isolates_users`, `test_sql_injection_payloads_cannot_bypass_user_scoping` |
| Empty / whitespace `user_id` rejected | **Verified (SQLite)** | `test_empty_and_whitespace_user_id_rejected_by_schema_check` |
| Startup guard rejects superuser / `BYPASSRLS` / owner | **Verified (mock cursor)** | `test_postgres_rls_role_startup_guard` |
| Pool context scrub on exception | **Verified (mock cursor)** | `test_pg_pool_scrubs_tenant_context_even_on_exception` |
| Live Postgres RLS (`SELECT`, `UPDATE`, `DELETE`, `INSERT WITH CHECK`, unset `NULL`, reset `''`, per-user retention loop) | **Verified in CI (run `50486195587`) / Skipped locally** | `tests/test_postgres_rls.py` with `ORCA_REQUIRE_POSTGRES=1` in `.github/workflows/phase15b-ci.yml`. Local machine lacks Docker/Postgres/`psycopg`. |
| Production `PgBouncer` / connection pooler soak test | **Blocked by external requirements** | Requires staging Postgres + pooler infrastructure |

## Residual Risk
Backend routes in `backend/app.py` currently wire the `OrcaRepository` SQLite class for local runs; swapping runtime persistence to full Postgres CRUD using `PostgresRlsSessionManager` is required before deploying multi-user production traffic.
