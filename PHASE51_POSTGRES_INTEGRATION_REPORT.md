# ORCA Phase 5.1 — PostgreSQL CRUD Integration Report

## Summary
- **Implementation status:** **IMPLEMENTED BUT NOT VERIFIED (live multi-user CRUD against Postgres)**.
- **Local SQLite path:** **VERIFIED** (`OrcaRepository` remains default for local dev).
- **Live Postgres execution in this environment:** **BLOCKED** (`docker`, `psql`, and `psycopg` are not installed locally).

## What Was Implemented (Task B)
1. **Full `PostgresOrcaRepository` ([backend/pg_repository.py](file:///C:/Users/Netizens/.gemini/antigravity/scratch/orca/backend/pg_repository.py)):**
   - Implements the complete `OrcaRepository` contract: `get_retention_policy`, `set_retention_policy`, `create_refresh_token`, `rotate_refresh_token`, `revoke_refresh_token`, `sync_sources`, `store_extraction`, `import_text_file`, `list_sources`, `list_active_corpus`, `get_source_detail`, `delete_source`, `purge_account`, `purge_expired_extractions`, `purge_expired_audit_events`, `list_audit_events`, `close`.
   - Every tenant method runs inside `PostgresRlsSessionManager.tenant_cursor(user_id)` which verifies `assert_postgres_rls_role(conn)` on first checkout, executes bound `SELECT set_config('app.current_user_id', %s, true)`, explicitly scrubs `set_config('app.current_user_id', '', true)` in `finally`, and rolls back on exception.
   - Enforces UUID-only `audit_events.source_ref` and client-attested `C1b` bounds validation.
2. **Narrow `SECURITY DEFINER` refresh-token owner lookup ([db/001_schema.sql](file:///C:/Users/Netizens/.gemini/antigravity/scratch/orca/db/001_schema.sql)):**
   - Added `lookup_refresh_token_owner(p_token_hash TEXT)` returning `user_id TEXT` only (zero token plaintext) so `POST /v1/auth/refresh` resolves ownership before entering tenant RLS scope.
   - Granted `EXECUTE` to `orca_app`.
3. **Explicit env-based database factory ([backend/app.py](file:///C:/Users/Netizens/.gemini/antigravity/scratch/orca/backend/app.py)):**
   - `ORCA_DB_BACKEND=sqlite` (default) or `ORCA_DB_BACKEND=postgres` (requires `ORCA_POSTGRES_DSN` and `psycopg`, failing closed with `RuntimeError` if missing or unknown).
   - `lifespan` calls `verify_startup_role()` when Postgres is wired.

## Verification Distinction
- **VERIFIED (mock/unit):** `test_db_backend_env_selection_fails_closed`, `test_postgres_repo_contract_role_guard_and_context_scrub_MOCK`, `test_pg_pool_scrubs_tenant_context_even_on_exception`, `test_postgres_rls_role_startup_guard`.
- **VERIFIED (live schema RLS in prior CI run `50486195587`):** `tests/test_postgres_rls.py` with `ORCA_REQUIRE_POSTGRES=1` passed against Postgres 16.
- **BLOCKED (not yet run against live Postgres):** full end-to-end `PostgresOrcaRepository` CRUD + concurrent connection-reuse test against a live Postgres 16 + `PgBouncer` instance.
