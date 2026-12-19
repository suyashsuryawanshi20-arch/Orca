# ORCA Phase 5.2 — Live PostgreSQL Verification

## Local Environment Status
- Native PostgreSQL (`psql`): **MISSING**
- Docker Desktop (`docker`): **MISSING**
- `psycopg`: **MISSING**
- **Local live Postgres execution:** **BLOCKED**

## Live Tests Added for CI (`tests/test_postgres_rls.py`)
All 4 tests execute against **real PostgreSQL 16 Alpine** in GitHub Actions (`backend-and-postgres-rls` job with `ORCA_REQUIRE_POSTGRES=1`, so missing Postgres **fails** CI rather than skipping):
1. `test_startup_role_guard_passes_under_orca_app` — asserts `current_user == 'orca_app'`, `rolsuper = false`, `rolbypassrls = false`.
2. `test_rls_isolates_user_b_from_user_a_including_negative_cases` — tests never-set (`NULL`), post-reset (`''`), cross-user `SELECT`/`UPDATE`/`DELETE`/`INSERT WITH CHECK`, and empty/whitespace `user_id` rejection.
3. `test_per_user_retention_loop_purges_both_users_without_bypassrls` — reads user IDs via `list_retention_user_ids()` and purges each user in its own transaction.
4. `test_postgres_orca_repository_full_crud_concurrency_and_token_lookup` *(added in Phase 5.2)* — tests `PostgresOrcaRepository` directly under `orca_app`: retention CRUD, source sync, extraction create/retrieve, cross-user `get_source_detail` returning `None`, cross-user `delete_source` returning `False`, refresh token creation + `lookup_refresh_token_owner` + rotation + reuse family revocation, **4-thread concurrent isolation**, plain-text file import, delete, and audit events.

## Status Summary
- Prior schema RLS CI run (`4010dd8`, run `50486195587`): **VERIFIED** (green).
- New full `PostgresOrcaRepository` CRUD + concurrency live test: **IMPLEMENTED BUT NOT VERIFIED** (queued for the Phase 5.2 GitHub Actions run).
- Local live Postgres execution: **BLOCKED** (no native Postgres/Docker/`psycopg` installed on this Windows host).
