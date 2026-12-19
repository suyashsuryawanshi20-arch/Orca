# ORCA Phase 5.1 — Staging Infrastructure Readiness Report

> **Safety notice:** Do not expose `http://127.0.0.1:8765/` publicly or deploy without explicit authorization.

## Templates Created in Phase 5.1
- [deploy/Caddyfile.staging](file:///C:/Users/Netizens/.gemini/antigravity/scratch/orca/deploy/Caddyfile.staging) — automatic TLS 1.3 reverse proxy, HSTS, `nosniff`, `DENY`, `no-referrer`, health probe `/readyz`.
- [deploy/pgbouncer.ini.example](file:///C:/Users/Netizens/.gemini/antigravity/scratch/orca/deploy/pgbouncer.ini.example) — transaction-mode pooling safe with transaction-local `set_config(..., true)` + explicit scrub.
- [deploy/.env.staging.example](file:///C:/Users/Netizens/.gemini/antigravity/scratch/orca/deploy/.env.staging.example) — placeholders only (zero real secrets), `ORCA_DB_BACKEND=postgres`, `ORCA_ENABLE_LOCAL_LOGIN=0`, `ORCA_ENABLE_HSTS=1`.

## Readiness Matrix
| Component | Status | Notes |
| --- | --- | --- |
| Container security (`Dockerfile`: non-root `USER orca`, `--factory`, `ORCA_ENABLE_LOCAL_LOGIN=0`) | **IMPLEMENTED BUT NOT VERIFIED** | CI `security-audit` builds & checks `Config.User == orca`; Docker absent locally. |
| Health & readiness (`/healthz`, `/readyz`) | **VERIFIED** | Both returned `200` locally and in unit tests. |
| TLS termination & reverse proxy | **IMPLEMENTED BUT NOT VERIFIED** | `deploy/Caddyfile.staging` created; no staging host provisioned. |
| PostgreSQL 16 + `orca_api` (`NOBYPASSRLS`) + `PgBouncer` | **IMPLEMENTED BUT NOT VERIFIED** | Full `PostgresOrcaRepository` + `pgbouncer.ini.example` created; live staging DB not provisioned. |
| Secrets management & KMS / encryption at rest | **BLOCKED** | Requires cloud Secret Manager + KMS (per-user DEK crypto-shredding). |
| Distributed rate limiting (Redis) | **NOT IMPLEMENTED** | Current `SlidingWindowRateLimiter` is process-local in memory. |
| Monitoring, structured metrics, alerting | **NOT IMPLEMENTED** | Metadata-only redacted logger verified; APM/Prometheus/alerts pending. |
| Backup, PITR, & restore deletion-replay test | **BLOCKED** | Policy documented in `docs/backup_retention.md`; requires managed Postgres snapshots. |
| Database migrations runner & rollback | **NOT IMPLEMENTED** | Single schema file `db/001_schema.sql`; versioned migrations (e.g., Alembic) pending. |
| Zero-downtime deployment & rollback automation | **NOT IMPLEMENTED** | Requires target orchestrator (ECS/Kubernetes/Cloud Run). |
