# ORCA Phase 5 — Deployment Readiness Checklist

> **Do not deploy publicly or expose `http://127.0.0.1:8765/`** until all items marked **Blocked / Open** below are completed and independently verified.

| Category | Item | Status | Evidence / Blocker |
| --- | --- | --- | --- |
| Container | Non-root user (`USER orca`), `--factory`, `ORCA_ENABLE_LOCAL_LOGIN=0` | **Verified (Dockerfile static) / CI build added** | `Dockerfile`, `test_healthz_readyz_and_dockerfile_hardening` |
| Health / Readiness | `GET /healthz` and `GET /readyz` expose no secrets | **Verified** | Both returned `200` locally and in unit tests |
| Auth & Identity | Live OIDC IdP (`iss`, `aud`, JWKS, HTTPS callbacks) | **Blocked by external requirements** | Mock/PKCE helpers verified; real provider tenant required |
| Database | Managed Postgres 16 + `orca_api` login role (`NOBYPASSRLS`) + full CRUD wiring | **Partially verified** | Schema + RLS CI verified; full Postgres CRUD repository swap pending |
| Secrets & KMS | Secret Manager (`ORCA_AUTH_SECRET`, DB creds, optional LLM key) + per-user DEK crypto-shredding | **Blocked by external requirements** | Env vars enforced fail-closed; KMS not provisioned |
| TLS / HSTS | Reverse proxy terminating TLS 1.3 + `ORCA_ENABLE_HSTS=1` | **Not verified** | Opt-in header implemented & unit-tested |
| Logging & Monitoring | Structured metadata-only logs (no content/secrets), metrics, alerts, SRE on-call | **Partially verified** | Logger redaction fixed & tested; APM/alerting not provisioned |
| Backup & Recovery | `<= 30 day` encrypted backups, restore deletion-replay runbook | **Not verified** | Documented in `docs/backup_retention.md`; untested on real infra |
| CI/CD Security | `bandit`, strict `pip-audit`, Docker non-root check, `T5` grep gate, Postgres RLS, Windows Rust build, `Cargo.lock` artifact | **Verified locally (`T5` + tests) / Pending CI run** | `.github/workflows/phase15b-ci.yml` updated in Phase 5 |
| Supply Chain | Pin `companion/src-tauri/Cargo.lock` into git | **Open** | CI uploads `orca-cargo-lock` artifact; download & commit |
| Desktop Distribution | Interactive Notepad WGC test, code signing (EV/Apple notarization), Chrome Web Store review | **Blocked by external requirements** | Requires local Windows MSVC/SDK, certs, macOS hardware |
| Governance | Independent pen-test, privacy review, canonical specs `C3–C6` / `C8–C10` | **Blocked by external requirements** | Documented in `PHASE5_REQUIREMENTS_GAP.md` |

## Verdict
ORCA is **ready for controlled local testing and staging CI validation**, and **NOT ready for public multi-user production launch** until the external blockers above (live OIDC, full Postgres CRUD wiring, TLS/KMS/monitoring, `Cargo.lock` pinning, interactive Windows capture test, code signing, independent security audit, and missing `C3–C6`/`C8–C10` specs) are closed.
