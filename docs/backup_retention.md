# ORCA Backup & Retention Policy (Phase 1.5b)

## 1. Live Database Retention
| Data class | Default retention | Configurable? | Deletion method |
| --- | --- | --- | --- |
| Raw screenshots (D3) | **0 seconds** (RAM only) | No | `Zeroizing<Vec<u8>>` zero-fill on drop; never written to disk |
| Extracted text & spans (D4) | **30 days** | Yes (`1–3650` days per user via `PUT /v1/retention`) | Hard delete cascade (`purge_expired_extractions()`) |
| Single source deletion (D4) | Immediate on user request | User-triggered (`DELETE /v1/sources/{id}`) | Hard delete cascade removing `source_grants`, `extractions`, `spans` |
| Audit events (C1b, content-free) | **365 days** | Default `365` (`30–3650` via policy) | Hard delete (`purge_expired_audit_events()`) |
| Refresh tokens | Device session TTL (30 days max, rotated every use) | Revocable (`POST /v1/auth/revoke`) | Revoked immediately; reuse revokes entire token family |
| Account deletion | Immediate on user request | User-triggered (`DELETE /v1/account`) | Hard delete across `sources`, `source_grants`, `extractions`, `spans`, `audit_events`, `refresh_tokens`, `user_retention_policies` |

## 2. Backups & Point-in-Time Recovery (PITR)
- **Raw screenshots:** Never appear in backups because they are never written to disk or transmitted to the backend (D2, D3).
- **Primary Postgres backups / WAL archives:** Immutable snapshots and WAL files **may still contain hard-deleted rows** until the snapshot/WAL retention window expires.
- **Maximum backup retention window:** `<= 30 days` for automated encrypted backups and WAL archives. No ad-hoc unencrypted dumps or developer laptops.
- **Restore replay rule (mandatory):** If a database is ever restored from a snapshot older than `NOW()`, the restore runbook **must** apply a replay ledger of `source_deleted`, `account_deleted`, and retention purges **before** serving user traffic so hard-deleted data is never resurrected.
- **Per-user crypto-shredding (Phase 2+ target):** Encrypt extracted text columns with per-user DEKs wrapped by KMS so destroying a user's DEK on account deletion renders historical backups unreadable immediately.

## 3. What Remains Unverified in Phase 1.5b
- Automated backup lifecycle enforcement, restore-replay automation, and KMS crypto-shredding are documented requirements only and are **not** deployed or tested in this local environment.
