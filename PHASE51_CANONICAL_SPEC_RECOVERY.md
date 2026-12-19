# ORCA Phase 5.1 — Canonical Spec Recovery (`C3–C6`, `C8–C10`)

## Recovery Investigation
- **Command executed:** `git log -G "\b(C3|C4|C5|C6|C8|C9|C10)\b" --oneline` and full repo search across `git ls-files`.
- **Result:** Only two commits mention those tokens (`35e3b8e` and `8fadbad`), and both explicitly state the definitions were **not provided** (`docs/security_architecture.md:35-36` and `PHASE5_REQUIREMENTS_GAP.md`).
- **Status:** **BLOCKED / REQUIRES HUMAN APPROVAL.** None of `C3–C6` or `C8–C10` were recovered. They have **not** been fabricated.

## Affected Implementation Decisions
- Claim citation/abstention rules (currently implemented conservatively in `backend/qa.py` and `backend/llm_adapter.py`).
- Data encryption at rest / KMS envelope expectations (`docs/backup_retention.md`).
- Privacy telemetry / analytics opt-out expectations (currently zero third-party telemetry exists).
- Retention defaults & audit accountability (`D4` currently provides 30d extraction / 365d audit).

## Assumptions That Cannot Be Safely Approved Without Human Sign-Off
1. Whether `C3–C6` or `C8–C10` impose stricter limits than the current Phase 1.5b–5 defaults (e.g., shorter retention, mandatory local-only LLM, mandatory E2EE).
2. Whether any of `C3–C6` or `C8–C10` govern Phase 2+ Q&A abstention thresholds or multi-device sync policies.

## Proposed Replacement Specifications (ALL `PROPOSED` — NOT APPROVED)
> Do **not** treat any row below as canonical until explicitly approved by the project owner.

| ID | Status | Proposed Replacement Rule (For Human Review Only) |
| --- | --- | --- |
| **C3 (PROPOSED)** | **REQUIRES HUMAN APPROVAL** | Every factual claim in an ORCA answer MUST link to a verbatim span (`extraction_text[char_start:char_end] == quote`); unsupported answers MUST abstain. |
| **C4 (PROPOSED)** | **REQUIRES HUMAN APPROVAL** | Conflicts and stale/expired sources MUST be explicitly surfaced; newer timestamps take precedence over older drafts without hiding conflict warnings. |
| **C5 (PROPOSED)** | **REQUIRES HUMAN APPROVAL** | Low OCR confidence spans (`< 0.70`) MUST display an explicit verification warning alongside the cited quote. |
| **C6 (PROPOSED)** | **REQUIRES HUMAN APPROVAL** | Zero third-party analytics or extracted-text telemetry may leave the device/backend. |
| **C8 (PROPOSED)** | **REQUIRES HUMAN APPROVAL** | Secrets and encryption keys MUST be loaded from environment/KMS; plaintext secrets may never be stored in source control, browser storage, or logs. |
| **C9 (PROPOSED)** | **REQUIRES HUMAN APPROVAL** | Every multi-tenant store MUST enforce both application-level `user_id` scoping and database-level RLS (`FORCE ROW LEVEL SECURITY` with a `NOBYPASSRLS` role). |
| **C10 (PROPOSED)** | **REQUIRES HUMAN APPROVAL** | All inbound document/file parsing (`.xlsx`, `.docx`, `.csv`, text) MUST run strictly in memory with macro, XXE, zip-bomb, and path-traversal rejection. |
