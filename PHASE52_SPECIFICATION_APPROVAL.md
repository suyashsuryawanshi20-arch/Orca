# ORCA Phase 5.2 — Specification Approval Record (`C3–C6`, `C8–C10`)

- **Authorization source:** Project owner approval in Phase 5.2 directive.
- **Status:** **VERIFIED (Approved as working baseline)** — *NOT recovered from original lost spec.*
- **Preserved recovery record:** [PHASE51_CANONICAL_SPEC_RECOVERY.md](file:///C:/Users/Netizens/.gemini/antigravity/scratch/orca/PHASE51_CANONICAL_SPEC_RECOVERY.md) remains unmodified.

## Approved Replacement Specifications (Working Baseline)
| ID | Approved Baseline Requirement | Implemented Control | Test Evidence | Status |
| --- | --- | --- | --- | --- |
| **C3** | Every factual claim in an ORCA answer MUST link to a verbatim span (`extraction_text[char_start:char_end] == quote`); unsupported answers MUST abstain. | `backend/qa.py`, `backend/llm_adapter.py` (`verify_llm_citations`) | `test_grounded_qa_across_S1_to_S7_with_citations_warnings_and_abstention`, `test_llm_citation_verifier_and_fail_closed_fallback` | **VERIFIED** |
| **C4** | Conflicts and stale/expired sources MUST be explicitly surfaced; newer timestamps take precedence without hiding conflict warnings. | `backend/qa.py`, `backend/patterns.py` | `test_real_xlsx_and_docx_import_ask_and_pattern_conflict_detection` | **VERIFIED** |
| **C5** | Low OCR confidence spans (`< 0.70`) MUST display an explicit verification warning alongside the cited quote. | `backend/qa.py` (`LOW_OCR_THRESHOLD = 0.70`), `app/static/app.js`, `console/static/app.js` | `test_grounded_qa_across_S1_to_S7_with_citations_warnings_and_abstention`, `test_console_inert_envelope_with_script_payload_and_low_ocr_confidence` | **VERIFIED** |
| **C6** | Zero third-party analytics or extracted-text telemetry may leave the device/backend. | `backend/security.py` (metadata-only redacted logger; zero external analytics SDKs) | `test_logger_redacts_secrets_tokens_emails_titles_and_content` | **VERIFIED** |
| **C8** | Secrets and encryption keys MUST be loaded from environment/KMS; plaintext secrets may never be stored in source control, browser storage, or logs. | `backend/auth.py` (`ORCA_AUTH_SECRET >= 32 bytes`), `backend/oidc.py` (`OidcConfig.from_env`), `companion/src-tauri/src/keychain.rs`, memory-only browser tokens | `test_item7_pyjwt_15min_access_token_and_short_secret_rejected`, `test_oidc_config_from_env_and_jwks_rotation_MOCK`, `test_logger_redacts_secrets_tokens_emails_titles_and_content` | **VERIFIED** (env/unit); KMS **BLOCKED** |
| **C9** | Every multi-tenant store MUST enforce both application-level `user_id` scoping and database-level RLS (`FORCE ROW LEVEL SECURITY` with a `NOBYPASSRLS` role). | `db/001_schema.sql`, `backend/pg_repository.py`, `backend/app.py` (`verify_startup_role`) | `test_T4_idor_returns_404_not_403_using_S6`, `test_postgres_rls_role_startup_guard`, `tests/test_postgres_rls.py` | **VERIFIED** (SQLite + mock + CI schema RLS); live `PostgresOrcaRepository` CRUD added for next CI run |
| **C10** | All inbound document/file parsing (`.xlsx`, `.docx`, `.csv`, text) MUST run strictly in memory with macro, XXE, zip-bomb, and path-traversal rejection. | `backend/office_parser.py` | `test_security_rejects_macros_xxe_and_path_traversal`, `test_real_xlsx_and_docx_import_ask_and_pattern_conflict_detection` | **VERIFIED** |

## Scope, Assumptions & Future Review
- **Scope:** Authorizes engineering and CI enforcement against the 7 baseline rules above. Does **not** authorize Phase 6 action execution (`C11` remains strictly read-only) or public production launch.
- **Outstanding assumptions:** Default retention remains `30` days extracted text / `365` days audit (`D4`). No end-to-end client-side encryption (E2EE) or mandatory local-only LLM policy is assumed beyond `D2` (local OCR) and `ORCA_LLM_ENABLED=0` default.
- **Change control:** Any weakening or material privacy/security change to `C1–C12` requires explicit project-owner approval.
- **Future review:** Revisit `C8` (KMS/DEK crypto-shredding), `C6` (crash-report scrubbing), and `C3` (when enabling an external LLM provider) prior to public beta.
