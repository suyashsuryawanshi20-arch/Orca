# ORCA Phase 5.1 — Requirements Traceability Matrix

| ID | Requirement | Implementation Path | Automated Test(s) | Status |
| --- | --- | --- | --- | --- |
| **C1** | Chrome MV3 minimal permissions only | `extension/manifest.json` | `test_C1_chrome_manifest_permissions_strictly_minimal` | **VERIFIED** |
| **C1a** | Lazy desktop OS permissions (`NotRequested` at launch) | `companion/src-tauri/src/lib.rs` | `t1_t2_t3_t6_t7_rust_core_invariants` (CI) | **IMPLEMENTED BUT NOT VERIFIED** (real OS install dialog unrun) |
| **C1b** | Bounded window capture + client-attested audit | `companion/src-tauri/src/capture_window.rs`, `backend/security.py`, `backend/repository.py`, `backend/pg_repository.py` | `test_C1b_bounded_audit_and_item8_uuid_only_source_ref` | **IMPLEMENTED BUT NOT VERIFIED** (interactive Notepad D1 capture blocked on local MSVC/SDK) |
| **C1c** | Persistent visible tray indicator | `companion/src-tauri/src/lib.rs` | `t1_t2_t3_t6_t7_rust_core_invariants` (CI) | **IMPLEMENTED BUT NOT VERIFIED** (visual OS tray check unrun) |
| **C2** | User gesture only (one-time native token / click popup) | `companion/src-tauri/src/gesture.rs`, `extension/popup.js` | `c2_rejects_renderer_boolean_field`, `test_chrome_extension_popup_stays_C1_and_C2_compliant` | **VERIFIED** (unit/static) |
| **C3–C6** | Missing canonical rules | See `PHASE51_CANONICAL_SPEC_RECOVERY.md` | None (not approved) | **REQUIRES HUMAN APPROVAL** |
| **C7** | Untrusted content wrapped in `<untrusted_content>` | `backend/security.py`, `backend/qa.py`, `backend/llm_adapter.py` | `test_C7_untrusted_content_wrapping_and_breakout_escape_on_S4`, `test_llm_citation_verifier_and_fail_closed_fallback` | **VERIFIED** |
| **C8–C10** | Missing canonical rules | See `PHASE51_CANONICAL_SPEC_RECOVERY.md` | None (not approved) | **REQUIRES HUMAN APPROVAL** |
| **C11** | Strictly read-only (zero actions / macros / input injection) | `backend/qa.py`, `backend/office_parser.py`, `scripts/ci_grep_gate.py` | `test_security_rejects_macros_xxe_and_path_traversal`, `test_T5_repo_has_zero_violations` | **VERIFIED** |
| **C12** | `sources` auth unit, enum kinds, `404` cross-user, RLS | `db/001_schema.sql`, `backend/models.py`, `backend/app.py`, `backend/pg_repository.py` | `test_T4_idor_returns_404_not_403_using_S6`, `test_postgres_rls.py` (CI) | **VERIFIED** (SQLite local; Postgres RLS ran in CI run `50486195587`) |
| **D1** | Window-level OS capture only (no full-screen path) | `companion/src-tauri/src/capture_window.rs`, `scripts/ci_grep_gate.py` | `test_T5_allowlist_blocks_capture_apis_outside_capture_window_rs` | **IMPLEMENTED BUT NOT VERIFIED** (live Notepad pixel test blocked) |
| **D2** | Local OCR only; raw pixels never leave device | `backend/models.py`, `companion/src-tauri/src/capture_window.rs` | `test_C12_invalid_source_kind_and_D2_raw_image_rejected` | **VERIFIED** (API contract); native OCR runtime **BLOCKED** |
| **D3** | Raw frames RAM-only, zeroized on drop | `companion/src-tauri/src/capture_window.rs` (`Zeroizing<Vec<u8>>`) | CI compile/unit tests | **IMPLEMENTED BUT NOT VERIFIED** |
| **D4** | 30d extraction / 365d audit retention + hard delete cascade | `db/001_schema.sql`, `backend/repository.py`, `backend/pg_repository.py`, `backend/retention.py` | `test_D4_retention_audit_365_and_account_purge`, `test_per_user_retention_loop_purges_both_users_without_bypassrls` | **VERIFIED** (SQLite + CI Postgres) |
| **T5** | Forbidden-pattern CI grep gate + allow-list + console XSS bans | `scripts/ci_grep_gate.py` | `test_ci_gate.py` | **VERIFIED** |
| **T6** | Exact span offset integrity | `backend/models.py`, `backend/qa.py`, `backend/llm_adapter.py` | `test_T6_span_mismatch_rejected`, `test_real_xlsx_and_docx_import_ask_and_pattern_conflict_detection` | **VERIFIED** |
| **Phase 6** | Application action execution | Not implemented | None | **NOT IMPLEMENTED** (intentionally deferred) |
