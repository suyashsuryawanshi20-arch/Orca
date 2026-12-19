# ORCA Phase 5 — Requirements Gap Report (`C3–C6` and `C8–C10`)

## Search Result
**Status: Blocked by external requirements (missing from repository).**

Searched every tracked file via `git ls-files` and `Select-String -Pattern "\bC[3-689]\b|\bC10\b|UNAUDITED"`. The only match in the repository is:
- `docs/security_architecture.md:35-36`:
  > `Canonical definitions for C3–C6 and C8–C10 were not provided in the spec. They are marked UNAUDITED and are not authored here.`

Per strict Phase 5 instructions, their contents have **not** been invented and **none** of them are marked complete.

## Missing Requirements Requiring Human Approval
| ID | Status | Information Needed |
| --- | --- | --- |
| **C3** | **UNAUDITED (Missing)** | Original canonical text + testable acceptance criteria |
| **C4** | **UNAUDITED (Missing)** | Original canonical text + testable acceptance criteria |
| **C5** | **UNAUDITED (Missing)** | Original canonical text + testable acceptance criteria |
| **C6** | **UNAUDITED (Missing)** | Original canonical text + testable acceptance criteria |
| **C8** | **UNAUDITED (Missing)** | Original canonical text + testable acceptance criteria |
| **C9** | **UNAUDITED (Missing)** | Original canonical text + testable acceptance criteria |
| **C10** | **UNAUDITED (Missing)** | Original canonical text + testable acceptance criteria |

## Existing Canonical Rules Traced
- **C1** (`extension/manifest.json`) — **Verified** (unit test + CI grep gate).
- **C1a** (`companion/src-tauri/src/lib.rs`, `NotRequested` default) — **Partially verified** (Rust CI unit test passed; real OS install prompt unverified).
- **C1b** (`companion/src-tauri/src/capture_window.rs`, `backend/security.py`, `backend/repository.py`) — **Partially verified** (client-attested bounds documented; interactive Windows Notepad capture test unverified).
- **C1c** (`companion/src-tauri/src/lib.rs`, persistent tray indicator) — **Partially verified** (unit-tested in CI; visual OS tray check unverified).
- **C2** (`companion/src-tauri/src/gesture.rs`, `extension/popup.js`) — **Verified** (native one-time gesture tokens in Rust; button-click-only extension).
- **C7** (`backend/security.py`, `backend/qa.py`, `backend/llm_adapter.py`) — **Verified** (`<untrusted_content>` wrapper + breakout escape + prompt-injection flagging).
- **C11** (`backend/qa.py`, `backend/office_parser.py`, `scripts/ci_grep_gate.py`) — **Verified** (strictly read-only; macros and input-injection APIs blocked).
- **C12** (`db/001_schema.sql`, `backend/models.py`, `backend/app.py`) — **Verified** (`source.kind` enum, `404` cross-user isolation, Postgres RLS).

## Decision Required to Close This Gap
Either:
1. Locate and paste the original canonical definitions of `C3–C6` and `C8–C10` so they can be audited with `file:line` proofs and regression tests, **or**
2. Formally author, number, and approve replacement definitions and mark them as newly authored.
