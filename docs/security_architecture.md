# ORCA Security Architecture Notes (Phase 1.5b)

## 1. C1b Audit Trust Boundary: `captured_bounds` Is Client-Attested
The backend **cannot** cryptographically verify from the server side which pixels the user's OS actually captured.

- What the backend enforces:
  1. `captured_bounds` fits inside the source's stored `approved_rect` (`is_bounds_within_rect`).
  2. Every accepted or rejected capture writes a content-free `audit_events` row (`source_ref` strictly constrained to UUID format — never titles, URLs, window names, or extracted text).
  3. Cross-user access returns `404` and is enforced by both `WHERE user_id = ?` and Postgres `FORCE ROW LEVEL SECURITY`.
- What the backend **does NOT** prove:
  - A compromised, modified, or debug client could lie about `captured_bounds` while sending arbitrary extracted text.
- Where the pixel boundary is actually enforced:
  1. **Single-HWND OS capture API** isolated exclusively in `companion/src-tauri/src/capture_window.rs` (Windows Graphics Capture `CreateForWindow`, never `CreateForMonitor` or display handles).
  2. **T5 CI grep gate allow-list** blocking any other file in the repository from importing capture APIs or calling full-screen capture APIs.
  3. **Signed client binaries** (deferred beyond local Phase 1.5b).

## 2. Native User-Gesture Token Model (C2)
- The Tauri renderer **cannot** authorize a grant or capture by passing a boolean (`user_gesture: true`).
- Renderer payloads use `#[serde(deny_unknown_fields)]`, so supplying unknown boolean flags is rejected.
- `GestureTokenRegistry::mint_from_native_event()` in `companion/src-tauri/src/gesture.rs` is **not** exposed as a `#[tauri::command]`; it can only be invoked from Rust native event handlers (tray menu / OS native dialog / native confirmation event).
- Each token is 256-bit random, SHA-256 hashed in memory, bound to `(action, window_id)`, TTL-limited (30s), and consumed atomically on single use.

## 3. Authentication Model (Phase 1.5b)
- **Access tokens:** Short-lived **15-minute (900s)** HS256 JWTs signed and verified via **PyJWT** using `ORCA_AUTH_SECRET` from environment (minimum 32 bytes; fails closed if missing/short).
- **Refresh tokens:** Opaque CSPRNG tokens stored only as SHA-256 hashes in `refresh_tokens`, bound to `device_id` + `user_id`, rotated on every `POST /v1/auth/refresh`. Reusing a previously rotated/revoked token revokes the entire `family_id`.
- **Client storage:** OS keychain contract (`companion/src-tauri/src/keychain.rs` via `keyring` crate — Windows Credential Manager / macOS Keychain); never written to plaintext files.
- **RFC 8628 device flow:** Enforces `authorization_pending`, `slow_down` (+5s backoff when polled faster than `interval`), sliding-window IP/session rate limiting, `access_denied`, `expired_token`, and single-use `device_code` exchange.

## 4. Local `/console` Tester Auth (Pre-Phase 2)
Browser OIDC login is deferred to Phase 2. Today, `/console` accepts only a **short-lived 15-minute Bearer access JWT** in JS memory (never `localStorage`, cookies, or URL parameters). Never paste `ORCA_AUTH_SECRET` or long-lived refresh tokens into the browser. Mint a local dev token from your shell:
```powershell
python -c "import os; from backend.auth import issue_access_token; print(issue_access_token('dev_user', os.environ['ORCA_AUTH_SECRET']))"
```

## 5. Constraints Kept `UNAUDITED`
Canonical definitions for `C3–C6` and `C8–C10` were not provided in the spec. They are marked `UNAUDITED` and are **not** authored here.
