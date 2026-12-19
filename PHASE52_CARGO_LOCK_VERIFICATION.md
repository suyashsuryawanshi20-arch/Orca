# ORCA Phase 5.2 — `Cargo.lock` Verification

## Current Status: **BLOCKED** (manual download required)

- **Checked `.gitignore`:** Explicitly added `!companion/src-tauri/Cargo.lock` so the lockfile can never be accidentally ignored.
- **Checked CI workflow (`.github/workflows/phase15b-ci.yml`):**
  - Uploads `companion/src-tauri/Cargo.lock` as artifact **`orca-cargo-lock`** on every `windows-tauri-rust` run.
  - **Added in Phase 5.2:** automatically runs `cargo metadata --locked`, `cargo check --locked`, and `cargo test --locked` as soon as `companion/src-tauri/Cargo.lock` exists in the repo.
- **Why not retrieved automatically:** `gh` CLI is **MISSING** and this host has no authenticated GitHub API token to download artifacts from a private repository. Per policy, no unrelated synthetic lockfile was generated.

## Exact Manual Steps to Close
1. Open the latest green `windows-tauri-rust` run at https://github.com/suyashsuryawanshi20-arch/Orca/actions.
2. Scroll to **Artifacts** and download **`orca-cargo-lock`**.
3. Extract `Cargo.lock` to:
   `C:\Users\Netizens\.gemini\antigravity\scratch\orca\companion\src-tauri\Cargo.lock`
4. Commit and push:
   ```powershell
   git add companion/src-tauri/Cargo.lock
   git commit -m "Pin Cargo.lock from verified Windows CI artifact"
   git push origin main
   ```
5. Confirm the next CI run executes the `--locked` branch (`cargo metadata --locked`, `cargo check --locked`, `cargo test --locked`).
