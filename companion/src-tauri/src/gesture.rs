//! C2: Native one-time user-gesture token registry.
//!
//! `mint_from_native_event()` is intentionally NOT exposed as a `#[tauri::command]`.
//! Only Rust-side native event handlers (tray menu click, native confirmation dialog,
//! registered OS hotkey callback) can mint a gesture token. The renderer cannot
//! forge or pass a boolean flag (`user_gesture: true` is rejected by serde).

use chrono::{DateTime, Duration, Utc};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;

const TOKEN_TTL_SECONDS: i64 = 30;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GestureAction {
    GrantWindow,
    CaptureWindow,
}

#[derive(Debug)]
struct StoredGestureToken {
    action: GestureAction,
    window_id: String,
    expires_at: DateTime<Utc>,
    consumed: bool,
}

#[derive(Default)]
pub struct GestureTokenRegistry {
    tokens: Mutex<HashMap<[u8; 32], StoredGestureToken>>,
}

fn hash_token(raw: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{:02x}", b);
    }
    s
}

impl GestureTokenRegistry {
    /// Mint a 256-bit CSPRNG one-time token strictly from a Rust native event handler.
    /// NOT callable from renderer JavaScript.
    pub fn mint_from_native_event(
        &self,
        action: GestureAction,
        window_id: &str,
        now: DateTime<Utc>,
    ) -> String {
        let mut raw_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut raw_bytes);
        let raw_token = encode_hex(&raw_bytes);
        let key = hash_token(&raw_token);
        let mut map = self.tokens.lock().unwrap();
        map.insert(
            key,
            StoredGestureToken {
                action,
                window_id: window_id.to_string(),
                expires_at: now + Duration::seconds(TOKEN_TTL_SECONDS),
                consumed: false,
            },
        );
        raw_token
    }

    /// Atomically validate and consume a one-time gesture token.
    pub fn consume(
        &self,
        raw_token: &str,
        expected_action: GestureAction,
        expected_window_id: &str,
        now: DateTime<Utc>,
    ) -> Result<(), &'static str> {
        if raw_token.trim().is_empty() {
            return Err("C2_GESTURE_TOKEN_MISSING");
        }
        let key = hash_token(raw_token);
        let mut map = self.tokens.lock().unwrap();
        let entry = map.get_mut(&key).ok_or("C2_GESTURE_TOKEN_INVALID")?;
        if entry.consumed {
            return Err("C2_GESTURE_TOKEN_REPLAYED");
        }
        if entry.expires_at <= now {
            entry.consumed = true;
            return Err("C2_GESTURE_TOKEN_EXPIRED");
        }
        if entry.action != expected_action {
            return Err("C2_GESTURE_ACTION_MISMATCH");
        }
        if entry.window_id != expected_window_id {
            return Err("C2_GESTURE_WINDOW_MISMATCH");
        }
        entry.consumed = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_time_token_consumes_once_and_rejects_replay() {
        let reg = GestureTokenRegistry::default();
        let now = Utc::now();
        let tok = reg.mint_from_native_event(GestureAction::CaptureWindow, "hwnd-1", now);
        assert!(reg
            .consume(&tok, GestureAction::CaptureWindow, "hwnd-1", now)
            .is_ok());
        assert_eq!(
            reg.consume(&tok, GestureAction::CaptureWindow, "hwnd-1", now),
            Err("C2_GESTURE_TOKEN_REPLAYED")
        );
    }

    #[test]
    fn token_rejects_wrong_action_window_and_expiry() {
        let reg = GestureTokenRegistry::default();
        let now = Utc::now();
        let tok = reg.mint_from_native_event(GestureAction::GrantWindow, "hwnd-1", now);
        assert_eq!(
            reg.consume(&tok, GestureAction::CaptureWindow, "hwnd-1", now),
            Err("C2_GESTURE_ACTION_MISMATCH")
        );
        assert_eq!(
            reg.consume(&tok, GestureAction::GrantWindow, "hwnd-2", now),
            Err("C2_GESTURE_WINDOW_MISMATCH")
        );
        assert_eq!(
            reg.consume(
                &tok,
                GestureAction::GrantWindow,
                "hwnd-1",
                now + Duration::seconds(31)
            ),
            Err("C2_GESTURE_TOKEN_EXPIRED")
        );
    }
}
