//! OS keychain storage for device-bound refresh tokens (Phase 1.5b, Item 6).
//!
//! Uses Windows Credential Manager / macOS Keychain via the `keyring` crate.
//! Refresh tokens are NEVER written to plaintext JSON files or localStorage.

const SERVICE_NAME: &str = "ai.orca.companion";

pub trait TokenKeychain: Send + Sync {
    fn store_refresh_token(&self, device_id: &str, token: &str) -> Result<(), String>;
    fn load_refresh_token(&self, device_id: &str) -> Result<Option<String>, String>;
    fn delete_refresh_token(&self, device_id: &str) -> Result<(), String>;
}

#[cfg(feature = "os-keychain")]
pub struct OsKeychain;

#[cfg(feature = "os-keychain")]
impl TokenKeychain for OsKeychain {
    fn store_refresh_token(&self, device_id: &str, token: &str) -> Result<(), String> {
        let entry = keyring::Entry::new(SERVICE_NAME, device_id).map_err(|e| e.to_string())?;
        entry.set_password(token).map_err(|e| e.to_string())
    }

    fn load_refresh_token(&self, device_id: &str) -> Result<Option<String>, String> {
        let entry = keyring::Entry::new(SERVICE_NAME, device_id).map_err(|e| e.to_string())?;
        match entry.get_password() {
            Ok(val) => Ok(Some(val)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    fn delete_refresh_token(&self, device_id: &str) -> Result<(), String> {
        let entry = keyring::Entry::new(SERVICE_NAME, device_id).map_err(|e| e.to_string())?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }
}

/// Stub used when compiled without `os-keychain` feature. Never persists to disk.
#[cfg(not(feature = "os-keychain"))]
pub struct UnwiredKeychain;

#[cfg(not(feature = "os-keychain"))]
impl TokenKeychain for UnwiredKeychain {
    fn store_refresh_token(&self, _device_id: &str, _token: &str) -> Result<(), String> {
        let _ = SERVICE_NAME;
        Err("OS_KEYCHAIN_NOT_ENABLED: compile with --features os-keychain".into())
    }

    fn load_refresh_token(&self, _device_id: &str) -> Result<Option<String>, String> {
        Err("OS_KEYCHAIN_NOT_ENABLED: compile with --features os-keychain".into())
    }

    fn delete_refresh_token(&self, _device_id: &str) -> Result<(), String> {
        Err("OS_KEYCHAIN_NOT_ENABLED: compile with --features os-keychain".into())
    }
}
