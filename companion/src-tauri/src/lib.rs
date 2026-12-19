//! ORCA Phase 1.5b Tauri v2 Companion Core (Rust — single source of truth).
//!
//! Capture OS APIs are strictly confined to `capture_window.rs` (T5 allow-list).
//! Renderer-supplied booleans (`user_gesture: true`) are rejected by `#[serde(deny_unknown_fields)]`;
//! only one-time tokens minted by `GestureTokenRegistry::mint_from_native_event()` are accepted (C2).

pub mod capture_window;
pub mod gesture;
pub mod keychain;

use crate::capture_window::{
    LocalOcrAdapter, NotWiredAdapters, Rect, Span, WindowCaptureAdapter, WindowMetadata,
    WindowMetadataAdapter,
};
use crate::gesture::{GestureAction, GestureTokenRegistry};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Emitter, Manager, State};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowGrant {
    pub source_id: String,
    pub window_id: String,
    pub title: String,
    pub app_name: String,
    pub approved_rect: Rect,
    pub granted_at: String,
    pub revoked_at: Option<String>,
    pub active: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionState {
    NotRequested,
    Granted,
    Denied,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndicatorState {
    Idle,
    Capturing,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndicatorSnapshot {
    pub state: IndicatorState,
    pub visible: bool,
    pub active_source_id: Option<String>,
    pub last_error_code: Option<String>,
}

/// Content-free, CLIENT-ATTESTED audit record (C1b).
/// `source_id` is always a UUID; never titles, URLs, or text content.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub event_type: String,
    pub source_id: String,
    pub captured_bounds: Option<Rect>,
    pub timestamp: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureExtraction {
    pub source_id: String,
    pub window_id: String,
    pub captured_bounds: Rect,
    pub timestamp: String,
    pub ocr_engine: String,
    pub extraction_text: String,
    pub spans: Vec<Span>,
}

/// C2: `deny_unknown_fields` rejects any renderer-supplied `user_gesture: true` boolean.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantWindowRequest {
    pub window_meta: WindowMetadata,
    pub gesture_token: String,
}

/// C2: `deny_unknown_fields` rejects any renderer-supplied `user_gesture: true` boolean.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureWindowRequest {
    pub window_id: String,
    pub gesture_token: String,
}

pub struct AppState {
    pub grants: Mutex<HashMap<String, WindowGrant>>,
    pub gesture_registry: GestureTokenRegistry,
    pub screen_recording_perm: Mutex<PermissionState>,
    pub file_access_perm: Mutex<PermissionState>,
    pub indicator: Mutex<IndicatorSnapshot>,
    pub audit_log: Mutex<Vec<AuditEvent>>,
    pub capture_adapter: Arc<dyn WindowCaptureAdapter + Send + Sync>,
    pub ocr_adapter: Arc<dyn LocalOcrAdapter + Send + Sync>,
    pub metadata_adapter: Arc<dyn WindowMetadataAdapter + Send + Sync>,
}

impl Default for AppState {
    fn default() -> Self {
        let adapter = Arc::new(NotWiredAdapters);
        Self {
            grants: Mutex::new(HashMap::new()),
            gesture_registry: GestureTokenRegistry::default(),
            // C1a / T7: Never request OS permissions at install or launch.
            screen_recording_perm: Mutex::new(PermissionState::NotRequested),
            file_access_perm: Mutex::new(PermissionState::NotRequested),
            indicator: Mutex::new(IndicatorSnapshot {
                state: IndicatorState::Idle,
                visible: false,
                active_source_id: None,
                last_error_code: None,
            }),
            audit_log: Mutex::new(Vec::new()),
            capture_adapter: adapter.clone(),
            ocr_adapter: adapter.clone(),
            metadata_adapter: adapter,
        }
    }
}

/// Pure core grant handler (testable without Tauri runtime).
pub fn grant_window_core(
    state: &AppState,
    req: GrantWindowRequest,
) -> Result<WindowGrant, String> {
    let now = Utc::now();
    state
        .gesture_registry
        .consume(
            &req.gesture_token,
            GestureAction::GrantWindow,
            &req.window_meta.window_id,
            now,
        )
        .map_err(|e| e.to_string())?;

    let grant = WindowGrant {
        source_id: Uuid::new_v4().to_string(),
        window_id: req.window_meta.window_id.clone(),
        title: req.window_meta.title,
        app_name: req.window_meta.app_name,
        approved_rect: req.window_meta.rect,
        granted_at: now.to_rfc3339(),
        revoked_at: None,
        active: true,
    };
    state
        .grants
        .lock()
        .unwrap()
        .insert(req.window_meta.window_id, grant.clone());
    Ok(grant)
}

/// Pure core bounded-capture pipeline (testable without Tauri runtime).
pub fn capture_window_core<F>(
    state: &AppState,
    req: CaptureWindowRequest,
    mut on_indicator_change: F,
) -> Result<CaptureExtraction, String>
where
    F: FnMut(&IndicatorSnapshot),
{
    let now = Utc::now();
    // C2: Verify & consume one-time token minted from a native Rust event.
    state
        .gesture_registry
        .consume(
            &req.gesture_token,
            GestureAction::CaptureWindow,
            &req.window_id,
            now,
        )
        .map_err(|e| e.to_string())?;

    // Deliverable 3 / T1: Active grant required.
    let grant = state
        .grants
        .lock()
        .unwrap()
        .get(&req.window_id)
        .filter(|g| g.active)
        .cloned()
        .ok_or_else(|| "GRANT_REQUIRED".to_string())?;

    // C1c / T3: Turn indicator ON strictly BEFORE first pixel read.
    {
        let mut ind = state.indicator.lock().unwrap();
        ind.state = IndicatorState::Capturing;
        ind.visible = true;
        ind.active_source_id = Some(grant.source_id.clone());
        ind.last_error_code = None;
        on_indicator_change(&ind);
    }

    // D1: Single-window capture only; Zeroizing<Vec<u8>> wipes memory on drop (D3).
    let result = (|| -> Result<CaptureExtraction, String> {
        let (captured_bounds, raw_buffer) = state.capture_adapter.capture_window(&grant.window_id)?;
        let ts = Utc::now().to_rfc3339();

        // C1b / T2: Fail closed if outside approved rect.
        if !grant.approved_rect.contains(&captured_bounds) {
            state.audit_log.lock().unwrap().push(AuditEvent {
                event_type: "capture_rejected_bounds".into(),
                source_id: grant.source_id.clone(),
                captured_bounds: Some(captured_bounds),
                timestamp: ts,
            });
            return Err("BOUNDS_VIOLATION".into());
        }

        state.audit_log.lock().unwrap().push(AuditEvent {
            event_type: "capture_audit".into(),
            source_id: grant.source_id.clone(),
            captured_bounds: Some(captured_bounds.clone()),
            timestamp: ts.clone(),
        });

        let (ocr_engine, extraction_text, spans) = state.ocr_adapter.recognize_in_memory(
            raw_buffer.as_slice(),
            captured_bounds.width.max(0) as u32,
            captured_bounds.height.max(0) as u32,
        )?;

        // Explicit drop zeroes `raw_buffer` BEFORE returning to turn indicator OFF (D3 / C1c).
        drop(raw_buffer);

        Ok(CaptureExtraction {
            source_id: grant.source_id,
            window_id: grant.window_id,
            captured_bounds,
            timestamp: ts,
            ocr_engine,
            extraction_text,
            spans,
        })
    })();

    let mut ind = state.indicator.lock().unwrap();
    match &result {
        Ok(_) => {
            ind.state = IndicatorState::Idle;
            ind.visible = false;
            ind.active_source_id = None;
            on_indicator_change(&ind);
        }
        Err(code) => {
            // T3: Stay visible in Error state until explicit user acknowledgment.
            ind.state = IndicatorState::Error;
            ind.visible = true;
            ind.last_error_code = Some(code.clone());
            on_indicator_change(&ind);
        }
    }

    result
}

fn emit_indicator(app: &AppHandle, snap: &IndicatorSnapshot) {
    let _ = app.emit("orca://indicator-changed", snap.clone());
}

#[tauri::command]
fn list_windows(state: State<'_, AppState>) -> Vec<WindowMetadata> {
    state.metadata_adapter.list_windows()
}

#[tauri::command]
fn list_grants(state: State<'_, AppState>) -> Vec<WindowGrant> {
    state
        .grants
        .lock()
        .unwrap()
        .values()
        .filter(|g| g.active)
        .cloned()
        .collect()
}

#[tauri::command]
fn grant_window(req: GrantWindowRequest, state: State<'_, AppState>) -> Result<WindowGrant, String> {
    grant_window_core(&state, req)
}

#[tauri::command]
fn revoke_window(window_id: String, state: State<'_, AppState>) -> bool {
    let mut grants = state.grants.lock().unwrap();
    if let Some(g) = grants.get_mut(&window_id) {
        if g.active {
            g.active = false;
            g.revoked_at = Some(Utc::now().to_rfc3339());
            return true;
        }
    }
    false
}

#[tauri::command]
fn get_indicator(state: State<'_, AppState>) -> IndicatorSnapshot {
    state.indicator.lock().unwrap().clone()
}

#[tauri::command]
fn acknowledge_indicator_error(app: AppHandle, state: State<'_, AppState>) {
    let mut ind = state.indicator.lock().unwrap();
    if ind.state == IndicatorState::Error {
        ind.state = IndicatorState::Idle;
        ind.visible = false;
        ind.active_source_id = None;
        ind.last_error_code = None;
        emit_indicator(&app, &ind);
    }
}

#[tauri::command]
fn capture_desktop_file_not_implemented() -> Result<(), String> {
    Err("HTTP_501_NOT_IMPLEMENTED: desktop_file extraction is deferred from Phase 1.5b".into())
}

#[tauri::command]
fn capture_this_window(
    req: CaptureWindowRequest,
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<CaptureExtraction, String> {
    capture_window_core(&state, req, |snap| emit_indicator(&app, snap))
}

pub fn run() {
    tauri::Builder::default()
        .manage(AppState::default())
        .setup(|app| {
            // Deliverable 1: Tray icon present at launch, ZERO capture & ZERO permissions at startup.
            let _tray = TrayIconBuilder::new()
                .tooltip("ORCA: Idle (no capture)")
                .build(app)?;
            let _ = app.get_webview_window("main");
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            list_windows,
            list_grants,
            grant_window,
            revoke_window,
            get_indicator,
            acknowledge_indicator_error,
            capture_this_window,
            capture_desktop_file_not_implemented
        ])
        .run(tauri::generate_context!())
        .expect("error while running ORCA Tauri companion");
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroizing;

    struct MockCapture {
        bounds: Rect,
        should_fail: bool,
    }
    impl WindowCaptureAdapter for MockCapture {
        fn capture_window(&self, _window_id: &str) -> Result<(Rect, Zeroizing<Vec<u8>>), String> {
            if self.should_fail {
                return Err("MOCK_CAPTURE_FAIL".into());
            }
            Ok((self.bounds.clone(), Zeroizing::new(vec![1, 2, 3, 4])))
        }
    }

    struct MockOcr {
        should_fail: bool,
    }
    impl LocalOcrAdapter for MockOcr {
        fn recognize_in_memory(
            &self,
            _frame: &[u8],
            _w: u32,
            _h: u32,
        ) -> Result<(String, String, Vec<Span>), String> {
            if self.should_fail {
                return Err("MOCK_OCR_FAIL".into());
            }
            let text = "Priya: Budget approved at $48,000.".to_string();
            let span = Span {
                text: "$48,000".into(),
                char_start: 26,
                char_end: 33,
                ocr_confidence: Some(0.93),
            };
            Ok(("mock_ocr".into(), text, vec![span]))
        }
    }

    fn test_state(bounds: Rect, fail_ocr: bool) -> AppState {
        AppState {
            capture_adapter: Arc::new(MockCapture { bounds, should_fail: false }),
            ocr_adapter: Arc::new(MockOcr { should_fail: fail_ocr }),
            ..Default::default()
        }
    }

    #[test]
    fn c2_rejects_renderer_boolean_field() {
        let raw = r#"{"window_id":"w1","gesture_token":"abc","user_gesture":true}"#;
        let parsed: Result<CaptureWindowRequest, _> = serde_json::from_str(raw);
        assert!(parsed.is_err(), "renderer boolean user_gesture must be rejected");
    }

    #[test]
    fn t1_t2_t3_t6_t7_rust_core_invariants() {
        let rect = Rect { x: 10, y: 20, width: 400, height: 300 };
        let state = test_state(rect.clone(), false);

        // T7: lazy permissions
        assert_eq!(*state.screen_recording_perm.lock().unwrap(), PermissionState::NotRequested);
        assert_eq!(*state.file_access_perm.lock().unwrap(), PermissionState::NotRequested);

        // T1: ungranted window cannot be captured
        let tok_cap = state
            .gesture_registry
            .mint_from_native_event(GestureAction::CaptureWindow, "w1", Utc::now());
        let ungranted = capture_window_core(
            &state,
            CaptureWindowRequest { window_id: "w1".into(), gesture_token: tok_cap },
            |_| {},
        );
        assert_eq!(ungranted.unwrap_err(), "GRANT_REQUIRED");

        // Grant via native gesture token
        let tok_grant = state
            .gesture_registry
            .mint_from_native_event(GestureAction::GrantWindow, "w1", Utc::now());
        grant_window_core(
            &state,
            GrantWindowRequest {
                window_meta: WindowMetadata {
                    window_id: "w1".into(),
                    title: "Slack".into(),
                    app_name: "Slack".into(),
                    rect: rect.clone(),
                },
                gesture_token: tok_grant,
            },
        )
        .unwrap();

        // T2 + T3 + T6
        let mut transitions = Vec::new();
        let tok_cap2 = state
            .gesture_registry
            .mint_from_native_event(GestureAction::CaptureWindow, "w1", Utc::now());
        let out = capture_window_core(
            &state,
            CaptureWindowRequest { window_id: "w1".into(), gesture_token: tok_cap2 },
            |snap| transitions.push((snap.state.clone(), snap.visible)),
        )
        .unwrap();
        assert_eq!(transitions[0], (IndicatorState::Capturing, true));
        assert_eq!(transitions[1], (IndicatorState::Idle, false));
        assert_eq!(out.captured_bounds, rect);
        assert_eq!(&out.extraction_text[out.spans[0].char_start..out.spans[0].char_end], out.spans[0].text);
        assert_eq!(state.audit_log.lock().unwrap()[0].event_type, "capture_audit");

        // T3 error path: indicator stays visible
        let err_state = test_state(rect.clone(), true);
        let tg = err_state
            .gesture_registry
            .mint_from_native_event(GestureAction::GrantWindow, "w1", Utc::now());
        grant_window_core(
            &err_state,
            GrantWindowRequest {
                window_meta: WindowMetadata {
                    window_id: "w1".into(),
                    title: "Slack".into(),
                    app_name: "Slack".into(),
                    rect,
                },
                gesture_token: tg,
            },
        )
        .unwrap();
        let tc = err_state
            .gesture_registry
            .mint_from_native_event(GestureAction::CaptureWindow, "w1", Utc::now());
        assert!(capture_window_core(
            &err_state,
            CaptureWindowRequest { window_id: "w1".into(), gesture_token: tc },
            |_| {},
        )
        .is_err());
        assert!(err_state.indicator.lock().unwrap().visible);
        assert_eq!(err_state.indicator.lock().unwrap().state, IndicatorState::Error);
    }
}
