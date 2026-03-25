use tauri::State;

use crate::state::AppState;

/// Execute an arbitrary RPC method, returning a mock response
// Result kept: real implementation will fail (connection errors, unknown methods, etc.)
// Tauri commands receive owned values from IPC deserialization, &str/&Value not applicable
#[allow(
    clippy::unnecessary_wraps,
    clippy::needless_pass_by_value,
    clippy::missing_const_for_fn
)]
#[tauri::command]
pub fn execute_rpc(
    _state: State<'_, AppState>,
    method: String,
    params: serde_json::Value,
) -> Result<serde_json::Value, String> {
    Ok(serde_json::json!({
        "result": format!("Mock response for '{}' with params: {}", method, params),
        "mock": true
    }))
}
