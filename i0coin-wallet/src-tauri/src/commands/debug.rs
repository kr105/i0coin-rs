use tauri::State;

use crate::state::AppState;

/// Execute an RPC method
///
/// Supports a subset of common commands directly. Full RPC dispatch
/// will be added when the command registry is decoupled from the
/// HTTP server context
// Tauri commands receive owned values from IPC deserialization
// Result kept: full RPC dispatch will return errors for unknown methods
#[allow(clippy::needless_pass_by_value, clippy::unnecessary_wraps)]
#[tauri::command]
pub fn execute_rpc(
	state: State<'_, AppState>,
	method: String,
	_params: serde_json::Value,
) -> Result<serde_json::Value, String> {
	match method.as_str() {
		"getblockcount" => {
			let height = state.chainstate.tip_height();
			Ok(serde_json::json!({ "result": height }))
		}
		"getbestblockhash" => {
			let hash = state.chainstate.tip();
			Ok(serde_json::json!({ "result": hash.to_string() }))
		}
		"getconnectioncount" => {
			let count = state.node_manager.connected_count();
			Ok(serde_json::json!({ "result": count }))
		}
		"getdifficulty" => {
			let tip_bits = state.node_manager.header_store.read().tip_bits();
			let difficulty = i0coin_core::consensus::v1::difficulty::compact_to_difficulty(tip_bits);
			Ok(serde_json::json!({ "result": difficulty }))
		}
		_ => Ok(serde_json::json!({
			"error": format!("RPC method '{}' not yet available in wallet console", method)
		})),
	}
}
