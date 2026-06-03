use std::sync::Arc;

use serde_json::{Value, json};
use tauri::State;
use tokio::sync::Mutex;

use i0coin_core::rpc::RpcState;
use i0coin_core::rpc::commands::{self, RpcCommand};
use i0coin_core::rpc::server::dispatch_single;

use crate::state::AppState;

/// Lazily initialized RPC command registry and state
///
/// Built once on first use and reused for all subsequent calls
struct RpcBridge {
	rpc_state: Arc<RpcState>,
	commands: Vec<RpcCommand>,
}

static RPC_BRIDGE: std::sync::OnceLock<RpcBridge> = std::sync::OnceLock::new();

fn get_bridge(state: &AppState) -> &RpcBridge {
	RPC_BRIDGE.get_or_init(|| {
		let (tip_tx, tip_rx) = tokio::sync::watch::channel(state.chainstate.tip_height());
		drop(tip_tx);

		let rpc_state = Arc::new(RpcState {
			node_manager: Arc::clone(&state.node_manager),
			chainstate: Arc::clone(&state.chainstate),
			mempool: Arc::clone(&state.mempool),
			block_store: Arc::clone(&state.block_store),
			shutdown_tx: Mutex::new(None),
			datadir: state.datadir.clone(),
			wallet: Some(Arc::clone(&state.wallet)),
			profile: Arc::clone(&state.profile),
			params: state.params.clone(),
			tip_rx,
			mined_tx: None,
			longpoll_semaphore: Arc::new(tokio::sync::Semaphore::new(1)),
		});

		RpcBridge {
			rpc_state,
			commands: commands::all_commands(),
		}
	})
}

/// Execute an RPC method using the full command registry
// Tauri commands receive owned values from IPC deserialization
#[allow(clippy::needless_pass_by_value)]
#[tauri::command]
pub async fn execute_rpc(
	state: State<'_, AppState>,
	method: String,
	params: Value,
) -> Result<Value, String> {
	let bridge = get_bridge(&state);

	let params_array = match &params {
		Value::Array(_) => params.clone(),
		Value::Null => json!([]),
		_ => json!([params]),
	};

	let request = json!({
		"method": method,
		"params": params_array,
		"id": 1
	});

	let response = dispatch_single(&bridge.rpc_state, &bridge.commands, &request).await;

	// Return the result directly or the error
	if let Some(error) = response.get("error") {
		if !error.is_null() {
			return Ok(json!({ "error": error }));
		}
	}

	Ok(response.get("result").cloned().unwrap_or(Value::Null))
}
