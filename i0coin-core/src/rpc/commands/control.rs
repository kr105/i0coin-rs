// SPDX-License-Identifier: Apache-2.0

//! Control RPC commands: getinfo, help, stop

use std::future::Future;
use std::pin::Pin;

use serde_json::{Value, json};
use tracing::info;

use super::{RpcCommand, RpcState};
use crate::consensus::v1::difficulty::compact_to_difficulty;
use crate::rpc::error::{self, RpcError};

/// Returns all control RPC commands
pub fn commands() -> Vec<RpcCommand> {
	vec![
		RpcCommand {
			category: "control",
			name: "getinfo",
			handler: handle_getinfo,
			help: "getinfo\n\nReturns an object containing various state info.",
		},
		RpcCommand {
			category: "control",
			name: "help",
			handler: handle_help,
			help: "help ( \"command\" )\n\nList all commands, or get help for a specified command.",
		},
		RpcCommand {
			category: "control",
			name: "stop",
			handler: handle_stop,
			help: "stop\n\nStop the i0coin-rs server.",
		},
	]
}

/// Handler for `getinfo`
#[allow(clippy::float_arithmetic)]
// Difficulty calculation requires float division
fn handle_getinfo<'a>(
	state: &'a RpcState,
	_params: &'a [Value],
) -> Pin<Box<dyn Future<Output = Result<Value, RpcError>> + Send + 'a>> {
	Box::pin(async move {
		let blocks = state.chainstate.tip_height();

		let header_store = state.node_manager.header_store.read();
		let (_, headers_height, _) = header_store.best_tip();
		let tip_bits = header_store.tip_bits();
		drop(header_store);

		let difficulty = compact_to_difficulty(tip_bits);
		let connections = state.node_manager.connected_count();

		Ok(json!({
			"version": env!("CARGO_PKG_VERSION"),
			"protocolversion": 70015,
			"blocks": blocks,
			"headers": headers_height,
			"connections": connections,
			"difficulty": difficulty,
		}))
	})
}

/// Handler for `help`
fn handle_help<'a>(
	_state: &'a RpcState,
	params: &'a [Value],
) -> Pin<Box<dyn Future<Output = Result<Value, RpcError>> + Send + 'a>> {
	Box::pin(async move {
		let all = super::all_commands();

		// If a command name was provided, show help for that specific command
		if let Some(name) = params.first().and_then(Value::as_str) {
			if name.is_empty() {
				return Ok(format_all_help(&all));
			}
			for cmd in &all {
				if cmd.name == name {
					return Ok(Value::String(cmd.help.to_string()));
				}
			}
			return Err(RpcError::new(
				error::METHOD_NOT_FOUND,
				format!("help: unknown command: {name}"),
			));
		}

		Ok(format_all_help(&all))
	})
}

/// Formats help text for all commands grouped by category
fn format_all_help(cmds: &[RpcCommand]) -> Value {
	let mut categories: Vec<&str> = cmds.iter().map(|c| c.category).collect();
	categories.sort_unstable();
	categories.dedup();

	let mut output = String::new();
	for cat in &categories {
		output.push_str("== ");
		output.push_str(cat);
		output.push_str(" ==\n");
		for cmd in cmds {
			if cmd.category == *cat {
				// Show first line of help (the usage line)
				let first_line = cmd.help.lines().next().unwrap_or(cmd.name);
				output.push_str(first_line);
				output.push('\n');
			}
		}
	}

	// Remove trailing newline
	if output.ends_with('\n') {
		output.pop();
	}

	Value::String(output)
}

/// Handler for `stop`
fn handle_stop<'a>(
	state: &'a RpcState,
	_params: &'a [Value],
) -> Pin<Box<dyn Future<Output = Result<Value, RpcError>> + Send + 'a>> {
	Box::pin(async move {
		let sender = state.shutdown_tx.lock().await.take();
		if let Some(tx) = sender {
			info!("RPC stop command received, initiating shutdown");
			// Ignore send error -- receiver may already be dropped
			let _ = tx.send(());
		}
		Ok(Value::String("i0coin-rs server stopping".to_string()))
	})
}
