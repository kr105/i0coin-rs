// SPDX-License-Identifier: Apache-2.0

//! Network-related RPC commands

use std::future::Future;
use std::pin::Pin;

use serde_json::{Value, json};

use super::{RpcCommand, RpcState};
use crate::nodes::{ConnectionType, NodeState};
use crate::rpc::error::RpcError;

/// Protocol version advertised by this node
const PROTOCOL_VERSION: u32 = 70015;

/// Returns all network RPC commands
pub fn commands() -> Vec<RpcCommand> {
	vec![
		RpcCommand {
			category: "network",
			name: "getpeerinfo",
			handler: handle_getpeerinfo,
			help: "getpeerinfo\n\nReturns data about each connected network node as a json array of objects.",
		},
		RpcCommand {
			category: "network",
			name: "getconnectioncount",
			handler: handle_getconnectioncount,
			help: "getconnectioncount\n\nReturns the number of connections to other nodes.",
		},
		RpcCommand {
			category: "network",
			name: "getnetworkinfo",
			handler: handle_getnetworkinfo,
			help: "getnetworkinfo\n\nReturns an object containing various state info regarding P2P networking.",
		},
	]
}

/// Handler for `getpeerinfo`
fn handle_getpeerinfo<'a>(
	state: &'a RpcState,
	_params: &'a [Value],
) -> Pin<Box<dyn Future<Output = Result<Value, RpcError>> + Send + 'a>> {
	Box::pin(async move {
		let mut peers = Vec::new();

		for entry in &state.node_manager.nodes {
			let ip = *entry.key();
			let node = entry.value();

			// Only include connected peers
			if !matches!(node.state, NodeState::Connected { .. }) {
				continue;
			}

			let inbound = matches!(node.connection_type, ConnectionType::Incoming);

			peers.push(json!({
				"addr": format!("{}:{}", ip, node.port),
				"services": format!("{:016x}", node.services.bits()),
				"lastsend": node.last_seen,
				"lastrecv": node.last_seen,
				// Ping latency tracking is not yet implemented
				"pingtime": 0,
				"conntime": node.conntime,
				"version": node.version,
				"subver": node.user_agent,
				"inbound": inbound,
				"startingheight": node.height,
			}));
		}

		Ok(Value::Array(peers))
	})
}

/// Handler for `getconnectioncount`
fn handle_getconnectioncount<'a>(
	state: &'a RpcState,
	_params: &'a [Value],
) -> Pin<Box<dyn Future<Output = Result<Value, RpcError>> + Send + 'a>> {
	Box::pin(async move {
		let count = state.node_manager.connected_count();
		Ok(json!(count))
	})
}

/// Handler for `getnetworkinfo`
fn handle_getnetworkinfo<'a>(
	state: &'a RpcState,
	_params: &'a [Value],
) -> Pin<Box<dyn Future<Output = Result<Value, RpcError>> + Send + 'a>> {
	Box::pin(async move {
		let version = env!("CARGO_PKG_VERSION");
		let connections = state.node_manager.connected_count();

		Ok(json!({
			"version": version,
			"subversion": format!("/i0coin-rs:{version}/"),
			"protocolversion": PROTOCOL_VERSION,
			"connections": connections,
		}))
	})
}
