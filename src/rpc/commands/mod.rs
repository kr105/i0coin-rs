// SPDX-License-Identifier: Apache-2.0

//! RPC command registry and dispatch
//!
//! Maps JSON-RPC method names to async handler functions. Each command
//! is registered with a category, name, handler, and help text for the
//! `help` command

pub mod blockchain;
pub mod control;
pub mod mempool;
pub mod network;
pub mod wallet;

use std::future::Future;
use std::pin::Pin;

use serde_json::Value;

use super::RpcState;
use super::error::RpcError;

/// Type alias for an RPC handler function
///
/// Each handler receives the shared state and positional params array,
/// returning either a JSON result or an RPC error
type HandlerFn =
	for<'a> fn(&'a RpcState, &'a [Value]) -> Pin<Box<dyn Future<Output = Result<Value, RpcError>> + Send + 'a>>;

/// A registered RPC command
pub struct RpcCommand {
	/// Category for grouping in help output (e.g. "blockchain", "network")
	pub category: &'static str,
	/// The method name clients use to call this command
	pub name: &'static str,
	/// The handler function
	pub handler: HandlerFn,
	/// Help text describing usage and parameters
	pub help: &'static str,
}

/// Returns the full list of registered RPC commands
pub fn all_commands() -> Vec<RpcCommand> {
	let mut cmds = Vec::new();
	cmds.extend(control::commands());
	cmds.extend(blockchain::commands());
	cmds.extend(mempool::commands());
	cmds.extend(network::commands());
	cmds.extend(wallet::commands());
	cmds
}
