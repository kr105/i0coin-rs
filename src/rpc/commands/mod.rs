// SPDX-License-Identifier: Apache-2.0

//! RPC command registry and dispatch
//!
//! Maps JSON-RPC method names to async handler functions. Each command
//! is registered with a category, name, handler, and help text for the
//! `help` command

pub mod blockchain;
pub mod control;
pub mod mempool;
pub mod mining;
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

/// Converts unsigned base units to coin value (f64) for JSON display
///
/// Bitcoin Core returns monetary values as floating-point coin amounts
/// (e.g. 1.50000000 instead of 150000000). Use `satoshi_to_coin_signed`
/// for values that can be negative (e.g. send amounts in listtransactions)
pub fn satoshi_to_coin(value: u64) -> f64 {
	#[allow(clippy::float_arithmetic, clippy::cast_precision_loss)] // float division needed for coin display
	{
		value as f64 / 100_000_000.0
	}
}

/// Converts signed base units to coin value (f64) for JSON display
///
/// Used where the value can be negative, such as send entries in listtransactions
pub fn satoshi_to_coin_signed(value: i64) -> f64 {
	#[allow(clippy::float_arithmetic, clippy::cast_precision_loss)] // float division needed for coin display
	{
		value as f64 / 100_000_000.0
	}
}

/// Returns the full list of registered RPC commands
pub fn all_commands() -> Vec<RpcCommand> {
	let mut cmds = Vec::new();
	cmds.extend(control::commands());
	cmds.extend(blockchain::commands());
	cmds.extend(mempool::commands());
	cmds.extend(network::commands());
	cmds.extend(mining::commands());
	cmds.extend(wallet::commands());
	cmds
}
