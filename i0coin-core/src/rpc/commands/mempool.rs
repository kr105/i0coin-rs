// SPDX-License-Identifier: Apache-2.0

//! Mempool-related RPC commands

use std::future::Future;
use std::pin::Pin;

use serde_json::{Value, json};

use super::{RpcCommand, RpcState, satoshi_to_coin};
use crate::rpc::error::RpcError;

/// Returns all mempool RPC commands
pub fn commands() -> Vec<RpcCommand> {
	vec![
		RpcCommand {
			category: "mempool",
			name: "getmempoolinfo",
			handler: handle_getmempoolinfo,
			help: "getmempoolinfo\n\nReturns details on the active state of the TX memory pool.",
		},
		RpcCommand {
			category: "mempool",
			name: "getrawmempool",
			handler: handle_getrawmempool,
			help: "getrawmempool ( verbose )\n\nReturns all transaction ids in memory pool as a json array of string transaction ids.\nIf verbose is true, returns a json object with transaction details.",
		},
	]
}

/// Handler for `getmempoolinfo`
fn handle_getmempoolinfo<'a>(
	state: &'a RpcState,
	_params: &'a [Value],
) -> Pin<Box<dyn Future<Output = Result<Value, RpcError>> + Send + 'a>> {
	Box::pin(async move {
		let pool = state.mempool.read().await;
		let info = pool.get_stats();
		drop(pool);

		let total_fee = satoshi_to_coin(info.total_fees);

		Ok(json!({
			"size": info.count,
			"bytes": info.total_size,
			"total_fee": total_fee,
		}))
	})
}

/// Handler for `getrawmempool`
fn handle_getrawmempool<'a>(
	state: &'a RpcState,
	params: &'a [Value],
) -> Pin<Box<dyn Future<Output = Result<Value, RpcError>> + Send + 'a>> {
	Box::pin(async move {
		let verbose = params.first().and_then(Value::as_bool).unwrap_or(false);

		let mempool = state.mempool.read().await;

		if !verbose {
			let txids: Vec<Value> = mempool
				.txids()
				.iter()
				.map(|txid| Value::String(txid.to_string()))
				.collect();
			drop(mempool);
			return Ok(Value::Array(txids));
		}

		// Verbose: return object mapping txid -> details (Bitcoin Core compat)
		let mut result = serde_json::Map::new();
		for txid in mempool.txids() {
			if let Some(entry) = mempool.get(&txid) {
				let fee = satoshi_to_coin(entry.fee);
				let depends: Vec<String> = mempool
					.parent_txids(&txid)
					.iter()
					.map(std::string::ToString::to_string)
					.collect();
				result.insert(
					txid.to_string(),
					json!({
						"size": entry.size,
						"fee": fee,
						"time": entry.added_time,
						"depends": depends,
					}),
				);
			}
		}
		drop(mempool);

		Ok(Value::Object(result))
	})
}
