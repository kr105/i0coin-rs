// SPDX-License-Identifier: Apache-2.0

//! Blockchain-related RPC commands

use std::future::Future;
use std::pin::Pin;

use serde_json::{Value, json};
use tracing::error;

use super::{RpcCommand, RpcState};
use crate::consensus::v1::difficulty::compact_to_difficulty;
use crate::rpc::error::{self, RpcError};
use crate::types::hash::Hash256;

/// Returns all blockchain RPC commands
pub fn commands() -> Vec<RpcCommand> {
	vec![
		RpcCommand {
			category: "blockchain",
			name: "getblockchaininfo",
			handler: handle_getblockchaininfo,
			help: "getblockchaininfo\n\nReturns an object containing various state info regarding blockchain processing.",
		},
		RpcCommand {
			category: "blockchain",
			name: "getbestblockhash",
			handler: handle_getbestblockhash,
			help: "getbestblockhash\n\nReturns the hash of the best (tip) block in the longest blockchain.",
		},
		RpcCommand {
			category: "blockchain",
			name: "getblockcount",
			handler: handle_getblockcount,
			help: "getblockcount\n\nReturns the number of blocks in the longest blockchain.",
		},
		RpcCommand {
			category: "blockchain",
			name: "getdifficulty",
			handler: handle_getdifficulty,
			help: "getdifficulty\n\nReturns the proof-of-work difficulty as a multiple of the minimum difficulty.",
		},
		RpcCommand {
			category: "blockchain",
			name: "getblockhash",
			handler: handle_getblockhash,
			help: "getblockhash height\n\nReturns hash of block in best-block-chain at height provided.",
		},
		RpcCommand {
			category: "blockchain",
			name: "getblockheader",
			handler: handle_getblockheader,
			help: "getblockheader \"hash\" ( verbose )\n\nIf verbose is false, returns a string that is serialized, hex-encoded data for blockheader 'hash'.\nIf verbose is true, returns an Object with information about blockheader 'hash'.",
		},
		RpcCommand {
			category: "blockchain",
			name: "getblock",
			handler: handle_getblock,
			help: "getblock \"hash\" ( verbosity )\n\nIf verbosity is 0, returns a string that is serialized, hex-encoded data for block 'hash'.\nIf verbosity is 1, returns an Object with information about block 'hash'.\nIf verbosity is 2, returns an Object with information about block 'hash' and information about each transaction.",
		},
	]
}

/// Parses a 64-character hex string into a `Hash256`
///
/// Hashes display in reversed byte order (block explorer convention),
/// so bytes are reversed when parsing to get wire order
fn parse_hash(hex: &str) -> Result<Hash256, RpcError> {
	if hex.len() != 64 {
		return Err(RpcError::new(
			error::INVALID_PARAMETER,
			format!("invalid hash length: expected 64 hex characters, got {}", hex.len()),
		));
	}

	let mut bytes = [0u8; 32];
	#[allow(clippy::indexing_slicing)] // chunks_exact(2) guarantees each chunk has exactly 2 elements
	for (i, chunk) in hex.as_bytes().chunks_exact(2).enumerate() {
		let hi = hex_nibble(chunk[0]).ok_or_else(|| {
			RpcError::new(
				error::INVALID_PARAMETER,
				format!("invalid hex character in hash at position {}", i.saturating_mul(2)),
			)
		})?;
		let lo = hex_nibble(chunk[1]).ok_or_else(|| {
			#[allow(clippy::arithmetic_side_effects)] // i*2 < 64, +1 won't overflow
			let pos = i * 2 + 1;
			RpcError::new(
				error::INVALID_PARAMETER,
				format!("invalid hex character in hash at position {pos}"),
			)
		})?;
		#[allow(clippy::arithmetic_side_effects)] // nibble values are 0..=15
		{
			bytes[i] = (hi << 4) | lo;
		}
	}

	// Reverse bytes: display order -> wire order
	bytes.reverse();

	Ok(Hash256::from_bytes(bytes))
}

/// Converts an ASCII hex character to its nibble value (0-15)
#[allow(clippy::arithmetic_side_effects)] // match arms guarantee subtraction won't underflow
pub(super) const fn hex_nibble(c: u8) -> Option<u8> {
	match c {
		b'0'..=b'9' => Some(c - b'0'),
		b'a'..=b'f' => Some(c - b'a' + 10),
		b'A'..=b'F' => Some(c - b'A' + 10),
		_ => None,
	}
}

/// Encodes a byte slice as lowercase hexadecimal
pub(super) fn hex_encode(bytes: &[u8]) -> String {
	let mut s = String::with_capacity(bytes.len().saturating_mul(2));
	for b in bytes {
		use std::fmt::Write;
		// write! to a String never fails
		let _ = write!(s, "{b:02x}");
	}
	s
}

/// Decodes a hex string into bytes
pub(super) fn hex_decode(hex: &str) -> Result<Vec<u8>, RpcError> {
	if !hex.len().is_multiple_of(2) {
		return Err(RpcError::new(error::INVALID_PARAMETER, "hex string has odd length"));
	}
	let mut bytes = Vec::with_capacity(hex.len() / 2);
	#[allow(clippy::indexing_slicing)] // chunks_exact(2) guarantees each chunk has exactly 2 elements
	for chunk in hex.as_bytes().chunks_exact(2) {
		let hi =
			hex_nibble(chunk[0]).ok_or_else(|| RpcError::new(error::INVALID_PARAMETER, "invalid hex character"))?;
		let lo =
			hex_nibble(chunk[1]).ok_or_else(|| RpcError::new(error::INVALID_PARAMETER, "invalid hex character"))?;
		#[allow(clippy::arithmetic_side_effects)] // nibble values are 0..=15
		bytes.push((hi << 4) | lo);
	}
	Ok(bytes)
}

/// Formats a `U256` as a zero-padded 64-character hex string
fn chainwork_hex(work: &crate::consensus::U256) -> String {
	format!("{work:064x}")
}

/// Handler for `getblockchaininfo`
#[allow(clippy::float_arithmetic)] // difficulty is a float value
fn handle_getblockchaininfo<'a>(
	state: &'a RpcState,
	_params: &'a [Value],
) -> Pin<Box<dyn Future<Output = Result<Value, RpcError>> + Send + 'a>> {
	Box::pin(async move {
		let blocks = state.chainstate.tip_height();

		let header_store = state.node_manager.header_store.read();
		let (best_hash, headers_height, chainwork) = header_store.best_tip();
		let tip_bits = header_store.tip_bits();
		drop(header_store);

		let difficulty = compact_to_difficulty(tip_bits);

		Ok(json!({
			"chain": "main",
			"blocks": blocks,
			"headers": headers_height,
			"bestblockhash": best_hash.to_string(),
			"difficulty": difficulty,
			"chainwork": chainwork_hex(&chainwork),
		}))
	})
}

/// Handler for `getbestblockhash`
fn handle_getbestblockhash<'a>(
	state: &'a RpcState,
	_params: &'a [Value],
) -> Pin<Box<dyn Future<Output = Result<Value, RpcError>> + Send + 'a>> {
	Box::pin(async move {
		let header_store = state.node_manager.header_store.read();
		let (best_hash, _, _) = header_store.best_tip();
		drop(header_store);

		Ok(Value::String(best_hash.to_string()))
	})
}

/// Handler for `getblockcount`
fn handle_getblockcount<'a>(
	state: &'a RpcState,
	_params: &'a [Value],
) -> Pin<Box<dyn Future<Output = Result<Value, RpcError>> + Send + 'a>> {
	Box::pin(async move {
		let height = state.chainstate.tip_height();
		Ok(json!(height))
	})
}

/// Handler for `getdifficulty`
#[allow(clippy::float_arithmetic)] // difficulty is a float value
fn handle_getdifficulty<'a>(
	state: &'a RpcState,
	_params: &'a [Value],
) -> Pin<Box<dyn Future<Output = Result<Value, RpcError>> + Send + 'a>> {
	Box::pin(async move {
		let header_store = state.node_manager.header_store.read();
		let tip_bits = header_store.tip_bits();
		drop(header_store);

		let difficulty = compact_to_difficulty(tip_bits);
		Ok(json!(difficulty))
	})
}

/// Handler for `getblockhash`
fn handle_getblockhash<'a>(
	state: &'a RpcState,
	params: &'a [Value],
) -> Pin<Box<dyn Future<Output = Result<Value, RpcError>> + Send + 'a>> {
	Box::pin(async move {
		let height = params
			.first()
			.and_then(Value::as_u64)
			.ok_or_else(|| RpcError::new(error::INVALID_PARAMETER, "missing or invalid height parameter"))?;

		// Height must fit in u32
		if height > u64::from(u32::MAX) {
			return Err(RpcError::new(error::INVALID_PARAMETER, "block height out of range"));
		}

		#[allow(clippy::cast_possible_truncation)] // validated above
		let height = height as u32;

		let header_store = state.node_manager.header_store.read();
		let hash = header_store
			.hash_at_height(height)
			.ok_or_else(|| RpcError::new(error::INVALID_PARAMETER, format!("block height {height} out of range")))?;
		drop(header_store);

		Ok(Value::String(hash.to_string()))
	})
}

/// Handler for `getblockheader`
#[allow(clippy::float_arithmetic)] // difficulty is a float value
fn handle_getblockheader<'a>(
	state: &'a RpcState,
	params: &'a [Value],
) -> Pin<Box<dyn Future<Output = Result<Value, RpcError>> + Send + 'a>> {
	Box::pin(async move {
		let hash_str = params
			.first()
			.and_then(Value::as_str)
			.ok_or_else(|| RpcError::new(error::INVALID_PARAMETER, "missing or invalid hash parameter"))?;

		let verbose = params.get(1).and_then(Value::as_bool).unwrap_or(true);

		let hash = parse_hash(hash_str)?;

		let header_store = state.node_manager.header_store.read();
		let stored = header_store
			.get(&hash)
			.ok_or_else(|| RpcError::new(error::INVALID_PARAMETER, format!("block header {hash_str} not found")))?;

		if !verbose {
			// Return serialized header as hex
			let header_bytes = stored.header.to_bytes();
			let _ = stored;
			drop(header_store);
			return Ok(Value::String(hex_encode(&header_bytes)));
		}

		// Clone all needed data out of the borrow before dropping the lock
		let header = stored.header.clone();
		let height = stored.height;
		let chainwork = stored.chainwork;
		let _ = stored;
		let difficulty = compact_to_difficulty(header.bits());

		let tip_height = header_store.height();
		#[allow(clippy::arithmetic_side_effects)] // tip_height >= height for active chain blocks
		let confirmations = if height <= tip_height {
			i64::from(tip_height - height) + 1
		} else {
			0
		};

		// Get next block hash if not at tip
		#[allow(clippy::arithmetic_side_effects)] // height + 1 checked via saturating_add
		let next_hash = header_store.hash_at_height(height.saturating_add(1));

		let prev_hash_str = if header.prev_hash() == Hash256::ZERO {
			None
		} else {
			Some(header.prev_hash().to_string())
		};

		drop(header_store);

		let mut result = json!({
			"hash": hash.to_string(),
			"confirmations": confirmations,
			"height": height,
			"version": header.version(),
			"merkleroot": header.merkle_root().to_string(),
			"time": header.timestamp(),
			"bits": format!("{:08x}", header.bits()),
			"nonce": header.nonce(),
			"difficulty": difficulty,
			"chainwork": chainwork_hex(&chainwork),
		});

		// serde_json Value index with string keys auto-inserts, cannot panic
		#[allow(clippy::indexing_slicing)]
		if let Some(prev) = prev_hash_str {
			result["previousblockhash"] = Value::String(prev);
		}
		#[allow(clippy::indexing_slicing)]
		if let Some(next) = next_hash {
			result["nextblockhash"] = Value::String(next.to_string());
		}

		Ok(result)
	})
}

/// Handler for `getblock`
#[allow(clippy::float_arithmetic)] // difficulty is a float value
fn handle_getblock<'a>(
	state: &'a RpcState,
	params: &'a [Value],
) -> Pin<Box<dyn Future<Output = Result<Value, RpcError>> + Send + 'a>> {
	Box::pin(async move {
		let hash_str = params
			.first()
			.and_then(Value::as_str)
			.ok_or_else(|| RpcError::new(error::INVALID_PARAMETER, "missing or invalid hash parameter"))?;

		let verbosity = params
			.get(1)
			.map(|v| {
				v.as_u64().ok_or_else(|| {
					RpcError::new(
						error::INVALID_PARAMETER,
						"invalid verbosity parameter, expected integer",
					)
				})
			})
			.transpose()?
			.unwrap_or(1);

		let hash = parse_hash(hash_str)?;

		// Verbosity 0: return raw hex
		if verbosity == 0 {
			let raw = state.block_store.load_block(&hash).map_err(|e| {
				error!(hash = %hash_str, error = %e, "failed to load block");
				RpcError::new(error::INVALID_PARAMETER, format!("block {hash_str} not found"))
			})?;
			return Ok(Value::String(hex_encode(&raw)));
		}

		// Load and deserialize block
		let raw = state.block_store.load_block(&hash).map_err(|e| {
			error!(hash = %hash_str, error = %e, "failed to load block");
			RpcError::new(error::INVALID_PARAMETER, format!("block {hash_str} not found"))
		})?;

		let block = crate::types::block::Block::from_bytes(&raw).map_err(|e| {
			error!(hash = %hash_str, error = %e, "failed to deserialize block");
			RpcError::new(error::INTERNAL_ERROR, "failed to deserialize block")
		})?;

		// Get header metadata
		let header_store = state.node_manager.header_store.read();
		let stored = header_store.get(&hash);

		let (height, chainwork, confirmations) = if let Some(s) = stored {
			let tip_height = header_store.height();
			#[allow(clippy::arithmetic_side_effects)] // tip_height >= height for active chain blocks
			let conf = if s.height <= tip_height {
				i64::from(tip_height - s.height) + 1
			} else {
				0
			};
			(s.height, s.chainwork, conf)
		} else {
			drop(header_store);
			return Err(RpcError::new(
				error::INVALID_PARAMETER,
				format!("block header {hash_str} not found in header store"),
			));
		};

		#[allow(clippy::arithmetic_side_effects)] // height + 1 checked via saturating_add
		let next_hash = header_store.hash_at_height(height.saturating_add(1));
		let prev_hash = if block.header.prev_hash() == Hash256::ZERO {
			None
		} else {
			Some(block.header.prev_hash().to_string())
		};
		drop(header_store);

		let difficulty = compact_to_difficulty(block.header.bits());
		let block_size = raw.len();
		let n_tx = block.transactions.len();

		// Build transaction list based on verbosity
		let tx_value = if verbosity >= 2 {
			// Full transaction details
			let txs: Vec<Value> = block.transactions.iter().map(format_transaction_verbose).collect();
			Value::Array(txs)
		} else {
			// Just txids
			let txids: Vec<Value> = block
				.transactions
				.iter()
				.map(|tx| Value::String(tx.txid().to_string()))
				.collect();
			Value::Array(txids)
		};

		let mut result = json!({
			"hash": hash.to_string(),
			"confirmations": confirmations,
			"size": block_size,
			"height": height,
			"version": block.header.version(),
			"merkleroot": block.header.merkle_root().to_string(),
			"tx": tx_value,
			"time": block.header.timestamp(),
			"bits": format!("{:08x}", block.header.bits()),
			"nonce": block.header.nonce(),
			"difficulty": difficulty,
			"chainwork": chainwork_hex(&chainwork),
			"nTx": n_tx,
		});

		// serde_json Value index with string keys auto-inserts, cannot panic
		#[allow(clippy::indexing_slicing)]
		if let Some(prev) = prev_hash {
			result["previousblockhash"] = Value::String(prev);
		}
		#[allow(clippy::indexing_slicing)]
		if let Some(next) = next_hash {
			result["nextblockhash"] = Value::String(next.to_string());
		}

		Ok(result)
	})
}

/// Formats a transaction as a verbose JSON object for `getblock` verbosity 2
fn format_transaction_verbose(tx: &crate::types::transaction::Transaction) -> Value {
	let vin: Vec<Value> = tx
		.vin()
		.iter()
		.map(|input| {
			if tx.is_coinbase() {
				json!({
					"coinbase": hex_encode(&input.script_sig),
					"sequence": input.sequence,
				})
			} else {
				json!({
					"txid": input.prev_output.txid.to_string(),
					"vout": input.prev_output.index,
					"scriptSig": {
						"hex": hex_encode(&input.script_sig),
					},
					"sequence": input.sequence,
				})
			}
		})
		.collect();

	let vout: Vec<Value> = tx
		.vout()
		.iter()
		.enumerate()
		.map(|(n, output)| {
			json!({
				"value": super::satoshi_to_coin_signed(output.value),
				"n": n,
				"scriptPubKey": {
					"hex": hex_encode(&output.script_pubkey),
				},
			})
		})
		.collect();

	json!({
		"txid": tx.txid().to_string(),
		"version": tx.version(),
		"vin": vin,
		"vout": vout,
		"locktime": tx.locktime(),
	})
}
