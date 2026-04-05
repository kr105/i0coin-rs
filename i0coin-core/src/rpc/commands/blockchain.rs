// SPDX-License-Identifier: Apache-2.0

//! Blockchain-related RPC commands

use std::future::Future;
use std::pin::Pin;

use serde_json::{Value, json};
use tracing::error;

use super::{RpcCommand, RpcState};
use crate::auxpow::AuxPow;
use crate::consensus::compute_median_time_past;
use crate::consensus::v1::difficulty::compact_to_difficulty;
use crate::rpc::error::{self, RpcError};
use crate::script_standard;
use crate::types::hash::Hash256;
use crate::types::transaction::OutPoint;

/// Number of retries for height-based filter RPCs when the active chain
/// changes while assembling the response
const FILTER_LOOKUP_RETRIES: usize = 3;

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
		RpcCommand {
			category: "blockchain",
			name: "getblockbatch",
			handler: handle_getblockbatch,
			help: "getblockbatch startheight count ( verbose )\n\nReturns an array of blocks starting at startheight.\n\nArguments:\n1. startheight  (numeric, required) The starting block height\n2. count        (numeric, required) Number of blocks to return (max 1000)\n3. verbose      (boolean, optional, default=true) true includes decoded transactions\n\nResult:\n[  (array of block objects, same format as getblock with verbosity 1 or 2)  ]",
		},
		RpcCommand {
			category: "blockchain",
			name: "getblockfilter",
			handler: handle_getblockfilter,
			help: "getblockfilter \"hash_or_height\"\n\nReturns the compact block filter and metadata for the specified block.",
		},
		RpcCommand {
			category: "blockchain",
			name: "getblockfilterbatch",
			handler: handle_getblockfilterbatch,
			help: "getblockfilterbatch startheight count\n\nReturns compact block filters for a contiguous height range (max 1000).",
		},
		RpcCommand {
			category: "rawtransactions",
			name: "getrawtransaction",
			handler: handle_getrawtransaction,
			help: "getrawtransaction \"txid\" ( verbose )\n\nReturn the raw transaction data.\n\nIf verbose=0, returns a string that is serialized, hex-encoded data for 'txid'.\nIf verbose is non-zero, returns an Object with information about 'txid'.",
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
		let mediantime = compute_median_time_past(&*header_store, blocks);
		drop(header_store);

		let difficulty = compact_to_difficulty(tip_bits);

		// Verification progress: ratio of validated blocks to known headers
		// Clamp to 1.0: blocks is read before the header_store lock, so a
		// concurrent tip advance could briefly make blocks > headers_height
		#[allow(clippy::float_arithmetic)] // float division for progress ratio
		let verification_progress = if headers_height > 0 {
			(f64::from(blocks) / f64::from(headers_height)).min(1.0)
		} else {
			0.0
		};

		let mut result = json!({
			"chain": "main",
			"blocks": blocks,
			"headers": headers_height,
			"bestblockhash": best_hash.to_string(),
			"difficulty": difficulty,
			"verificationprogress": verification_progress,
			"chainwork": chainwork_hex(&chainwork),
		});

		#[allow(clippy::indexing_slicing)] // serde_json string-key indexing auto-inserts
		if let Some(mtp) = mediantime {
			result["mediantime"] = json!(mtp);
		}

		Ok(result)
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
		let on_active_chain = header_store.hash_at_height(height).is_some_and(|h| h == hash);
		#[allow(clippy::arithmetic_side_effects)] // tip_height >= height for active chain blocks
		let confirmations = if on_active_chain {
			i64::from(tip_height - height) + 1
		} else {
			-1
		};

		// Get next block hash if not at tip (only meaningful for active chain blocks)
		#[allow(clippy::arithmetic_side_effects)] // height + 1 checked via saturating_add
		let next_hash = if on_active_chain {
			header_store.hash_at_height(height.saturating_add(1))
		} else {
			None
		};
		let mediantime = compute_median_time_past(&*header_store, height);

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
			"mediantime": mediantime,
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
fn handle_getblock<'a>(
	state: &'a RpcState,
	params: &'a [Value],
) -> Pin<Box<dyn Future<Output = Result<Value, RpcError>> + Send + 'a>> {
	Box::pin(async move {
		let hash_str = params
			.first()
			.and_then(Value::as_str)
			.ok_or_else(|| RpcError::new(error::INVALID_PARAMETER, "missing or invalid hash parameter"))?;

		// Accept both boolean (pre-0.15 compat) and integer (0=hex, 1=json, 2=json+tx detail)
		let verbosity = match params.get(1) {
			Some(v) if v.is_boolean() => u64::from(v.as_bool().unwrap_or(true)),
			Some(v) => v.as_u64().ok_or_else(|| {
				RpcError::new(
					error::INVALID_PARAMETER,
					"invalid verbosity parameter, expected integer or boolean",
				)
			})?,
			None => 1,
		};

		let hash = parse_hash(hash_str)?;

		// Verbosity 0: return raw hex
		if verbosity == 0 {
			let (block, _size) = load_block(state, &hash)?;
			return Ok(Value::String(hex_encode(&block.to_bytes())));
		}

		block_to_json(state, &hash, verbosity >= 2)
	})
}

/// Handler for `getblockbatch`
///
/// Returns an array of blocks starting from a given height.
/// Custom i0coin RPC command for efficient batch block retrieval
fn handle_getblockbatch<'a>(
	state: &'a RpcState,
	params: &'a [Value],
) -> Pin<Box<dyn Future<Output = Result<Value, RpcError>> + Send + 'a>> {
	Box::pin(async move {
		let start_height = params
			.first()
			.and_then(Value::as_u64)
			.ok_or_else(|| RpcError::new(error::INVALID_PARAMETER, "missing or invalid startheight parameter"))?;

		let count = params
			.get(1)
			.and_then(Value::as_u64)
			.ok_or_else(|| RpcError::new(error::INVALID_PARAMETER, "missing or invalid count parameter"))?;

		let verbose_tx = params
			.get(2)
			.map(|v| {
				v.as_bool().ok_or_else(|| {
					RpcError::new(error::INVALID_PARAMETER, "invalid verbose parameter, expected boolean")
				})
			})
			.transpose()?
			.unwrap_or(true);

		if !(1..=1000).contains(&count) {
			return Err(RpcError::new(
				error::INVALID_PARAMETER,
				"count must be between 1 and 1000",
			));
		}

		let tip_height = state.node_manager.header_store.read().height();

		if start_height > u64::from(tip_height) {
			return Err(RpcError::new(error::INVALID_PARAMETER, "start height out of range"));
		}

		// start_height validated <= tip_height (u32), count validated <= 1000
		let start = u32::try_from(start_height)
			.map_err(|_| RpcError::new(error::INVALID_PARAMETER, "start height out of range"))?;
		let count = u32::try_from(count).map_err(|_| RpcError::new(error::INVALID_PARAMETER, "count out of range"))?;
		let end = std::cmp::min(start.saturating_add(count).saturating_sub(1), tip_height);

		(start..=end)
			.map(|h| {
				let hash = state
					.node_manager
					.header_store
					.read()
					.hash_at_height(h)
					.ok_or_else(|| RpcError::new(error::INVALID_PARAMETER, format!("no block at height {h}")))?;
				block_to_json(state, &hash, verbose_tx)
			})
			.collect::<Result<Vec<_>, _>>()
			.map(Value::Array)
	})
}

/// Resolves a block filter for an exact block hash and returns its JSON representation
#[allow(clippy::significant_drop_tightening)] // header_store dropped at block scope boundary before DB read
fn filter_for_hash(state: &RpcState, hash: Hash256) -> Result<Value, RpcError> {
	let (height, filter_hash) = {
		let header_store = state.node_manager.header_store.read();
		let stored = header_store
			.get(&hash)
			.ok_or_else(|| RpcError::new(error::INVALID_PARAMETER, format!("block {hash} not found")))?;
		let filter_hash = match &stored.header {
			crate::types::block::BlockHeader::V2(v2h) => v2h.hash_filter_root.to_string(),
			crate::types::block::BlockHeader::V1(_) => {
				return Err(RpcError::new(
					error::INVALID_PARAMETER,
					format!("block {hash} is a V1 block with no filter"),
				));
			}
		};
		(stored.height, filter_hash)
	};

	let (n, filter_bytes) = state
		.chainstate
		.get_block_filter_by_hash(&hash)
		.map_err(|e| {
			error!(block = %hash, error = %e, "failed to load block filter by hash");
			RpcError::new(error::INTERNAL_ERROR, "failed to load block filter")
		})?
		.ok_or_else(|| {
			RpcError::new(
				error::INVALID_PARAMETER,
				format!("block filter not available for block {hash}"),
			)
		})?;

	Ok(json!({
		"blockhash": hash.to_string(),
		"height": height,
		"filterhash": filter_hash,
		"n": n,
		"filter": hex_encode(&filter_bytes),
	}))
}

/// Returns the active-chain block hash and committed filter hash at a height
#[allow(clippy::significant_drop_tightening)] // header_store borrowed across multiple lookups, dropped at function exit
fn active_filter_header_at_height(state: &RpcState, height: u32) -> Result<(Hash256, String), RpcError> {
	let header_store = state.node_manager.header_store.read();
	let hash = header_store
		.hash_at_height(height)
		.ok_or_else(|| RpcError::new(error::INVALID_PARAMETER, format!("no block at height {height}")))?;
	let stored = header_store
		.get(&hash)
		.ok_or_else(|| RpcError::new(error::INVALID_PARAMETER, format!("header not found at height {height}")))?;
	let filter_hash = match &stored.header {
		crate::types::block::BlockHeader::V2(v2h) => v2h.hash_filter_root.to_string(),
		crate::types::block::BlockHeader::V1(_) => {
			return Err(RpcError::new(
				error::INVALID_PARAMETER,
				format!("block at height {height} is a V1 block with no filter"),
			));
		}
	};
	Ok((hash, filter_hash))
}

/// Resolves the current active-chain block at a height and returns its filter
fn filter_at_height(state: &RpcState, height: u32) -> Result<Value, RpcError> {
	for _ in 0..FILTER_LOOKUP_RETRIES {
		let (hash, filter_hash) = active_filter_header_at_height(state, height)?;
		let filter = state.chainstate.get_block_filter_by_hash(&hash).map_err(|e| {
			error!(block = %hash, error = %e, "failed to load block filter by hash");
			RpcError::new(error::INTERNAL_ERROR, "failed to load block filter")
		})?;

		let still_active = {
			let header_store = state.node_manager.header_store.read();
			header_store
				.hash_at_height(height)
				.is_some_and(|current| current == hash)
		};
		if !still_active {
			continue;
		}

		let (n, filter_bytes) = filter.ok_or_else(|| {
			RpcError::new(
				error::INVALID_PARAMETER,
				format!("block filter not available at height {height}"),
			)
		})?;

		return Ok(json!({
			"blockhash": hash.to_string(),
			"height": height,
			"filterhash": filter_hash,
			"n": n,
			"filter": hex_encode(&filter_bytes),
		}));
	}

	Err(RpcError::new(
		error::INTERNAL_ERROR,
		"active chain changed during filter lookup, retry",
	))
}

/// Handler for `getblockfilter`
///
/// Returns the compact block filter and metadata for a single block,
/// identified by hash or height
fn handle_getblockfilter<'a>(
	state: &'a RpcState,
	params: &'a [Value],
) -> Pin<Box<dyn Future<Output = Result<Value, RpcError>> + Send + 'a>> {
	Box::pin(async move {
		let param = params
			.first()
			.ok_or_else(|| RpcError::new(error::INVALID_PARAMETER, "missing hash_or_height parameter"))?;

		// Try as numeric height first
		let height = if let Some(h) = param.as_u64() {
			if h > u64::from(u32::MAX) {
				return Err(RpcError::new(error::INVALID_PARAMETER, "block height out of range"));
			}
			#[allow(clippy::cast_possible_truncation)] // validated above
			{
				h as u32
			}
		} else if let Some(hash_str) = param.as_str() {
			return filter_for_hash(state, parse_hash(hash_str)?);
		} else {
			return Err(RpcError::new(
				error::INVALID_PARAMETER,
				"hash_or_height must be a number or hex string",
			));
		};
		filter_at_height(state, height)
	})
}

/// Handler for `getblockfilterbatch`
///
/// Returns compact block filters for a contiguous height range (max 1000).
/// Collects header data under a single lock and reads all filters in one
/// DB transaction for snapshot consistency and reduced overhead
fn handle_getblockfilterbatch<'a>(
	state: &'a RpcState,
	params: &'a [Value],
) -> Pin<Box<dyn Future<Output = Result<Value, RpcError>> + Send + 'a>> {
	Box::pin(async move {
		let start_height = params
			.first()
			.and_then(Value::as_u64)
			.ok_or_else(|| RpcError::new(error::INVALID_PARAMETER, "missing or invalid startheight parameter"))?;

		let count = params
			.get(1)
			.and_then(Value::as_u64)
			.ok_or_else(|| RpcError::new(error::INVALID_PARAMETER, "missing or invalid count parameter"))?;

		if !(1..=1000).contains(&count) {
			return Err(RpcError::new(
				error::INVALID_PARAMETER,
				"count must be between 1 and 1000",
			));
		}

		let start = u32::try_from(start_height)
			.map_err(|_| RpcError::new(error::INVALID_PARAMETER, "start height out of range"))?;
		let count = u32::try_from(count).map_err(|_| RpcError::new(error::INVALID_PARAMETER, "count out of range"))?;

		for _ in 0..FILTER_LOOKUP_RETRIES {
			// Collect header data (hash + filter_hash) under a single lock
			let (end, header_data) = {
				let header_store = state.node_manager.header_store.read();
				let tip_height = header_store.height();
				if start > tip_height {
					return Err(RpcError::new(error::INVALID_PARAMETER, "start height out of range"));
				}
				let end = std::cmp::min(start.saturating_add(count).saturating_sub(1), tip_height);

				#[allow(clippy::arithmetic_side_effects)] // end >= start guaranteed, +1 won't overflow u32
				let mut data = Vec::with_capacity((end - start + 1) as usize);
				for h in start..=end {
					let hash = header_store
						.hash_at_height(h)
						.ok_or_else(|| RpcError::new(error::INVALID_PARAMETER, format!("no block at height {h}")))?;
					let stored = header_store.get(&hash).ok_or_else(|| {
						RpcError::new(error::INVALID_PARAMETER, format!("header not found at height {h}"))
					})?;
					let filter_hash_str = match &stored.header {
						crate::types::block::BlockHeader::V2(v2h) => v2h.hash_filter_root.to_string(),
						crate::types::block::BlockHeader::V1(_) => {
							return Err(RpcError::new(
								error::INVALID_PARAMETER,
								format!("block at height {h} is a V1 block with no filter"),
							));
						}
					};
					data.push((h, hash, filter_hash_str));
				}
				drop(header_store);
				(end, data)
			};

			// Batch-read all filters in a single DB transaction
			let requested_hashes: Vec<Hash256> = header_data.iter().map(|(_, hash, _)| *hash).collect();
			let filters = state
				.chainstate
				.get_block_filters_by_hashes(&requested_hashes)
				.map_err(|e| {
					error!(start, end, error = %e, "failed to load block filters batch");
					RpcError::new(error::INTERNAL_ERROR, "failed to load block filters")
				})?;

			let still_active = {
				let header_store = state.node_manager.header_store.read();
				header_data.iter().all(|(height, hash, _)| {
					header_store
						.hash_at_height(*height)
						.is_some_and(|current| current == *hash)
				})
			};
			if !still_active {
				continue;
			}

			return header_data
				.into_iter()
				.zip(filters)
				.map(|((height, hash, filter_hash_str), filter_opt)| {
					let (n, filter_bytes) = filter_opt.ok_or_else(|| {
						RpcError::new(
							error::INVALID_PARAMETER,
							format!("block filter not available at height {height}"),
						)
					})?;
					Ok(json!({
						"blockhash": hash.to_string(),
						"height": height,
						"filterhash": filter_hash_str,
						"n": n,
						"filter": hex_encode(&filter_bytes),
					}))
				})
				.collect::<Result<Vec<_>, _>>()
				.map(Value::Array);
		}

		Err(RpcError::new(
			error::INTERNAL_ERROR,
			"active chain changed during filter lookup, retry",
		))
	})
}

/// Handler for `getrawtransaction`
///
/// Looks up a transaction by txid. Checks the mempool first, then the
/// tx index (confirmed transactions). If verbose is 0 (default), returns
/// the raw hex. If verbose is non-zero, returns a JSON object with full
/// transaction details
fn handle_getrawtransaction<'a>(
	state: &'a RpcState,
	params: &'a [Value],
) -> Pin<Box<dyn Future<Output = Result<Value, RpcError>> + Send + 'a>> {
	Box::pin(async move {
		let txid_str = params
			.first()
			.and_then(Value::as_str)
			.ok_or_else(|| RpcError::new(error::INVALID_PARAMETER, "missing or invalid txid parameter"))?;

		let verbose = params.get(1).and_then(Value::as_u64).unwrap_or(0);

		let txid = parse_hash(txid_str)?;

		// Check mempool first
		let mempool_tx = {
			let mempool = state.mempool.read().await;
			mempool.get(&txid).map(|entry| entry.tx.clone())
		};
		if let Some(tx) = mempool_tx {
			let tx_bytes = tx.to_bytes();

			if verbose == 0 {
				return Ok(Value::String(hex_encode(&tx_bytes)));
			}

			let mut result = format_transaction_verbose(&tx);
			#[allow(clippy::indexing_slicing)] // serde_json string-key indexing auto-inserts
			{
				result["hex"] = Value::String(hex_encode(&tx_bytes));
			}
			return Ok(result);
		}

		// Check tx index for confirmed transactions
		let mut block_hash = state.chainstate.get_tx_block_hash(&txid).map_err(|e| {
			error!(txid = %txid_str, error = %e, "tx_index lookup failed");
			RpcError::new(error::INTERNAL_ERROR, "tx_index lookup failed")
		})?;

		// Slow fallback: if not in txindex, check if the UTXO set has an
		// unspent output for this txid. If so, the coin's height tells us
		// which block contains the transaction
		if block_hash.is_none() {
			let probe = OutPoint { txid, index: 0 };
			if let Some(coin) = state.chainstate.get_utxo(&probe).map_err(|e| {
				error!(txid = %txid_str, error = %e, "utxo probe failed");
				RpcError::new(error::INTERNAL_ERROR, "utxo probe failed")
			})? {
				let header_store = state.node_manager.header_store.read();
				block_hash = header_store.hash_at_height(coin.height);
			}
		}

		let block_hash = block_hash.ok_or_else(|| {
			RpcError::new(
				error::INVALID_ADDRESS_OR_KEY,
				"No such mempool or blockchain transaction",
			)
		})?;

		// Load the block and find the transaction
		let (block, _size) = load_block(state, &block_hash)?;
		let tx = block.transactions.iter().find(|tx| tx.txid() == txid).ok_or_else(|| {
			error!(txid = %txid_str, block = %block_hash, "tx in index but not in block");
			RpcError::new(error::INTERNAL_ERROR, "transaction not found in block")
		})?;

		let tx_bytes = tx.to_bytes();

		if verbose == 0 {
			return Ok(Value::String(hex_encode(&tx_bytes)));
		}

		// Verbose: include block context
		let mut result = format_transaction_verbose(tx);
		let block_hash_str = block_hash.to_string();

		let header_store = state.node_manager.header_store.read();
		let (confirmations, block_time) = if let Some(stored) = header_store.get(&block_hash) {
			let tip_height = header_store.height();
			let on_active = header_store
				.hash_at_height(stored.height)
				.is_some_and(|h| h == block_hash);
			#[allow(clippy::arithmetic_side_effects)] // tip >= height when on active chain
			let conf = if on_active {
				i64::from(tip_height - stored.height) + 1
			} else {
				-1
			};
			(conf, Some(stored.header.timestamp()))
		} else {
			(0, None)
		};
		drop(header_store);

		// serde_json string-key indexing auto-inserts, cannot panic
		#[allow(clippy::indexing_slicing)]
		{
			result["hex"] = Value::String(hex_encode(&tx_bytes));
			result["blockhash"] = Value::String(block_hash_str);
			result["confirmations"] = json!(confirmations);
			if let Some(time) = block_time {
				result["time"] = json!(time);
				result["blocktime"] = json!(time);
			}
		}

		Ok(result)
	})
}

/// Loads a block from the store, falling back to the genesis block if
/// the hash matches. The genesis block is not stored in flat files.
/// Returns the block and its serialized byte size
fn load_block(state: &RpcState, hash: &Hash256) -> Result<(crate::types::block::Block, usize), RpcError> {
	let genesis = crate::consensus::params::genesis_block();
	if genesis.header.block_hash() == *hash {
		let size = genesis.to_bytes().len();
		return Ok((genesis, size));
	}

	let raw = state.block_store.load_block(hash).map_err(|e| {
		error!(block = %hash, error = %e, "failed to load block");
		RpcError::new(error::INTERNAL_ERROR, format!("block {hash} not found"))
	})?;
	let size = raw.len();
	let block = crate::types::block::Block::from_bytes(&raw).map_err(|e| {
		error!(block = %hash, error = %e, "failed to deserialize block");
		RpcError::new(error::INTERNAL_ERROR, "failed to deserialize block")
	})?;
	Ok((block, size))
}

/// Serializes a block identified by hash into its JSON representation
///
/// Shared between `getblock` (verbosity >= 1) and `getblockbatch`
#[allow(clippy::float_arithmetic, clippy::significant_drop_tightening)] // difficulty is a float; stored borrows header_store so they share a scope
fn block_to_json(state: &RpcState, hash: &Hash256, verbose_tx: bool) -> Result<Value, RpcError> {
	let (block, block_size) = load_block(state, hash)?;

	let (height, chainwork, confirmations, next_hash, mediantime) = {
		let header_store = state.node_manager.header_store.read();
		let stored = header_store.get(hash).ok_or_else(|| {
			RpcError::new(
				error::INVALID_PARAMETER,
				format!("block header {hash} not found in header store"),
			)
		})?;

		let tip_height = header_store.height();
		let on_active = header_store.hash_at_height(stored.height).is_some_and(|h| h == *hash);
		#[allow(clippy::arithmetic_side_effects)] // tip_height >= height for active chain blocks
		let conf = if on_active {
			i64::from(tip_height - stored.height) + 1
		} else {
			-1
		};

		let next = if on_active {
			header_store.hash_at_height(stored.height.saturating_add(1))
		} else {
			None
		};
		let mtp = compute_median_time_past(&*header_store, stored.height);
		drop(header_store);
		(stored.height, stored.chainwork, conf, next, mtp)
	};

	let prev_hash = (block.header.prev_hash() != Hash256::ZERO).then(|| block.header.prev_hash().to_string());

	let tx_value: Vec<Value> = if verbose_tx {
		block.transactions.iter().map(format_transaction_verbose).collect()
	} else {
		block
			.transactions
			.iter()
			.map(|tx| Value::String(tx.txid().to_string()))
			.collect()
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
		"mediantime": mediantime,
		"bits": format!("{:08x}", block.header.bits()),
		"nonce": block.header.nonce(),
		"difficulty": compact_to_difficulty(block.header.bits()),
		"chainwork": chainwork_hex(&chainwork),
		"nTx": block.transactions.len(),
	});

	// serde_json Value index with string keys auto-inserts, cannot panic
	#[allow(clippy::indexing_slicing)]
	if let Some(auxpow) = block.header.auxpow() {
		result["auxpow"] = auxpow_to_json(auxpow);
	}
	#[allow(clippy::indexing_slicing)]
	if let Some(prev) = prev_hash {
		result["previousblockhash"] = Value::String(prev);
	}
	#[allow(clippy::indexing_slicing)]
	if let Some(next) = next_hash {
		result["nextblockhash"] = Value::String(next.to_string());
	}

	Ok(result)
}

/// Formats a transaction as a verbose JSON object for `getblock` verbosity 2
fn format_transaction_verbose(tx: &crate::types::transaction::Transaction) -> Value {
	let tx_bytes = tx.to_bytes();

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
						"asm": script_standard::script_to_asm(&input.script_sig),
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
				"scriptPubKey": script_pubkey_to_json(&output.script_pubkey, output.output_type),
			})
		})
		.collect();

	json!({
		"txid": tx.txid().to_string(),
		"size": tx_bytes.len(),
		"hex": hex_encode(&tx_bytes),
		"version": tx.version(),
		"vin": vin,
		"vout": vout,
		"locktime": tx.locktime(),
	})
}

/// Builds a scriptPubKey JSON object with type, asm, hex, and address fields
///
/// Matches Bitcoin Core's `ScriptPubKeyToJSON` output format
// json!() produces an Object; string-key indexing on serde_json::Value::Object
// returns &mut Value (never panics for string keys, inserts if absent)
#[allow(clippy::indexing_slicing)]
pub(super) fn script_pubkey_to_json(script: &[u8], output_type: u8) -> Value {
	let classification = script_standard::classify(script, output_type);
	let asm = script_standard::script_to_asm(script);

	let mut obj = json!({
		"asm": asm,
		"hex": hex_encode(script),
		"type": classification.script_type.as_str(),
	});

	if classification.req_sigs > 0 {
		obj["reqSigs"] = json!(classification.req_sigs);
	}
	if !classification.addresses.is_empty() {
		obj["addresses"] = json!(classification.addresses);
	}

	obj
}

/// Converts `AuxPoW` data to JSON, matching the C++ `AuxpowToJSON` format
///
/// Includes the parent coinbase transaction with full `TxToJSON` fields,
/// merkle branches, and the serialized parent block header
fn auxpow_to_json(auxpow: &AuxPow) -> Value {
	let coinbase = &auxpow.coinbase_tx;
	let coinbase_bytes = coinbase.to_bytes();
	// C++ uses parentBlock.GetHash(), not the stored hashBlock field
	let parent_block_hash = auxpow.parent_header.block_hash().to_string();

	let vin: Vec<Value> = coinbase
		.vin()
		.iter()
		.map(|input| {
			if coinbase.is_coinbase() {
				json!({
					"coinbase": hex_encode(&input.script_sig),
					"sequence": input.sequence,
				})
			} else {
				json!({
					"txid": input.prev_output.txid.to_string(),
					"vout": input.prev_output.index,
					"scriptSig": {
						"asm": script_standard::script_to_asm(&input.script_sig),
						"hex": hex_encode(&input.script_sig),
					},
					"sequence": input.sequence,
				})
			}
		})
		.collect();

	let vout: Vec<Value> = coinbase
		.vout()
		.iter()
		.enumerate()
		.map(|(n, output)| {
			json!({
				"value": super::satoshi_to_coin_signed(output.value),
				"n": n,
				"scriptPubKey": script_pubkey_to_json(&output.script_pubkey, output.output_type),
			})
		})
		.collect();

	let tx = json!({
		"hex": hex_encode(&coinbase_bytes),
		"txid": coinbase.txid().to_string(),
		"version": coinbase.version(),
		"locktime": coinbase.locktime(),
		"vin": vin,
		"vout": vout,
		"blockhash": parent_block_hash,
	});

	let merkle_branch: Vec<Value> = auxpow
		.coinbase_branch
		.iter()
		.map(|h| Value::String(h.to_string()))
		.collect();

	let chain_merkle_branch: Vec<Value> = auxpow
		.chain_branch
		.iter()
		.map(|h| Value::String(h.to_string()))
		.collect();

	let parent_header_bytes = auxpow.parent_header.to_bytes();

	json!({
		"tx": tx,
		"index": auxpow.coinbase_index,
		"chainindex": auxpow.chain_index,
		"merklebranch": merkle_branch,
		"chainmerklebranch": chain_merkle_branch,
		"parentblock": hex_encode(&parent_header_bytes),
	})
}

#[cfg(test)]
#[allow(clippy::indexing_slicing, clippy::expect_used, clippy::unwrap_used)] // test code
mod tests {
	use std::sync::Arc;

	use serde_json::json;
	use tokio::sync::Mutex;

	use super::{handle_getblockfilter, handle_getblockfilterbatch};
	use crate::chainstate::ChainState;
	use crate::consensus::v2::hash::V2Hasher;
	use crate::consensus::v2::subsidy::TAIL_EMISSION;
	use crate::consensus::{ConsensusParams, ConsensusProfile, V2_BLOCK_VERSION};
	use crate::filter::{block_filter_elements, filter_hash, gcs_build, siphash_key_from_prev_hash};
	use crate::mempool::Mempool;
	use crate::nodes::NodeManager;
	use crate::rpc::RpcState;
	use crate::storage::block_store::BlockStore;
	use crate::types::block::{Block, BlockHeader, compute_merkle_root};
	use crate::types::hash::Hash256;
	use crate::types::transaction::{OutPoint, Transaction, TxIn, TxOut};

	#[allow(clippy::cast_possible_truncation)] // height bytes are masked by the range checks above
	fn v2_coinbase(height: u32, value: i64) -> Transaction {
		let mut script_sig = Vec::new();
		if height == 0 {
			script_sig.extend_from_slice(&[1, 0]);
		} else if height <= 0xFF {
			script_sig.extend_from_slice(&[1, height as u8]);
		} else if height <= 0xFFFF {
			script_sig.extend_from_slice(&[2, height as u8, (height >> 8) as u8]);
		} else {
			script_sig.extend_from_slice(&[3, height as u8, (height >> 8) as u8, (height >> 16) as u8]);
		}
		Transaction::v2(
			vec![TxIn {
				prev_output: OutPoint::COINBASE,
				script_sig,
				sequence: 0xFFFF_FFFF,
			}],
			vec![TxOut {
				value,
				output_type: 0,
				script_pubkey: vec![0x76, 0xa9, 0x14, height as u8],
			}],
			0,
		)
	}

	fn compute_filter_root(block: &Block, prev_hash: Hash256, spent_scripts: &[Vec<u8>]) -> Hash256 {
		let sip_key = siphash_key_from_prev_hash(&prev_hash);
		let (elements, n) = block_filter_elements(block, spent_scripts);
		let filter_bytes = gcs_build(&elements, sip_key);
		filter_hash(n, &filter_bytes)
	}

	fn make_v2_block(
		height: u32,
		prev_hash: Hash256,
		bits: u32,
		timestamp: u32,
		utxo_commitment: Hash256,
		history_root: Hash256,
		filter_root: Hash256,
	) -> Block {
		let coinbase = v2_coinbase(height, TAIL_EMISSION);
		let txids = vec![coinbase.txid()];
		let (merkle_root, _) = compute_merkle_root(&V2Hasher, &txids);
		let header = BlockHeader::v2(
			V2_BLOCK_VERSION,
			prev_hash,
			merkle_root,
			timestamp,
			bits,
			0,
			height,
			history_root,
			utxo_commitment,
			filter_root,
			0,
		);
		Block {
			header,
			transactions: vec![coinbase],
		}
	}

	fn block_hash(block: &Block) -> Hash256 {
		Hash256::from_bytes(*blake3::hash(&block.header.to_bytes()).as_bytes())
	}

	struct TestContext {
		_state_dir: tempfile::TempDir,
		state: RpcState,
	}

	fn open_rpc_state() -> TestContext {
		let state_dir = tempfile::tempdir().expect("tempdir");
		let mut profile = ConsensusProfile::v2();
		profile.fork_height = 1;
		let profile = Arc::new(profile);
		let params = ConsensusParams::testing();
		let genesis = BlockHeader::v1(1, Hash256::ZERO, Hash256::ZERO, 0, 0x1d00_ffff, 0);
		let node_manager = Arc::new(NodeManager::new(genesis, params.clone(), Arc::clone(&profile)));
		let mempool = Arc::new(tokio::sync::RwLock::new(Mempool::new(Arc::clone(&profile))));
		let block_store = Arc::new(BlockStore::open(state_dir.path()).expect("block_store"));
		let chainstate =
			Arc::new(ChainState::open(state_dir.path(), u32::MAX, Arc::clone(&profile)).expect("chainstate"));
		node_manager.set_mempool(Arc::clone(&mempool));
		node_manager.set_block_store(Arc::clone(&block_store));
		node_manager.set_chainstate(Arc::clone(&chainstate));
		let (shutdown_tx, _shutdown_rx) = tokio::sync::oneshot::channel::<()>();
		let (_tip_tx, tip_rx) = tokio::sync::watch::channel(0u32);

		TestContext {
			_state_dir: state_dir,
			state: RpcState {
				node_manager,
				chainstate,
				mempool,
				block_store,
				shutdown_tx: Mutex::new(Some(shutdown_tx)),
				datadir: std::path::PathBuf::new(),
				wallet: None,
				profile,
				params,
				tip_rx,
				mined_tx: None,
				longpoll_semaphore: Arc::new(tokio::sync::Semaphore::new(4)),
			},
		}
	}

	fn connect_v2_block(state: &RpcState) -> (Block, Hash256, u32, String) {
		let (prev_hash, height, bits, timestamp) = {
			let headers = state.node_manager.header_store.read();
			let (tip_hash, tip_height, _) = headers.best_tip();
			let height = tip_height.saturating_add(1);
			let bits = state
				.profile
				.difficulty
				.next_work_required(height, &*headers, &state.params)
				.expect("bits");
			let mtp = state
				.profile
				.block_rules
				.compute_median_time_past(&*headers, tip_height)
				.expect("mtp");
			drop(headers);
			(tip_hash, height, bits, mtp.saturating_add(1))
		};

		let utxo_commitment = state.chainstate.utxo_commitment().expect("utxo commitment");
		let history_root = state.chainstate.history_root().expect("history root");
		let placeholder = make_v2_block(
			height,
			prev_hash,
			bits,
			timestamp,
			utxo_commitment,
			history_root,
			Hash256::ZERO,
		);
		let filter_root = compute_filter_root(&placeholder, prev_hash, &[]);
		let block = make_v2_block(
			height,
			prev_hash,
			bits,
			timestamp,
			utxo_commitment,
			history_root,
			filter_root,
		);
		let hash = block_hash(&block);
		state
			.chainstate
			.connect_block(&block, height, &hash)
			.expect("connect block");
		state
			.node_manager
			.header_store
			.write()
			.accept_header_with_time(block.header.clone(), timestamp)
			.expect("accept header");
		(block, hash, height, filter_root.to_string())
	}

	#[tokio::test]
	async fn getblockfilter_by_height_returns_expected_payload() {
		let ctx = open_rpc_state();
		let (_block, hash, height, filter_hash_str) = connect_v2_block(&ctx.state);

		let response = handle_getblockfilter(&ctx.state, &[json!(height)])
			.await
			.expect("getblockfilter");

		assert_eq!(response["blockhash"], json!(hash.to_string()));
		assert_eq!(response["height"], json!(height));
		assert_eq!(response["filterhash"], json!(filter_hash_str));
		assert!(response["n"].as_u64().unwrap() > 0);
		assert!(!response["filter"].as_str().unwrap().is_empty());
	}

	#[tokio::test]
	async fn getblockfilter_by_hash_returns_expected_payload() {
		let ctx = open_rpc_state();
		let (_block, hash, height, filter_hash_str) = connect_v2_block(&ctx.state);

		let response = handle_getblockfilter(&ctx.state, &[json!(hash.to_string())])
			.await
			.expect("getblockfilter by hash");

		assert_eq!(response["blockhash"], json!(hash.to_string()));
		assert_eq!(response["height"], json!(height));
		assert_eq!(response["filterhash"], json!(filter_hash_str));
	}

	#[tokio::test]
	async fn getblockfilterbatch_returns_multiple_filters() {
		let ctx = open_rpc_state();
		let (_block1, hash1, _, filter_hash1) = connect_v2_block(&ctx.state);
		let (_block2, hash2, _, filter_hash2) = connect_v2_block(&ctx.state);

		let response = handle_getblockfilterbatch(&ctx.state, &[json!(1), json!(2)])
			.await
			.expect("getblockfilterbatch");
		let items = response.as_array().expect("batch array");

		assert_eq!(items.len(), 2);
		assert_eq!(items[0]["blockhash"], json!(hash1.to_string()));
		assert_eq!(items[0]["filterhash"], json!(filter_hash1));
		assert_eq!(items[1]["blockhash"], json!(hash2.to_string()));
		assert_eq!(items[1]["filterhash"], json!(filter_hash2));
	}
}
