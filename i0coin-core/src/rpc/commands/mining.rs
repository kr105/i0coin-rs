// SPDX-License-Identifier: Apache-2.0

//! Mining-related RPC commands: getblocktemplate, submitblock, getmininginfo

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::sync::broadcast;

use tracing::{info, warn};

use super::blockchain::{hex_decode, hex_encode};
use super::{RpcCommand, RpcState};
use crate::consensus::compact::compact_to_target;
use crate::consensus::v1::difficulty::compact_to_difficulty;
use crate::consensus::v2::block_rules::MAX_BLOCK_SIZE;
use crate::rpc::error::{self, RpcError};
use crate::types::block::{Block, V2_HEADER_SIZE};

/// Conservative overhead subtracted from `MAX_BLOCK_SIZE` when selecting
/// mempool transactions for a template. Accounts for the v2 header, the
/// varint transaction count, and a coinbase transaction (typically ~150-250
/// bytes depending on scriptSig/outputs)
const BLOCK_RESERVED_BYTES: usize = V2_HEADER_SIZE + 300;

/// Number of blocks to look back when estimating network hash rate
const HASHPS_LOOKUP_BLOCKS: u32 = 120;

/// Returns all mining RPC commands
pub fn commands() -> Vec<RpcCommand> {
	vec![
		RpcCommand {
			category: "mining",
			name: "getmininginfo",
			handler: handle_getmininginfo,
			help: "getmininginfo\n\nReturns a json object containing mining-related information.",
		},
		RpcCommand {
			category: "mining",
			name: "getblocktemplate",
			handler: handle_getblocktemplate,
			help: "getblocktemplate ( \"template_request\" )\n\n\
				Returns data needed to construct a block to work on.\n\
				See BIP 22 for full specification.",
		},
		RpcCommand {
			category: "mining",
			name: "submitblock",
			handler: handle_submitblock,
			help: "submitblock \"hexdata\" ( \"jsonparametersobject\" )\n\nAttempts to submit new block to network.\nThe 'jsonparametersobject' parameter is currently ignored.",
		},
	]
}

/// Handler for `getmininginfo`
fn handle_getmininginfo<'a>(
	state: &'a RpcState,
	_params: &'a [Value],
) -> Pin<Box<dyn Future<Output = Result<Value, RpcError>> + Send + 'a>> {
	Box::pin(async move {
		let blocks = state.chainstate.tip_height();

		let (tip_bits, networkhashps) = {
			let header_store = state.node_manager.header_store.read();
			let bits = header_store.tip_bits();
			let hashps = estimate_network_hashps(&header_store, blocks, HASHPS_LOOKUP_BLOCKS);
			drop(header_store);
			(bits, hashps)
		};

		let difficulty = compact_to_difficulty(tip_bits);

		let pool = state.mempool.read().await;
		let pooledtx = pool.len();
		drop(pool);

		Ok(json!({
			"blocks": blocks,
			"difficulty": difficulty,
			"networkhashps": networkhashps,
			"pooledtx": pooledtx,
			"chain": "main",
		}))
	})
}

/// Estimates network hash rate by computing chainwork delta over a window
/// of blocks and dividing by the elapsed time
///
/// Returns hashes per second as f64, or 0.0 if insufficient data.
/// Uses the same algorithm as Bitcoin Core's `getnetworkhashps`
#[allow(clippy::float_arithmetic, clippy::cast_precision_loss)] // float arithmetic needed for hashrate estimate
fn estimate_network_hashps(header_store: &crate::headers::HeaderStore, tip_height: u32, lookup: u32) -> f64 {
	// 2^64 as f64 -- the multiplier between adjacent U256 limbs
	const LIMB_SCALE: f64 = u64::MAX as f64 + 1.0;

	if tip_height == 0 {
		return 0.0;
	}

	let start_height = tip_height.saturating_sub(lookup);

	let Some(tip_hash) = header_store.hash_at_height(tip_height) else {
		return 0.0;
	};
	let Some(start_hash) = header_store.hash_at_height(start_height) else {
		return 0.0;
	};
	let Some(tip_header) = header_store.get(&tip_hash) else {
		return 0.0;
	};
	let Some(start_header) = header_store.get(&start_hash) else {
		return 0.0;
	};

	let time_diff = tip_header
		.header
		.timestamp()
		.saturating_sub(start_header.header.timestamp());
	if time_diff == 0 {
		return 0.0;
	}

	// chainwork is U256; tip always has >= start chainwork on the active chain
	#[allow(clippy::arithmetic_side_effects)] // tip chainwork >= start chainwork on active chain
	let work_diff = tip_header.chainwork - start_header.chainwork;

	// Convert U256 to f64 via its 64-bit limbs (little-endian word order).
	// Shift counts are compile-time constants within the U256 range
	#[allow(clippy::arithmetic_side_effects)]
	let limbs = [
		work_diff.low_u64(),
		(work_diff >> 64).low_u64(),
		(work_diff >> 128).low_u64(),
		(work_diff >> 192).low_u64(),
	];
	// Horner's method: ((limb3 * S + limb2) * S + limb1) * S + limb0
	#[allow(clippy::indexing_slicing)] // fixed-size array with constant indices
	let work_f64 = (limbs[3] as f64)
		.mul_add(LIMB_SCALE, limbs[2] as f64)
		.mul_add(LIMB_SCALE, limbs[1] as f64)
		.mul_add(LIMB_SCALE, limbs[0] as f64);

	work_f64 / f64::from(time_diff)
}

/// Handler for `getblocktemplate` (BIP 22 template mode)
#[allow(clippy::too_many_lines)] // single handler with sequential validation steps
fn handle_getblocktemplate<'a>(
	state: &'a RpcState,
	params: &'a [Value],
) -> Pin<Box<dyn Future<Output = Result<Value, RpcError>> + Send + 'a>> {
	Box::pin(async move {
		// Parse optional template request object
		let request_obj = params.first().and_then(Value::as_object);
		let mode_str = request_obj
			.and_then(|obj| obj.get("mode"))
			.and_then(Value::as_str)
			.unwrap_or("");

		match mode_str {
			"proposal" => return handle_proposal(state, request_obj),
			"" | "template" => {}
			other => {
				return Err(RpcError::new(
					error::INVALID_PARAMETER,
					format!("unsupported mode: {other}"),
				));
			}
		}

		// Reject if we have no connected peers
		if state.node_manager.connected_count() == 0 {
			return Err(RpcError::new(error::CLIENT_NOT_CONNECTED, "i0coin is not connected!"));
		}

		// Reject during initial block download
		if state.chainstate.is_ibd() {
			return Err(RpcError::new(
				error::CLIENT_IN_INITIAL_DOWNLOAD,
				"i0coin is downloading blocks...",
			));
		}

		// Longpoll: if the caller provided a longpollid, block until
		// the tip changes, the mempool updates, or 60s elapses
		if let Some(old_count) = request_obj
			.and_then(|obj| obj.get("longpollid"))
			.and_then(Value::as_str)
			.and_then(parse_longpoll_count)
		{
			longpoll_wait(state, old_count).await;
		}

		// Anchor to chainstate tip -- the last fully connected block.
		// Drop the header_store guard before any .await (parking_lot guard is !Send)
		let (tip_hash, new_height, bits, mtp) = {
			// Anchor to chainstate tip -- the last fully connected block
			let cs_tip = state.chainstate.tip();
			let cs_height = state.chainstate.tip_height();
			let new_height = cs_height.saturating_add(1);

			let header_store = state.node_manager.header_store.read();

			// Refuse templates if chainstate is behind header tip (still syncing)
			let (_, hs_height, _) = header_store.best_tip();
			if cs_height < hs_height {
				drop(header_store);
				return Err(RpcError::new(
					error::CLIENT_IN_INITIAL_DOWNLOAD,
					"chainstate is behind header tip, still syncing blocks",
				));
			}

			let bits = state
				.profile
				.difficulty
				.next_work_required(new_height, &*header_store, &state.params)
				.map_err(|e| RpcError::new(error::INTERNAL_ERROR, format!("difficulty calculation failed: {e:#}")))?;

			let mtp = state
				.profile
				.block_rules
				.compute_median_time_past(&*header_store, cs_height)
				.ok_or_else(|| RpcError::new(error::INTERNAL_ERROR, "failed to compute median time past"))?;

			drop(header_store);
			(cs_tip, new_height, bits, mtp)
		};

		// Select mempool transactions
		let mempool = state.mempool.read().await;
		#[allow(clippy::cast_possible_truncation)] // MAX_BLOCK_SIZE fits in usize on all targets
		let max_tx_space = (MAX_BLOCK_SIZE as usize).saturating_sub(BLOCK_RESERVED_BYTES);
		let selected = mempool.select_transactions(max_tx_space);

		let mut total_fees: u64 = 0;
		let mut miner_fees: u64 = 0;
		let mut transactions = Vec::new();
		for sel in &selected {
			let tx_bytes = sel.entry.tx.to_bytes();
			let tx_hex = hex_encode(&tx_bytes);
			total_fees = total_fees.saturating_add(sel.entry.fee);
			// Miner fee = priority_fee_rate * tx_size (same formula as connect_block)
			#[allow(clippy::cast_possible_truncation)] // tx size always fits in u64
			let miner_fee = sel.entry.priority_fee_rate.saturating_mul(sel.entry.size as u64);
			miner_fees = miner_fees.saturating_add(miner_fee);
			transactions.push(json!({
				"data": tx_hex,
				"hash": sel.entry.tx.txid().to_string(),
				"fee": sel.entry.fee,
				"depends": sel.depends,
				"sigops": 0,
				"prevoutscripts": sel
					.entry
					.spent_outputs
					.iter()
					.map(|txout| hex_encode(&txout.script_pubkey))
					.collect::<Vec<_>>(),
			}));
		}

		let update_count = mempool.update_count();
		drop(mempool);

		// Coinbase value = subsidy + fees
		let subsidy = state.profile.subsidy.block_subsidy(new_height);
		// Post-fork: miners claim only priority fees (base fees are burned)
		let claimable_fees = if new_height >= state.chainstate.fork_height() {
			miner_fees
		} else {
			total_fees
		};
		let fees_i64 = i64::try_from(claimable_fees)
			.map_err(|_| RpcError::new(error::INTERNAL_ERROR, "claimable fees overflow i64"))?;
		let coinbasevalue = subsidy
			.checked_add(fees_i64)
			.ok_or_else(|| RpcError::new(error::INTERNAL_ERROR, "coinbase value overflow"))?;

		// Convert bits to target hex
		let (target, negative, overflow) = compact_to_target(bits);
		if negative || overflow {
			return Err(RpcError::new(
				error::INTERNAL_ERROR,
				"invalid target: negative or overflow",
			));
		}
		let target_hex = format!("{target:064x}");

		// Compute UTXO set commitment (pre-state for the new block)
		let utxo_commitment = state
			.chainstate
			.utxo_commitment()
			.map_err(|e| RpcError::new(error::INTERNAL_ERROR, format!("UTXO commitment failed: {e:#}")))?;

		let history_root = state
			.chainstate
			.history_root()
			.map_err(|e| RpcError::new(error::INTERNAL_ERROR, format!("history root failed: {e:#}")))?;

		let curtime = crate::utils::unix_now();
		let longpollid = format!("{tip_hash}{update_count}");

		// Compact filter notes:
		// - The final hash_filter_root depends on the miner's actual coinbase tx
		//   and the prevout scriptPubKeys of all template transactions.
		// - `previousblockhash` provides the SipHash key material (first 16 bytes).
		// - `transactions[*].prevoutscripts` provides the spent scripts needed to
		//   reconstruct the filter exactly
		Ok(json!({
			"capabilities": ["proposal"],
			"version": 2,
			"previousblockhash": tip_hash.to_string(),
			"transactions": transactions,
			"coinbaseaux": {"flags": ""},
			"coinbasevalue": coinbasevalue,
			"longpollid": longpollid,
			"target": target_hex,
			"mintime": mtp.saturating_add(1),
			"mutable": ["time", "transactions", "prevblock"],
			"noncerange": "00000000ffffffff",
			"sigoplimit": 20000,
			"sizelimit": MAX_BLOCK_SIZE,
			"curtime": curtime,
			"bits": format!("{bits:08x}"),
			"height": new_height,
			"utxocommitment": utxo_commitment.to_string(),
			"historyroot": history_root.to_string(),
		}))
	})
}

/// Blocks until the chain tip changes, the mempool `update_count` differs
/// from `old_count`, or 60 seconds elapse. Limited by a semaphore to prevent
/// resource exhaustion from many concurrent longpoll connections
async fn longpoll_wait(state: &RpcState, old_count: u64) {
	let Ok(_permit) = state.longpoll_semaphore.try_acquire() else {
		warn!("longpoll rejected: too many concurrent waiters");
		return;
	};

	let mempool = state.mempool.read().await;
	let mut tx_sub = mempool.subscribe();
	let current_count = mempool.update_count();
	drop(mempool);
	let mut tip_rx = state.tip_rx.clone();

	// If update_count already differs, return immediately
	if current_count != old_count {
		return;
	}

	let timeout = tokio::time::sleep(Duration::from_secs(60));
	tokio::pin!(timeout);

	loop {
		tokio::select! {
			_ = tip_rx.changed() => break,
			result = tx_sub.recv() => {
				match result {
					Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {
						let new_count = state.mempool.read().await.update_count();
						if new_count != old_count {
							break;
						}
					}
					Err(broadcast::error::RecvError::Closed) => break,
				}
			}
			() = &mut timeout => break,
		}
	}
}

/// Parses the `update_count` from a longpollid string (64-char hex hash + decimal counter).
/// Returns `None` if the format is invalid, causing the caller to skip the wait
fn parse_longpoll_count(longpollid: &str) -> Option<u64> {
	// get() returns None for out-of-bounds or non-ASCII char boundary,
	// avoiding panics on untrusted input
	longpollid.get(64..)?.parse::<u64>().ok()
}

/// Handles BIP 22 proposal mode: validates a proposed block without connecting to UTXO set
fn handle_proposal(state: &RpcState, request_obj: Option<&serde_json::Map<String, Value>>) -> Result<Value, RpcError> {
	let data_hex = request_obj
		.and_then(|obj| obj.get("data"))
		.and_then(Value::as_str)
		.ok_or_else(|| RpcError::new(error::INVALID_PARAMETER, "missing \"data\" field for proposal mode"))?;

	let bytes = hex_decode(data_hex)?;

	// Parse block and validate merkle root
	let block = match Block::from_v2_bytes_and_validate(&bytes) {
		Ok(b) => b,
		Err(e) => return Ok(Value::String(format!("{e:#}"))),
	};

	// Anchor to chainstate tip -- the last fully connected block
	let (expected_height, expected_bits, mtp) = {
		let cs_tip = state.chainstate.tip();
		let cs_height = state.chainstate.tip_height();

		if block.header.prev_hash() != cs_tip {
			return Ok(Value::String("inconclusive-not-best-prevblk".into()));
		}

		let height = cs_height.saturating_add(1);
		let header_store = state.node_manager.header_store.read();

		let bits = state
			.profile
			.difficulty
			.next_work_required(height, &*header_store, &state.params)
			.map_err(|e| RpcError::new(error::INTERNAL_ERROR, format!("difficulty calculation failed: {e:#}")))?;

		let mtp = state
			.profile
			.block_rules
			.compute_median_time_past(&*header_store, cs_height)
			.ok_or_else(|| RpcError::new(error::INTERNAL_ERROR, "failed to compute median time past"))?;

		drop(header_store);
		(height, bits, mtp)
	};

	if block.header.bits() != expected_bits {
		return Ok(Value::String(format!(
			"bad-diffbits: expected {:08x}, got {:08x}",
			expected_bits,
			block.header.bits()
		)));
	}

	// Check proof of work
	if let Err(e) = state.profile.pow.check_proof_of_work(&block.header) {
		return Ok(Value::String(format!("{e:#}")));
	}

	// Structural validation
	if let Err(e) = state.profile.block_rules.check_block(&block) {
		return Ok(Value::String(format!("{e:#}")));
	}

	// Context-dependent validation (timestamp, height)
	let Some(height) = block.header.height() else {
		return Ok(Value::String("block header missing height".into()));
	};

	if height != expected_height {
		return Ok(Value::String(format!(
			"bad-height: expected {expected_height}, got {height}"
		)));
	}

	#[allow(clippy::cast_possible_truncation)] // timestamps won't exceed u32 range until 2106
	let adjusted_time = crate::utils::unix_now() as u32;

	if let Err(e) = state
		.profile
		.block_rules
		.check_block_context(&block, height, mtp, adjusted_time)
	{
		return Ok(Value::String(format!("{e:#}")));
	}

	// All checks passed
	Ok(Value::Null)
}

/// Handler for `submitblock` -- validates and hands off to the download manager
fn handle_submitblock<'a>(
	state: &'a RpcState,
	params: &'a [Value],
) -> Pin<Box<dyn Future<Output = Result<Value, RpcError>> + Send + 'a>> {
	Box::pin(async move {
		let hex = params
			.first()
			.and_then(Value::as_str)
			.ok_or_else(|| RpcError::new(error::INVALID_PARAMETER, "missing hex block data"))?;

		let bytes = hex_decode(hex)?;

		let block = match Block::from_v2_bytes_and_validate(&bytes) {
			Ok(b) => b,
			Err(e) => return Ok(Value::String(format!("{e:#}"))),
		};

		let header_height = block
			.header
			.height()
			.ok_or_else(|| RpcError::new(error::INVALID_PARAMETER, "missing height in v2 header"))?;

		let hash = block.header.block_hash();

		// Duplicate check first, then anchor to chainstate tip for
		// difficulty/MTP. Two separate read-lock acquisitions is fine
		let (expected_height, expected_bits, mtp) = {
			let header_store = state.node_manager.header_store.read();
			if let Some(stored) = header_store.get(&hash) {
				let on_active = header_store.hash_at_height(stored.height).is_some_and(|h| h == hash);
				let status = if on_active {
					"duplicate"
				} else {
					"duplicate-inconclusive"
				};
				warn!(hash = %hash, status, "submitblock rejected");
				return Ok(Value::String(status.into()));
			}
			drop(header_store);

			let cs_tip = state.chainstate.tip();
			let cs_height = state.chainstate.tip_height();

			if block.header.prev_hash() != cs_tip {
				warn!(hash = %hash, "submitblock rejected: not building on current tip");
				return Ok(Value::String("inconclusive-not-best-prevblk".into()));
			}

			let height = cs_height.saturating_add(1);

			let header_store = state.node_manager.header_store.read();

			let bits = state
				.profile
				.difficulty
				.next_work_required(height, &*header_store, &state.params)
				.map_err(|e| RpcError::new(error::INTERNAL_ERROR, format!("difficulty calculation failed: {e:#}")))?;

			let mtp = state
				.profile
				.block_rules
				.compute_median_time_past(&*header_store, cs_height)
				.ok_or_else(|| RpcError::new(error::INTERNAL_ERROR, "failed to compute median time past"))?;

			drop(header_store);
			(height, bits, mtp)
		};

		// Validate block header height matches chain-derived height
		if header_height != expected_height {
			let reason = format!("bad-height: expected {expected_height}, got {header_height}");
			warn!(hash = %hash, reason, "submitblock rejected");
			return Ok(Value::String(reason));
		}

		if block.header.bits() != expected_bits {
			let reason = format!(
				"bad-diffbits: expected {:08x}, got {:08x}",
				expected_bits,
				block.header.bits()
			);
			warn!(hash = %hash, reason, "submitblock rejected");
			return Ok(Value::String(reason));
		}

		// PoW check
		if let Err(e) = state.profile.pow.check_proof_of_work(&block.header) {
			warn!(hash = %hash, error = %e, "submitblock rejected: PoW check failed");
			return Ok(Value::String(format!("{e:#}")));
		}

		// Structural validation (non-empty, single coinbase, size limits, etc)
		if let Err(e) = state.profile.block_rules.check_block(&block) {
			warn!(hash = %hash, error = %e, "submitblock rejected: structural validation failed");
			return Ok(Value::String(format!("{e:#}")));
		}

		// Context-dependent validation (timestamp, height, coinbase value)
		#[allow(clippy::cast_possible_truncation)] // timestamps won't exceed u32 range until 2106
		let adjusted_time = crate::utils::unix_now() as u32;
		if let Err(e) = state
			.profile
			.block_rules
			.check_block_context(&block, expected_height, mtp, adjusted_time)
		{
			warn!(hash = %hash, error = %e, "submitblock rejected: context validation failed");
			return Ok(Value::String(format!("{e:#}")));
		}

		// Send to download manager for connection, storage, relay, and notifications.
		// NOTE: two concurrent submitblock calls could both pass the duplicate check
		// above (which runs under a read lock). The download manager performs its
		// own duplicate/validation checks, so at worst one submission is a no-op
		let mined_tx = state
			.mined_tx
			.as_ref()
			.ok_or_else(|| RpcError::new(error::INTERNAL_ERROR, "block submission not available"))?;

		mined_tx
			.send(crate::miner::MinedBlock {
				block,
				raw_bytes: bytes,
				height: expected_height,
				hash,
			})
			.await
			.map_err(|_| RpcError::new(error::INTERNAL_ERROR, "block submission channel closed"))?;

		info!(height = expected_height, hash = %hash, "block submitted via RPC");

		Ok(Value::Null)
	})
}
