// SPDX-License-Identifier: Apache-2.0

//! V2 block and transaction validation rules
//!
//! Structural validation for v2 blocks: 256-byte headers, v2 transactions,
//! height-in-header, tail emission sanity cap

use std::collections::HashSet;

use anyhow::{Context, Result, bail};
use tracing::warn;

use crate::codec::varint_size;
use crate::consensus::fee::{BaseFees, compute_dust_limit};
use crate::consensus::{BlockRules, ChainLookup, ConsensusParams};
use crate::types::block::{Block, BlockHeader};
use crate::types::transaction::{OutPoint, Transaction};

use super::subsidy::TAIL_EMISSION;

/// Maximum block size in bytes (8MB)
pub const MAX_BLOCK_SIZE: u64 = 8_000_000;

/// Maximum value of a single transaction output in base units
///
/// V2 has no supply cap due to tail emission, but individual outputs are
/// bounded to prevent UTXO-level overflow in downstream arithmetic (fee
/// calculations, input sum checks). 1 billion coins (10^17 satoshis) is
/// orders of magnitude above any realistic supply and fits safely in i64
#[allow(clippy::arithmetic_side_effects)] // constant multiplication of known values
pub const MAX_OUTPUT_VALUE: i64 = 1_000_000_000 * 100_000_000; // 10^17

use super::difficulty::MAX_FUTURE_BLOCK_TIME;

/// Maximum coinbase scriptSig length in bytes
const MAX_COINBASE_SCRIPTSIG: usize = 100;

/// Minimum coinbase scriptSig length in bytes
const MIN_COINBASE_SCRIPTSIG: usize = 2;

/// V2 block rules implementation
pub struct V2BlockRules;

impl BlockRules for V2BlockRules {
	fn check_header_context(
		&self,
		header: &BlockHeader,
		height: u32,
		median_time_past: u32,
		adjusted_time: u32,
		params: &ConsensusParams,
	) -> Result<()> {
		check_header_context(header, height, median_time_past, adjusted_time, params)
	}

	fn check_block(&self, block: &Block) -> Result<()> {
		check_block(block)
	}

	fn check_block_context(&self, block: &Block, height: u32, median_time_past: u32, adjusted_time: u32) -> Result<()> {
		check_block_context(block, height, median_time_past, adjusted_time)
	}

	fn check_transaction(&self, tx: &Transaction) -> Result<()> {
		check_transaction(tx)
	}

	fn check_transaction_context(&self, tx: &Transaction, base_fees: &BaseFees) -> Result<()> {
		check_transaction_context(tx, base_fees)
	}

	fn compute_median_time_past(&self, chain: &dyn ChainLookup, height: u32) -> Option<u32> {
		crate::consensus::compute_median_time_past(chain, height)
	}
}

/// Validates a v2 header against chain-dependent consensus rules
pub fn check_header_context(
	header: &BlockHeader,
	height: u32,
	median_time_past: u32,
	adjusted_time: u32,
	params: &ConsensusParams,
) -> Result<()> {
	let timestamp = header.timestamp();

	if timestamp <= median_time_past {
		warn!(
			timestamp,
			mtp = median_time_past,
			"header timestamp not ahead of median-time-past"
		);
		bail!("time-too-old: header timestamp {timestamp} <= MTP {median_time_past}");
	}

	#[allow(clippy::arithmetic_side_effects)] // MAX_FUTURE_BLOCK_TIME is 300, no overflow risk
	let max_time = adjusted_time + MAX_FUTURE_BLOCK_TIME;
	if timestamp > max_time {
		warn!(timestamp, max_time, "header timestamp too far in the future");
		bail!("time-too-new: header timestamp {timestamp} > adjusted_time + {MAX_FUTURE_BLOCK_TIME} ({max_time})");
	}

	if let Some(header_height) = header.height()
		&& header_height != height
	{
		warn!(header_height, expected = height, "v2 header height mismatch");
		bail!("v2 header height {header_height} does not match expected {height}");
	}

	if params.strict_chain_id && header.chain_id() != params.auxpow_chain_id {
		bail!(
			"block at height {height} has wrong chain ID {} (expected {})",
			header.chain_id(),
			params.auxpow_chain_id
		);
	}

	Ok(())
}

/// Validates a v2 block against chain-dependent consensus rules
pub fn check_block_context(block: &Block, height: u32, median_time_past: u32, adjusted_time: u32) -> Result<()> {
	let timestamp = block.header.timestamp();

	// Timestamp must be strictly greater than median-time-past
	if timestamp <= median_time_past {
		warn!(
			timestamp,
			mtp = median_time_past,
			"block timestamp not ahead of median-time-past"
		);
		bail!("time-too-old: block timestamp {timestamp} <= MTP {median_time_past}");
	}

	// MAX_FUTURE_BLOCK_TIME is 300, no overflow risk with u32 timestamps
	#[allow(clippy::arithmetic_side_effects)]
	let max_time = adjusted_time + MAX_FUTURE_BLOCK_TIME;
	if timestamp > max_time {
		warn!(timestamp, max_time, "block timestamp too far in the future");
		bail!("time-too-new: block timestamp {timestamp} > adjusted_time + {MAX_FUTURE_BLOCK_TIME} ({max_time})");
	}

	// V2 headers encode height directly; verify it matches the expected height
	if let Some(header_height) = block.header.height()
		&& header_height != height
	{
		warn!(header_height, expected = height, "v2 header height mismatch");
		bail!("v2 header height {header_height} does not match expected {height}");
	}

	if block.transactions.is_empty() {
		bail!("block has no transactions");
	}

	// Coinbase height encoding in scriptSig (BIP34-style, always enforced in v2)
	// transactions[0] is safe: emptiness checked above
	#[allow(clippy::indexing_slicing)]
	let coinbase = &block.transactions[0];
	check_coinbase_height(coinbase, height)?;

	// Sanity cap on coinbase value: subsidy + generous fee margin.
	// The real fee check happens in connect_block against actual UTXO inputs
	let coinbase_total: i64 = coinbase
		.vout()
		.iter()
		.try_fold(0i64, |acc, out| acc.checked_add(out.value))
		.context("coinbase output total overflow")?;

	// Sanity cap: subsidy + 10 I0C fee margin. The real fee check happens
	// in connect_block against actual UTXO inputs. Tight cap catches obvious
	// inflation bugs without blocking legitimate high-fee blocks
	// saturating_add prevents overflow; constant multiplication is bounded
	#[allow(clippy::arithmetic_side_effects)]
	let sanity_cap = TAIL_EMISSION.saturating_add(10 * 100_000_000);
	if coinbase_total > sanity_cap {
		warn!(coinbase_total, sanity_cap, "coinbase output exceeds sanity cap");
		bail!("coinbase total {coinbase_total} exceeds sanity cap {sanity_cap}");
	}

	Ok(())
}

/// Validates a v2 block against context-free consensus rules
pub fn check_block(block: &Block) -> Result<()> {
	if block.transactions.is_empty() {
		warn!("block has no transactions");
		bail!("block has no transactions");
	}

	// is_empty() checked above
	#[allow(clippy::indexing_slicing)]
	if !block.transactions[0].is_coinbase() {
		warn!("first transaction is not coinbase");
		bail!("first transaction is not coinbase");
	}

	for (i, tx) in block.transactions.iter().enumerate().skip(1) {
		if tx.is_coinbase() {
			warn!(index = i, "multiple coinbase transactions");
			bail!("multiple coinbase transactions (index {i})");
		}
	}

	// Block size limit (8MB)
	let size = block_serialized_size(block);
	if size > MAX_BLOCK_SIZE {
		warn!(size, max = MAX_BLOCK_SIZE, "block exceeds maximum size");
		bail!("block size {size} exceeds maximum {MAX_BLOCK_SIZE}");
	}

	for (i, tx) in block.transactions.iter().enumerate() {
		check_transaction(tx).with_context(|| format!("transaction {i} failed validation"))?;
	}

	Ok(())
}

/// Computes the serialized size of a v2 block in bytes
fn block_serialized_size(block: &Block) -> u64 {
	// tx_count bounded by available memory; truncation impossible on 64-bit
	#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
	let tx_count = block.transactions.len() as u64;

	// Sum of bounded sizes cannot overflow u64
	#[allow(clippy::arithmetic_side_effects)]
	let size = crate::types::block::V2_HEADER_SIZE as u64
		+ varint_size(tx_count)
		+ block
			.transactions
			.iter()
			.map(|tx| tx.to_bytes().len() as u64)
			.sum::<u64>();

	size
}

/// Validates a v2 transaction against context-free consensus rules
pub fn check_transaction(tx: &Transaction) -> Result<()> {
	let Transaction::V2(v2_tx) = tx else {
		warn!("non-v2 transaction under post-fork consensus");
		bail!("post-fork consensus requires v2 transactions");
	};

	let version = v2_tx.version;
	if version != 2 {
		warn!(version, "invalid v2 transaction version post-fork");
		bail!("invalid transaction version {version}: post-fork consensus requires version 2");
	}

	if tx.vin().is_empty() {
		warn!("transaction has no inputs");
		bail!("transaction has no inputs");
	}

	if tx.vout().is_empty() {
		warn!("transaction has no outputs");
		bail!("transaction has no outputs");
	}

	for output in tx.vout() {
		if output.value < 0 {
			warn!(value = output.value, "transaction output has negative value");
			bail!("transaction output has negative value: {}", output.value);
		}
		if output.value > MAX_OUTPUT_VALUE {
			warn!(value = output.value, "transaction output exceeds MAX_OUTPUT_VALUE");
			bail!("transaction output value {} exceeds MAX_OUTPUT_VALUE", output.value);
		}
		// Reject unknown output types to prevent UTXO bloat from
		// permanently unspendable outputs (only 0=ECDSA, 1=Schnorr are valid)
		if crate::script::engine::OutputType::from_byte(output.output_type).is_none() {
			warn!(
				output_type = output.output_type,
				"unknown output_type in transaction output"
			);
			bail!("unknown output_type {} in transaction output", output.output_type);
		}
	}

	// Total output overflow is caught by checked_add
	let total: Option<i64> = tx.vout().iter().map(|o| o.value).try_fold(0i64, i64::checked_add);

	if total.is_none() {
		warn!("total output value overflow");
		bail!("total output value overflow");
	}

	let mut seen = HashSet::with_capacity(tx.vin().len());
	for input in tx.vin() {
		if !seen.insert((&input.prev_output.txid, input.prev_output.index)) {
			warn!("transaction contains duplicate inputs");
			bail!("transaction contains duplicate inputs");
		}
	}

	if tx.is_coinbase() {
		// is_coinbase() guarantees at least one input
		#[allow(clippy::indexing_slicing)]
		let scriptsig_len = tx.vin()[0].script_sig.len();

		if !(MIN_COINBASE_SCRIPTSIG..=MAX_COINBASE_SCRIPTSIG).contains(&scriptsig_len) {
			warn!(
				len = scriptsig_len,
				"coinbase scriptsig length out of range [{MIN_COINBASE_SCRIPTSIG}, {MAX_COINBASE_SCRIPTSIG}]"
			);
			bail!(
				"coinbase scriptsig length {scriptsig_len} out of range [{MIN_COINBASE_SCRIPTSIG}, {MAX_COINBASE_SCRIPTSIG}]"
			);
		}
	} else {
		for input in tx.vin() {
			if input.prev_output == OutPoint::COINBASE {
				warn!("non-coinbase transaction has null prevout");
				bail!("non-coinbase transaction has null prevout");
			}
		}
	}

	Ok(())
}

/// Validates that coinbase scriptSig starts with the serialized block height
fn check_coinbase_height(coinbase: &Transaction, expected_height: u32) -> Result<()> {
	// Called only on coinbase transactions which always have at least one input
	#[allow(clippy::indexing_slicing)]
	let script = &coinbase.vin()[0].script_sig;

	let expected = encode_script_height(expected_height);

	if script.len() < expected.len() {
		bail!("coinbase scriptSig too short for height encoding");
	}

	// script.len() >= expected.len() checked above
	#[allow(clippy::indexing_slicing)]
	if script[..expected.len()] != expected[..] {
		warn!(expected = expected_height, "coinbase height mismatch");
		bail!("coinbase does not start with expected height encoding for {expected_height}");
	}

	Ok(())
}

/// Encodes a block height as a `CScript` push
// Height values are small (max u32), all arithmetic is bounded
#[allow(clippy::arithmetic_side_effects)]
pub fn encode_script_height(height: u32) -> Vec<u8> {
	if height == 0 {
		return vec![0x00]; // OP_0
	}

	if height <= 16 {
		// height <= 16 fits in u8
		#[allow(clippy::cast_possible_truncation)]
		return vec![0x50 + height as u8];
	}

	let mut data = Vec::with_capacity(5);
	let mut val = height;
	while val > 0 {
		// Masking with 0xff guarantees the result fits in u8
		#[allow(clippy::cast_possible_truncation)]
		data.push((val & 0xff) as u8);
		val >>= 8;
	}

	if let Some(&last) = data.last()
		&& last & 0x80 != 0
	{
		data.push(0x00);
	}

	// Height is at most 4 bytes in CScript encoding, len fits in u8
	#[allow(clippy::cast_possible_truncation)]
	let len_byte = data.len() as u8;
	let mut result = Vec::with_capacity(data.len() + 1);
	result.push(len_byte);
	result.extend_from_slice(&data);
	result
}

/// Validates a v2 transaction against context-dependent consensus rules
///
/// Checks all non-coinbase outputs against the dynamic dust limit
pub fn check_transaction_context(tx: &Transaction, base_fees: &BaseFees) -> Result<()> {
	if tx.is_coinbase() {
		return Ok(());
	}
	let dust = compute_dust_limit(base_fees);
	for (i, output) in tx.vout().iter().enumerate() {
		if output.value < dust {
			warn!(
				index = i,
				value = output.value,
				dust_limit = dust,
				"output below dust limit"
			);
			bail!("output {i} value {} below dust limit {dust}", output.value);
		}
	}
	Ok(())
}
