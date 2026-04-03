// SPDX-License-Identifier: Apache-2.0

//! V1 block and transaction validation rules
//!
//! Pure functions that validate blocks and transactions against consensus
//! rules. No I/O, no state mutation

use std::collections::HashSet;

use anyhow::{Context, Result, bail};
use tracing::warn;

use crate::codec::varint_size;
use crate::consensus::{BlockRules, ChainLookup, ConsensusParams};
use crate::types::block::{Block, BlockHeader, HEADER_SIZE};
use crate::types::transaction::{OutPoint, Transaction};

use super::subsidy::{COIN, MAX_MONEY, get_block_subsidy};

/// Maximum block weight (4 million weight units)
pub const MAX_BLOCK_WEIGHT: u64 = 4_000_000;

/// Witness scale factor applied to non-witness serialized bytes
pub const WITNESS_SCALE_FACTOR: u64 = 4;

/// Block height at which BIP34 (height in coinbase) is enforced
/// i0coin does not enforce BIP34 (effectively disabled)
const BIP34_HEIGHT: u32 = u32::MAX;

/// Maximum seconds a block timestamp may exceed the network-adjusted time
pub const MAX_FUTURE_BLOCK_TIME: u32 = 150;

/// Maximum coinbase scriptSig length in bytes
const MAX_COINBASE_SCRIPTSIG: usize = 100;

/// Minimum coinbase scriptSig length in bytes
const MIN_COINBASE_SCRIPTSIG: usize = 2;

/// V1 block rules implementation
pub struct V1BlockRules;

impl BlockRules for V1BlockRules {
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

	fn check_transaction_context(&self, _tx: &Transaction, _base_fees: &crate::consensus::fee::BaseFees) -> Result<()> {
		Ok(())
	}

	fn compute_median_time_past(&self, chain: &dyn ChainLookup, height: u32) -> Option<u32> {
		crate::consensus::compute_median_time_past(chain, height)
	}
}

/// Validates a v1 header against chain-dependent consensus rules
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

	#[allow(clippy::arithmetic_side_effects)] // MAX_FUTURE_BLOCK_TIME is 150, no overflow risk
	let max_time = adjusted_time + MAX_FUTURE_BLOCK_TIME;
	if timestamp > max_time {
		warn!(timestamp, max_time, "header timestamp too far in the future");
		bail!("time-too-new: header timestamp {timestamp} > adjusted_time + {MAX_FUTURE_BLOCK_TIME} ({max_time})");
	}

	if height >= params.auxpow_start_height && header.is_legacy() {
		bail!(
			"legacy block at height {height} not allowed (height >= {})",
			params.auxpow_start_height
		);
	}

	if !header.is_legacy() && params.strict_chain_id && header.chain_id() != params.auxpow_chain_id {
		bail!(
			"block at height {height} has wrong chain ID {} (expected {})",
			header.chain_id(),
			params.auxpow_chain_id
		);
	}

	Ok(())
}

/// Validates a block against chain-dependent consensus rules
///
/// Checks timestamp bounds, version requirements (BIP34), coinbase height
/// encoding, and a sanity cap on coinbase output value
pub fn check_block_context(block: &Block, height: u32, median_time_past: u32, adjusted_time: u32) -> Result<()> {
	if block.transactions.is_empty() {
		bail!("block has no transactions");
	}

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

	// Timestamp must not be too far in the future
	#[allow(clippy::arithmetic_side_effects)] // MAX_FUTURE_BLOCK_TIME is 150, no overflow risk
	let max_time = adjusted_time + MAX_FUTURE_BLOCK_TIME;
	if timestamp > max_time {
		warn!(timestamp, max_time, "block timestamp too far in the future");
		bail!("time-too-new: block timestamp {timestamp} > adjusted_time + {MAX_FUTURE_BLOCK_TIME} ({max_time})");
	}

	// BIP34: version >= 2 after activation height
	// BIP34_HEIGHT is u32::MAX (not yet activated), so this is effectively disabled.
	// Using >= so the rule applies to all blocks once activated, not just the exact height
	#[allow(clippy::absurd_extreme_comparisons)] // BIP34_HEIGHT is u32::MAX deliberately
	if height >= BIP34_HEIGHT && block.header.version() < 2 {
		warn!(
			height,
			version = block.header.version(),
			"block version too low for BIP34"
		);
		bail!(
			"block version {} too low at height {height} (BIP34 requires >= 2)",
			block.header.version()
		);
	}

	// BIP34: coinbase scriptSig must start with serialized block height
	#[allow(clippy::absurd_extreme_comparisons)] // BIP34_HEIGHT is u32::MAX deliberately
	if height >= BIP34_HEIGHT {
		#[allow(clippy::indexing_slicing)] // transactions non-empty (BIP34 height guarantees coinbase exists)
		let coinbase = &block.transactions[0];
		check_bip34_height(coinbase, height)?;
	}

	// Sanity cap on coinbase value (real fee check needs UTXO)
	#[allow(clippy::indexing_slicing)] // transactions is non-empty (validated above)
	let coinbase = &block.transactions[0];
	let coinbase_total: i64 = coinbase
		.vout()
		.iter()
		.try_fold(0i64, |acc, out| acc.checked_add(out.value))
		.context("coinbase output total overflow")?;

	let subsidy = get_block_subsidy(height);
	// Sanity cap: subsidy + 100 I0C fee margin. The real fee check happens
	// in connect_block against actual UTXO inputs. This cap catches obvious
	// inflation bugs without being so loose it misses them
	let sanity_cap = subsidy.saturating_add(100 * COIN);
	if coinbase_total > sanity_cap {
		warn!(
			coinbase_total,
			subsidy, sanity_cap, "coinbase output exceeds sanity cap"
		);
		bail!("coinbase total {coinbase_total} exceeds sanity cap {sanity_cap}");
	}

	Ok(())
}

/// Computes the serialized size of a block in bytes
fn block_serialized_size(block: &Block) -> u64 {
	#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
	// tx_count bounded by available memory; truncation impossible on 64-bit
	let tx_count = block.transactions.len() as u64;

	#[allow(clippy::arithmetic_side_effects)] // sum of bounded sizes cannot overflow u64
	let size = HEADER_SIZE as u64
		+ varint_size(tx_count)
		+ block
			.transactions
			.iter()
			.map(|tx| tx.to_bytes().len() as u64)
			.sum::<u64>();

	size
}

/// Validates a block against context-free consensus rules
///
/// Checks that the block has transactions, exactly one coinbase in the
/// first position, acceptable weight, and that each transaction passes
/// individual validation
pub fn check_block(block: &Block) -> Result<()> {
	if block.transactions.is_empty() {
		warn!("block has no transactions");
		bail!("block has no transactions");
	}

	#[allow(clippy::indexing_slicing)] // transactions non-empty (checked by is_empty above)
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

	let size = block_serialized_size(block);
	#[allow(clippy::arithmetic_side_effects)] // size * WITNESS_SCALE_FACTOR cannot overflow: block fits in memory
	let weight = size * WITNESS_SCALE_FACTOR;
	if weight > MAX_BLOCK_WEIGHT {
		warn!(weight, max = MAX_BLOCK_WEIGHT, "block exceeds maximum weight");
		bail!("block weight {weight} exceeds maximum {MAX_BLOCK_WEIGHT}");
	}

	for (i, tx) in block.transactions.iter().enumerate() {
		check_transaction(tx).with_context(|| format!("transaction {i} failed validation"))?;
	}

	Ok(())
}

/// Validates a transaction against context-free consensus rules
///
/// Checks structural integrity: non-empty inputs/outputs, value ranges,
/// no duplicate inputs, and coinbase-specific constraints
pub fn check_transaction(tx: &Transaction) -> Result<()> {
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
		if output.value > MAX_MONEY {
			warn!(value = output.value, "transaction output exceeds MAX_MONEY");
			bail!("transaction output value {} exceeds MAX_MONEY", output.value);
		}
	}

	let total: Option<i64> = tx
		.vout()
		.iter()
		.map(|o| o.value)
		.try_fold(0i64, i64::checked_add)
		.filter(|&sum| sum <= MAX_MONEY);

	if total.is_none() {
		warn!("total output value exceeds MAX_MONEY");
		bail!("total output value exceeds MAX_MONEY");
	}

	let mut seen = HashSet::with_capacity(tx.vin().len());
	for input in tx.vin() {
		if !seen.insert((&input.prev_output.txid, input.prev_output.index)) {
			warn!("transaction contains duplicate inputs");
			bail!("transaction contains duplicate inputs");
		}
	}

	if tx.is_coinbase() {
		#[allow(clippy::indexing_slicing)] // is_coinbase() guarantees at least one input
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

/// Validates BIP34 coinbase height encoding
fn check_bip34_height(coinbase: &Transaction, expected_height: u32) -> Result<()> {
	#[allow(clippy::indexing_slicing)] // called only on coinbase transactions which always have at least one input
	let script = &coinbase.vin()[0].script_sig;

	let expected = encode_script_height(expected_height);

	if script.len() < expected.len() {
		bail!("BIP34: coinbase scriptSig too short for height encoding");
	}

	#[allow(clippy::indexing_slicing)] // script.len() >= expected.len() checked above
	if script[..expected.len()] != expected[..] {
		warn!(expected = expected_height, "BIP34 coinbase height mismatch");
		bail!("BIP34: coinbase does not start with expected height encoding for {expected_height}");
	}

	Ok(())
}

/// Encodes a block height as a `CScript` push
// Height values are small (max u32), all arithmetic is bounded
#[allow(clippy::arithmetic_side_effects)]
fn encode_script_height(height: u32) -> Vec<u8> {
	if height == 0 {
		return vec![0x00]; // OP_0
	}

	if height <= 16 {
		#[allow(clippy::cast_possible_truncation)] // height <= 16 fits in u8
		return vec![0x50 + height as u8];
	}

	let mut data = Vec::with_capacity(5);
	let mut val = height;
	while val > 0 {
		#[allow(clippy::cast_possible_truncation)] // masking with 0xff guarantees the result fits in u8
		data.push((val & 0xff) as u8);
		val >>= 8;
	}

	if let Some(&last) = data.last()
		&& last & 0x80 != 0
	{
		data.push(0x00);
	}

	#[allow(clippy::cast_possible_truncation)] // height is at most 4 bytes in CScript encoding, len fits in u8
	let len_byte = data.len() as u8;
	let mut result = Vec::with_capacity(data.len() + 1);
	result.push(len_byte);
	result.extend_from_slice(&data);
	result
}
