// SPDX-License-Identifier: Apache-2.0

//! Fork-aware consensus dispatch
//!
//! Wrapper types that hold both v1 and v2 implementations and dispatch
//! to the correct one based on block height or header/transaction variant.
//! Call sites never see fork logic -- they use the same trait objects as
//! single-version profiles

use anyhow::{Context, Result, bail};
use tracing::warn;

use crate::codec::varint_size;
use crate::consensus::fee::BaseFees;
use crate::consensus::v1::block_rules::{MAX_BLOCK_WEIGHT, V1BlockRules, WITNESS_SCALE_FACTOR};
use crate::consensus::v1::difficulty::V1Difficulty;
use crate::consensus::v1::pow::V1Pow;
use crate::consensus::v1::script_config::V1ScriptConfig;
use crate::consensus::v1::subsidy::V1Subsidy;
use crate::consensus::v2::block_rules::{MAX_BLOCK_SIZE, V2BlockRules};
use crate::consensus::v2::difficulty::V2Difficulty;
use crate::consensus::v2::pow::V2Pow;
use crate::consensus::v2::script_config::V2ScriptConfig;
use crate::consensus::v2::subsidy::V2Subsidy;
use crate::consensus::{
	BlockRules, ChainLookup, ConsensusParams, DifficultyPolicy, PowValidator, ScriptConfig, SubsidyPolicy,
};
use crate::types::block::{Block, BlockHeader, HEADER_SIZE, V2_HEADER_SIZE};
use crate::types::transaction::{Transaction, TxOut};

/// Fork-aware subsidy that switches from v1 halving to v2 tail emission
pub struct ForkAwareSubsidy {
	/// V1 subsidy (halving schedule)
	pub v1: V1Subsidy,
	/// V2 subsidy (tail emission)
	pub v2: V2Subsidy,
	/// Height at which v2 rules activate
	pub fork_height: u32,
}

impl SubsidyPolicy for ForkAwareSubsidy {
	fn block_subsidy(&self, height: u32) -> i64 {
		if height < self.fork_height {
			self.v1.block_subsidy(height)
		} else {
			self.v2.block_subsidy(height)
		}
	}

	fn max_money(&self) -> i64 {
		// V2 has no theoretical supply cap due to tail emission, but
		// MAX_OUTPUT_VALUE provides a practical per-output bound that
		// also serves as a sanity ceiling for total supply validation
		crate::consensus::v2::block_rules::MAX_OUTPUT_VALUE
	}
}

/// Fork-aware difficulty that switches from v1 retarget to v2 ASERT
pub struct ForkAwareDifficulty {
	/// V1 difficulty (multi-phase retarget)
	pub v1: V1Difficulty,
	/// V2 difficulty (ASERT)
	pub v2: V2Difficulty,
	/// Height at which v2 rules activate
	pub fork_height: u32,
}

impl DifficultyPolicy for ForkAwareDifficulty {
	fn next_work_required(&self, height: u32, chain: &dyn ChainLookup, params: &ConsensusParams) -> Result<u32> {
		if height < self.fork_height {
			self.v1.next_work_required(height, chain, params)
		} else {
			self.v2.next_work_required(height, chain, params)
		}
	}

	fn active_algorithm(&self, height: u32) -> &'static str {
		if height < self.fork_height {
			self.v1.active_algorithm(height)
		} else {
			self.v2.active_algorithm(height)
		}
	}
}

/// Fork-aware block rules that validate mixed v1/v2 blocks
///
/// Implements its own `check_block` that dispatches per-transaction validation
/// based on each transaction's variant. `check_block_context` enforces that
/// the header variant matches the expected version for the height
pub struct ForkAwareBlockRules {
	/// V1 block rules
	pub v1: V1BlockRules,
	/// V2 block rules
	pub v2: V2BlockRules,
	/// Height at which v2 rules activate
	pub fork_height: u32,
}

impl BlockRules for ForkAwareBlockRules {
	fn check_header_context(
		&self,
		header: &BlockHeader,
		height: u32,
		median_time_past: u32,
		adjusted_time: u32,
		params: &ConsensusParams,
	) -> Result<()> {
		match header {
			BlockHeader::V1(_) if height >= self.fork_height => {
				warn!(
					height,
					fork_height = self.fork_height,
					"v1 header at or after fork height"
				);
				bail!("v1 header at height {height} (fork activates at {})", self.fork_height);
			}
			BlockHeader::V2(_) if height < self.fork_height => {
				warn!(height, fork_height = self.fork_height, "v2 header before fork height");
				bail!("v2 header at height {height} (fork activates at {})", self.fork_height);
			}
			_ => {}
		}

		if height < self.fork_height {
			self.v1
				.check_header_context(header, height, median_time_past, adjusted_time, params)
		} else {
			self.v2
				.check_header_context(header, height, median_time_past, adjusted_time, params)
		}
	}

	fn check_block(&self, block: &Block) -> Result<()> {
		// Structural checks: non-empty, single coinbase first
		if block.transactions.is_empty() {
			warn!("block has no transactions");
			bail!("block has no transactions");
		}

		// transactions is non-empty (checked above)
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

		// Size limit depends on header variant
		match &block.header {
			BlockHeader::V1(_) => {
				let size = v1_block_serialized_size(block);
				// size * WITNESS_SCALE_FACTOR cannot overflow: block fits in memory
				#[allow(clippy::arithmetic_side_effects)]
				let weight = size * WITNESS_SCALE_FACTOR;
				if weight > MAX_BLOCK_WEIGHT {
					warn!(weight, max = MAX_BLOCK_WEIGHT, "block exceeds maximum weight");
					bail!("block weight {weight} exceeds maximum {MAX_BLOCK_WEIGHT}");
				}
			}
			BlockHeader::V2(_) => {
				let size = v2_block_serialized_size(block);
				if size > MAX_BLOCK_SIZE {
					warn!(size, max = MAX_BLOCK_SIZE, "block exceeds maximum size");
					bail!("block size {size} exceeds maximum {MAX_BLOCK_SIZE}");
				}
			}
		}

		// Validate each transaction under its own variant's rules
		for (i, tx) in block.transactions.iter().enumerate() {
			self.check_transaction(tx)
				.with_context(|| format!("transaction {i} failed validation"))?;
		}

		Ok(())
	}

	fn check_block_context(&self, block: &Block, height: u32, median_time_past: u32, adjusted_time: u32) -> Result<()> {
		match &block.header {
			BlockHeader::V1(_) if height >= self.fork_height => {
				warn!(
					height,
					fork_height = self.fork_height,
					"v1 header at or after fork height"
				);
				bail!("v1 header at height {height} (fork activates at {})", self.fork_height);
			}
			BlockHeader::V2(_) if height < self.fork_height => {
				warn!(height, fork_height = self.fork_height, "v2 header before fork height");
				bail!("v2 header at height {height} (fork activates at {})", self.fork_height);
			}
			_ => {}
		}

		if height < self.fork_height {
			self.v1
				.check_block_context(block, height, median_time_past, adjusted_time)
		} else {
			self.v2
				.check_block_context(block, height, median_time_past, adjusted_time)
		}
	}

	fn check_transaction(&self, tx: &Transaction) -> Result<()> {
		match tx {
			Transaction::V1(_) => self.v1.check_transaction(tx),
			Transaction::V2(_) => self.v2.check_transaction(tx),
		}
	}

	fn check_transaction_context(&self, tx: &Transaction, base_fees: &BaseFees) -> Result<()> {
		match tx {
			Transaction::V1(_) => self.v1.check_transaction_context(tx, base_fees),
			Transaction::V2(_) => self.v2.check_transaction_context(tx, base_fees),
		}
	}

	fn compute_median_time_past(&self, chain: &dyn ChainLookup, height: u32) -> Option<u32> {
		crate::consensus::compute_median_time_past(chain, height)
	}
}

/// Computes the serialized size of a v1 block in bytes (80-byte header)
fn v1_block_serialized_size(block: &Block) -> u64 {
	// tx_count bounded by available memory; truncation impossible on 64-bit
	#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
	let tx_count = block.transactions.len() as u64;

	// Sum of bounded sizes cannot overflow u64
	#[allow(clippy::arithmetic_side_effects)]
	let size = HEADER_SIZE as u64
		+ varint_size(tx_count)
		+ block
			.transactions
			.iter()
			.map(|tx| tx.to_bytes().len() as u64)
			.sum::<u64>();

	size
}

/// Computes the serialized size of a v2 block in bytes (256-byte header)
fn v2_block_serialized_size(block: &Block) -> u64 {
	#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
	let tx_count = block.transactions.len() as u64;

	#[allow(clippy::arithmetic_side_effects)]
	let size = V2_HEADER_SIZE as u64
		+ varint_size(tx_count)
		+ block
			.transactions
			.iter()
			.map(|tx| tx.to_bytes().len() as u64)
			.sum::<u64>();

	size
}

/// Fork-aware `PoW` that dispatches by header variant
///
/// V1 headers use SHA-256d, V2 headers use BLAKE3. No height needed --
/// the header variant determines the algorithm
pub struct ForkAwarePow {
	/// V1 `PoW` validator (SHA-256d)
	pub v1: V1Pow,
	/// V2 `PoW` validator (BLAKE3)
	pub v2: V2Pow,
}

impl PowValidator for ForkAwarePow {
	fn check_proof_of_work(&self, header: &BlockHeader) -> Result<()> {
		match header {
			BlockHeader::V1(_) => self.v1.check_proof_of_work(header),
			BlockHeader::V2(_) => self.v2.check_proof_of_work(header),
		}
	}
}

/// Fork-aware script config that switches verification rules by height
pub struct ForkAwareScriptConfig {
	/// V1 script config (P2SH, lenient DER)
	pub v1: V1ScriptConfig,
	/// V2 script config (strict DER, low-S, NULLFAIL)
	pub v2: V2ScriptConfig,
	/// Height at which v2 rules activate
	pub fork_height: u32,
}

impl ScriptConfig for ForkAwareScriptConfig {
	fn verify_script(
		&self,
		script_sig: &[u8],
		script_pubkey: &[u8],
		tx: &Transaction,
		input_idx: usize,
		spent_outputs: &[TxOut],
		height: u32,
	) -> Result<(), crate::script::ScriptError> {
		self.verify_script_with_cost(script_sig, script_pubkey, tx, input_idx, spent_outputs, height)?;
		Ok(())
	}

	fn verify_script_with_cost(
		&self,
		script_sig: &[u8],
		script_pubkey: &[u8],
		tx: &Transaction,
		input_idx: usize,
		spent_outputs: &[TxOut],
		height: u32,
	) -> Result<u64, crate::script::ScriptError> {
		if height < self.fork_height {
			self.v1
				.verify_script_with_cost(script_sig, script_pubkey, tx, input_idx, spent_outputs, height)
		} else {
			self.v2
				.verify_script_with_cost(script_sig, script_pubkey, tx, input_idx, spent_outputs, height)
		}
	}
}
