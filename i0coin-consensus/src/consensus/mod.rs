// SPDX-License-Identifier: Apache-2.0

//! Consensus rule abstractions and shared utilities
//!
//! Domain-specific traits abstract each axis of consensus divergence between
//! chain versions. A [`ConsensusProfile`] bundles all traits into a single
//! object passed through the block processing pipeline. Shared utilities
//! (compact target encoding, chain parameters) live at this level;
//! version-specific implementations live in submodules (`v1`, future `v2`)

pub mod compact;
pub mod fee;
pub mod fork;
pub mod params;
pub mod v1;
pub mod v2;

use anyhow::Result;

use crate::types::hash::Hash256;

pub use compact::{bits_u256, compact_to_target, target_to_compact, work_from_bits};
pub use params::{AUXPOW_CHAIN_ID, AUXPOW_START_HEIGHT, ConsensusParams};

// Re-export U256 so callers can import from consensus::
pub use uint::construct_uint;
construct_uint! {
	/// 256-bit unsigned integer for difficulty target arithmetic
	pub struct U256(4);
}

/// Encodes a block version from the base version and chain ID.
///
/// The base version occupies the low 8 bits. The chain ID occupies bits 16+,
/// matching the legacy AuxPoW/i0coin version encoding rules.
#[allow(clippy::cast_possible_wrap)]
pub const fn encode_block_version(base_version: u8, chain_id: u32) -> i32 {
	((chain_id << 16) | base_version as u32) as i32
}

/// Base version number for post-fork V2 block headers.
pub const V2_BASE_VERSION: u8 = 2;

/// Canonical V2 block version used by i0coin post-fork blocks.
pub const V2_BLOCK_VERSION: i32 = encode_block_version(V2_BASE_VERSION, AUXPOW_CHAIN_ID);

/// Provides access to historical block header data for difficulty algorithms
///
/// Implementations must return `(timestamp, bits)` for any height in the
/// stored chain. The consensus layer never mutates state through this trait
pub trait ChainLookup {
	/// Returns `(timestamp, compact_bits)` for the block at `height`, or `None`
	/// if the height is not in the chain
	fn header_at(&self, height: u32) -> Option<(u32, u32)>;
}

/// Concatenates two [`Hash256`] values into a 64-byte buffer for Merkle pair hashing
#[allow(clippy::indexing_slicing)] // fixed-size array, constant ranges
pub fn concat_hash_pair(left: &Hash256, right: &Hash256) -> [u8; 64] {
	let mut buf = [0u8; 64];
	buf[..32].copy_from_slice(left.as_bytes());
	buf[32..].copy_from_slice(right.as_bytes());
	buf
}

/// Hashing functions used by the consensus layer
pub trait Hasher: Send + Sync {
	/// Hash for block identity (referencing blocks by hash)
	fn block_hash(&self, header_bytes: &[u8]) -> Hash256;

	/// Hash a pair of nodes in a Merkle tree
	fn merkle_pair(&self, left: &Hash256, right: &Hash256) -> Hash256;

	/// Hash for proof-of-work validation
	fn pow_hash(&self, header_bytes: &[u8]) -> [u8; 32];

	/// Hash for transaction ID computation
	fn txid(&self, tx_bytes: &[u8]) -> Hash256;
}

/// Difficulty adjustment algorithm
pub trait DifficultyPolicy: Send + Sync {
	/// Compute expected nBits for block at the given height
	fn next_work_required(&self, height: u32, chain: &dyn ChainLookup, params: &ConsensusParams) -> Result<u32>;

	/// Name of the active algorithm at this height (for display)
	fn active_algorithm(&self, height: u32) -> &'static str;
}

/// Block subsidy (reward) calculation
pub trait SubsidyPolicy: Send + Sync {
	/// Block reward in base units for the given height
	fn block_subsidy(&self, height: u32) -> i64;

	/// Maximum total supply in base units (for validation bounds)
	fn max_money(&self) -> i64;
}

/// Block-level validation rules
pub trait BlockRules: Send + Sync {
	/// Validate a header against chain context (timestamps, version gating, chain ID)
	fn check_header_context(
		&self,
		header: &crate::types::block::BlockHeader,
		height: u32,
		median_time_past: u32,
		adjusted_time: u32,
		params: &ConsensusParams,
	) -> Result<()>;

	/// Validate block structure (no chain context needed)
	fn check_block(&self, block: &crate::types::block::Block) -> Result<()>;

	/// Validate block against chain context (timestamps, coinbase, etc)
	fn check_block_context(
		&self,
		block: &crate::types::block::Block,
		height: u32,
		median_time_past: u32,
		adjusted_time: u32,
	) -> Result<()>;

	/// Validate a single transaction (structural, no UTXO context)
	fn check_transaction(&self, tx: &crate::types::transaction::Transaction) -> Result<()>;

	/// Validate a transaction against context-dependent rules (dust limit)
	///
	/// Called after `check_transaction()` when base fees are available.
	/// V1 is a no-op. V2 checks all non-coinbase outputs against the
	/// dynamic dust limit derived from current base fees
	fn check_transaction_context(
		&self,
		tx: &crate::types::transaction::Transaction,
		base_fees: &crate::consensus::fee::BaseFees,
	) -> Result<()>;

	/// Compute median-time-past for the given height
	fn compute_median_time_past(&self, chain: &dyn ChainLookup, height: u32) -> Option<u32>;
}

/// Script execution configuration
///
/// Design decision: `spent_outputs` is the full slice (not just the entry
/// for `input_idx`) because V2 sighash commits to all spent outputs.
/// V1 ignores the parameter. Callers own parallelism -- no rayon in
/// i0coin-consensus, keeping the consensus crate dependency-minimal
pub trait ScriptConfig: Send + Sync {
	/// Verify a script (scriptSig + scriptPubKey) for a transaction input
	fn verify_script(
		&self,
		script_sig: &[u8],
		script_pubkey: &[u8],
		tx: &crate::types::transaction::Transaction,
		input_idx: usize,
		spent_outputs: &[crate::types::transaction::TxOut],
		height: u32,
	) -> Result<(), crate::script::ScriptError>;

	/// Verify a script and return the CPU cost of execution
	///
	/// Same as `verify_script` but also returns the accumulated CPU cost
	/// across all execution phases (scriptSig, scriptPubKey, P2SH).
	/// Default returns 0 (V1 behavior)
	fn verify_script_with_cost(
		&self,
		script_sig: &[u8],
		script_pubkey: &[u8],
		tx: &crate::types::transaction::Transaction,
		input_idx: usize,
		spent_outputs: &[crate::types::transaction::TxOut],
		height: u32,
	) -> Result<u64, crate::script::ScriptError> {
		self.verify_script(script_sig, script_pubkey, tx, input_idx, spent_outputs, height)?;
		Ok(0)
	}
}

/// Number of blocks used to compute median time past
const MEDIAN_TIME_SPAN: usize = 11;

/// Computes the median-time-past for a given chain height
///
/// Takes the timestamps of the block at `height` and up to 10 preceding
/// blocks, sorts them, and returns the middle value.
/// Shared by v1 and v2 (identical algorithm)
///
/// Returns `None` if the block at `height` is missing from the chain
pub fn compute_median_time_past(chain: &dyn ChainLookup, height: u32) -> Option<u32> {
	#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
	// MEDIAN_TIME_SPAN is a small constant (11), truncation is impossible
	let start = height.saturating_sub((MEDIAN_TIME_SPAN - 1) as u32);
	let mut timestamps = Vec::with_capacity(MEDIAN_TIME_SPAN);

	for h in start..=height {
		let (ts, _bits) = chain.header_at(h)?;
		timestamps.push(ts);
	}

	timestamps.sort_unstable();

	// timestamps is non-empty (at least the block at `height`)
	#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
	Some(timestamps[timestamps.len() / 2])
}

/// Proof-of-work validation
pub trait PowValidator: Send + Sync {
	/// Check whether a block header satisfies its claimed `PoW` target
	///
	/// Returns `Ok(())` on success, or an error describing why validation
	/// failed (negative target, overflow, hash exceeds target)
	fn check_proof_of_work(&self, header: &crate::types::block::BlockHeader) -> Result<()>;
}

/// Bundles all consensus traits for a given chain version
///
/// Created once at startup and shared (via `Arc`) across all components
/// that need consensus validation. The version-specific logic is fully
/// encapsulated behind the trait objects
pub struct ConsensusProfile {
	/// Difficulty adjustment algorithm
	pub difficulty: Box<dyn DifficultyPolicy>,
	/// Block subsidy / reward calculation
	pub subsidy: Box<dyn SubsidyPolicy>,
	/// Block and transaction validation rules
	pub block_rules: Box<dyn BlockRules>,
	/// Script verification configuration
	pub script_config: Box<dyn ScriptConfig>,
	/// Proof-of-work validation
	pub pow: Box<dyn PowValidator>,
	/// Height at which v2 consensus rules activate
	///
	/// Used by block deserialization to dispatch between v1/v2 parsers.
	/// `u32::MAX` for v1-only profiles, `0` for v2-only, actual height for fork
	pub fork_height: u32,
}

impl ConsensusProfile {
	/// Returns the V1 consensus profile (pre-fork rules)
	pub fn v1() -> Self {
		v1::V1Profile::new().into_profile()
	}

	/// Returns the V2 consensus profile (post-fork rules)
	pub fn v2() -> Self {
		v2::V2Profile::new().into_profile()
	}

	/// Returns a fork-aware consensus profile that switches from v1 to v2
	/// rules at `params.v2_fork_height`
	///
	/// The ASERT anchor is the first v2 block (`fork_height`) so the
	/// difficulty algorithm is not affected by the time gap between the
	/// last v1 block and the start of v2 mining. The block at exactly
	/// `fork_height` gets `pow_limit` (difficulty 1) since the anchor
	/// doesn't exist yet when that block is mined
	pub fn fork(params: &ConsensusParams) -> Self {
		let fork_height = params.v2_fork_height;

		Self {
			fork_height,
			difficulty: Box::new(fork::ForkAwareDifficulty {
				v1: v1::difficulty::V1Difficulty,
				v2: v2::difficulty::V2Difficulty::new(v2::difficulty::AsertParams {
					halflife: 21_600,
					target_spacing: 90,
					anchor_height: fork_height,
					anchor_target: Some(params.pow_limit),
				}),
				fork_height,
			}),
			subsidy: Box::new(fork::ForkAwareSubsidy {
				v1: v1::subsidy::V1Subsidy,
				v2: v2::subsidy::V2Subsidy,
				fork_height,
			}),
			block_rules: Box::new(fork::ForkAwareBlockRules {
				v1: v1::block_rules::V1BlockRules,
				v2: v2::block_rules::V2BlockRules,
				fork_height,
			}),
			script_config: Box::new(fork::ForkAwareScriptConfig {
				v1: v1::script_config::V1ScriptConfig,
				v2: v2::script_config::V2ScriptConfig,
				fork_height,
			}),
			pow: Box::new(fork::ForkAwarePow {
				v1: v1::pow::V1Pow,
				v2: v2::pow::V2Pow,
			}),
		}
	}
}
