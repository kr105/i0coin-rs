// SPDX-License-Identifier: Apache-2.0

//! Difficulty adjustment algorithms for the i0coin blockchain
//!
//! i0coin has three difficulty adjustment phases:
//!
//! | Height range    | Algorithm                                      |
//! |-----------------|-------------------------------------------------|
//! | 0 - 14639       | Original Bitcoin-style 2016-block retarget      |
//! | 14640            | Hardcoded difficulty reset to 0x1C00FFFF        |
//! | 14641 - 894999  | 120-block asymmetric retarget                   |
//! | 895000+         | 120-block symmetric retarget (max +/-8.6%)      |

pub mod compact;

use anyhow::Result;
use tracing::warn;
use uint::construct_uint;

construct_uint! {
	/// 256-bit unsigned integer for difficulty target arithmetic
	pub struct U256(4);
}

/// Provides access to historical block header data needed by difficulty algorithms
///
/// Implementations must return `(timestamp, bits)` for any height in the
/// stored chain. The difficulty module never mutates state through this trait
pub trait ChainLookup {
	/// Returns `(timestamp, compact_bits)` for the block at `height`, or `None`
	/// if the height is not in the chain
	fn header_at(&self, height: u32) -> Option<(u32, u32)>;
}

/// Height at which `AuxPoW` (merge mining) activates
pub const AUXPOW_START_HEIGHT: u32 = 160_000;

/// i0coin's chain ID for merge mining
pub const AUXPOW_CHAIN_ID: u32 = 0x0002;

/// Height at which the old (Bitcoin-like) algorithm ends and the reset occurs
const RESET_HEIGHT: u32 = 14640;

/// Height at which the symmetric retarget algorithm activates
const SYMMETRIC_HEIGHT: u32 = 895_000;

/// Height at which blockstogoback changes from nInterval-1 to nInterval
const LOOKBACK_FIX_HEIGHT: u32 = 150_000;

/// Old algorithm target timespan (1 week)
const TARGET_TIMESPAN_OLD: i64 = 7 * 24 * 60 * 60; // 604800

/// Old algorithm target spacing (5 minutes)
const TARGET_SPACING_OLD: i64 = 5 * 60; // 300

/// Old algorithm retarget interval (2016 blocks)
#[allow(clippy::arithmetic_side_effects)] // constant division
const INTERVAL_OLD: i64 = TARGET_TIMESPAN_OLD / TARGET_SPACING_OLD; // 2016

/// New algorithm target timespan (3 hours)
const TARGET_TIMESPAN: i64 = 3 * 60 * 60; // 10800

/// New algorithm target spacing (90 seconds)
const TARGET_SPACING: i64 = 90;

/// New algorithm retarget interval (120 blocks)
#[allow(clippy::arithmetic_side_effects)] // constant division
const INTERVAL: i64 = TARGET_TIMESPAN / TARGET_SPACING; // 120

/// Consensus parameters that control difficulty adjustment behavior
///
/// Parameterized to support both mainnet and future testnet configurations.
/// Use [`ConsensusParams::mainnet`] for production values
#[derive(Debug, Clone)]
pub struct ConsensusParams {
	/// Maximum allowed proof-of-work target (lowest difficulty)
	pub pow_limit: U256,
	/// Whether min-difficulty blocks are allowed (false on mainnet, true on testnet)
	pub allow_min_difficulty: bool,
	/// Known-good block hashes at specific heights, sorted by height
	///
	/// Proof-of-work validation is skipped for headers at or below the last
	/// checkpoint height. At exact checkpoint heights, the block hash is
	/// verified against the checkpoint value
	pub checkpoints: &'static [(u32, [u8; 32])],
	/// Chain ID for merge mining (bits 16+ of nVersion)
	pub auxpow_chain_id: u32,
	/// Height at which `AuxPoW` activates
	pub auxpow_start_height: u32,
	/// Whether to enforce strict chain ID checks on parent blocks
	pub strict_chain_id: bool,
}

impl ConsensusParams {
	/// Returns the consensus parameters for i0coin mainnet
	pub fn mainnet() -> Self {
		Self {
			// The lowest possible difficulty target, matching the reference client:
			// uint256S("00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff")
			// 4 leading zero bytes (32 bits) followed by 28 bytes of 0xFF (224 bits)
			#[allow(clippy::arithmetic_side_effects)] // constant expression, cannot overflow U256
			pow_limit: (U256::one() << 224) - U256::one(),
			allow_min_difficulty: false,
			checkpoints: &[],
			auxpow_chain_id: AUXPOW_CHAIN_ID,
			auxpow_start_height: AUXPOW_START_HEIGHT,
			strict_chain_id: true,
		}
	}

	/// Returns consensus parameters for tests using fake headers
	///
	/// Sets a checkpoint at `u32::MAX` so proof-of-work validation is skipped
	/// for all heights. Use this when tests build chains with synthetic headers
	/// that don't have valid SHA-256d hashes
	pub fn testing() -> Self {
		Self {
			checkpoints: &[(u32::MAX, [0u8; 32])],
			auxpow_start_height: u32::MAX, // disable AuxPoW checks in generic tests
			..Self::mainnet()
		}
	}

	/// Returns the height of the last checkpoint, or 0 if no checkpoints exist
	pub fn last_checkpoint_height(&self) -> u32 {
		self.checkpoints.last().map_or(0, |&(h, _)| h)
	}

	/// Returns the expected block hash at a checkpoint height, if one exists
	pub fn checkpoint_hash_at(&self, height: u32) -> Option<[u8; 32]> {
		self.checkpoints
			.iter()
			.find(|&&(h, _)| h == height)
			.map(|&(_, hash)| hash)
	}
}

/// Converts a compact target (nBits) to a human-readable difficulty number
///
/// Matches `GetDifficulty()` in the reference client. Difficulty 1 corresponds
/// to nBits = `0x1d00ffff` (the standard minimum difficulty target)
#[allow(clippy::float_arithmetic, clippy::cast_precision_loss)]
// Floating-point arithmetic required to match reference client's GetDifficulty
pub fn compact_to_difficulty(bits: u32) -> f64 {
	let exponent = (bits >> 24) & 0xff;
	let mantissa = bits & 0x00ff_ffff;
	if mantissa == 0 {
		return 0.0;
	}

	#[allow(clippy::cast_lossless)] // u32 -> f64 is always lossless
	let mut diff = f64::from(0x0000_ffff_u32) / f64::from(mantissa);

	// Shift to normalize against exponent 29 (0x1d)
	let mut shift = exponent;
	while shift < 29 {
		diff *= 256.0;
		#[allow(clippy::arithmetic_side_effects)] // shift converges toward 29
		{
			shift += 1;
		}
	}
	while shift > 29 {
		diff /= 256.0;
		#[allow(clippy::arithmetic_side_effects)] // shift converges toward 29
		{
			shift -= 1;
		}
	}

	diff
}

/// Formats a difficulty value with SI suffix for display (e.g. "427.6 K")
#[allow(clippy::float_arithmetic, clippy::cast_precision_loss)]
// Floating-point needed for human-readable formatting
pub fn format_difficulty(diff: f64) -> String {
	if diff >= 1_000_000_000.0 {
		format!("{:.2} G", diff / 1_000_000_000.0)
	} else if diff >= 1_000_000.0 {
		format!("{:.2} M", diff / 1_000_000.0)
	} else if diff >= 1_000.0 {
		format!("{:.1} K", diff / 1_000.0)
	} else {
		format!("{diff:.2}")
	}
}

/// Returns the name of the active difficulty algorithm for a given chain height
pub const fn active_algorithm(height: u32) -> &'static str {
	if height < RESET_HEIGHT {
		"Old/Bitcoin-2016"
	} else if height == RESET_HEIGHT {
		"Reset"
	} else if height < SYMMETRIC_HEIGHT {
		"Asymmetric/120-block"
	} else {
		"Symmetric/120-block"
	}
}

/// Computes the expected `nBits` (compact target) for a new block
///
/// `height` is the height of the block being validated (i.e. `pindexLast->nHeight + 1`
/// in the reference client). The function looks up previous headers via `chain` and
/// selects the correct algorithm based on the height
///
/// Returns the expected compact target as a `u32`. The caller should compare this
/// against the block header's `bits` field to validate difficulty
pub fn get_next_work_required(height: u32, chain: &impl ChainLookup, params: &ConsensusParams) -> Result<u32> {
	if height == 0 {
		return Ok(compact::target_to_compact(params.pow_limit));
	}

	if height <= RESET_HEIGHT {
		return get_next_work_old(height, chain, params);
	}

	if height == RESET_HEIGHT.saturating_add(1) {
		// Block after the reset uses the reset value as parent
		// The reset block itself returns 0x1C00FFFF (handled above)
	}

	get_next_work_new(height, chain, params)
}

/// Old algorithm (heights 1..=14640): Bitcoin-style 2016-block retarget
///
/// Retargets every 2016 blocks with 0.25x-4x clamping.
/// At height 14640 exactly, returns hardcoded reset value 0x1C00FFFF
// Dense difficulty arithmetic: heights, timestamps, and U256 targets on nearly every line
#[allow(
	clippy::arithmetic_side_effects,
	clippy::cast_possible_truncation,
	clippy::cast_sign_loss,
	clippy::manual_clamp
)]
fn get_next_work_old(height: u32, chain: &impl ChainLookup, params: &ConsensusParams) -> Result<u32> {
	let parent_height = height - 1;

	// Hardcoded reset at height 14640
	if height == RESET_HEIGHT {
		return Ok(0x1C00_FFFF);
	}

	// Non-retarget blocks: return parent's bits
	if i64::from(height) % INTERVAL_OLD != 0 {
		let (_, bits) = lookup_header(chain, parent_height)?;
		return Ok(bits);
	}

	// Retarget: look back nInterval-1 (2015) blocks
	let first_height = parent_height - (INTERVAL_OLD as u32 - 1);
	let (first_time, _) = lookup_header(chain, first_height)?;
	let (last_time, last_bits) = lookup_header(chain, parent_height)?;

	let mut actual_timespan = i64::from(last_time) - i64::from(first_time);

	// Clamp to 0.25x - 4x
	if actual_timespan < TARGET_TIMESPAN_OLD / 4 {
		actual_timespan = TARGET_TIMESPAN_OLD / 4;
	}
	if actual_timespan > TARGET_TIMESPAN_OLD * 4 {
		actual_timespan = TARGET_TIMESPAN_OLD * 4;
	}

	// Retarget
	let (target, _, _) = compact::compact_to_target(last_bits);
	let mut new_target = target;
	new_target = new_target * U256::from(actual_timespan as u64) / U256::from(TARGET_TIMESPAN_OLD as u64);

	if new_target > params.pow_limit {
		new_target = params.pow_limit;
	}

	Ok(compact::target_to_compact(new_target))
}

/// New algorithm (heights >= 14641): 120-block retarget with asymmetric or symmetric clamping
// Dense difficulty arithmetic: heights, timestamps, and U256 targets on nearly every line
#[allow(
	clippy::arithmetic_side_effects,
	clippy::cast_possible_truncation,
	clippy::cast_sign_loss,
	clippy::manual_clamp
)]
fn get_next_work_new(height: u32, chain: &impl ChainLookup, params: &ConsensusParams) -> Result<u32> {
	let parent_height = height - 1;

	// Non-retarget blocks: return parent's bits
	if i64::from(height) % INTERVAL != 0 {
		let (_, bits) = lookup_header(chain, parent_height)?;
		return Ok(bits);
	}

	// Determine lookback: nInterval-1 normally, nInterval after height 150000
	let blocks_to_go_back: u32 = if height >= LOOKBACK_FIX_HEIGHT && i64::from(height) != INTERVAL {
		INTERVAL as u32
	} else {
		(INTERVAL - 1) as u32
	};

	let first_height = parent_height - blocks_to_go_back;
	let (first_time, _) = lookup_header(chain, first_height)?;
	let (last_time, last_bits) = lookup_header(chain, parent_height)?;

	let mut actual_timespan = i64::from(last_time) - i64::from(first_time);

	if height >= SYMMETRIC_HEIGHT {
		// Symmetric clamping: max +/-8.6% per retarget (4^(120/2016) ~ 1.086)
		let min_timespan = (1000 * TARGET_TIMESPAN) / 1086;
		let max_timespan = (1086 * TARGET_TIMESPAN) / 1000;

		if actual_timespan < min_timespan {
			actual_timespan = min_timespan;
		} else if actual_timespan > max_timespan {
			actual_timespan = max_timespan;
		}
	} else {
		// Asymmetric clamping
		let two_percent = TARGET_TIMESPAN / 50; // 216 seconds

		if actual_timespan < TARGET_TIMESPAN {
			if actual_timespan < two_percent * 16 {
				// 3456 sec
				actual_timespan = two_percent * 45; // 9720 sec
			} else if actual_timespan < two_percent * 32 {
				// 6912 sec
				actual_timespan = two_percent * 47; // 10152 sec
			} else {
				actual_timespan = two_percent * 49; // 10584 sec
			}
		} else if actual_timespan > TARGET_TIMESPAN * 4 {
			actual_timespan = TARGET_TIMESPAN * 4; // 43200 sec
		}
	}

	// Retarget
	let (target, _, _) = compact::compact_to_target(last_bits);
	let mut new_target = target;
	new_target = new_target * U256::from(actual_timespan as u64) / U256::from(TARGET_TIMESPAN as u64);

	if new_target > params.pow_limit {
		new_target = params.pow_limit;
	}

	Ok(compact::target_to_compact(new_target))
}

/// Helper to retrieve header data, returning an error if the height is missing
fn lookup_header(chain: &impl ChainLookup, height: u32) -> Result<(u32, u32)> {
	chain.header_at(height).ok_or_else(|| {
		warn!(height, "missing header for difficulty calculation");
		anyhow::anyhow!("missing header at height {height}")
	})
}
