// SPDX-License-Identifier: Apache-2.0

//! V2 difficulty adjustment using ASERT (aserti3-2d)
//!
//! ASERT (Absolutely Scheduled Exponential Rising Targets) adjusts difficulty
//! every block using a fixed anchor point. The target for each block is:
//!
//! ```text
//! target = anchor_target * 2^((time_delta - target_spacing * height_delta) / halflife)
//! ```
//!
//! Where `time_delta` and `height_delta` are measured from a fixed anchor block
//! (the first v2 block at `fork_height`). This gives **path independence**: the target for
//! any block depends only on the anchor and the current block's timestamp/height,
//! not on the intermediate chain history. No rounding error accumulates
//!
//! The exponentiation uses 16-bit fixed-point arithmetic with a cubic polynomial
//! approximation (Mark Lundeberg's method) for the fractional part. Error < 0.013%
//!
//! See `docs/daa.md` for design rationale, parameter choices, and attack analysis

use anyhow::Result;
use tracing::warn;

use crate::consensus::compact::{compact_to_target, target_to_compact};
use crate::consensus::{ChainLookup, ConsensusParams, DifficultyPolicy, U256};

/// Fixed-point precision bits for the exponent calculation (radix = 2^16 = 65536)
const RADIX_BITS: i64 = 16;

/// Maximum future time limit for v2 block timestamps (seconds ahead of adjusted time)
///
/// With a 90s target spacing, 300s (5 minutes) is generous enough to tolerate
/// normal clock drift but tight enough to limit timestamp manipulation attacks.
/// Miners cannot advance timestamps more than this to artificially lower difficulty
pub const MAX_FUTURE_BLOCK_TIME: u32 = 300;

/// Minimum chainwork advantage required to trigger a reorg (percentage)
///
/// Prevents selfish mining attacks where a miner timestamps 1 second early
/// to gain a 0.24% chainwork advantage. Nodes only switch to a competing
/// chain tip if the new chain has at least this much more chainwork than
/// the current tip beyond the fork point. 10% of one block's work is
/// enough to prevent the attack while not blocking legitimate reorgs
pub const REORG_CHAINWORK_HYSTERESIS_PERCENT: u32 = 10;

/// ASERT tuning parameters
///
/// See `docs/daa.md` for rationale behind each value
#[derive(Debug, Clone, Copy)]
pub struct AsertParams {
	/// Time in seconds for difficulty to halve/double
	///
	/// 21,600s (6 hours) gives ~346 blocks at 90s spacing,
	/// within the optimal range identified by jtoomim (208-576 blocks)
	pub halflife: i64,
	/// Expected time between blocks in seconds (90s for i0coin v2)
	pub target_spacing: i64,
	/// Fixed anchor block height (the first v2 block at `fork_height`)
	pub anchor_height: u32,
	/// Override for the anchor block's target. When `Some`, uses this target
	/// instead of reading it from the chain. The anchor timestamp is still
	/// read from the chain regardless. Used to force difficulty 1 at the fork
	pub anchor_target: Option<super::super::U256>,
}

/// V2 difficulty adjustment using ASERT with fixed anchor
pub struct V2Difficulty {
	params: AsertParams,
}

impl V2Difficulty {
	/// Creates a new V2 difficulty calculator with the given parameters
	pub const fn new(params: AsertParams) -> Self {
		Self { params }
	}
}

impl DifficultyPolicy for V2Difficulty {
	fn next_work_required(&self, height: u32, chain: &dyn ChainLookup, params: &ConsensusParams) -> Result<u32> {
		compute_asert_target(height, chain, params, &self.params)
	}

	fn active_algorithm(&self, _height: u32) -> &'static str {
		"ASERT"
	}
}

/// Computes the ASERT target for a block at the given height
///
/// Uses a fixed anchor block and the parent block's timestamp to compute the
/// exponential adjustment. The anchor's target is scaled by 2^(exponent) where
/// the exponent reflects how far ahead or behind schedule the chain is
// Dense fixed-point arithmetic on nearly every line
#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
fn compute_asert_target(
	height: u32,
	chain: &dyn ChainLookup,
	consensus: &ConsensusParams,
	asert: &AsertParams,
) -> Result<u32> {
	let parent_height = height
		.checked_sub(1)
		.ok_or_else(|| anyhow::anyhow!("cannot compute ASERT target for height 0"))?;

	// The anchor block IS the first ASERT-regulated block. When computing
	// difficulty for that block itself, the anchor doesn't exist yet so
	// we return pow_limit directly
	if height == asert.anchor_height {
		return Ok(target_to_compact(consensus.pow_limit));
	}

	// Look up the fixed anchor block
	let (anchor_time, anchor_bits) = lookup_header(chain, asert.anchor_height)?;
	let (parent_time, _) = lookup_header(chain, parent_height)?;

	let anchor_target = if let Some(override_target) = asert.anchor_target {
		override_target
	} else {
		let (target, negative, overflow) = compact_to_target(anchor_bits);
		if negative || overflow || target.is_zero() {
			return Err(anyhow::anyhow!(
				"invalid anchor target at height {}: bits={anchor_bits:#x}",
				asert.anchor_height
			));
		}
		target
	};

	// time_delta: actual elapsed time from anchor to parent
	// height_delta: height - anchor_height - 1 (blocks between anchor and parent)
	//   For block anchor+1: height_delta = 0, ideal = 0, time_delta = 0 -> exponent = 0
	//     (no change from anchor target, correct since no time has passed)
	//   For block anchor+2: height_delta = 1, ideal = 90
	//     If anchor+1 arrived on time (time_delta = 90): exponent = 0 -> no change
	//     If faster: negative exponent -> higher difficulty
	let time_delta = i64::from(parent_time) - i64::from(anchor_time);
	let height_delta = i64::from(height) - i64::from(asert.anchor_height) - 1;

	// exponent = ((time_delta - target_spacing * height_delta) * 65536) / halflife
	// Positive exponent = chain is behind schedule = lower difficulty (higher target)
	// Negative exponent = chain is ahead of schedule = higher difficulty (lower target)
	let ideal_time = asert.target_spacing * height_delta;
	let exponent = ((time_delta - ideal_time) << RADIX_BITS) / asert.halflife;

	// Compute anchor_target * 2^(exponent/65536) using integer arithmetic
	let new_target = compute_target_from_exponent(anchor_target, exponent);

	// Clamp to pow_limit
	let clamped = if new_target > consensus.pow_limit {
		consensus.pow_limit
	} else if new_target.is_zero() {
		// Target underflow -- set to 1 (maximum difficulty)
		U256::one()
	} else {
		new_target
	};

	Ok(target_to_compact(clamped))
}

/// Computes `anchor_target * 2^(exponent / 65536)` using integer arithmetic
///
/// Uses the identity `2^(n + f) = 2^n * 2^f` where `n` is the integer part
/// (applied as bit shifts) and `f` is the fractional part (approximated with
/// Mark Lundeberg's cubic polynomial). The cubic has error < 0.013% and
/// produces exactly f(0)=1 and f(1)=2
// Dense fixed-point arithmetic on nearly every line
#[allow(
	clippy::arithmetic_side_effects,
	clippy::cast_possible_truncation,
	clippy::cast_sign_loss
)]
fn compute_target_from_exponent(anchor_target: U256, exponent: i64) -> U256 {
	// Cubic polynomial coefficients for 2^x approximation on [0, 1)
	// From Mark Lundeberg: error < 0.013%, exact at endpoints
	// Computation uses i128 because the intermediate products overflow i64
	const CUBIC_C0: i128 = 195_766_423_245_049;
	const CUBIC_C1: i128 = 971_821_376;
	const CUBIC_C2: i128 = 5_127;
	const ROUNDING: i128 = 1 << 47;

	// Split into integer and fractional parts
	// Rust's arithmetic right shift gives floor division, so the
	// fractional remainder is already non-negative for negative exponents
	let integer_part = exponent >> RADIX_BITS;
	let frac = exponent & ((1 << RADIX_BITS) - 1);

	// Cubic approximation of 2^(frac/65536) for frac in [0, 65535]
	// factor/65536 approximates 2^(frac/65536)
	let f = i128::from(frac);
	let factor = ((CUBIC_C0 * f + CUBIC_C1 * f * f + CUBIC_C2 * f * f * f + ROUNDING) >> 48) + (1i128 << RADIX_BITS);

	// Apply the fractional multiplier (factor fits in u64 since frac < 65536)
	#[allow(clippy::cast_possible_truncation)]
	let mut target = (anchor_target * U256::from(factor as u64)) >> RADIX_BITS as usize;

	// Apply integer part as bit shifts
	if integer_part > 0 {
		let shift = integer_part.min(255) as usize;
		target <<= shift;
	} else if integer_part < 0 {
		let shift = (-integer_part).min(255) as usize;
		target >>= shift;
	}

	target
}

/// Helper to retrieve header data, returning an error if the height is missing
fn lookup_header(chain: &dyn ChainLookup, height: u32) -> Result<(u32, u32)> {
	chain.header_at(height).ok_or_else(|| {
		warn!(height, "missing header for ASERT difficulty calculation");
		anyhow::anyhow!("missing header at height {height}")
	})
}
