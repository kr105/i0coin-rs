// SPDX-License-Identifier: Apache-2.0

//! Tests for V2 ASERT difficulty adjustment

// Tests use unwrap/indexing for brevity since panics are the intended failure mode
#![allow(
	clippy::unwrap_used,
	clippy::indexing_slicing,
	clippy::arithmetic_side_effects,
	clippy::assertions_on_constants
)]

use std::collections::HashMap;

use i0coin_consensus::consensus::compact::{compact_to_target, target_to_compact};
use i0coin_consensus::consensus::v2::difficulty::{AsertParams, V2Difficulty};
use i0coin_consensus::consensus::{ChainLookup, ConsensusParams, DifficultyPolicy, U256};

/// Mock chain for feeding header data to the difficulty algorithm
struct MockChain {
	headers: HashMap<u32, (u32, u32)>,
}

impl MockChain {
	fn new() -> Self {
		Self {
			headers: HashMap::new(),
		}
	}

	fn insert(&mut self, height: u32, timestamp: u32, bits: u32) {
		self.headers.insert(height, (timestamp, bits));
	}
}

impl ChainLookup for MockChain {
	fn header_at(&self, height: u32) -> Option<(u32, u32)> {
		self.headers.get(&height).copied()
	}
}

const ANCHOR_HEIGHT: u32 = 1_000_000;
const ANCHOR_TIME: u32 = 1_700_000_000;
const ANCHOR_BITS: u32 = 0x1C00_FFFF;

const fn test_asert_params() -> AsertParams {
	AsertParams {
		halflife: 21_600,
		target_spacing: 90,
		anchor_height: ANCHOR_HEIGHT,
		anchor_target: None,
	}
}

/// Helper: builds a chain with the anchor block and `n` blocks at `spacing` seconds
fn build_chain(n: u32, spacing: u32) -> MockChain {
	let mut chain = MockChain::new();
	chain.insert(ANCHOR_HEIGHT, ANCHOR_TIME, ANCHOR_BITS);
	for i in 1..=n {
		let h = ANCHOR_HEIGHT + i;
		let t = ANCHOR_TIME + i * spacing;
		chain.insert(h, t, ANCHOR_BITS);
	}
	chain
}

// -- Core behavior tests --

/// With on-time blocks, difficulty should stay roughly constant
#[test]
fn on_time_blocks_stable_difficulty() {
	let params = ConsensusParams::mainnet();
	let v2diff = V2Difficulty::new(test_asert_params());
	let chain = build_chain(100, 90);

	let new_bits = v2diff.next_work_required(ANCHOR_HEIGHT + 101, &chain, &params).unwrap();

	let (old_target, _, _) = compact_to_target(ANCHOR_BITS);
	let (new_target, _, _) = compact_to_target(new_bits);
	let diff = if new_target > old_target {
		new_target - old_target
	} else {
		old_target - new_target
	};
	// Within 0.1%
	let tolerance = old_target / U256::from(1000u64);
	assert!(diff <= tolerance, "on-time blocks should maintain difficulty");
}

/// Fast blocks should increase difficulty (lower target)
#[test]
fn fast_blocks_increase_difficulty() {
	let params = ConsensusParams::mainnet();
	let v2diff = V2Difficulty::new(test_asert_params());
	let chain = build_chain(100, 45); // half target spacing

	let new_bits = v2diff.next_work_required(ANCHOR_HEIGHT + 101, &chain, &params).unwrap();
	assert!(new_bits < ANCHOR_BITS, "fast blocks should increase difficulty");
}

/// Slow blocks should decrease difficulty (higher target)
#[test]
fn slow_blocks_decrease_difficulty() {
	let params = ConsensusParams::mainnet();
	let v2diff = V2Difficulty::new(test_asert_params());
	let chain = build_chain(100, 180); // double target spacing

	let new_bits = v2diff.next_work_required(ANCHOR_HEIGHT + 101, &chain, &params).unwrap();
	assert!(new_bits > ANCHOR_BITS, "slow blocks should decrease difficulty");
}

/// Target should never exceed `pow_limit`
#[test]
fn target_clamped_to_pow_limit() {
	let params = ConsensusParams::mainnet();
	let v2diff = V2Difficulty::new(test_asert_params());

	let mut chain = MockChain::new();
	chain.insert(ANCHOR_HEIGHT, ANCHOR_TIME, 0x1D00_FFFF); // already at pow_limit
	for i in 1..=10 {
		let h = ANCHOR_HEIGHT + i;
		let t = ANCHOR_TIME + i * 100_000; // extremely slow
		chain.insert(h, t, 0x1D00_FFFF);
	}

	let new_bits = v2diff.next_work_required(ANCHOR_HEIGHT + 11, &chain, &params).unwrap();
	let (new_target, _, _) = compact_to_target(new_bits);
	assert!(new_target <= params.pow_limit, "target must not exceed pow_limit");
}

/// ASERT adjusts every block, not at fixed intervals
#[test]
fn adjusts_every_block() {
	let params = ConsensusParams::mainnet();
	let v2diff = V2Difficulty::new(test_asert_params());

	let mut chain = MockChain::new();
	chain.insert(ANCHOR_HEIGHT, ANCHOR_TIME, ANCHOR_BITS);
	chain.insert(ANCHOR_HEIGHT + 1, ANCHOR_TIME + 10, ANCHOR_BITS); // fast
	chain.insert(ANCHOR_HEIGHT + 2, ANCHOR_TIME + 180, ANCHOR_BITS); // slow

	let bits_after_fast = v2diff.next_work_required(ANCHOR_HEIGHT + 2, &chain, &params).unwrap();
	let bits_after_slow = v2diff.next_work_required(ANCHOR_HEIGHT + 3, &chain, &params).unwrap();

	assert!(bits_after_fast < ANCHOR_BITS, "fast block should increase difficulty");
	assert!(bits_after_slow > bits_after_fast, "slow block should partially recover");
}

/// Algorithm name should identify ASERT
#[test]
fn algorithm_name() {
	let v2diff = V2Difficulty::new(test_asert_params());
	assert_eq!(v2diff.active_algorithm(999_999), "ASERT");
}

// -- Fixed anchor tests --

/// Path independence: two different paths to the same height+timestamp
/// should produce the same target
#[test]
fn path_independence() {
	let params = ConsensusParams::mainnet();
	let v2diff = V2Difficulty::new(test_asert_params());

	// Path A: 10 blocks, all at 90s (on time)
	let chain_a = build_chain(10, 90);

	// Path B: 5 fast blocks (45s) then 5 slow blocks (135s), same total time
	let mut chain_b = MockChain::new();
	chain_b.insert(ANCHOR_HEIGHT, ANCHOR_TIME, ANCHOR_BITS);
	for i in 1..=5 {
		chain_b.insert(ANCHOR_HEIGHT + i, ANCHOR_TIME + i * 45, ANCHOR_BITS);
	}
	for i in 6..=10 {
		// Total time at block 10: 5*45 + 5*135 = 225 + 675 = 900 = 10*90
		chain_b.insert(ANCHOR_HEIGHT + i, ANCHOR_TIME + 225 + (i - 5) * 135, ANCHOR_BITS);
	}

	let bits_a = v2diff
		.next_work_required(ANCHOR_HEIGHT + 11, &chain_a, &params)
		.unwrap();
	let bits_b = v2diff
		.next_work_required(ANCHOR_HEIGHT + 11, &chain_b, &params)
		.unwrap();

	// With a fixed anchor, these must be identical because the algorithm only
	// looks at the anchor and the parent timestamp, not intermediate blocks.
	// Both paths have 10 blocks at anchor+900s
	assert_eq!(bits_a, bits_b, "fixed anchor should give path independence");
}

/// On-time block `anchor+1`, then computing target for `anchor+2`
/// `height_delta` = 1, ideal = 90, `time_delta` = 90 -> exponent = 0 -> no change
#[test]
fn on_time_second_block_after_anchor() {
	let params = ConsensusParams::mainnet();
	let v2diff = V2Difficulty::new(test_asert_params());

	let mut chain = MockChain::new();
	chain.insert(ANCHOR_HEIGHT, ANCHOR_TIME, ANCHOR_BITS);

	// Block anchor+1 arrives exactly on time (90s after anchor)
	chain.insert(ANCHOR_HEIGHT + 1, ANCHOR_TIME + 90, ANCHOR_BITS);
	// Compute target for anchor+2: height_delta = 1, time_delta = 90, exponent = 0
	let new_bits = v2diff.next_work_required(ANCHOR_HEIGHT + 2, &chain, &params).unwrap();

	let (old_target, _, _) = compact_to_target(ANCHOR_BITS);
	let (new_target, _, _) = compact_to_target(new_bits);
	let diff = if new_target > old_target {
		new_target - old_target
	} else {
		old_target - new_target
	};
	let tolerance = old_target / U256::from(1000u64);
	assert!(diff <= tolerance, "on-time first block should not change difficulty");
}

/// Missing anchor block should return an error
#[test]
fn missing_anchor_returns_error() {
	let params = ConsensusParams::mainnet();
	let v2diff = V2Difficulty::new(test_asert_params());

	let mut chain = MockChain::new();
	// Anchor is missing, only parent exists
	chain.insert(ANCHOR_HEIGHT + 1, ANCHOR_TIME + 90, ANCHOR_BITS);

	let result = v2diff.next_work_required(ANCHOR_HEIGHT + 2, &chain, &params);
	assert!(result.is_err(), "should fail when anchor block is missing");
}

// -- Cubic approximation accuracy test --

/// The cubic polynomial should produce f(0)=1 and f(65535)~=2
/// This verifies the Lundeberg cubic is wired correctly
#[test]
fn cubic_approximation_endpoints() {
	let params = ConsensusParams::mainnet();
	let v2diff = V2Difficulty::new(test_asert_params());

	let mut chain = MockChain::new();
	chain.insert(ANCHOR_HEIGHT, ANCHOR_TIME, ANCHOR_BITS);

	// Zero exponent (on-time): target should equal anchor target
	chain.insert(ANCHOR_HEIGHT + 1, ANCHOR_TIME + 90, ANCHOR_BITS);
	let bits_zero = v2diff.next_work_required(ANCHOR_HEIGHT + 1, &chain, &params).unwrap();

	// The first block after anchor with time_delta=0 means the chain is
	// 90s behind schedule (ideal_time = 90*1 = 90, actual = 0)
	// so we check the on-time case instead
	let (anchor_target, _, _) = compact_to_target(ANCHOR_BITS);
	let (zero_target, _, _) = compact_to_target(bits_zero);

	// Should be very close (compact encoding loses some precision)
	let diff = if zero_target > anchor_target {
		zero_target - anchor_target
	} else {
		anchor_target - zero_target
	};
	let tolerance = anchor_target / U256::from(100u64); // 1%
	assert!(diff <= tolerance, "zero-exponent target should be close to anchor");

	// One full halflife behind schedule: target should roughly double
	// halflife = 21600s. If height_delta = 1 and time_delta = 21600+90 = 21690,
	// then exponent = (21690 - 90) / 21600 = 1.0 halflife -> target * 2
	chain.insert(ANCHOR_HEIGHT + 1, ANCHOR_TIME + 21690, ANCHOR_BITS);
	let bits_double = v2diff.next_work_required(ANCHOR_HEIGHT + 2, &chain, &params).unwrap();
	let (double_target, _, _) = compact_to_target(bits_double);

	let expected_double = anchor_target * U256::from(2u64);
	let double_diff = if double_target > expected_double {
		double_target - expected_double
	} else {
		expected_double - double_target
	};
	// Within 1% (compact encoding + cubic approximation error)
	let double_tolerance = expected_double / U256::from(100u64);
	assert!(
		double_diff <= double_tolerance,
		"one-halflife behind should roughly double the target"
	);
}

// -- Anchor height early-return tests --

/// At exactly `anchor_height`, `next_work_required` returns `pow_limit` without
/// consulting the chain (the anchor block doesn't exist yet when mining it)
#[test]
fn anchor_height_returns_pow_limit() {
	let params = ConsensusParams::mainnet();
	let v2diff = V2Difficulty::new(test_asert_params());

	// Empty chain -- the anchor block is not yet in the chain
	let chain = MockChain::new();
	let bits = v2diff.next_work_required(ANCHOR_HEIGHT, &chain, &params).unwrap();
	let expected = target_to_compact(params.pow_limit);
	assert_eq!(
		bits, expected,
		"anchor height should return pow_limit even with empty chain"
	);
}

/// Even if the chain already contains the anchor block, the early return
/// still gives `pow_limit` (the branch doesn't read the chain at all)
#[test]
fn anchor_height_returns_pow_limit_with_populated_chain() {
	let params = ConsensusParams::mainnet();
	let v2diff = V2Difficulty::new(test_asert_params());

	let mut chain = MockChain::new();
	chain.insert(ANCHOR_HEIGHT, ANCHOR_TIME, ANCHOR_BITS);

	let bits = v2diff.next_work_required(ANCHOR_HEIGHT, &chain, &params).unwrap();
	let expected = target_to_compact(params.pow_limit);
	assert_eq!(
		bits, expected,
		"anchor height should return pow_limit regardless of chain state"
	);
}

// -- Negative exponent accuracy tests --

/// Half a halflife ahead of schedule should give 2^(-0.5) target scaling
#[test]
fn half_halflife_ahead_halves_sqrt() {
	let params = ConsensusParams::mainnet();
	let v2diff = V2Difficulty::new(test_asert_params());

	// height_delta = 1, ideal = 90s. Set time_delta = 90 - 10800 = -10710
	// so exponent = (-10800 * 65536) / 21600 = -32768 = exactly -0.5 in fixed point
	let mut chain = MockChain::new();
	chain.insert(ANCHOR_HEIGHT, ANCHOR_TIME, ANCHOR_BITS);
	chain.insert(ANCHOR_HEIGHT + 1, ANCHOR_TIME - 10710, ANCHOR_BITS);

	let bits = v2diff.next_work_required(ANCHOR_HEIGHT + 2, &chain, &params).unwrap();
	let (anchor_target, _, _) = compact_to_target(ANCHOR_BITS);
	let (new_target, _, _) = compact_to_target(bits);

	// 2^(-0.5) = 0.7071, so new_target should be ~70.7% of anchor_target
	// Allow 1% tolerance for cubic approximation + compact round-trip
	let expected = anchor_target * U256::from(707u64) / U256::from(1000u64);
	let tolerance = anchor_target / U256::from(100u64);
	let diff = if new_target > expected {
		new_target - expected
	} else {
		expected - new_target
	};
	assert!(
		diff <= tolerance,
		"half-halflife ahead should scale target by ~0.707, got {new_target:x} vs expected ~{expected:x}"
	);
}

/// 100 fast blocks should produce a meaningful difficulty increase
#[test]
fn fast_blocks_magnitude() {
	let params = ConsensusParams::mainnet();
	let v2diff = V2Difficulty::new(test_asert_params());

	// 100 blocks in 300 seconds (3s each) vs ideal 9000s
	let chain = build_chain(100, 3);

	let bits = v2diff.next_work_required(ANCHOR_HEIGHT + 101, &chain, &params).unwrap();
	let (anchor_target, _, _) = compact_to_target(ANCHOR_BITS);
	let (new_target, _, _) = compact_to_target(bits);

	// time_delta = 300, ideal = 9000, deficit = 8700s
	// exponent = -8700/21600 = -0.4028 halflives
	// 2^(-0.4028) ~= 0.757, so difficulty ~1.32
	// Target should be between 60% and 85% of anchor (NOT below 50%)
	let lower = anchor_target * U256::from(60u64) / U256::from(100u64);
	let upper = anchor_target * U256::from(85u64) / U256::from(100u64);
	assert!(
		new_target >= lower && new_target <= upper,
		"100 fast blocks: target should be 60-85% of anchor, got ratio ~{}%",
		(new_target * U256::from(100u64) / anchor_target).low_u64()
	);
}

/// Simulates the mainnet fork scenario: anchor = `fork_height` with `pow_limit`, 300 fast blocks
#[test]
fn fork_scenario_300_fast_blocks() {
	let params = ConsensusParams::mainnet();
	let fork_height = params.v2_fork_height;

	let asert = AsertParams {
		halflife: 21_600,
		target_spacing: 90,
		anchor_height: fork_height,
		anchor_target: Some(params.pow_limit),
	};
	let v2diff = V2Difficulty::new(asert);

	// The anchor block (fork_height) gets pow_limit via the early return,
	// so we only need to populate the chain starting at fork_height
	let anchor_time: u32 = 1_700_000_000;
	let mut chain = MockChain::new();
	chain.insert(fork_height, anchor_time, target_to_compact(params.pow_limit));

	// Mine 300 blocks at 1 second each (GPU fast mining)
	for i in 1..=300 {
		chain.insert(fork_height + i, anchor_time + i, target_to_compact(params.pow_limit));
	}

	let pow_limit_bits = target_to_compact(params.pow_limit);

	// The anchor block itself gets pow_limit via early return
	let anchor_bits = v2diff.next_work_required(fork_height, &chain, &params).unwrap();
	assert_eq!(anchor_bits, pow_limit_bits, "anchor block should get pow_limit");

	// Subsequent fast blocks should have lower targets (higher difficulty)
	for &n in &[10, 100, 300] {
		let bits = v2diff.next_work_required(fork_height + n + 1, &chain, &params).unwrap();
		let (target, _, _) = compact_to_target(bits);
		assert!(
			bits != pow_limit_bits,
			"after {n} fast blocks, bits should differ from pow_limit ({pow_limit_bits:#010x}), got {bits:#010x}"
		);
		assert!(
			target < params.pow_limit,
			"after {n} fast blocks, target should be below pow_limit"
		);
	}
}

// -- Parameter validation tests --

/// Halflife of 21600s with 90s spacing gives ~346 blocks, within optimal range
#[test]
fn halflife_in_optimal_range() {
	let asert = test_asert_params();
	// jtoomim recommends 208-576 blocks for the halflife
	#[allow(clippy::arithmetic_side_effects)] // target_spacing is a non-zero constant
	let halflife_blocks = asert.halflife / asert.target_spacing;
	assert!(halflife_blocks >= 208, "halflife too short: {halflife_blocks} blocks");
	assert!(halflife_blocks <= 576, "halflife too long: {halflife_blocks} blocks");
}

/// Verify the exported constants have sane values
#[test]
fn constants_are_sane() {
	use i0coin_consensus::consensus::v2::difficulty::{MAX_FUTURE_BLOCK_TIME, REORG_CHAINWORK_HYSTERESIS_PERCENT};

	// FTL should be a few multiples of target spacing
	assert!(MAX_FUTURE_BLOCK_TIME > 90, "FTL must be > target spacing");
	assert!(MAX_FUTURE_BLOCK_TIME <= 600, "FTL should not be too permissive");

	// Hysteresis should be small but nonzero
	assert!(REORG_CHAINWORK_HYSTERESIS_PERCENT > 0);
	assert!(REORG_CHAINWORK_HYSTERESIS_PERCENT <= 50);
}

// -- Anchor target override tests --

#[test]
fn anchor_target_override_forces_difficulty() {
	let params = ConsensusParams::mainnet();
	let chain = build_chain(2, 90);
	let asert = AsertParams {
		halflife: 21_600,
		target_spacing: 90,
		anchor_height: ANCHOR_HEIGHT,
		anchor_target: Some(params.pow_limit),
	};
	let difficulty = V2Difficulty::new(asert);
	let bits = difficulty
		.next_work_required(ANCHOR_HEIGHT + 1, &chain, &params)
		.unwrap();
	let (target, _, _) = compact_to_target(bits);
	// pow_limit loses precision through compact round-trip, so compare
	// against the round-tripped value (which is what the chain uses)
	let (pow_limit_compact_rt, _, _) = compact_to_target(target_to_compact(params.pow_limit));
	assert_eq!(target, pow_limit_compact_rt);
}

#[test]
fn anchor_target_none_reads_from_chain() {
	let params = ConsensusParams::mainnet();
	let chain = build_chain(2, 90);
	let asert = AsertParams {
		halflife: 21_600,
		target_spacing: 90,
		anchor_height: ANCHOR_HEIGHT,
		anchor_target: None,
	};
	let difficulty = V2Difficulty::new(asert);
	let result = difficulty.next_work_required(ANCHOR_HEIGHT + 1, &chain, &params);
	assert!(result.is_ok());
}
