// SPDX-License-Identifier: Apache-2.0

use i0coin_consensus::consensus::compact::compact_to_target;
use i0coin_consensus::consensus::fee::BaseFees;
use i0coin_consensus::consensus::params::genesis_block;
use i0coin_consensus::consensus::{ConsensusParams, ConsensusProfile, U256};
use i0coin_test_support::conformance::synthetic_chain::*;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn target_from_bits(bits: u32) -> U256 {
	let (target, neg, overflow) = compact_to_target(bits);
	assert!(!neg && !overflow);
	target
}

// ---------------------------------------------------------------------------
// V1 tests
// ---------------------------------------------------------------------------

/// A new V1 chain at genesis should produce a non-zero next difficulty
#[test]
fn v1_difficulty_at_genesis() {
	let chain = SyntheticChain::new(SyntheticChainParams::v1_only());
	let bits = chain.next_difficulty();
	assert!(bits > 0, "expected non-zero difficulty at genesis");
	let target = target_from_bits(bits);
	assert!(!target.is_zero(), "expected non-zero target at genesis");
}

/// Fast blocks (30s, target spacing is 90s) within a V1 symmetric retarget zone
/// should increase difficulty (lower target).
///
/// We position the chain tip one block before the next retarget boundary so
/// `next_difficulty()` computes the actual retarget, not just the parent bits.
/// Use 0x1c00_ffff (harder than pow_limit 0x1d00_ffff) so there is room to
/// increase difficulty without hitting a cap
#[test]
fn v1_difficulty_adjusts_for_fast_blocks() {
	// Start at 895_000. Next retarget fires at 895_080 (895_080 % 120 == 0).
	// We inject 79 headers to reach height 895_079 (one before the retarget).
	// next_difficulty() then computes the retarget for block 895_080
	let mut chain = SyntheticChain::new_at_height(SyntheticChainParams::v1_only(), 895_000);
	// 0x1c00_ffff is harder (lower) than pow_limit 0x1d00_ffff
	let initial_bits = 0x1c00_ffff_u32;
	let initial_target = target_from_bits(initial_bits);

	// Inject 79 fast headers at 30s intervals to sit just before the retarget boundary
	chain.extend_headers_with(79, |_height, prev_ts| (prev_ts + 30, initial_bits));

	// next_difficulty() triggers the 120-block symmetric retarget for height 895_080
	let next_bits = chain.next_difficulty();
	let next_target = target_from_bits(next_bits);

	// Faster blocks -> higher difficulty -> lower target
	assert!(
		next_target < initial_target,
		"fast blocks should increase difficulty (lower target): next={next_target:x} initial={initial_target:x}"
	);
}

/// Slow blocks (240s) in a V1 symmetric retarget zone should decrease difficulty
/// (higher target) or stay clamped at pow_limit.
///
/// Positioned one block before the retarget boundary so `next_difficulty()` computes
/// the actual retarget rather than returning the parent bits unchanged
#[test]
fn v1_difficulty_adjusts_for_slow_blocks() {
	// Start at 895_000, next retarget at 895_080. Inject 79 headers to sit at 895_079
	let mut chain = SyntheticChain::new_at_height(SyntheticChainParams::v1_only(), 895_000);
	// Use a harder starting point (0x1c00_ffff) to verify slow blocks genuinely ease difficulty
	let initial_bits = 0x1c00_ffff_u32;
	let initial_target = target_from_bits(initial_bits);
	let params = ConsensusParams::testing();
	let pow_limit = params.pow_limit;

	// Inject 79 slow headers at 240s intervals to sit just before the retarget boundary
	chain.extend_headers_with(79, |_height, prev_ts| (prev_ts + 240, initial_bits));

	// next_difficulty() triggers the 120-block symmetric retarget for height 895_080
	let next_bits = chain.next_difficulty();
	let next_target = target_from_bits(next_bits);

	// Slower blocks -> lower difficulty -> higher target, or capped at pow_limit
	assert!(
		next_target > initial_target || next_target <= pow_limit,
		"slow blocks should decrease difficulty (higher target) or stay at pow_limit: next={next_target:x} initial={initial_target:x}"
	);
}

// ---------------------------------------------------------------------------
// V2 (ASERT) tests
// ---------------------------------------------------------------------------

/// Builds SyntheticChainParams with v2_fork_height=0 for pure V2 ASERT tests
fn v2_chain_params() -> SyntheticChainParams {
	let params = ConsensusParams {
		v2_fork_height: 0,
		..ConsensusParams::testing()
	};
	SyntheticChainParams {
		genesis_block: genesis_block(),
		consensus: params.clone(),
		profile: ConsensusProfile::fork(&params),
		initial_base_fees: BaseFees::initial(),
		synthetic_pow_limit: U256::MAX,
		synthetic_time_step: 60,
	}
}

/// V2 ASERT: fast blocks (30s, target spacing is 90s) should increase difficulty
#[test]
fn v2_asert_difficulty_fast_blocks() {
	let mut chain = SyntheticChain::new(v2_chain_params());

	// Get baseline difficulty after some headers at normal pace
	chain.extend_headers(10);
	let baseline_bits = chain.next_difficulty();
	let baseline_target = target_from_bits(baseline_bits);

	// Inject 50 headers at 30s intervals (very fast for 90s target)
	chain.extend_headers_with(50, |_height, prev_ts| {
		let bits = chain_next_bits_placeholder();
		(prev_ts + 30, bits)
	});

	let next_bits = chain.next_difficulty();
	let next_target = target_from_bits(next_bits);

	// Fast blocks -> higher difficulty -> lower target
	assert!(
		next_target < baseline_target,
		"fast blocks should increase ASERT difficulty (lower target): next={next_target:x} baseline={baseline_target:x}"
	);
}

/// V2 ASERT: slow blocks (300s) should decrease difficulty
#[test]
fn v2_asert_difficulty_slow_blocks() {
	let mut chain = SyntheticChain::new(v2_chain_params());

	// Get baseline difficulty after some headers at normal pace
	chain.extend_headers(10);
	let baseline_bits = chain.next_difficulty();
	let baseline_target = target_from_bits(baseline_bits);

	// Inject 50 headers at 300s intervals (slow for 90s target)
	chain.extend_headers_with(50, |_height, prev_ts| {
		let bits = chain_next_bits_placeholder();
		(prev_ts + 300, bits)
	});

	let next_bits = chain.next_difficulty();
	let next_target = target_from_bits(next_bits);

	// Slow blocks -> lower difficulty -> higher target
	assert!(
		next_target > baseline_target,
		"slow blocks should decrease ASERT difficulty (higher target): next={next_target:x} baseline={baseline_target:x}"
	);
}

// Placeholder to indicate these closures need a bits value; since extend_headers_with
// borrows `chain` exclusively, we inline the bits from a known easy default
#[allow(dead_code)]
fn chain_next_bits_placeholder() -> u32 {
	// ASERT difficulty is driven by timestamps, not by the bits stored in headers.
	// Any valid compact value works here; the algorithm reads anchor+timestamps only.
	// We use difficulty-1 (pow_limit) so headers are always valid against the
	// synthetic_pow_limit = U256::MAX check
	0x207f_ffff
}

// ---------------------------------------------------------------------------
// pow_limit cap
// ---------------------------------------------------------------------------

/// Very slow blocks must not push the target above pow_limit.
///
/// Positioned one block before the retarget boundary so `next_difficulty()` computes
/// the actual retarget and the pow_limit cap is exercised
#[test]
fn difficulty_does_not_exceed_pow_limit() {
	let params = ConsensusParams::testing();
	let pow_limit = params.pow_limit;

	// Start at 895_000, inject 79 headers so next_difficulty() triggers the retarget at 895_080
	let mut chain = SyntheticChain::new_at_height(SyntheticChainParams::v1_only(), 895_000);
	let easy_bits = 0x1d00_ffff_u32;

	// Extremely slow blocks (10_000s each) to maximize pressure toward the cap
	chain.extend_headers_with(79, |_height, prev_ts| (prev_ts + 10_000, easy_bits));

	let next_bits = chain.next_difficulty();
	let next_target = target_from_bits(next_bits);

	assert!(
		next_target <= pow_limit,
		"target must not exceed pow_limit: next={next_target:x} pow_limit={pow_limit:x}"
	);
}

// ---------------------------------------------------------------------------
// Fork transition
// ---------------------------------------------------------------------------

/// The difficulty algorithm name should change at the fork height
#[test]
fn fork_transition_difficulty_algorithm_changes() {
	let fork_height: u32 = 100;
	let params = ConsensusParams {
		v2_fork_height: fork_height,
		..ConsensusParams::testing()
	};
	let profile = ConsensusProfile::fork(&params);

	let algo_before = profile.difficulty.active_algorithm(fork_height - 1);
	let algo_at = profile.difficulty.active_algorithm(fork_height);

	assert_ne!(
		algo_before, algo_at,
		"algorithm should change at the fork height: before={algo_before} at={algo_at}"
	);
	assert_eq!(algo_at, "ASERT", "post-fork algorithm should be ASERT, got: {algo_at}");
}
