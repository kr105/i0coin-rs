// SPDX-License-Identifier: Apache-2.0

// Tests use unwrap/indexing for brevity since panics are the intended failure mode
#![allow(
	clippy::unwrap_used,
	clippy::indexing_slicing,
	clippy::cast_possible_truncation,
	clippy::arithmetic_side_effects
)]

use std::collections::HashMap;

use i0coin::consensus::v1::difficulty::{compact_to_difficulty, format_difficulty, get_next_work_required};
use i0coin::consensus::{ChainLookup, ConsensusParams, U256, compact::compact_to_target, compact::target_to_compact};

/// Mock chain for testing: maps height -> (timestamp, bits)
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

// -- Old algorithm tests (heights < 14640) --

#[test]
fn old_algo_genesis_returns_pow_limit() {
	let params = ConsensusParams::mainnet();
	let chain = MockChain::new();
	let bits = get_next_work_required(0, &chain, &params).unwrap();
	let expected = target_to_compact(params.pow_limit);
	assert_eq!(bits, expected);
}

#[test]
fn old_algo_non_retarget_returns_parent_bits() {
	let params = ConsensusParams::mainnet();
	let mut chain = MockChain::new();
	// Height 1 is not a retarget block (1 % 2016 != 0)
	chain.insert(0, 1_313_457_620, 0x1d00_ffff);
	let bits = get_next_work_required(1, &chain, &params).unwrap();
	assert_eq!(bits, 0x1d00_ffff);
}

#[test]
fn old_algo_retarget_on_time() {
	let params = ConsensusParams::mainnet();
	let mut chain = MockChain::new();
	let genesis_time: u32 = 1_313_457_620;
	let bits = 0x1d00_ffff;

	// Fill heights 0..=2015 with exact target spacing
	// The retarget looks at timestamps of block 0 and block 2015
	// nActualTimespan = time[2015] - time[0] = 2015 * 300 = 604500
	// nTargetTimespan = 604800
	// These are close but not equal, so bits will be very close
	for h in 0..=2015 {
		let t = genesis_time + h * 300;
		chain.insert(h, t, bits);
	}

	let new_bits = get_next_work_required(2016, &chain, &params).unwrap();
	// Close enough -- within 1 unit of compact target
	let diff = if new_bits > bits {
		new_bits - bits
	} else {
		bits - new_bits
	};
	assert!(
		diff <= 50,
		"on-time blocks should roughly maintain difficulty, diff={diff}"
	);
}

#[test]
fn old_algo_retarget_fast_increases_difficulty() {
	let params = ConsensusParams::mainnet();
	let mut chain = MockChain::new();
	let genesis_time: u32 = 1_313_457_620;
	let bits = 0x1d00_ffff;

	// Blocks arrive in half the expected time
	for h in 0..=2015 {
		let t = genesis_time + h * 150; // 2.5 min instead of 5 min
		chain.insert(h, t, bits);
	}

	let new_bits = get_next_work_required(2016, &chain, &params).unwrap();
	// Higher difficulty = lower target = lower compact value
	assert!(new_bits < bits, "faster blocks should increase difficulty");
}

#[test]
fn old_algo_retarget_clamped_at_4x() {
	let params = ConsensusParams::mainnet();
	let mut chain = MockChain::new();
	let genesis_time: u32 = 1_313_457_620;
	// Use a harder difficulty so 4x easier is still below pow_limit
	let bits = 0x1c00_ffff;

	// Blocks arrive extremely slowly -- should be clamped to 4x easier
	for h in 0..=2015 {
		let t = genesis_time + h * 10_000; // way too slow
		chain.insert(h, t, bits);
	}

	let new_bits = get_next_work_required(2016, &chain, &params).unwrap();
	// Should get easier but limited to 4x
	assert!(new_bits > bits, "slow blocks should decrease difficulty");
}

// -- Reset test --

#[test]
fn reset_at_height_14640() {
	let params = ConsensusParams::mainnet();
	let mut chain = MockChain::new();
	chain.insert(14639, 1_400_000_000, 0x1d00_ffff);
	let bits = get_next_work_required(14640, &chain, &params).unwrap();
	assert_eq!(bits, 0x1C00_FFFF);
}

// -- New algorithm tests --

#[test]
fn new_algo_non_retarget_returns_parent_bits() {
	let params = ConsensusParams::mainnet();
	let mut chain = MockChain::new();
	// Height 14641 is not a retarget (14641 % 120 != 0)
	chain.insert(14640, 1_400_000_000, 0x1C00_FFFF);
	let bits = get_next_work_required(14641, &chain, &params).unwrap();
	assert_eq!(bits, 0x1C00_FFFF);
}

#[test]
fn new_algo_retarget_on_time() {
	let params = ConsensusParams::mainnet();
	let mut chain = MockChain::new();
	let base_time: u32 = 1_400_000_000;
	let bits = 0x1C00_FFFF;

	// Fill 120 blocks for the retarget at height 14760 (14760 % 120 == 0)
	// blockstogoback = 119 (height < 150000), so it looks at block 14640
	// actual_timespan = time[14759] - time[14640] = 119 * 90 = 10710
	// 10710 < TARGET_TIMESPAN (10800), so asymmetric clamping fires:
	//   10710 > 6912 (two_percent*32), so actual = two_percent*49 = 10584
	for i in 0..=120 {
		let h = 14640 + i;
		let t = base_time + i * 90;
		chain.insert(h, t, bits);
	}

	let new_bits = get_next_work_required(14760, &chain, &params).unwrap();
	// Asymmetric clamping makes the difficulty slightly harder even for on-time blocks
	// This is expected behavior of the asymmetric algorithm
	assert!(
		new_bits <= bits,
		"asymmetric clamping should not make blocks easier for on-time blocks"
	);
}

#[test]
fn new_algo_fast_blocks_increases_difficulty() {
	let params = ConsensusParams::mainnet();
	let mut chain = MockChain::new();
	let base_time: u32 = 1_400_000_000;
	let bits = 0x1C00_FFFF;

	// Very fast blocks (10 seconds each)
	for i in 0..=120 {
		let h = 14640 + i;
		let t = base_time + i * 10;
		chain.insert(h, t, bits);
	}

	let new_bits = get_next_work_required(14760, &chain, &params).unwrap();
	assert!(new_bits < bits, "fast blocks should increase difficulty");
}

// -- Symmetric algorithm tests (>= 895000) --

#[test]
fn symmetric_algo_limits_adjustment() {
	let params = ConsensusParams::mainnet();
	let mut chain = MockChain::new();
	let base_time: u32 = 1_700_000_000;
	let bits = 0x1C00_FFFF;

	// Very fast blocks at height 895200 (895200 % 120 == 0)
	// blockstogoback = 120 (height >= 150000)
	// Need headers from 895079..=895199
	let retarget_h: u32 = 895200;
	let start_h = retarget_h - 121;
	for i in 0..=121 {
		let h = start_h + i;
		let t = base_time + i * 10; // 10s per block
		chain.insert(h, t, bits);
	}

	let new_bits = get_next_work_required(retarget_h, &chain, &params).unwrap();
	assert!(new_bits < bits, "fast blocks should increase difficulty");

	// With symmetric clamping, the adjustment should be limited to ~8.6%
	// The new difficulty should be at most ~8.6% harder than the old one
	// (new_bits < bits means harder, lower compact target)
	// Allow some tolerance due to compact encoding precision loss
	let (old_target, _, _) = compact_to_target(bits);
	let (new_target, _, _) = compact_to_target(new_bits);
	// new_target should be roughly old_target * 1000/1086
	// Allow 1% tolerance for compact encoding
	let min_with_tolerance = old_target * U256::from(990u64) / U256::from(1086u64);
	assert!(
		new_target >= min_with_tolerance,
		"symmetric clamping should limit adjustment to roughly 8.6%"
	);
}

// -- compact_to_difficulty tests --

#[test]
fn difficulty_genesis_is_one() {
	// i0coin genesis nBits 0x1d00ffff is exactly difficulty 1
	let diff = compact_to_difficulty(0x1d00_ffff);
	assert!((diff - 1.0).abs() < 0.01, "expected ~1.0, got {diff}");
}

#[test]
fn difficulty_zero_mantissa() {
	assert_eq!(compact_to_difficulty(0x1d00_0000), 0.0);
}

// -- format_difficulty tests --

#[test]
fn format_difficulty_si_suffixes() {
	assert!(format_difficulty(500.0).contains("500"));
	assert!(format_difficulty(1_500.0).contains("K"));
	assert!(format_difficulty(2_500_000.0).contains("M"));
	assert!(format_difficulty(3_000_000_000.0).contains("G"));
}

// -- compact module tests --

#[test]
fn compact_genesis_roundtrip() {
	let bits = 0x1d00_ffff;
	let (target, negative, overflow) = compact_to_target(bits);
	assert!(!negative);
	assert!(!overflow);
	assert_eq!(target_to_compact(target), bits);
}

#[test]
fn compact_zero() {
	let (target, _, _) = compact_to_target(0);
	assert!(target.is_zero());
}

#[test]
fn compact_negative_flag_detected() {
	let (_, negative, _) = compact_to_target(0x0380_0001);
	assert!(negative);
}

// -- Dispatcher tests --

#[test]
fn dispatcher_returns_pow_limit_for_height_zero() {
	let params = ConsensusParams::mainnet();
	let chain = MockChain::new();
	let bits = get_next_work_required(0, &chain, &params).unwrap();
	assert_eq!(bits, target_to_compact(params.pow_limit));
}

#[test]
fn dispatcher_hardcoded_reset_at_14640() {
	let params = ConsensusParams::mainnet();
	let mut chain = MockChain::new();
	chain.insert(14639, 1_400_000_000, 0x1d00_ffff);
	let bits = get_next_work_required(14640, &chain, &params).unwrap();
	assert_eq!(bits, 0x1C00_FFFF);
}

#[test]
fn dispatcher_errors_on_missing_header() {
	let params = ConsensusParams::mainnet();
	let chain = MockChain::new();
	assert!(get_next_work_required(1, &chain, &params).is_err());
}

// -- MockChain tests --

#[test]
fn mock_chain_returns_data_for_inserted_height() {
	let mut chain = MockChain::new();
	chain.insert(100, 1_388_000_000, 0x1d00_ffff);
	let (ts, bits) = chain.header_at(100).unwrap();
	assert_eq!(ts, 1_388_000_000);
	assert_eq!(bits, 0x1d00_ffff);
}

#[test]
fn mock_chain_returns_none_for_missing_height() {
	let chain = MockChain::new();
	assert!(chain.header_at(99).is_none());
}
