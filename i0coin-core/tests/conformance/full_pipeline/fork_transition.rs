// SPDX-License-Identifier: Apache-2.0

//! Fork transition conformance tests
//!
//! Verifies that the chain correctly transitions from V1 to V2 rules at the
//! configured fork height, including block mining, subsidy switching, and
//! difficulty algorithm switching

use i0coin_consensus::consensus::v1::subsidy::INITIAL_SUBSIDY;
use i0coin_consensus::consensus::v2::subsidy::TAIL_EMISSION;
use i0coin_consensus::consensus::{ConsensusParams, ConsensusProfile};

use super::super::support::chain_harness::{ChainHarness, ChainHarnessParams};

/// Mines V1 blocks up to the fork boundary, then mines the first V2 block
#[test]
fn last_v1_block_then_first_v2_block() {
	let fork_height = 10u32;
	let params = ConsensusParams {
		v2_fork_height: fork_height,
		..ConsensusParams::testing()
	};
	let profile = ConsensusProfile::fork(&params);
	let dir = tempfile::tempdir().unwrap();
	let mut harness = ChainHarness::new(ChainHarnessParams {
		datadir: dir.path().to_path_buf(),
		consensus: params,
		profile,
		script_verify_height: u32::MAX,
	});

	// Mine 9 V1 blocks (heights 1-9, all before fork_height=10)
	harness.mine_empty_blocks(9).unwrap();
	assert_eq!(harness.tip_height(), 9);

	// Mine 1 more block -- this should be a V2 block at height 10
	harness.mine_empty_blocks(1).unwrap();
	assert_eq!(harness.tip_height(), 10);
}

/// Verifies that block_subsidy returns V1 INITIAL_SUBSIDY before the fork
/// and V2 TAIL_EMISSION at and after the fork height
#[test]
fn subsidy_transitions_at_fork_height() {
	let fork_height = 5u32;
	let params = ConsensusParams {
		v2_fork_height: fork_height,
		..ConsensusParams::testing()
	};
	let profile = ConsensusProfile::fork(&params);

	// Height 4 is the last V1 block -- subsidy should be the initial V1 reward
	assert_eq!(profile.subsidy.block_subsidy(4), INITIAL_SUBSIDY);

	// Height 5 is the first V2 block -- subsidy should be the tail emission
	assert_eq!(profile.subsidy.block_subsidy(5), TAIL_EMISSION);
}

/// Verifies that the difficulty algorithm name changes at the fork height
///
/// Pre-fork blocks use a V1 retarget algorithm; post-fork blocks use ASERT
#[test]
fn difficulty_algorithm_transitions_at_fork() {
	let fork_height = 10u32;
	let params = ConsensusParams {
		v2_fork_height: fork_height,
		..ConsensusParams::testing()
	};
	let profile = ConsensusProfile::fork(&params);

	let pre_fork_algo = profile.difficulty.active_algorithm(9);
	let post_fork_algo = profile.difficulty.active_algorithm(10);

	assert_ne!(pre_fork_algo, post_fork_algo);
	assert_eq!(post_fork_algo, "ASERT");
}
