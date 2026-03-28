// SPDX-License-Identifier: Apache-2.0

//! Integration test: full chain crossing the fork boundary
//!
//! Builds a chain from height 1 through the fork boundary and validates
//! every block under fork-aware rules. Uses a low fork height (5) so the
//! test stays fast and readable

// Tests use unwrap/indexing/arithmetic for brevity since panics are the intended failure mode
#![allow(
	clippy::unwrap_used,
	clippy::indexing_slicing,
	clippy::arithmetic_side_effects,
	clippy::cast_possible_truncation
)]

mod common;

use common::{make_v1_block, make_v2_block};
use i0coin_consensus::consensus::v1::subsidy::COIN;
use i0coin_consensus::consensus::v2::subsidy::TAIL_EMISSION;
use i0coin_consensus::consensus::{ConsensusParams, ConsensusProfile};

const FORK_HEIGHT: u32 = 5;

fn test_params() -> ConsensusParams {
	ConsensusParams {
		v2_fork_height: FORK_HEIGHT,
		// Skip PoW checks for synthetic v1 headers
		checkpoints: &[(u32::MAX, [0u8; 32])],
		auxpow_start_height: u32::MAX,
		..ConsensusParams::mainnet()
	}
}

fn fork_profile() -> ConsensusProfile {
	ConsensusProfile::fork(&test_params())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn chain_crosses_fork_boundary() {
	let profile = fork_profile();

	// Build v1 blocks at heights 1-4 (pre-fork)
	for height in 1..FORK_HEIGHT {
		let timestamp = 2000 + height;
		let block = make_v1_block(height, timestamp);

		profile.block_rules.check_block(&block).unwrap();
		profile
			.block_rules
			.check_block_context(&block, height, 1000, timestamp + 100)
			.unwrap();
	}

	// Build v2 block at fork height (height 5)
	let fork_ts = 1_700_000_100;
	let fork_block = make_v2_block(FORK_HEIGHT, fork_ts);

	profile.block_rules.check_block(&fork_block).unwrap();
	profile
		.block_rules
		.check_block_context(&fork_block, FORK_HEIGHT, 1_700_000_000, 1_700_000_200)
		.unwrap();
	profile.pow.check_proof_of_work(&fork_block.header).unwrap();

	// v1 block at fork height must be rejected
	let bad_v1_at_fork = make_v1_block(FORK_HEIGHT, fork_ts);
	let err = profile
		.block_rules
		.check_block_context(&bad_v1_at_fork, FORK_HEIGHT, 1_700_000_000, 1_700_000_200)
		.unwrap_err();
	assert!(err.to_string().contains("v1 header"), "{err}");

	// v2 block before fork height must be rejected
	let bad_v2_pre_fork = make_v2_block(FORK_HEIGHT - 1, 2000);
	let err = profile
		.block_rules
		.check_block_context(&bad_v2_pre_fork, FORK_HEIGHT - 1, 1000, 2100)
		.unwrap_err();
	assert!(err.to_string().contains("v2 header"), "{err}");

	// Build another v2 block at height 6 (post-fork)
	let post_fork_block = make_v2_block(FORK_HEIGHT + 1, 1_700_000_200);

	profile.block_rules.check_block(&post_fork_block).unwrap();
	profile
		.block_rules
		.check_block_context(&post_fork_block, FORK_HEIGHT + 1, 1_700_000_100, 1_700_000_300)
		.unwrap();
	profile.pow.check_proof_of_work(&post_fork_block.header).unwrap();

	// Subsidy dispatch: pre-fork uses v1 halving, at/after fork uses tail emission
	let pre_fork_subsidy = profile.subsidy.block_subsidy(FORK_HEIGHT - 1);
	assert_eq!(pre_fork_subsidy, 48 * COIN);

	let at_fork_subsidy = profile.subsidy.block_subsidy(FORK_HEIGHT);
	assert_eq!(at_fork_subsidy, TAIL_EMISSION);

	let post_fork_subsidy = profile.subsidy.block_subsidy(FORK_HEIGHT + 1);
	assert_eq!(post_fork_subsidy, TAIL_EMISSION);
}

#[test]
fn post_fork_rejects_v1_blocks() {
	let profile = fork_profile();

	// Try v1 blocks at several heights >= fork_height
	for height in [FORK_HEIGHT, FORK_HEIGHT + 1, FORK_HEIGHT + 100] {
		let block = make_v1_block(height, 2000);
		let err = profile
			.block_rules
			.check_block_context(&block, height, 1000, 2100)
			.unwrap_err();
		assert!(
			err.to_string().contains("v1 header"),
			"expected v1 header rejection at height {height}: {err}"
		);
	}
}

#[test]
fn pre_fork_rejects_v2_blocks() {
	let profile = fork_profile();

	// Try v2 blocks at several heights < fork_height
	for height in [1, 2, FORK_HEIGHT - 1] {
		let block = make_v2_block(height, 2000);
		let err = profile
			.block_rules
			.check_block_context(&block, height, 1000, 2100)
			.unwrap_err();
		assert!(
			err.to_string().contains("v2 header"),
			"expected v2 header rejection at height {height}: {err}"
		);
	}
}
