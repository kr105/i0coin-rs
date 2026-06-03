// SPDX-License-Identifier: Apache-2.0

use i0coin_consensus::consensus::{ConsensusParams, ConsensusProfile};

use super::super::support::chain_harness::*;

#[test]
fn long_chain_200_blocks() {
	let dir = tempfile::tempdir().unwrap();
	let mut harness = test_harness(&dir);

	harness.mine_empty_blocks(200).unwrap();

	assert_eq!(harness.tip_height(), 200);
}

#[test]
fn chainstate_tip_matches_header_tip_after_many_blocks() {
	let dir = tempfile::tempdir().unwrap();
	let mut harness = test_harness(&dir);

	harness.mine_empty_blocks(50).unwrap();

	assert_eq!(harness.tip_hash(), harness.chainstate.tip());
}

#[test]
fn fork_transition_in_long_chain() {
	let dir = tempfile::tempdir().unwrap();

	let fork_height = 50u32;
	let params = ConsensusParams {
		v2_fork_height: fork_height,
		..ConsensusParams::testing()
	};
	let profile = ConsensusProfile::fork(&params);
	let mut harness = ChainHarness::new(ChainHarnessParams {
		datadir: dir.path().to_path_buf(),
		consensus: params,
		profile,
		script_verify_height: u32::MAX,
	});

	harness.mine_empty_blocks(100).unwrap();

	assert_eq!(harness.tip_height(), 100);
}

#[test]
fn coinbase_maturity_window() {
	let dir = tempfile::tempdir().unwrap();
	let mut harness = test_harness(&dir);

	harness.mine_empty_blocks(101).unwrap();

	assert_eq!(harness.tip_height(), 101);
}
