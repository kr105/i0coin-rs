// SPDX-License-Identifier: Apache-2.0

use super::super::support::chain_harness::test_harness;

#[test]
fn single_valid_block_accepted() {
	let dir = tempfile::tempdir().unwrap();
	let mut harness = test_harness(&dir);

	let block = harness.build_next_block().build().unwrap();
	harness.connect_block(&block).unwrap();

	assert_eq!(harness.tip_height(), 1);
}

#[test]
fn multiple_consecutive_blocks_accepted() {
	let dir = tempfile::tempdir().unwrap();
	let mut harness = test_harness(&dir);

	for _ in 0..10 {
		let block = harness.build_next_block().build().unwrap();
		harness.connect_block(&block).unwrap();
	}

	assert_eq!(harness.tip_height(), 10);
}

#[test]
fn mine_empty_blocks_convenience() {
	let dir = tempfile::tempdir().unwrap();
	let mut harness = test_harness(&dir);

	harness.mine_empty_blocks(50).unwrap();

	assert_eq!(harness.tip_height(), 50);
}

#[test]
fn chainstate_tip_matches_header_tip() {
	let dir = tempfile::tempdir().unwrap();
	let mut harness = test_harness(&dir);

	harness.mine_empty_blocks(20).unwrap();

	assert_eq!(harness.tip_hash(), harness.chainstate.tip());
}
