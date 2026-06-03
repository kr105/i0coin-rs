// SPDX-License-Identifier: Apache-2.0

use i0coin_consensus::consensus::{ConsensusParams, ConsensusProfile};
use i0coin_consensus::types::block::{Block, BlockHeader};
use i0coin_consensus::types::hash::Hash256;

use i0coin_core::headers::AcceptResult;

use super::super::support::chain_harness::*;

/// Verifies that connecting a block with a wrong merkle root fails and does
/// not advance the chainstate tip
#[test]
fn invalid_block_does_not_advance_chainstate_tip() {
	let dir = tempfile::TempDir::new().unwrap();
	let mut harness = test_harness(&dir);

	harness.mine_empty_blocks(5).unwrap();
	let original_height = harness.tip_height();

	// Build a valid block, then reconstruct it with a bogus merkle root
	let valid = harness.build_next_block().build().unwrap();
	let bad_header = match &valid.header {
		BlockHeader::V1(h) => BlockHeader::v1(
			h.core.version,
			h.core.prev_hash,
			Hash256::from_bytes([0xFF; 32]),
			h.core.timestamp,
			h.core.bits,
			h.core.nonce,
		),
		BlockHeader::V2(h) => BlockHeader::v2(
			h.core.version,
			h.core.prev_hash,
			Hash256::from_bytes([0xFF; 32]),
			h.core.timestamp,
			h.core.bits,
			h.core.nonce,
			h.height,
			h.hash_history_root,
			h.hash_utxo_commitment,
			h.hash_filter_root,
			h.signal_bits,
		),
	};
	let bad_block = Block {
		header: bad_header,
		transactions: valid.transactions,
	};

	let result = harness.connect_block(&bad_block);
	assert!(result.is_err(), "expected connect_block to fail with wrong merkle root");

	assert_eq!(
		harness.tip_height(),
		original_height,
		"chainstate tip must not advance after rejected block"
	);
}

/// Verifies that a block with no transactions (missing coinbase) is rejected
/// and does not advance the chainstate tip
#[test]
fn rejected_block_chainstate_unchanged() {
	let dir = tempfile::TempDir::new().unwrap();
	let mut harness = test_harness(&dir);

	harness.mine_empty_blocks(3).unwrap();
	let original_height = harness.tip_height();

	// Build a structurally invalid block: no transactions at all
	let valid = harness.build_next_block().build().unwrap();
	let bad_block = Block {
		header: valid.header,
		transactions: vec![],
	};

	let result = harness.connect_block(&bad_block);
	assert!(
		result.is_err(),
		"expected connect_block to fail with empty transaction list"
	);

	assert_eq!(
		harness.tip_height(),
		original_height,
		"chainstate tip must not advance after rejected block"
	);
}

// ---------------------------------------------------------------------------
// V2 commitment conformance tests
// ---------------------------------------------------------------------------

/// Extracts the V2 header from a block, panicking if V1
#[allow(clippy::panic)] // test-only helper
fn v2h(block: &Block) -> &i0coin_consensus::types::block::V2Header {
	match &block.header {
		BlockHeader::V2(v2h) => v2h,
		BlockHeader::V1(_) => panic!("expected V2 header"),
	}
}

/// Helper struct for V2 header field mutation
struct V2HeaderFields {
	version: i32,
	prev_hash: Hash256,
	merkle_root: Hash256,
	timestamp: u32,
	bits: u32,
	nonce: u32,
	height: u32,
	hash_history_root: Hash256,
	hash_utxo_commitment: Hash256,
	hash_filter_root: Hash256,
	signal_bits: u32,
}

/// Reconstructs a block with a mutated V2 header field
#[allow(clippy::panic)] // test-only helper, panic on wrong variant is intentional
fn mutate_v2_header<F>(block: &Block, mutator: F) -> Block
where
	F: FnOnce(&mut V2HeaderFields),
{
	match &block.header {
		BlockHeader::V2(v2h) => {
			let mut fields = V2HeaderFields {
				version: v2h.core.version,
				prev_hash: v2h.core.prev_hash,
				merkle_root: v2h.core.merkle_root,
				timestamp: v2h.core.timestamp,
				bits: v2h.core.bits,
				nonce: v2h.core.nonce,
				height: v2h.height,
				hash_history_root: v2h.hash_history_root,
				hash_utxo_commitment: v2h.hash_utxo_commitment,
				hash_filter_root: v2h.hash_filter_root,
				signal_bits: v2h.signal_bits,
			};
			mutator(&mut fields);
			let header = BlockHeader::v2(
				fields.version,
				fields.prev_hash,
				fields.merkle_root,
				fields.timestamp,
				fields.bits,
				fields.nonce,
				fields.height,
				fields.hash_history_root,
				fields.hash_utxo_commitment,
				fields.hash_filter_root,
				fields.signal_bits,
			);
			Block {
				header,
				transactions: block.transactions.clone(),
			}
		}
		BlockHeader::V1(_) => panic!("expected V2 header"),
	}
}

/// Creates a V2 harness where height 1+ produces V2 blocks
fn v2_harness(dir: &tempfile::TempDir) -> ChainHarness {
	let params = ConsensusParams {
		v2_fork_height: 1,
		..ConsensusParams::testing()
	};
	let profile = ConsensusProfile::fork(&params);
	ChainHarness::new(ChainHarnessParams {
		datadir: dir.path().to_path_buf(),
		consensus: params,
		profile,
		script_verify_height: u32::MAX,
	})
}

/// Accepts a header into the header store and connects the block to chainstate,
/// bypassing the harness merkle root check (since mutated V2 fields change the
/// block hash but not the merkle root)
fn accept_and_connect(harness: &mut ChainHarness, block: &Block) -> anyhow::Result<()> {
	let adjusted_time = block.header.timestamp() + 7200;
	let result = harness
		.headers
		.accept_header_with_time(block.header.clone(), adjusted_time)?;
	assert!(matches!(result, AcceptResult::Accepted), "header was not accepted");

	let (tip_hash, tip_height) = harness.headers.tip();
	let block_hash = block.header.block_hash();
	assert_eq!(tip_hash, block_hash, "header store tip should match block hash");

	harness
		.chainstate
		.connect_block(block, tip_height, &block_hash)
}

/// Verifies that a V2 block with a wrong UTXO commitment is rejected
#[test]
fn v2_wrong_utxo_commitment_rejected() {
	let dir = tempfile::TempDir::new().unwrap();
	let mut harness = v2_harness(&dir);

	let valid_block = harness.build_next_block().build().unwrap();
	let original_height = harness.tip_height();

	let bad_block = mutate_v2_header(&valid_block, |f| {
		f.hash_utxo_commitment = Hash256::from_bytes([0xFF; 32]);
	});

	let result = accept_and_connect(&mut harness, &bad_block);
	assert!(result.is_err());
	let err_msg = format!("{:#}", result.unwrap_err());
	assert!(
		err_msg.contains("UTXO commitment mismatch"),
		"expected UTXO commitment error, got: {err_msg}"
	);
	assert_eq!(harness.chainstate.tip_height(), original_height);
}

/// Verifies that a V2 block with a zeroed UTXO commitment is rejected
#[test]
fn v2_zero_utxo_commitment_rejected() {
	let dir = tempfile::TempDir::new().unwrap();
	let mut harness = v2_harness(&dir);

	let valid_block = harness.build_next_block().build().unwrap();
	let original_height = harness.tip_height();

	// Only test if ZERO is not the correct value
	let correct_utxo = v2h(&valid_block).hash_utxo_commitment;
	if correct_utxo == Hash256::ZERO {
		// ZERO happens to be correct for this block, skip
		return;
	}

	let bad_block = mutate_v2_header(&valid_block, |f| {
		f.hash_utxo_commitment = Hash256::ZERO;
	});

	let result = accept_and_connect(&mut harness, &bad_block);
	assert!(result.is_err());
	let err_msg = format!("{:#}", result.unwrap_err());
	assert!(
		err_msg.contains("UTXO commitment mismatch"),
		"expected UTXO commitment error, got: {err_msg}"
	);
	assert_eq!(harness.chainstate.tip_height(), original_height);
}

/// Verifies that a V2 block with a wrong history root is rejected
#[test]
fn v2_wrong_history_root_rejected() {
	let dir = tempfile::TempDir::new().unwrap();
	let mut harness = v2_harness(&dir);

	let valid_block = harness.build_next_block().build().unwrap();
	let original_height = harness.tip_height();

	let bad_block = mutate_v2_header(&valid_block, |f| {
		f.hash_history_root = Hash256::from_bytes([0xFF; 32]);
	});

	let result = accept_and_connect(&mut harness, &bad_block);
	assert!(result.is_err());
	let err_msg = format!("{:#}", result.unwrap_err());
	assert!(
		err_msg.contains("history root mismatch"),
		"expected history root mismatch error, got: {err_msg}"
	);
	assert_eq!(harness.chainstate.tip_height(), original_height);
}

/// Verifies that after one V2 block, a zero history root is rejected
/// (the BMF is no longer empty after the first block)
#[test]
fn v2_zero_history_root_after_first_block_rejected() {
	let dir = tempfile::TempDir::new().unwrap();
	let mut harness = v2_harness(&dir);

	// Connect one valid V2 block so BMF is no longer empty
	harness.mine_empty_blocks(1).unwrap();
	let original_height = harness.tip_height();

	let valid_block = harness.build_next_block().build().unwrap();

	let bad_block = mutate_v2_header(&valid_block, |f| {
		f.hash_history_root = Hash256::ZERO;
	});

	let result = accept_and_connect(&mut harness, &bad_block);
	assert!(result.is_err());
	let err_msg = format!("{:#}", result.unwrap_err());
	assert!(
		err_msg.contains("history root mismatch"),
		"expected history root mismatch error, got: {err_msg}"
	);
	assert_eq!(harness.chainstate.tip_height(), original_height);
}

/// Verifies that a V2 block with a wrong filter root is rejected
#[test]
fn v2_wrong_filter_root_rejected() {
	let dir = tempfile::TempDir::new().unwrap();
	let mut harness = v2_harness(&dir);

	let valid_block = harness.build_next_block().build().unwrap();
	let original_height = harness.tip_height();

	let bad_block = mutate_v2_header(&valid_block, |f| {
		f.hash_filter_root = Hash256::from_bytes([0xFF; 32]);
	});

	let result = accept_and_connect(&mut harness, &bad_block);
	assert!(result.is_err());
	let err_msg = format!("{:#}", result.unwrap_err());
	assert!(
		err_msg.contains("filter root mismatch"),
		"expected filter root mismatch error, got: {err_msg}"
	);
	assert_eq!(harness.chainstate.tip_height(), original_height);
}

/// Verifies that a V2 block with a zeroed filter root is rejected
#[test]
fn v2_zero_filter_root_rejected() {
	let dir = tempfile::TempDir::new().unwrap();
	let mut harness = v2_harness(&dir);

	let valid_block = harness.build_next_block().build().unwrap();
	let original_height = harness.tip_height();

	let bad_block = mutate_v2_header(&valid_block, |f| {
		f.hash_filter_root = Hash256::ZERO;
	});

	let result = accept_and_connect(&mut harness, &bad_block);
	assert!(result.is_err());
	let err_msg = format!("{:#}", result.unwrap_err());
	assert!(
		err_msg.contains("filter root mismatch"),
		"expected filter root mismatch error, got: {err_msg}"
	);
	assert_eq!(harness.chainstate.tip_height(), original_height);
}

/// Verifies that swapping UTXO commitment and history root values causes
/// rejection. Both are correct values but in the wrong fields. Should fail
/// on UTXO commitment since it is checked first
#[test]
fn v2_swapped_utxo_and_history_rejected() {
	let dir = tempfile::TempDir::new().unwrap();
	let mut harness = v2_harness(&dir);

	let valid_block = harness.build_next_block().build().unwrap();
	let original_height = harness.tip_height();

	let correct_utxo = v2h(&valid_block).hash_utxo_commitment;
	let correct_history = v2h(&valid_block).hash_history_root;

	// If they happen to be equal, the swap is a no-op -- skip
	if correct_utxo == correct_history {
		return;
	}

	let bad_block = mutate_v2_header(&valid_block, |f| {
		f.hash_utxo_commitment = correct_history;
		f.hash_history_root = correct_utxo;
	});

	let result = accept_and_connect(&mut harness, &bad_block);
	assert!(result.is_err());
	// UTXO is checked before history, so we expect that error
	let err_msg = format!("{:#}", result.unwrap_err());
	assert!(
		err_msg.contains("UTXO commitment mismatch") || err_msg.contains("history root mismatch"),
		"expected commitment mismatch error, got: {err_msg}"
	);
	assert_eq!(harness.chainstate.tip_height(), original_height);
}

/// Verifies that `signal_bits` is not validated -- any value is accepted
#[test]
fn v2_signal_bits_any_value_accepted() {
	let dir = tempfile::TempDir::new().unwrap();
	let mut harness = v2_harness(&dir);

	let valid_block = harness.build_next_block().build().unwrap();

	let bad_block = mutate_v2_header(&valid_block, |f| {
		f.signal_bits = 0xFFFF_FFFF;
	});

	let result = accept_and_connect(&mut harness, &bad_block);
	assert!(result.is_ok(), "signal_bits should not be validated, got: {:#}", result.unwrap_err());
}

/// Positive test: a valid V2 block with correct commitments passes the
/// full pipeline
#[test]
fn v2_correct_commitments_accepted() {
	let dir = tempfile::TempDir::new().unwrap();
	let mut harness = v2_harness(&dir);

	let valid_block = harness.build_next_block().build().unwrap();
	let result = harness.connect_block(&valid_block);
	assert!(result.is_ok(), "valid V2 block should be accepted, got: {:#}", result.unwrap_err());
	assert_eq!(harness.tip_height(), 1);
}

/// Connects 5 V2 blocks successfully, verifying that commitment state
/// evolves correctly block by block
#[test]
fn v2_commitments_across_multiple_blocks() {
	let dir = tempfile::TempDir::new().unwrap();
	let mut harness = v2_harness(&dir);

	for i in 1..=5 {
		let block = harness.build_next_block().build().unwrap();

		// Verify it is indeed a V2 block
		assert!(
			matches!(&block.header, BlockHeader::V2(_)),
			"block at height {i} should be V2"
		);

		let result = harness.connect_block(&block);
		assert!(
			result.is_ok(),
			"block {i} should connect successfully, got: {:#}",
			result.unwrap_err()
		);
		assert_eq!(harness.tip_height(), i);
	}
}

/// Verifies that using block N's UTXO commitment for block N+1 fails
/// (the commitment should reflect the state AFTER block N, not before)
#[test]
fn v2_utxo_commitment_is_pre_state() {
	let dir = tempfile::TempDir::new().unwrap();
	let mut harness = v2_harness(&dir);

	// Connect block at height 1
	let block1 = harness.build_next_block().build().unwrap();
	let block1_utxo = v2h(&block1).hash_utxo_commitment;
	harness.connect_block(&block1).unwrap();

	// Build block at height 2 with block 1's (now stale) UTXO commitment
	let valid_block2 = harness.build_next_block().build().unwrap();
	let original_height = harness.tip_height();

	// Only test if the stale value differs from the correct one
	let correct_utxo = v2h(&valid_block2).hash_utxo_commitment;
	if block1_utxo == correct_utxo {
		// State didn't change between blocks, can't test this
		return;
	}

	let bad_block = mutate_v2_header(&valid_block2, |f| {
		f.hash_utxo_commitment = block1_utxo;
	});

	let result = accept_and_connect(&mut harness, &bad_block);
	assert!(result.is_err());
	let err_msg = format!("{:#}", result.unwrap_err());
	assert!(
		err_msg.contains("UTXO commitment mismatch"),
		"expected UTXO commitment error, got: {err_msg}"
	);
	assert_eq!(harness.chainstate.tip_height(), original_height);
}

/// Verifies that using block N's history root for block N+1 fails
/// (the history root should reflect the BMF state AFTER appending block N)
#[test]
fn v2_history_root_is_pre_state() {
	let dir = tempfile::TempDir::new().unwrap();
	let mut harness = v2_harness(&dir);

	// Connect block at height 1
	let block1 = harness.build_next_block().build().unwrap();
	let block1_history = v2h(&block1).hash_history_root;
	harness.connect_block(&block1).unwrap();

	// Build block at height 2 with block 1's (now stale) history root
	let valid_block2 = harness.build_next_block().build().unwrap();
	let original_height = harness.tip_height();

	let correct_history = v2h(&valid_block2).hash_history_root;
	if block1_history == correct_history {
		// BMF root didn't change, can't test this
		return;
	}

	let bad_block = mutate_v2_header(&valid_block2, |f| {
		f.hash_history_root = block1_history;
	});

	let result = accept_and_connect(&mut harness, &bad_block);
	assert!(result.is_err());
	let err_msg = format!("{:#}", result.unwrap_err());
	assert!(
		err_msg.contains("history root mismatch"),
		"expected history root mismatch error, got: {err_msg}"
	);
	assert_eq!(harness.chainstate.tip_height(), original_height);
}
