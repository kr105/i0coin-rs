// SPDX-License-Identifier: Apache-2.0

//! Integration tests for BMF history root validation in `connect_block`/`disconnect_block`

#![allow(
	clippy::unwrap_used,
	clippy::indexing_slicing,
	clippy::arithmetic_side_effects,
	clippy::cast_possible_truncation
)]

use std::sync::Arc;

use i0coin_consensus::muhash::MuHash;
use i0coin_core::chainstate::ChainState;
use i0coin_core::consensus::v2::hash::V2Hasher;
use i0coin_core::consensus::v2::subsidy::TAIL_EMISSION;
use i0coin_core::consensus::{ConsensusProfile, V2_BLOCK_VERSION};
use i0coin_core::filter::{block_filter_elements, filter_hash, gcs_build, siphash_key_from_prev_hash};
use i0coin_core::types::block::{Block, BlockHeader, compute_merkle_root};
use i0coin_core::types::hash::Hash256;
use i0coin_core::types::transaction::{OutPoint, Transaction, TxIn, TxOut};

/// The fork height used in all tests
const TEST_FORK_HEIGHT: u32 = 1;

/// Returns the UTXO commitment for an empty set (`MuHash` identity)
fn empty_commitment() -> Hash256 {
	MuHash::new().commitment()
}

/// Computes the correct filter root for a block
/// `spent_scripts` are the scriptPubKeys of spent inputs (empty for coinbase-only)
fn compute_filter_root(block: &Block, prev_hash: Hash256, spent_scripts: &[Vec<u8>]) -> Hash256 {
	let sip_key = siphash_key_from_prev_hash(&prev_hash);
	let (elements, n) = block_filter_elements(block, spent_scripts);
	let filter_bytes = gcs_build(&elements, sip_key);
	filter_hash(n, &filter_bytes)
}

/// Creates a V2 coinbase with BIP34 height encoding
fn v2_coinbase(height: u32, value: i64) -> Transaction {
	let mut script_sig = Vec::new();
	if height == 0 {
		script_sig.push(1);
		script_sig.push(0);
	} else if height <= 0xFF {
		script_sig.push(1);
		script_sig.push(height as u8);
	} else if height <= 0xFFFF {
		script_sig.push(2);
		script_sig.push(height as u8);
		script_sig.push((height >> 8) as u8);
	} else {
		script_sig.push(3);
		script_sig.push(height as u8);
		script_sig.push((height >> 8) as u8);
		script_sig.push((height >> 16) as u8);
	}

	Transaction::v2(
		vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig,
			sequence: 0xFFFF_FFFF,
		}],
		vec![TxOut {
			value,
			output_type: 0,
			script_pubkey: vec![0x76, 0xa9, 0x14],
		}],
		0,
	)
}

/// Assembles a V2 block with the given UTXO commitment and BMF history root
fn make_v2_block(
	height: u32,
	prev_hash: Hash256,
	utxo_commitment: Hash256,
	history_root: Hash256,
	coinbase_value: i64,
) -> Block {
	let coinbase = v2_coinbase(height, coinbase_value);
	let txids = vec![coinbase.txid()];
	let (merkle_root, _) = compute_merkle_root(&V2Hasher, &txids);

	// Build with placeholder filter root to compute txids/scripts
	let placeholder = Block {
		header: BlockHeader::v2(
			V2_BLOCK_VERSION,
			prev_hash,
			merkle_root,
			1_700_000_000,
			0x2100_ffff,
			0,
			height,
			history_root,
			utxo_commitment,
			Hash256::ZERO,
			0,
		),
		transactions: vec![coinbase.clone()],
	};
	let filter_root = compute_filter_root(&placeholder, prev_hash, &[]);

	let header = BlockHeader::v2(
		V2_BLOCK_VERSION,
		prev_hash,
		merkle_root,
		1_700_000_000,
		0x2100_ffff,
		0,
		height,
		history_root,
		utxo_commitment,
		filter_root,
		0,
	);

	Block {
		header,
		transactions: vec![coinbase],
	}
}

/// Returns the blake3 hash of a block's header bytes
fn block_hash(block: &Block) -> Hash256 {
	Hash256::from_bytes(*blake3::hash(&block.header.to_bytes()).as_bytes())
}

/// Opens a temporary V2 chainstate with `fork_height` = `TEST_FORK_HEIGHT`
fn open_v2_chainstate() -> (tempfile::TempDir, ChainState, Hash256) {
	let dir = tempfile::tempdir().unwrap();
	let mut profile = ConsensusProfile::v2();
	profile.fork_height = TEST_FORK_HEIGHT;
	let cs = ChainState::open(dir.path(), u32::MAX, Arc::new(profile)).unwrap();
	let genesis_tip = cs.tip();
	(dir, cs, genesis_tip)
}

/// Connects N coinbase-only V2 blocks with correct `utxo_commitment` and `history_root`
fn connect_chain(cs: &ChainState, count: u32, genesis_tip: Hash256) -> (Hash256, u32) {
	let mut prev = genesis_tip;
	for h in 1..=count {
		let commitment = cs.utxo_commitment().unwrap();
		let history = cs.history_root().unwrap();
		let block = make_v2_block(h, prev, commitment, history, TAIL_EMISSION);
		let hash = block_hash(&block);
		cs.connect_block(&block, h, &hash).unwrap();
		prev = hash;
	}
	(prev, count)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn empty_history_root_is_zero() {
	let (_dir, cs, _genesis_tip) = open_v2_chainstate();
	assert_eq!(cs.history_root().unwrap(), Hash256::ZERO);
}

#[test]
fn first_block_accepted_with_zero_root() {
	let (_dir, cs, genesis_tip) = open_v2_chainstate();

	let block = make_v2_block(1, genesis_tip, empty_commitment(), Hash256::ZERO, TAIL_EMISSION);
	let hash = block_hash(&block);
	cs.connect_block(&block, 1, &hash).unwrap();

	assert_eq!(cs.tip(), hash);
}

#[test]
fn first_block_rejected_with_wrong_root() {
	let (_dir, cs, genesis_tip) = open_v2_chainstate();

	let wrong_root = Hash256::from_bytes([0xFF; 32]);
	let block = make_v2_block(1, genesis_tip, empty_commitment(), wrong_root, TAIL_EMISSION);
	let hash = block_hash(&block);
	let result = cs.connect_block(&block, 1, &hash);

	assert!(result.is_err());
	let err_msg = result.unwrap_err().to_string();
	assert!(
		err_msg.contains("history root mismatch"),
		"expected history root mismatch error, got: {err_msg}"
	);
}

#[test]
fn second_block_commits_to_first_header() {
	let (_dir, cs, genesis_tip) = open_v2_chainstate();

	// Block 1: history root must be ZERO (no prior headers)
	let block1 = make_v2_block(1, genesis_tip, empty_commitment(), Hash256::ZERO, TAIL_EMISSION);
	let hash1 = block_hash(&block1);
	cs.connect_block(&block1, 1, &hash1).unwrap();

	// After block 1, history root is the domain-separated leaf hash of the
	// block hash: blake3(0x00 || block_hash). A single leaf in the BMF has
	// its root equal to hash_leaf(leaf)
	let actual_root = cs.history_root().unwrap();
	assert_ne!(
		actual_root,
		Hash256::ZERO,
		"history root should be non-zero after block 1"
	);
	assert_ne!(
		actual_root, hash1,
		"history root should differ from raw block hash (domain separation)"
	);

	// Block 2 with this root should connect successfully
	let block2 = make_v2_block(2, hash1, cs.utxo_commitment().unwrap(), actual_root, TAIL_EMISSION);
	let hash2 = block_hash(&block2);
	cs.connect_block(&block2, 2, &hash2).unwrap();

	assert_eq!(cs.tip(), hash2);
}

#[test]
fn stale_history_root_rejected() {
	let (_dir, cs, genesis_tip) = open_v2_chainstate();

	// Block 1
	let block1 = make_v2_block(1, genesis_tip, empty_commitment(), Hash256::ZERO, TAIL_EMISSION);
	let hash1 = block_hash(&block1);
	cs.connect_block(&block1, 1, &hash1).unwrap();

	// Block 2 with ZERO root (stale -- should have block1 header hash)
	let block2 = make_v2_block(2, hash1, cs.utxo_commitment().unwrap(), Hash256::ZERO, TAIL_EMISSION);
	let hash2 = block_hash(&block2);
	let result = cs.connect_block(&block2, 2, &hash2);

	assert!(result.is_err());
	assert!(
		result.unwrap_err().to_string().contains("history root mismatch"),
		"expected history root mismatch"
	);
}

#[test]
fn chain_of_ten_blocks() {
	let (_dir, cs, genesis_tip) = open_v2_chainstate();
	let (tip, height) = connect_chain(&cs, 10, genesis_tip);
	assert_eq!(height, 10);
	assert_eq!(cs.tip(), tip);
}

#[test]
fn disconnect_reverts_history_root() {
	let (_dir, cs, genesis_tip) = open_v2_chainstate();

	// Block 1
	let block1 = make_v2_block(1, genesis_tip, empty_commitment(), Hash256::ZERO, TAIL_EMISSION);
	let hash1 = block_hash(&block1);
	cs.connect_block(&block1, 1, &hash1).unwrap();
	let root_after_1 = cs.history_root().unwrap();

	// Block 2
	let block2 = make_v2_block(2, hash1, cs.utxo_commitment().unwrap(), root_after_1, TAIL_EMISSION);
	let hash2 = block_hash(&block2);
	cs.connect_block(&block2, 2, &hash2).unwrap();

	let root_after_2 = cs.history_root().unwrap();
	assert_ne!(root_after_1, root_after_2, "history root should change after block 2");

	// Disconnect block 2
	cs.disconnect_block(&block2, 2, &hash2).unwrap();

	let root_reverted = cs.history_root().unwrap();
	assert_eq!(
		root_reverted, root_after_1,
		"disconnect should revert history root to post-block-1 state"
	);
}

#[test]
fn disconnect_to_empty() {
	let (_dir, cs, genesis_tip) = open_v2_chainstate();

	// Block 1
	let block1 = make_v2_block(1, genesis_tip, empty_commitment(), Hash256::ZERO, TAIL_EMISSION);
	let hash1 = block_hash(&block1);
	cs.connect_block(&block1, 1, &hash1).unwrap();

	// Disconnect block 1
	cs.disconnect_block(&block1, 1, &hash1).unwrap();

	assert_eq!(
		cs.history_root().unwrap(),
		Hash256::ZERO,
		"history root should be ZERO after disconnecting all blocks"
	);
}

#[test]
fn deterministic_across_instances() {
	let (_dir1, cs1, genesis_tip) = open_v2_chainstate();
	let (_dir2, cs2, _) = open_v2_chainstate();

	let block1 = make_v2_block(1, genesis_tip, empty_commitment(), Hash256::ZERO, TAIL_EMISSION);
	let hash1 = block_hash(&block1);
	cs1.connect_block(&block1, 1, &hash1).unwrap();
	cs2.connect_block(&block1, 1, &hash1).unwrap();

	assert_eq!(
		cs1.history_root().unwrap(),
		cs2.history_root().unwrap(),
		"two independent chainstates processing the same block must produce the same history root"
	);
}
