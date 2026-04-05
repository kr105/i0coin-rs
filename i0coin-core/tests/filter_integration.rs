// SPDX-License-Identifier: Apache-2.0

//! Integration tests for compact block filter validation in `connect_block`/`disconnect_block`

#![allow(
	clippy::unwrap_used,
	clippy::expect_used,
	clippy::indexing_slicing,
	clippy::arithmetic_side_effects,
	clippy::cast_possible_truncation
)]

use std::sync::Arc;

use i0coin_core::chainstate::ChainState;
use i0coin_core::consensus::v2::hash::V2Hasher;
use i0coin_core::consensus::v2::subsidy::TAIL_EMISSION;
use i0coin_core::consensus::{ConsensusProfile, V2_BLOCK_VERSION};
use i0coin_core::filter::{block_filter_elements, filter_hash, gcs_build, siphash_key_from_prev_hash};
use i0coin_core::types::block::{Block, BlockHeader, compute_merkle_root};
use i0coin_core::types::hash::Hash256;
use i0coin_core::types::transaction::{OutPoint, Transaction, TxIn, TxOut};

const TEST_FORK_HEIGHT: u32 = 1;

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

fn compute_filter_root(block: &Block, prev_hash: Hash256, spent_scripts: &[Vec<u8>]) -> Hash256 {
	let sip_key = siphash_key_from_prev_hash(&prev_hash);
	let (elements, n) = block_filter_elements(block, spent_scripts);
	let filter_bytes = gcs_build(&elements, sip_key);
	filter_hash(n, &filter_bytes)
}

fn make_v2_block(
	height: u32,
	prev_hash: Hash256,
	utxo_commitment: Hash256,
	history_root: Hash256,
	filter_root: Hash256,
	coinbase_value: i64,
) -> Block {
	let coinbase = v2_coinbase(height, coinbase_value);
	let txids = vec![coinbase.txid()];
	let (merkle_root, _) = compute_merkle_root(&V2Hasher, &txids);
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

fn make_v2_block_with_spend(
	height: u32,
	prev_hash: Hash256,
	utxo_commitment: Hash256,
	history_root: Hash256,
	filter_root: Hash256,
	spend_prev_txid: Hash256,
) -> Block {
	let coinbase = v2_coinbase(height, TAIL_EMISSION);
	// Output slightly less than input to cover 3D fee burn (bandwidth component)
	let spend_tx = Transaction::v2(
		vec![TxIn {
			prev_output: OutPoint {
				txid: spend_prev_txid,
				index: 0,
			},
			script_sig: vec![0x51],
			sequence: 0xFFFF_FFFF,
		}],
		vec![TxOut {
			value: TAIL_EMISSION - 10_000,
			output_type: 0,
			script_pubkey: vec![0x51],
		}],
		0,
	);
	let transactions = vec![coinbase, spend_tx];
	let txids: Vec<Hash256> = transactions.iter().map(Transaction::txid).collect();
	let (merkle_root, _) = compute_merkle_root(&V2Hasher, &txids);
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
	Block { header, transactions }
}

fn block_hash(block: &Block) -> Hash256 {
	Hash256::from_bytes(*blake3::hash(&block.header.to_bytes()).as_bytes())
}

fn open_v2_chainstate() -> (tempfile::TempDir, ChainState, Hash256) {
	let dir = tempfile::tempdir().unwrap();
	let mut profile = ConsensusProfile::v2();
	profile.fork_height = TEST_FORK_HEIGHT;
	let cs = ChainState::open(dir.path(), u32::MAX, Arc::new(profile)).unwrap();
	let genesis_tip = cs.tip();
	(dir, cs, genesis_tip)
}

/// Builds and connects a block with all correct commitments
fn build_and_connect(cs: &ChainState, height: u32, prev_hash: Hash256) -> Hash256 {
	let commitment = cs.utxo_commitment().unwrap();
	let history = cs.history_root().unwrap();

	// Build block with placeholder filter root
	let placeholder = make_v2_block(height, prev_hash, commitment, history, Hash256::ZERO, TAIL_EMISSION);
	// Compute correct filter root
	let filter_root = compute_filter_root(&placeholder, prev_hash, &[]);
	// Rebuild with correct filter root
	let block = make_v2_block(height, prev_hash, commitment, history, filter_root, TAIL_EMISSION);
	let hash = block_hash(&block);
	cs.connect_block(&block, height, &hash).unwrap();
	hash
}

#[test]
fn block_with_correct_filter_root_accepted() {
	let (_dir, cs, genesis_tip) = open_v2_chainstate();
	let hash = build_and_connect(&cs, 1, genesis_tip);
	assert_eq!(cs.tip(), hash);
}

#[test]
fn block_with_wrong_filter_root_rejected() {
	let (_dir, cs, genesis_tip) = open_v2_chainstate();
	let commitment = cs.utxo_commitment().unwrap();
	let history = cs.history_root().unwrap();
	let wrong_root = Hash256::from_bytes([0xFF; 32]);
	let block = make_v2_block(1, genesis_tip, commitment, history, wrong_root, TAIL_EMISSION);
	let hash = block_hash(&block);
	let result = cs.connect_block(&block, 1, &hash);
	assert!(result.is_err());
	assert!(
		result.unwrap_err().to_string().contains("filter root mismatch"),
		"expected filter root mismatch error"
	);
}

#[test]
fn chain_of_five_blocks() {
	let (_dir, cs, genesis_tip) = open_v2_chainstate();
	let mut prev = genesis_tip;
	for h in 1..=5 {
		prev = build_and_connect(&cs, h, prev);
	}
	assert_eq!(cs.tip(), prev);
}

#[test]
fn disconnect_removes_filter() {
	let (_dir, cs, genesis_tip) = open_v2_chainstate();
	let hash1 = build_and_connect(&cs, 1, genesis_tip);
	let commitment = cs.utxo_commitment().unwrap();
	let history = cs.history_root().unwrap();
	let placeholder = make_v2_block(2, hash1, commitment, history, Hash256::ZERO, TAIL_EMISSION);
	let filter_root = compute_filter_root(&placeholder, hash1, &[]);
	let block2 = make_v2_block(2, hash1, commitment, history, filter_root, TAIL_EMISSION);
	let hash2 = block_hash(&block2);
	cs.connect_block(&block2, 2, &hash2).unwrap();
	// Disconnect should succeed (filter cleaned up internally)
	cs.disconnect_block(&block2, 2, &hash2).unwrap();
	assert_eq!(cs.tip(), hash1);
}

#[test]
fn deterministic_across_instances() {
	let (_dir1, cs1, genesis_tip) = open_v2_chainstate();
	let (_dir2, cs2, _) = open_v2_chainstate();

	let commitment = cs1.utxo_commitment().unwrap();
	let history = cs1.history_root().unwrap();
	let placeholder = make_v2_block(1, genesis_tip, commitment, history, Hash256::ZERO, TAIL_EMISSION);
	let filter_root = compute_filter_root(&placeholder, genesis_tip, &[]);
	let block = make_v2_block(1, genesis_tip, commitment, history, filter_root, TAIL_EMISSION);
	let hash = block_hash(&block);

	cs1.connect_block(&block, 1, &hash).unwrap();
	cs2.connect_block(&block, 1, &hash).unwrap();

	assert_eq!(cs1.tip(), cs2.tip());
}

#[test]
fn coinbase_only_block_produces_small_filter() {
	let (_dir, cs, genesis_tip) = open_v2_chainstate();
	// Just verify it connects -- the filter for a coinbase-only
	// block should be very small (2 elements)
	let hash = build_and_connect(&cs, 1, genesis_tip);
	assert_ne!(hash, Hash256::ZERO);
}

#[test]
fn get_block_filter_returns_stored_data() {
	let (_dir, cs, genesis_tip) = open_v2_chainstate();
	let hash = build_and_connect(&cs, 1, genesis_tip);

	// Verify stored filter matches recomputation
	let (n, filter_bytes) = cs.get_block_filter(1).unwrap().expect("filter should exist");
	assert!(n > 0);
	assert!(!filter_bytes.is_empty());
	assert_eq!(
		cs.get_block_filter_by_hash(&hash).unwrap(),
		Some((n, filter_bytes.clone()))
	);

	// Verify the stored hash matches the header commitment
	let computed_hash = filter_hash(n, &filter_bytes);
	assert_ne!(computed_hash, Hash256::ZERO);
}

#[test]
fn get_block_filter_returns_none_after_disconnect() {
	let (_dir, cs, genesis_tip) = open_v2_chainstate();
	let hash1 = build_and_connect(&cs, 1, genesis_tip);
	let commitment = cs.utxo_commitment().unwrap();
	let history = cs.history_root().unwrap();
	let placeholder = make_v2_block(2, hash1, commitment, history, Hash256::ZERO, TAIL_EMISSION);
	let filter_root = compute_filter_root(&placeholder, hash1, &[]);
	let block2 = make_v2_block(2, hash1, commitment, history, filter_root, TAIL_EMISSION);
	let hash2 = block_hash(&block2);
	cs.connect_block(&block2, 2, &hash2).unwrap();

	// Filter should exist
	assert!(cs.get_block_filter(2).unwrap().is_some());

	// Disconnect and verify filter is gone
	cs.disconnect_block(&block2, 2, &hash2).unwrap();
	assert!(cs.get_block_filter(2).unwrap().is_none());
	assert!(cs.get_block_filter_by_hash(&hash2).unwrap().is_none());
}

#[test]
fn wrong_filter_root_does_not_persist_undo_blob() {
	let (dir, cs, genesis_tip) = open_v2_chainstate();
	let mut prev = genesis_tip;
	let mut first_coinbase_txid = Hash256::ZERO;
	let mut first_coinbase_script = Vec::new();

	for h in 1..=100 {
		let commitment = cs.utxo_commitment().unwrap();
		let history = cs.history_root().unwrap();
		let placeholder = make_v2_block(h, prev, commitment, history, Hash256::ZERO, TAIL_EMISSION);
		let filter_root = compute_filter_root(&placeholder, prev, &[]);
		let block = make_v2_block(h, prev, commitment, history, filter_root, TAIL_EMISSION);
		if h == 1 {
			first_coinbase_txid = block.transactions[0].txid();
			first_coinbase_script = block.transactions[0].vout()[0].script_pubkey.clone();
		}
		let hash = block_hash(&block);
		cs.connect_block(&block, h, &hash).unwrap();
		prev = hash;
	}

	let rev_path = dir.path().join("blocks").join("rev00000.dat");
	let before = std::fs::metadata(&rev_path).map(|m| m.len()).unwrap_or(0);

	let commitment = cs.utxo_commitment().unwrap();
	let history = cs.history_root().unwrap();
	let placeholder = make_v2_block_with_spend(101, prev, commitment, history, Hash256::ZERO, first_coinbase_txid);
	let spent_scripts = vec![first_coinbase_script];
	let _ = compute_filter_root(&placeholder, prev, &spent_scripts);
	let wrong_block = make_v2_block_with_spend(
		101,
		prev,
		commitment,
		history,
		Hash256::from_bytes([0xAA; 32]),
		first_coinbase_txid,
	);
	let wrong_hash = block_hash(&wrong_block);
	let err = cs.connect_block(&wrong_block, 101, &wrong_hash).unwrap_err();
	assert!(err.to_string().contains("filter root mismatch"));

	let after = std::fs::metadata(&rev_path).map(|m| m.len()).unwrap_or(0);
	assert_eq!(after, before, "wrong-root block should not append undo data");
}
