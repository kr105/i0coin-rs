// SPDX-License-Identifier: Apache-2.0

//! Integration tests for UTXO set commitment validation in `connect_block`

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
use i0coin_core::types::transaction::{OutPoint, Transaction, TxIn, TxOut, V2Transaction};

/// The UTXO commitment for an empty UTXO set (`MuHash` identity)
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

/// Fork height used for all tests. Matches the first block height connected
/// so that block 1 gets `BaseFees::initial()` without needing a prior
/// `block_fees` entry
const TEST_FORK_HEIGHT: u32 = 1;

/// Creates a V2 coinbase transaction with BIP34 height encoding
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

// ---------------------------------------------------------------------------
// Basic commitment flow
// ---------------------------------------------------------------------------

#[test]
fn empty_utxo_set_has_deterministic_commitment() {
	let (_dir, cs, _genesis_tip) = open_v2_chainstate();
	assert_eq!(cs.utxo_commitment().unwrap(), empty_commitment());
}

#[test]
fn first_block_with_correct_commitment_accepted() {
	let (_dir, cs, genesis_tip) = open_v2_chainstate();

	// First block: UTXO set is empty, commitment should be MuHash identity
	let block = make_v2_block(
		1,
		genesis_tip,
		empty_commitment(),
		cs.history_root().unwrap(),
		TAIL_EMISSION,
	);
	let hash = block_hash(&block);
	cs.connect_block(&block, 1, &hash).unwrap();

	assert_eq!(cs.tip(), hash);
}

#[test]
fn first_block_with_wrong_commitment_rejected() {
	let (_dir, cs, genesis_tip) = open_v2_chainstate();

	// Use a non-zero commitment for an empty UTXO set
	let wrong = Hash256::from_bytes([0xFF; 32]);
	let block = make_v2_block(1, genesis_tip, wrong, cs.history_root().unwrap(), TAIL_EMISSION);
	let hash = block_hash(&block);
	let result = cs.connect_block(&block, 1, &hash);

	assert!(result.is_err());
	let err_msg = result.unwrap_err().to_string();
	assert!(
		err_msg.contains("UTXO commitment mismatch"),
		"expected commitment mismatch error, got: {err_msg}"
	);
}

#[test]
fn second_block_commits_to_first_blocks_outputs() {
	let (_dir, cs, genesis_tip) = open_v2_chainstate();

	// Block 1: empty UTXO set -> MuHash identity commitment
	let block1 = make_v2_block(
		1,
		genesis_tip,
		empty_commitment(),
		cs.history_root().unwrap(),
		TAIL_EMISSION,
	);
	let hash1 = block_hash(&block1);
	cs.connect_block(&block1, 1, &hash1).unwrap();

	// After block 1, the UTXO set contains the coinbase output
	let commitment = cs.utxo_commitment().unwrap();
	assert_ne!(
		commitment,
		empty_commitment(),
		"should differ from empty after adding a UTXO"
	);

	// Block 2: must use the commitment computed from the UTXO set after block 1
	let block2 = make_v2_block(2, hash1, commitment, cs.history_root().unwrap(), TAIL_EMISSION);
	let hash2 = block_hash(&block2);
	cs.connect_block(&block2, 2, &hash2).unwrap();

	assert_eq!(cs.tip(), hash2);
}

#[test]
fn second_block_with_stale_commitment_rejected() {
	let (_dir, cs, genesis_tip) = open_v2_chainstate();

	// Block 1
	let block1 = make_v2_block(
		1,
		genesis_tip,
		empty_commitment(),
		cs.history_root().unwrap(),
		TAIL_EMISSION,
	);
	let hash1 = block_hash(&block1);
	cs.connect_block(&block1, 1, &hash1).unwrap();

	// Block 2 with stale empty commitment (UTXO set is no longer empty)
	let block2 = make_v2_block(2, hash1, empty_commitment(), cs.history_root().unwrap(), TAIL_EMISSION);
	let hash2 = block_hash(&block2);
	let result = cs.connect_block(&block2, 2, &hash2);

	assert!(result.is_err());
	assert!(result.unwrap_err().to_string().contains("UTXO commitment mismatch"));
}

#[test]
fn commitment_is_deterministic_across_instances() {
	// Two independent chainstates processing the same blocks produce the same commitment
	let (_dir1, cs1, genesis_tip) = open_v2_chainstate();
	let (_dir2, cs2, _) = open_v2_chainstate();

	let block1 = make_v2_block(
		1,
		genesis_tip,
		empty_commitment(),
		cs1.history_root().unwrap(),
		TAIL_EMISSION,
	);
	let hash1 = block_hash(&block1);
	cs1.connect_block(&block1, 1, &hash1).unwrap();
	cs2.connect_block(&block1, 1, &hash1).unwrap();

	assert_eq!(cs1.utxo_commitment().unwrap(), cs2.utxo_commitment().unwrap());
}

#[test]
fn chain_of_three_blocks() {
	let (_dir, cs, genesis_tip) = open_v2_chainstate();

	// Block 1
	let block1 = make_v2_block(
		1,
		genesis_tip,
		empty_commitment(),
		cs.history_root().unwrap(),
		TAIL_EMISSION,
	);
	let hash1 = block_hash(&block1);
	cs.connect_block(&block1, 1, &hash1).unwrap();

	// Block 2
	let c2 = cs.utxo_commitment().unwrap();
	let block2 = make_v2_block(2, hash1, c2, cs.history_root().unwrap(), TAIL_EMISSION);
	let hash2 = block_hash(&block2);
	cs.connect_block(&block2, 2, &hash2).unwrap();

	// Block 3
	let c3 = cs.utxo_commitment().unwrap();
	assert_ne!(c3, c2, "commitment should change as UTXOs accumulate");
	let block3 = make_v2_block(3, hash2, c3, cs.history_root().unwrap(), TAIL_EMISSION);
	let hash3 = block_hash(&block3);
	cs.connect_block(&block3, 3, &hash3).unwrap();

	assert_eq!(cs.tip(), hash3);
}

// ---------------------------------------------------------------------------
// Helpers for spend and OP_RETURN tests
// ---------------------------------------------------------------------------

/// Connects N coinbase-only V2 blocks, returning the final (hash, height)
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

/// Creates a V2 block with an additional spending transaction
fn make_v2_block_with_spend(
	height: u32,
	prev_hash: Hash256,
	utxo_commitment: Hash256,
	history_root: Hash256,
	spend_outpoint: OutPoint,
	spend_value: i64,
) -> Block {
	let coinbase = v2_coinbase(height, TAIL_EMISSION);

	let spend_tx = Transaction::V2(V2Transaction {
		version: 2,
		max_fee_cpu: 1_000_000,
		max_fee_storage: 1_000_000,
		max_fee_bandwidth: 1_000_000,
		priority_fee_rate: 0,
		vin: vec![TxIn {
			prev_output: spend_outpoint,
			script_sig: vec![0x00], // dummy (script verify skipped)
			sequence: 0xFFFF_FFFF,
		}],
		vout: vec![TxOut {
			value: spend_value,
			output_type: 0,
			script_pubkey: vec![0x76, 0xa9, 0x14],
		}],
		data_inputs: vec![],
		locktime: 0,
	});

	let txids = vec![coinbase.txid(), spend_tx.txid()];
	let (merkle_root, _) = compute_merkle_root(&V2Hasher, &txids);
	let transactions = vec![coinbase, spend_tx];

	// Build with placeholder to compute filter root.
	// Derive the spent script from the same helper that created the UTXO
	// being spent, instead of hardcoding bytes
	let spent_scripts = vec![
		v2_coinbase(height.saturating_sub(1), TAIL_EMISSION).vout()[0]
			.script_pubkey
			.clone(),
	];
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
		transactions: transactions.clone(),
	};
	let filter_root = compute_filter_root(&placeholder, prev_hash, &spent_scripts);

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

/// Creates a V2 coinbase with an `OP_RETURN` output alongside the normal reward
fn v2_coinbase_with_op_return(height: u32, value: i64) -> Transaction {
	let mut script_sig = Vec::new();
	if height <= 0xFF {
		script_sig.push(1);
		script_sig.push(height as u8);
	} else {
		script_sig.push(2);
		script_sig.push(height as u8);
		script_sig.push((height >> 8) as u8);
	}

	Transaction::V2(V2Transaction {
		version: 2,
		max_fee_cpu: 0,
		max_fee_storage: 0,
		max_fee_bandwidth: 0,
		priority_fee_rate: 0,
		vin: vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig,
			sequence: 0xFFFF_FFFF,
		}],
		vout: vec![
			TxOut {
				value,
				output_type: 0,
				script_pubkey: vec![0x76, 0xa9, 0x14],
			},
			TxOut {
				value: 0,
				output_type: 0,
				// OP_RETURN followed by some data
				script_pubkey: vec![0x6a, 0x04, 0xde, 0xad, 0xbe, 0xef],
			},
		],
		data_inputs: vec![],
		locktime: 0,
	})
}

fn make_v2_block_with_op_return(
	height: u32,
	prev_hash: Hash256,
	utxo_commitment: Hash256,
	history_root: Hash256,
) -> Block {
	let coinbase = v2_coinbase_with_op_return(height, TAIL_EMISSION);
	let txids = vec![coinbase.txid()];
	let (merkle_root, _) = compute_merkle_root(&V2Hasher, &txids);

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

// ---------------------------------------------------------------------------
// Spend tests
// ---------------------------------------------------------------------------

#[test]
fn spending_changes_commitment() {
	let (_dir, cs, genesis_tip) = open_v2_chainstate();

	// Build 101 blocks to mature the first coinbase
	let (prev, _) = connect_chain(&cs, 101, genesis_tip);
	let commitment_before_spend = cs.utxo_commitment().unwrap();

	// Spend block 1's coinbase output
	let spend_txid = {
		let block1_commitment = empty_commitment(); // block 1 had empty UTXO set
		let block1 = make_v2_block(1, genesis_tip, block1_commitment, Hash256::ZERO, TAIL_EMISSION);
		block1.transactions[0].txid()
	};

	let height = 102;
	let block = make_v2_block_with_spend(
		height,
		prev,
		commitment_before_spend,
		cs.history_root().unwrap(),
		OutPoint {
			txid: spend_txid,
			index: 0,
		},
		TAIL_EMISSION - 10_000, // leave some fee for 3D burn
	);
	let hash = block_hash(&block);
	cs.connect_block(&block, height, &hash).unwrap();

	let commitment_after_spend = cs.utxo_commitment().unwrap();
	// Commitment changed: one UTXO removed (block 1 coinbase), two added (new coinbase + spend output)
	assert_ne!(commitment_before_spend, commitment_after_spend);
}

// ---------------------------------------------------------------------------
// Disconnect / reorg tests
// ---------------------------------------------------------------------------

#[test]
fn disconnect_reverts_commitment() {
	let (_dir, cs, genesis_tip) = open_v2_chainstate();

	// Block 1
	let block1 = make_v2_block(
		1,
		genesis_tip,
		empty_commitment(),
		cs.history_root().unwrap(),
		TAIL_EMISSION,
	);
	let hash1 = block_hash(&block1);
	cs.connect_block(&block1, 1, &hash1).unwrap();
	let c_after_1 = cs.utxo_commitment().unwrap();

	// Block 2
	let block2 = make_v2_block(2, hash1, c_after_1, cs.history_root().unwrap(), TAIL_EMISSION);
	let hash2 = block_hash(&block2);
	cs.connect_block(&block2, 2, &hash2).unwrap();

	let c_after_2 = cs.utxo_commitment().unwrap();
	assert_ne!(c_after_1, c_after_2);

	// Disconnect block 2
	cs.disconnect_block(&block2, 2, &hash2).unwrap();

	// Commitment should revert to the state after block 1
	let c_reverted = cs.utxo_commitment().unwrap();
	assert_eq!(c_reverted, c_after_1, "disconnect should revert UTXO commitment");
}

// ---------------------------------------------------------------------------
// OP_RETURN exclusion tests
// ---------------------------------------------------------------------------

#[test]
fn op_return_outputs_excluded_from_commitment() {
	let (_dir1, cs_normal, genesis_tip) = open_v2_chainstate();
	let (_dir2, cs_op_return, _) = open_v2_chainstate();

	// cs_normal: block with standard coinbase (1 output)
	let block_normal = make_v2_block(
		1,
		genesis_tip,
		empty_commitment(),
		cs_normal.history_root().unwrap(),
		TAIL_EMISSION,
	);
	let hash_normal = block_hash(&block_normal);
	cs_normal.connect_block(&block_normal, 1, &hash_normal).unwrap();

	// cs_op_return: block with coinbase that has an OP_RETURN output
	let block_op_return = make_v2_block_with_op_return(
		1,
		genesis_tip,
		empty_commitment(),
		cs_op_return.history_root().unwrap(),
	);
	let hash_op_return = block_hash(&block_op_return);
	cs_op_return
		.connect_block(&block_op_return, 1, &hash_op_return)
		.unwrap();

	// The OP_RETURN output should NOT be in the UTXO set, so the two
	// chainstates should have the same number of UTXOs. However, the
	// txids differ (different coinbase transactions) so the commitments
	// will differ. What we CAN check: the op_return chain has exactly
	// 1 UTXO (the OP_RETURN was excluded)
	let mut utxo_count = 0u64;
	cs_op_return
		.scan_utxos(|_, _| {
			utxo_count += 1;
			Ok(())
		})
		.unwrap();
	assert_eq!(utxo_count, 1, "OP_RETURN output should not be in UTXO set");
}

#[test]
fn disconnect_reverts_muhash_state_bytes() {
	let (_dir, cs, genesis_tip) = open_v2_chainstate();

	let block1 = make_v2_block(
		1,
		genesis_tip,
		empty_commitment(),
		cs.history_root().unwrap(),
		TAIL_EMISSION,
	);
	let hash1 = block_hash(&block1);
	cs.connect_block(&block1, 1, &hash1).unwrap();
	let state_after_1 = cs.utxo_commitment().unwrap();

	let c2 = cs.utxo_commitment().unwrap();
	let block2 = make_v2_block(2, hash1, c2, cs.history_root().unwrap(), TAIL_EMISSION);
	let hash2 = block_hash(&block2);
	cs.connect_block(&block2, 2, &hash2).unwrap();

	cs.disconnect_block(&block2, 2, &hash2).unwrap();

	let state_reverted = cs.utxo_commitment().unwrap();
	assert_eq!(
		state_reverted, state_after_1,
		"disconnect must revert MuHash commitment to exact pre-connect value"
	);
}
