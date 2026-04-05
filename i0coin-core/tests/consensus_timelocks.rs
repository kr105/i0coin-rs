// SPDX-License-Identifier: Apache-2.0

//! Consensus-level timelock tests for nLockTime and sequence locks (V2 only)

#![allow(
	clippy::unwrap_used,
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
use i0coin_core::types::transaction::{OutPoint, Transaction, TxIn, TxOut, V2Transaction};

const TEST_FORK_HEIGHT: u32 = 1;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn compute_filter_root(block: &Block, prev_hash: Hash256, spent_scripts: &[Vec<u8>]) -> Hash256 {
	let sip_key = siphash_key_from_prev_hash(&prev_hash);
	let (elements, n) = block_filter_elements(block, spent_scripts);
	let filter_bytes = gcs_build(&elements, sip_key);
	filter_hash(n, &filter_bytes)
}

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

fn make_v2_block(height: u32, prev_hash: Hash256, utxo_commitment: Hash256, history_root: Hash256) -> Block {
	let coinbase = v2_coinbase(height, TAIL_EMISSION);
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

	Block {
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
			filter_root,
			0,
		),
		transactions: vec![coinbase],
	}
}

/// Fee headroom for test spending transactions. Must cover the 3D burn
/// (bandwidth * `base_fee`) for the serialized tx size at genesis base fees
const TEST_FEE: i64 = 10_000;

/// Build a V2 block with a spending transaction that has custom locktime and sequence
#[allow(clippy::too_many_arguments)] // test builder, clarity over abstraction
fn make_v2_block_with_timelock_spend(
	cs: &ChainState,
	height: u32,
	prev_hash: Hash256,
	spend_outpoint: OutPoint,
	spend_value: i64,
	locktime: u32,
	sequence: u32,
	spent_coin_height: u32,
) -> Block {
	// Coinbase stays at TAIL_EMISSION; the fee is burned (not miner income)
	// since priority_fee_rate is 0
	let coinbase = v2_coinbase(height, TAIL_EMISSION);

	let spend_tx = Transaction::V2(V2Transaction {
		version: 2,
		max_fee_cpu: 1_000_000,
		max_fee_storage: 1_000_000,
		max_fee_bandwidth: 1_000_000,
		priority_fee_rate: 0,
		vin: vec![TxIn {
			prev_output: spend_outpoint,
			script_sig: vec![0x00],
			sequence,
		}],
		vout: vec![TxOut {
			value: spend_value - TEST_FEE,
			output_type: 0,
			script_pubkey: vec![0x76, 0xa9, 0x14],
		}],
		data_inputs: vec![],
		locktime,
	});

	let txids = vec![coinbase.txid(), spend_tx.txid()];
	let (merkle_root, _) = compute_merkle_root(&V2Hasher, &txids);
	let transactions = vec![coinbase, spend_tx];

	let utxo_commitment = cs.utxo_commitment().unwrap();
	let history_root = cs.history_root().unwrap();

	// Derive spent script from the coinbase that created the UTXO
	let spent_scripts = vec![
		v2_coinbase(spent_coin_height, TAIL_EMISSION).vout()[0]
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

	Block {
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
			filter_root,
			0,
		),
		transactions,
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

/// Connect N coinbase-only blocks, returning (`last_hash`, `last_height`)
fn connect_chain(cs: &ChainState, count: u32, genesis_tip: Hash256) -> (Hash256, u32) {
	let mut prev = genesis_tip;
	for h in 1..=count {
		let commitment = cs.utxo_commitment().unwrap();
		let history = cs.history_root().unwrap();
		let block = make_v2_block(h, prev, commitment, history);
		let hash = block_hash(&block);
		cs.connect_block(&block, h, &hash).unwrap();
		prev = hash;
	}
	(prev, count)
}

// ---------------------------------------------------------------------------
// nLockTime tests
// ---------------------------------------------------------------------------

#[test]
fn locktime_zero_accepted_at_any_height() {
	let (_dir, cs, genesis_tip) = open_v2_chainstate();
	// Build 101 blocks to mature a coinbase (block 1)
	let (prev, _) = connect_chain(&cs, 101, genesis_tip);
	let height = 102;

	let coinbase_txid = v2_coinbase(1, TAIL_EMISSION).txid();
	let outpoint = OutPoint {
		txid: coinbase_txid,
		index: 0,
	};

	// locktime=0, sequence=0 (locktime active but 0 is always satisfied)
	let block = make_v2_block_with_timelock_spend(&cs, height, prev, outpoint, TAIL_EMISSION, 0, 0, 1);
	let hash = block_hash(&block);
	cs.connect_block(&block, height, &hash).unwrap();
}

#[test]
fn locktime_accepted_when_height_equals_locktime() {
	let (_dir, cs, genesis_tip) = open_v2_chainstate();
	let (prev, _) = connect_chain(&cs, 101, genesis_tip);
	let height = 102;

	let coinbase_txid = v2_coinbase(1, TAIL_EMISSION).txid();
	let outpoint = OutPoint {
		txid: coinbase_txid,
		index: 0,
	};

	// locktime=102, height=102 -> 102 >= 102, passes
	let block = make_v2_block_with_timelock_spend(&cs, height, prev, outpoint, TAIL_EMISSION, 102, 0, 1);
	let hash = block_hash(&block);
	cs.connect_block(&block, height, &hash).unwrap();
}

#[test]
fn locktime_rejected_when_height_less_than_locktime() {
	let (_dir, cs, genesis_tip) = open_v2_chainstate();
	let (prev, _) = connect_chain(&cs, 101, genesis_tip);
	let height = 102;

	let coinbase_txid = v2_coinbase(1, TAIL_EMISSION).txid();
	let outpoint = OutPoint {
		txid: coinbase_txid,
		index: 0,
	};

	// locktime=103, height=102 -> 102 < 103, rejected
	let block = make_v2_block_with_timelock_spend(&cs, height, prev, outpoint, TAIL_EMISSION, 103, 0, 1);
	let hash = block_hash(&block);
	let result = cs.connect_block(&block, height, &hash);
	assert!(result.is_err());
	let err = result.unwrap_err().to_string();
	assert!(err.contains("locktime"), "expected locktime error, got: {err}");
}

#[test]
fn locktime_bypassed_when_all_sequences_max() {
	let (_dir, cs, genesis_tip) = open_v2_chainstate();
	let (prev, _) = connect_chain(&cs, 101, genesis_tip);
	let height = 102;

	let coinbase_txid = v2_coinbase(1, TAIL_EMISSION).txid();
	let outpoint = OutPoint {
		txid: coinbase_txid,
		index: 0,
	};

	// locktime=999, but all sequences 0xFFFFFFFF -> locktime disabled
	let block = make_v2_block_with_timelock_spend(&cs, height, prev, outpoint, TAIL_EMISSION, 999, 0xFFFF_FFFF, 1);
	let hash = block_hash(&block);
	cs.connect_block(&block, height, &hash).unwrap();
}

// ---------------------------------------------------------------------------
// Sequence lock tests
// ---------------------------------------------------------------------------

#[test]
fn sequence_lock_disabled_when_bit31_set() {
	let (_dir, cs, genesis_tip) = open_v2_chainstate();
	let (prev, _) = connect_chain(&cs, 101, genesis_tip);
	let height = 102;

	let coinbase_txid = v2_coinbase(1, TAIL_EMISSION).txid();
	let outpoint = OutPoint {
		txid: coinbase_txid,
		index: 0,
	};

	// bit 31 set -> no relative lock, should pass regardless
	let block = make_v2_block_with_timelock_spend(&cs, height, prev, outpoint, TAIL_EMISSION, 0, 0x8000_0000, 1);
	let hash = block_hash(&block);
	cs.connect_block(&block, height, &hash).unwrap();
}

#[test]
fn sequence_lock_passes_when_depth_sufficient() {
	let (_dir, cs, genesis_tip) = open_v2_chainstate();
	// Coin created at height 1, we need 101 blocks maturity + enough depth
	let (prev, _) = connect_chain(&cs, 101, genesis_tip);
	let height = 102;

	let coinbase_txid = v2_coinbase(1, TAIL_EMISSION).txid();
	let outpoint = OutPoint {
		txid: coinbase_txid,
		index: 0,
	};

	// UTXO at height 1, current height 102 -> depth = 101
	// relative lock = 100 -> 101 >= 100, passes
	let block = make_v2_block_with_timelock_spend(&cs, height, prev, outpoint, TAIL_EMISSION, 0, 100, 1);
	let hash = block_hash(&block);
	cs.connect_block(&block, height, &hash).unwrap();
}

#[test]
fn sequence_lock_rejected_when_depth_insufficient() {
	let (_dir, cs, genesis_tip) = open_v2_chainstate();
	let (prev, _) = connect_chain(&cs, 101, genesis_tip);
	let height = 102;

	let coinbase_txid = v2_coinbase(1, TAIL_EMISSION).txid();
	let outpoint = OutPoint {
		txid: coinbase_txid,
		index: 0,
	};

	// UTXO at height 1, current height 102 -> depth = 101
	// relative lock = 102 -> 101 < 102, rejected
	let block = make_v2_block_with_timelock_spend(&cs, height, prev, outpoint, TAIL_EMISSION, 0, 102, 1);
	let hash = block_hash(&block);
	let result = cs.connect_block(&block, height, &hash);
	assert!(result.is_err());
	let err = result.unwrap_err().to_string();
	assert!(
		err.contains("sequence lock"),
		"expected sequence lock error, got: {err}"
	);
}

#[test]
fn sequence_lock_rejected_when_reserved_bits_set() {
	let (_dir, cs, genesis_tip) = open_v2_chainstate();
	let (prev, _) = connect_chain(&cs, 101, genesis_tip);
	let height = 102;

	let coinbase_txid = v2_coinbase(1, TAIL_EMISSION).txid();
	let outpoint = OutPoint {
		txid: coinbase_txid,
		index: 0,
	};

	// bit 16 set (reserved), bit 31 clear -> rejected
	let block = make_v2_block_with_timelock_spend(&cs, height, prev, outpoint, TAIL_EMISSION, 0, 0x0001_0000, 1);
	let hash = block_hash(&block);
	let result = cs.connect_block(&block, height, &hash);
	assert!(result.is_err());
	let err = result.unwrap_err().to_string();
	assert!(err.contains("reserved"), "expected reserved bits error, got: {err}");
}

#[test]
fn sequence_lock_zero_passes() {
	let (_dir, cs, genesis_tip) = open_v2_chainstate();
	let (prev, _) = connect_chain(&cs, 101, genesis_tip);
	let height = 102;

	let coinbase_txid = v2_coinbase(1, TAIL_EMISSION).txid();
	let outpoint = OutPoint {
		txid: coinbase_txid,
		index: 0,
	};

	// sequence=0, bit 31 clear, lock=0 -> 0 blocks required, always passes
	let block = make_v2_block_with_timelock_spend(&cs, height, prev, outpoint, TAIL_EMISSION, 0, 0, 1);
	let hash = block_hash(&block);
	cs.connect_block(&block, height, &hash).unwrap();
}

// ---------------------------------------------------------------------------
// Time-based locktime rejection (V2 only supports height-based)
// ---------------------------------------------------------------------------

#[test]
fn locktime_rejected_when_time_based() {
	let (_dir, cs, genesis_tip) = open_v2_chainstate();
	let (prev, _) = connect_chain(&cs, 101, genesis_tip);
	let height = 102;

	let coinbase_txid = v2_coinbase(1, TAIL_EMISSION).txid();
	let outpoint = OutPoint {
		txid: coinbase_txid,
		index: 0,
	};

	// locktime=500_000_000 (time-based threshold) -> rejected even if locktime disabled
	let block =
		make_v2_block_with_timelock_spend(&cs, height, prev, outpoint, TAIL_EMISSION, 500_000_000, 0xFFFF_FFFF, 1);
	let hash = block_hash(&block);
	let result = cs.connect_block(&block, height, &hash);
	assert!(result.is_err());
	let err = result.unwrap_err().to_string();
	assert!(
		err.contains("time-based locktime"),
		"expected time-based locktime error, got: {err}"
	);
}

// ---------------------------------------------------------------------------
// Multi-input mixed sequence lock tests
// ---------------------------------------------------------------------------

/// Build a V2 block with a multi-input spending transaction
fn make_v2_block_with_multi_input_spend(
	cs: &ChainState,
	height: u32,
	prev_hash: Hash256,
	inputs: &[(OutPoint, u32, u32)], // (outpoint, sequence, spent_coin_height)
	output_value: i64,
	locktime: u32,
) -> Block {
	let coinbase = v2_coinbase(height, TAIL_EMISSION);

	let vin: Vec<TxIn> = inputs
		.iter()
		.map(|(outpoint, sequence, _)| TxIn {
			prev_output: outpoint.clone(),
			script_sig: vec![0x00],
			sequence: *sequence,
		})
		.collect();

	let spend_tx = Transaction::V2(V2Transaction {
		version: 2,
		max_fee_cpu: 1_000_000,
		max_fee_storage: 1_000_000,
		max_fee_bandwidth: 1_000_000,
		priority_fee_rate: 0,
		vin,
		vout: vec![TxOut {
			value: output_value,
			output_type: 0,
			script_pubkey: vec![0x76, 0xa9, 0x14],
		}],
		data_inputs: vec![],
		locktime,
	});

	let txids = vec![coinbase.txid(), spend_tx.txid()];
	let (merkle_root, _) = compute_merkle_root(&V2Hasher, &txids);
	let transactions = vec![coinbase, spend_tx];

	let utxo_commitment = cs.utxo_commitment().unwrap();
	let history_root = cs.history_root().unwrap();

	let spent_scripts: Vec<Vec<u8>> = inputs
		.iter()
		.map(|(_, _, coin_h)| v2_coinbase(*coin_h, TAIL_EMISSION).vout()[0].script_pubkey.clone())
		.collect();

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

	Block {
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
			filter_root,
			0,
		),
		transactions,
	}
}

#[test]
fn multi_input_mixed_sequence_one_disabled_one_locked() {
	let (_dir, cs, genesis_tip) = open_v2_chainstate();
	// Build 101 blocks for coinbase maturity
	let (prev, _) = connect_chain(&cs, 101, genesis_tip);
	let height = 102;

	// Two coinbases: height 1 and height 2
	let outpoint_1 = OutPoint {
		txid: v2_coinbase(1, TAIL_EMISSION).txid(),
		index: 0,
	};
	let outpoint_2 = OutPoint {
		txid: v2_coinbase(2, TAIL_EMISSION).txid(),
		index: 0,
	};

	// Input 0: disabled (bit 31), Input 1: relative lock of 50 (depth=100, passes)
	let block = make_v2_block_with_multi_input_spend(
		&cs,
		height,
		prev,
		&[
			(outpoint_1, 0x8000_0000, 1), // disabled
			(outpoint_2, 50, 2),          // lock=50, depth=100
		],
		TAIL_EMISSION * 2 - TEST_FEE,
		0,
	);
	let hash = block_hash(&block);
	cs.connect_block(&block, height, &hash).unwrap();
}

#[test]
fn multi_input_one_sequence_lock_fails() {
	let (_dir, cs, genesis_tip) = open_v2_chainstate();
	let (prev, _) = connect_chain(&cs, 101, genesis_tip);
	let height = 102;

	let outpoint_1 = OutPoint {
		txid: v2_coinbase(1, TAIL_EMISSION).txid(),
		index: 0,
	};
	let outpoint_2 = OutPoint {
		txid: v2_coinbase(2, TAIL_EMISSION).txid(),
		index: 0,
	};

	// Input 0: lock=10 (depth=101, passes), Input 1: lock=200 (depth=100, fails)
	let block = make_v2_block_with_multi_input_spend(
		&cs,
		height,
		prev,
		&[
			(outpoint_1, 10, 1),  // lock=10, depth=101, OK
			(outpoint_2, 200, 2), // lock=200, depth=100, FAIL
		],
		TAIL_EMISSION * 2 - TEST_FEE,
		0,
	);
	let hash = block_hash(&block);
	let result = cs.connect_block(&block, height, &hash);
	assert!(result.is_err());
	let err = result.unwrap_err().to_string();
	assert!(
		err.contains("sequence lock"),
		"expected sequence lock error, got: {err}"
	);
}
