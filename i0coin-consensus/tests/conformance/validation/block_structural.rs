// SPDX-License-Identifier: Apache-2.0

use i0coin_consensus::consensus::v1::hash::V1Hasher;
use i0coin_consensus::consensus::v2::hash::V2Hasher;
use i0coin_consensus::consensus::{ConsensusParams, ConsensusProfile, V2_BLOCK_VERSION};
use i0coin_consensus::types::block::{Block, BlockHeader, compute_merkle_root};
use i0coin_consensus::types::hash::Hash256;
use i0coin_consensus::types::transaction::{OutPoint, Transaction, TxIn, TxOut, V2Transaction};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn v1_coinbase() -> Transaction {
	Transaction::v1(
		1,
		vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig: vec![0x04, 0xff, 0xff, 0x00, 0x1d],
			sequence: 0xFFFF_FFFF,
		}],
		vec![TxOut {
			value: 50_0000_0000,
			output_type: 0,
			script_pubkey: vec![0x76, 0xa9],
		}],
		0,
	)
}

fn v2_coinbase() -> Transaction {
	Transaction::V2(V2Transaction {
		version: 2,
		max_fee_cpu: u32::MAX,
		max_fee_storage: u32::MAX,
		max_fee_bandwidth: u32::MAX,
		priority_fee_rate: 0,
		vin: vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig: vec![0x04, 0xff, 0xff, 0x00, 0x1d],
			sequence: 0xFFFF_FFFF,
		}],
		vout: vec![TxOut {
			value: 200_000_000,
			output_type: 0,
			script_pubkey: vec![0x76, 0xa9],
		}],
		data_inputs: vec![],
		locktime: 0,
	})
}

fn v1_non_coinbase() -> Transaction {
	Transaction::v1(
		1,
		vec![TxIn {
			prev_output: OutPoint {
				txid: Hash256::from_bytes([0xAA; 32]),
				index: 0,
			},
			script_sig: vec![0x48, 0x30],
			sequence: 0xFFFF_FFFF,
		}],
		vec![TxOut {
			value: 1_0000_0000,
			output_type: 0,
			script_pubkey: vec![0x76, 0xa9],
		}],
		0,
	)
}

fn v2_non_coinbase() -> Transaction {
	Transaction::V2(V2Transaction {
		version: 2,
		max_fee_cpu: u32::MAX,
		max_fee_storage: u32::MAX,
		max_fee_bandwidth: u32::MAX,
		priority_fee_rate: 0,
		vin: vec![TxIn {
			prev_output: OutPoint {
				txid: Hash256::from_bytes([0xBB; 32]),
				index: 0,
			},
			script_sig: vec![0x48, 0x30],
			sequence: 0xFFFF_FFFF,
		}],
		vout: vec![TxOut {
			value: 1_0000_0000,
			output_type: 0,
			script_pubkey: vec![0x76, 0xa9],
		}],
		data_inputs: vec![],
		locktime: 0,
	})
}

/// Builds a minimal valid V1 block with the given transactions
///
/// Uses a zero merkle root for empty transaction lists (check_block will
/// reject them before merkle validity matters)
fn make_v1_block(txs: Vec<Transaction>) -> Block {
	let merkle_root = if txs.is_empty() {
		Hash256::ZERO
	} else {
		let txids: Vec<Hash256> = txs.iter().map(|tx| tx.txid()).collect();
		let (root, _) = compute_merkle_root(&V1Hasher, &txids);
		root
	};
	Block {
		header: BlockHeader::v1(1, Hash256::ZERO, merkle_root, 1_313_457_620, 0x1d00_ffff, 0),
		transactions: txs,
	}
}

/// Builds a minimal valid V2 block with the given transactions
///
/// Uses a zero merkle root for empty transaction lists (check_block will
/// reject them before merkle validity matters)
fn make_v2_block(txs: Vec<Transaction>) -> Block {
	let merkle_root = if txs.is_empty() {
		Hash256::ZERO
	} else {
		let txids: Vec<Hash256> = txs.iter().map(|tx| tx.txid()).collect();
		let (root, _) = compute_merkle_root(&V2Hasher, &txids);
		root
	};
	Block {
		header: BlockHeader::v2(
			V2_BLOCK_VERSION,
			Hash256::ZERO,
			merkle_root,
			1_700_000_000,
			0x2100_ffff,
			0,
			1,
			Hash256::ZERO,
			Hash256::ZERO,
			Hash256::ZERO,
			0,
		),
		transactions: txs,
	}
}

// ---------------------------------------------------------------------------
// V1 tests
// ---------------------------------------------------------------------------

#[test]
fn v1_empty_block_rejected() {
	let profile = ConsensusProfile::v1();
	let block = make_v1_block(vec![]);
	let err = profile.block_rules.check_block(&block).unwrap_err();
	assert!(err.to_string().contains("no transactions"), "unexpected: {err}");
}

#[test]
fn v1_first_tx_not_coinbase_rejected() {
	let profile = ConsensusProfile::v1();
	let block = make_v1_block(vec![v1_non_coinbase()]);
	let err = profile.block_rules.check_block(&block).unwrap_err();
	assert!(
		err.to_string().contains("first transaction is not coinbase"),
		"unexpected: {err}"
	);
}

#[test]
fn v1_second_coinbase_rejected() {
	let profile = ConsensusProfile::v1();
	let block = make_v1_block(vec![v1_coinbase(), v1_coinbase()]);
	let err = profile.block_rules.check_block(&block).unwrap_err();
	assert!(err.to_string().contains("multiple coinbase"), "unexpected: {err}");
}

#[test]
fn v1_block_exceeding_max_weight_rejected() {
	// script_sig of 1_000_001 bytes -> serialized size > 1MB -> weight > 4M
	let big_coinbase = Transaction::v1(
		1,
		vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig: vec![0u8; 1_000_001],
			sequence: 0xFFFF_FFFF,
		}],
		vec![TxOut {
			value: 50_0000_0000,
			output_type: 0,
			script_pubkey: vec![0x76, 0xa9],
		}],
		0,
	);
	let profile = ConsensusProfile::v1();
	let block = make_v1_block(vec![big_coinbase]);
	let err = profile.block_rules.check_block(&block).unwrap_err();
	assert!(err.to_string().contains("weight"), "unexpected: {err}");
}

// ---------------------------------------------------------------------------
// V2 tests
// ---------------------------------------------------------------------------

#[test]
fn v2_empty_block_rejected() {
	let profile = ConsensusProfile::v2();
	let block = make_v2_block(vec![]);
	let err = profile.block_rules.check_block(&block).unwrap_err();
	assert!(err.to_string().contains("no transactions"), "unexpected: {err}");
}

#[test]
fn v2_first_tx_not_coinbase_rejected() {
	let profile = ConsensusProfile::v2();
	let block = make_v2_block(vec![v2_non_coinbase()]);
	let err = profile.block_rules.check_block(&block).unwrap_err();
	assert!(
		err.to_string().contains("first transaction is not coinbase"),
		"unexpected: {err}"
	);
}

#[test]
fn v2_second_coinbase_rejected() {
	let profile = ConsensusProfile::v2();
	let block = make_v2_block(vec![v2_coinbase(), v2_coinbase()]);
	let err = profile.block_rules.check_block(&block).unwrap_err();
	assert!(err.to_string().contains("multiple coinbase"), "unexpected: {err}");
}

#[test]
fn v2_block_exceeding_max_size_rejected() {
	// script_sig of 8_000_001 bytes -> serialized size > 8MB
	let big_coinbase = Transaction::V2(V2Transaction {
		version: 2,
		max_fee_cpu: u32::MAX,
		max_fee_storage: u32::MAX,
		max_fee_bandwidth: u32::MAX,
		priority_fee_rate: 0,
		vin: vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig: vec![0u8; 8_000_001],
			sequence: 0xFFFF_FFFF,
		}],
		vout: vec![TxOut {
			value: 200_000_000,
			output_type: 0,
			script_pubkey: vec![0x76, 0xa9],
		}],
		data_inputs: vec![],
		locktime: 0,
	});
	let profile = ConsensusProfile::v2();
	let block = make_v2_block(vec![big_coinbase]);
	let err = profile.block_rules.check_block(&block).unwrap_err();
	assert!(err.to_string().contains("size"), "unexpected: {err}");
}

// ---------------------------------------------------------------------------
// Fork-aware mixed version tests
// ---------------------------------------------------------------------------

#[test]
fn v1_tx_inside_v2_block_rejected() {
	// Fork at height 1: any V2 header block must contain only V2 transactions
	let params = ConsensusParams {
		v2_fork_height: 1,
		..ConsensusParams::testing()
	};
	let profile = ConsensusProfile::fork(&params);

	// V2 block header with a V1 coinbase transaction
	let txs = vec![v1_coinbase()];
	let txids: Vec<Hash256> = txs.iter().map(|tx| tx.txid()).collect();
	let (merkle_root, _) = compute_merkle_root(&V1Hasher, &txids);
	let block = Block {
		header: BlockHeader::v2(
			V2_BLOCK_VERSION,
			Hash256::ZERO,
			merkle_root,
			1_700_000_000,
			0x2100_ffff,
			0,
			1,
			Hash256::ZERO,
			Hash256::ZERO,
			Hash256::ZERO,
			0,
		),
		transactions: txs,
	};

	let err = profile.block_rules.check_block(&block).unwrap_err();
	assert!(
		err.to_string().contains("v1 transaction") || err.to_string().contains("post-fork"),
		"unexpected: {err}"
	);
}

#[test]
fn v2_tx_inside_v1_block_rejected() {
	// Fork at height 100: any V1 header block must contain only V1 transactions
	let params = ConsensusParams {
		v2_fork_height: 100,
		..ConsensusParams::testing()
	};
	let profile = ConsensusProfile::fork(&params);

	// V1 block header with a V2 coinbase transaction
	let txs = vec![v2_coinbase()];
	let txids: Vec<Hash256> = txs.iter().map(|tx| tx.txid()).collect();
	let (merkle_root, _) = compute_merkle_root(&V2Hasher, &txids);
	let block = Block {
		header: BlockHeader::v1(1, Hash256::ZERO, merkle_root, 1_313_457_620, 0x1d00_ffff, 0),
		transactions: txs,
	};

	let err = profile.block_rules.check_block(&block).unwrap_err();
	assert!(
		err.to_string().contains("v2 transaction") || err.to_string().contains("pre-fork"),
		"unexpected: {err}"
	);
}
