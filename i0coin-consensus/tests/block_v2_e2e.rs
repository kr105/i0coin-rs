// SPDX-License-Identifier: Apache-2.0

//! End-to-end V2 block assembly and validation
//!
//! Builds a complete v2 block from scratch (coinbase tx, BLAKE3 merkle root,
//! 256-byte header) and validates it through every layer of the consensus
//! pipeline. This is the first time the entire v2 stack runs top-to-bottom

// Tests use unwrap/indexing/arithmetic for brevity since panics are the intended failure mode
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use i0coin_consensus::consensus::v2::block_rules::{
	V2BlockRules, check_block, check_block_context, check_transaction, encode_script_height,
};
use i0coin_consensus::consensus::v2::hash::V2Hasher;
use i0coin_consensus::consensus::v2::pow::V2Pow;
use i0coin_consensus::consensus::v2::subsidy::TAIL_EMISSION;
use i0coin_consensus::consensus::{BlockRules, ConsensusProfile, Hasher, PowValidator, V2_BLOCK_VERSION};
use i0coin_consensus::types::block::{Block, BlockHeader, compute_merkle_root};
use i0coin_consensus::types::hash::Hash256;
use i0coin_consensus::types::transaction::{OutPoint, Transaction, TxIn, TxOut, V2Transaction};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Creates a v2 coinbase transaction for the given height
fn v2_coinbase(height: u32) -> Transaction {
	let mut script_sig = encode_script_height(height);
	while script_sig.len() < 2 {
		script_sig.push(0x00);
	}

	Transaction::V2(V2Transaction {
		version: 2,
		max_fee_cpu: u32::MAX,
		max_fee_storage: u32::MAX,
		max_fee_bandwidth: u32::MAX,
		priority_fee_rate: 0,
		vin: vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig,
			sequence: 0xFFFF_FFFF,
		}],
		vout: vec![TxOut {
			value: TAIL_EMISSION,
			output_type: 0,
			script_pubkey: vec![0x76, 0xa9, 0x14, 0x01, 0x02, 0x03],
		}],
		data_inputs: vec![],
		locktime: 0,
	})
}

/// Assembles a complete v2 block with a single coinbase transaction.
///
/// Uses the easiest possible `PoW` target (`0x2100ffff`) so the block
/// passes validation without actual mining
fn assemble_v2_block(height: u32, prev_hash: Hash256, timestamp: u32) -> Block {
	let coinbase = v2_coinbase(height);
	let txids = vec![coinbase.txid()];
	let (merkle_root, _) = compute_merkle_root(&V2Hasher, &txids);

	// 0x2100ffff decodes to the maximum target (easiest difficulty)
	let bits = 0x2100_ffff;

	let header = BlockHeader::v2(
		V2_BLOCK_VERSION,
		prev_hash,
		merkle_root,
		timestamp,
		bits,
		0, // nonce
		height,
		Hash256::ZERO, // hash_history_root (placeholder)
		Hash256::ZERO, // hash_utxo_commitment (placeholder)
		Hash256::ZERO, // hash_filter_root (placeholder)
		0,             // signal_bits
	);

	Block {
		header,
		transactions: vec![coinbase],
	}
}

// ---------------------------------------------------------------------------
// E2E: full v2 block passes all validation layers
// ---------------------------------------------------------------------------

#[test]
fn v2_block_passes_full_validation() {
	let block = assemble_v2_block(1000, Hash256::from_bytes([0x11; 32]), 1_700_000_100);

	// Layer 1: transaction validation
	for tx in &block.transactions {
		check_transaction(tx).unwrap();
	}

	// Layer 2: structural block validation
	check_block(&block).unwrap();

	// Layer 3: contextual validation (timestamp, height, coinbase)
	let mtp = 1_700_000_000;
	let adjusted_time = 1_700_000_200;
	check_block_context(&block, 1000, mtp, adjusted_time).unwrap();

	// Layer 4: PoW validation
	V2Pow.check_proof_of_work(&block.header).unwrap();

	// Layer 5: merkle root verification
	let txids: Vec<Hash256> = block.transactions.iter().map(Transaction::txid).collect();
	let (computed_merkle, mutated) = compute_merkle_root(&V2Hasher, &txids);
	assert!(!mutated);
	assert_eq!(computed_merkle, block.header.merkle_root());
}

#[test]
fn v2_block_uses_blake3_not_sha256d() {
	let block = assemble_v2_block(1, Hash256::ZERO, 1_700_000_100);
	let txid = block.transactions[0].txid();

	// V2 txid uses BLAKE3
	let expected_txid = Hash256::from_bytes(*blake3::hash(&block.transactions[0].to_bytes()).as_bytes());
	assert_eq!(txid, expected_txid);

	// V2 merkle root uses BLAKE3 (single tx = txid)
	assert_eq!(block.header.merkle_root(), txid);

	// V2 block hash uses BLAKE3
	let block_hash = V2Hasher.block_hash(&block.header.to_bytes());
	let expected_hash = Hash256::from_bytes(*blake3::hash(&block.header.to_bytes()).as_bytes());
	assert_eq!(block_hash, expected_hash);
}

// ---------------------------------------------------------------------------
// V2 block validation: rejection tests
// ---------------------------------------------------------------------------

#[test]
fn v2_rejects_empty_transactions() {
	let block = Block {
		header: BlockHeader::v2(
			V2_BLOCK_VERSION,
			Hash256::ZERO,
			Hash256::ZERO,
			0,
			0x2100_ffff,
			0,
			0,
			Hash256::ZERO,
			Hash256::ZERO,
			Hash256::ZERO,
			0,
		),
		transactions: vec![],
	};
	assert!(check_block(&block).is_err());
}

#[test]
fn v2_rejects_no_coinbase() {
	// Regular tx in first position
	let tx = Transaction::V2(V2Transaction {
		version: 2,
		max_fee_cpu: 0,
		max_fee_storage: 0,
		max_fee_bandwidth: 0,
		priority_fee_rate: 0,
		vin: vec![TxIn {
			prev_output: OutPoint {
				txid: Hash256::from_bytes([0xaa; 32]),
				index: 0,
			},
			script_sig: vec![],
			sequence: 0,
		}],
		vout: vec![TxOut {
			value: 100,
			output_type: 0,
			script_pubkey: vec![0x51],
		}],
		data_inputs: vec![],
		locktime: 0,
	});

	let block = Block {
		header: BlockHeader::v2(
			V2_BLOCK_VERSION,
			Hash256::ZERO,
			Hash256::ZERO,
			0,
			0x2100_ffff,
			0,
			0,
			Hash256::ZERO,
			Hash256::ZERO,
			Hash256::ZERO,
			0,
		),
		transactions: vec![tx],
	};
	let err = check_block(&block).unwrap_err();
	assert!(err.to_string().contains("coinbase"), "{err}");
}

#[test]
fn v2_rejects_timestamp_before_mtp() {
	let block = assemble_v2_block(100, Hash256::ZERO, 999);
	let err = check_block_context(&block, 100, 1000, 2000).unwrap_err();
	assert!(err.to_string().contains("time-too-old"), "{err}");
}

#[test]
fn v2_rejects_timestamp_too_far_future() {
	let block = assemble_v2_block(100, Hash256::ZERO, 2301);
	let err = check_block_context(&block, 100, 1000, 2000).unwrap_err();
	assert!(err.to_string().contains("time-too-new"), "{err}");
}

#[test]
fn v2_accepts_timestamp_at_ftl_boundary() {
	// FTL is 300s for v2
	let block = assemble_v2_block(100, Hash256::ZERO, 2300);
	assert!(check_block_context(&block, 100, 1000, 2000).is_ok());
}

#[test]
fn v2_rejects_height_mismatch() {
	// Block header says height 1000, but we validate at height 999
	let block = assemble_v2_block(1000, Hash256::ZERO, 1_700_000_100);
	let err = check_block_context(&block, 999, 1_700_000_000, 1_700_000_200).unwrap_err();
	assert!(err.to_string().contains("height"), "{err}");
}

#[test]
fn v2_rejects_wrong_coinbase_height() {
	// Coinbase encodes height 500, but block is at height 1000
	let mut block = assemble_v2_block(500, Hash256::ZERO, 1_700_000_100);
	// Swap the header to claim height 1000
	block.header = BlockHeader::v2(
		V2_BLOCK_VERSION,
		Hash256::ZERO,
		block.header.merkle_root(),
		1_700_000_100,
		0x2100_ffff,
		0,
		1000,
		Hash256::ZERO,
		Hash256::ZERO,
		Hash256::ZERO,
		0,
	);
	let err = check_block_context(&block, 1000, 1_700_000_000, 1_700_000_200).unwrap_err();
	assert!(err.to_string().contains("height"), "{err}");
}

#[test]
fn v2_rejects_excessive_coinbase_value() {
	let mut block = assemble_v2_block(100, Hash256::ZERO, 1_700_000_100);
	// Tamper with coinbase output value
	if let Transaction::V2(ref mut tx) = block.transactions[0] {
		tx.vout[0].value = TAIL_EMISSION + 1000 * 100_000_000 + 1;
	}
	let err = check_block_context(&block, 100, 1_700_000_000, 1_700_000_200).unwrap_err();
	assert!(err.to_string().contains("coinbase"), "{err}");
}

#[test]
fn v2_rejects_negative_output_value() {
	let tx = Transaction::V2(V2Transaction {
		version: 2,
		max_fee_cpu: 0,
		max_fee_storage: 0,
		max_fee_bandwidth: 0,
		priority_fee_rate: 0,
		vin: vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig: vec![0x01, 0x00],
			sequence: 0,
		}],
		vout: vec![TxOut {
			value: -1,
			output_type: 0,
			script_pubkey: vec![0x51],
		}],
		data_inputs: vec![],
		locktime: 0,
	});
	let err = check_transaction(&tx).unwrap_err();
	assert!(err.to_string().contains("negative"), "{err}");
}

#[test]
fn v2_rejects_v1_transaction_variant() {
	let tx = Transaction::v1(
		1,
		vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig: vec![0x01, 0x00],
			sequence: 0xFFFF_FFFF,
		}],
		vec![TxOut {
			value: 1,
			output_type: 0,
			script_pubkey: vec![0x51],
		}],
		0,
	);
	let err = check_transaction(&tx).unwrap_err();
	assert!(err.to_string().contains("requires v2"), "{err}");
}

#[test]
fn v2_rejects_duplicate_inputs() {
	let outpoint = OutPoint {
		txid: Hash256::from_bytes([0xaa; 32]),
		index: 0,
	};
	let tx = Transaction::V2(V2Transaction {
		version: 2,
		max_fee_cpu: 0,
		max_fee_storage: 0,
		max_fee_bandwidth: 0,
		priority_fee_rate: 0,
		vin: vec![
			TxIn {
				prev_output: outpoint.clone(),
				script_sig: vec![],
				sequence: 0,
			},
			TxIn {
				prev_output: outpoint,
				script_sig: vec![],
				sequence: 0,
			},
		],
		vout: vec![TxOut {
			value: 100,
			output_type: 0,
			script_pubkey: vec![0x51],
		}],
		data_inputs: vec![],
		locktime: 0,
	});
	let err = check_transaction(&tx).unwrap_err();
	assert!(err.to_string().contains("duplicate"), "{err}");
}

// ---------------------------------------------------------------------------
// ConsensusProfile integration
// ---------------------------------------------------------------------------

#[test]
fn v2_profile_builds_successfully() {
	let profile = ConsensusProfile::v2();

	// Verify each component is the V2 implementation
	let block = assemble_v2_block(1, Hash256::ZERO, 1_700_000_100);

	// Block rules work
	profile.block_rules.check_block(&block).unwrap();

	// Subsidy is tail emission
	assert_eq!(profile.subsidy.block_subsidy(0), TAIL_EMISSION);
	assert_eq!(profile.subsidy.block_subsidy(u32::MAX), TAIL_EMISSION);

	// Hasher uses BLAKE3
	let test_data = b"test";
	let hash = V2Hasher.block_hash(test_data);
	let expected = Hash256::from_bytes(*blake3::hash(test_data).as_bytes());
	assert_eq!(hash, expected);

	// PoW validates
	profile.pow.check_proof_of_work(&block.header).unwrap();
}

#[test]
fn v2_profile_block_rules_via_trait() {
	let profile = ConsensusProfile::v2();
	let block = assemble_v2_block(500, Hash256::from_bytes([0x22; 32]), 1_700_000_100);

	// Full validation through trait objects
	profile.block_rules.check_block(&block).unwrap();
	profile
		.block_rules
		.check_block_context(&block, 500, 1_700_000_000, 1_700_000_200)
		.unwrap();
}

// ---------------------------------------------------------------------------
// PoW-specific tests
// ---------------------------------------------------------------------------

#[test]
fn v2_pow_rejects_hard_target() {
	// Use a very hard target where the hash won't meet it
	let block = Block {
		header: BlockHeader::v2(
			V2_BLOCK_VERSION,
			Hash256::ZERO,
			Hash256::ZERO,
			1_700_000_000,
			0x0100_0001, // extremely hard target
			0,
			0,
			Hash256::ZERO,
			Hash256::ZERO,
			Hash256::ZERO,
			0,
		),
		transactions: vec![v2_coinbase(0)],
	};
	assert!(V2Pow.check_proof_of_work(&block.header).is_err());
}

#[test]
fn v2_pow_rejects_zero_target() {
	let block = Block {
		header: BlockHeader::v2(
			V2_BLOCK_VERSION,
			Hash256::ZERO,
			Hash256::ZERO,
			0,
			0,
			0,
			0,
			Hash256::ZERO,
			Hash256::ZERO,
			Hash256::ZERO,
			0,
		),
		transactions: vec![v2_coinbase(0)],
	};
	let err = V2Pow.check_proof_of_work(&block.header).unwrap_err();
	assert!(err.to_string().contains("zero"), "{err}");
}

// ---------------------------------------------------------------------------
// MTP tests
// ---------------------------------------------------------------------------

struct MockChain {
	headers: Vec<(u32, u32)>,
}

impl i0coin_consensus::consensus::ChainLookup for MockChain {
	fn header_at(&self, height: u32) -> Option<(u32, u32)> {
		self.headers.get(height as usize).copied()
	}
}

#[test]
fn v2_mtp_same_as_v1() {
	// MTP algorithm is the same -- 11-block window, sorted median
	let timestamps: Vec<u32> = (0..11).map(|i| (i + 1) * 100).collect();
	let chain = MockChain {
		headers: timestamps.iter().map(|&ts| (ts, 0x1d00_ffff)).collect(),
	};
	let rules = V2BlockRules;
	assert_eq!(rules.compute_median_time_past(&chain, 10), Some(600));
}

// ---------------------------------------------------------------------------
// MAX_OUTPUT_VALUE tests (security audit fix #2)
// ---------------------------------------------------------------------------

#[test]
fn reject_v2_output_exceeds_max_output_value() {
	use i0coin_consensus::consensus::v2::block_rules::MAX_OUTPUT_VALUE;

	let tx = Transaction::V2(V2Transaction {
		version: 2,
		max_fee_cpu: u32::MAX,
		max_fee_storage: u32::MAX,
		max_fee_bandwidth: u32::MAX,
		priority_fee_rate: 0,
		vin: vec![TxIn {
			prev_output: OutPoint {
				txid: Hash256::from_bytes([1u8; 32]),
				index: 0,
			},
			script_sig: vec![0x00],
			sequence: 0xFFFF_FFFF,
		}],
		vout: vec![TxOut {
			value: MAX_OUTPUT_VALUE + 1,
			output_type: 0,
			script_pubkey: vec![0x76, 0xa9],
		}],
		data_inputs: vec![],
		locktime: 0,
	});
	let err = check_transaction(&tx).unwrap_err();
	assert!(err.to_string().contains("MAX_OUTPUT_VALUE"), "{err}");
}

#[test]
fn accept_v2_output_at_max_output_value() {
	use i0coin_consensus::consensus::v2::block_rules::MAX_OUTPUT_VALUE;

	let tx = Transaction::V2(V2Transaction {
		version: 2,
		max_fee_cpu: u32::MAX,
		max_fee_storage: u32::MAX,
		max_fee_bandwidth: u32::MAX,
		priority_fee_rate: 0,
		vin: vec![TxIn {
			prev_output: OutPoint {
				txid: Hash256::from_bytes([1u8; 32]),
				index: 0,
			},
			script_sig: vec![0x00],
			sequence: 0xFFFF_FFFF,
		}],
		vout: vec![TxOut {
			value: MAX_OUTPUT_VALUE,
			output_type: 0,
			script_pubkey: vec![0x76, 0xa9],
		}],
		data_inputs: vec![],
		locktime: 0,
	});
	assert!(check_transaction(&tx).is_ok());
}
