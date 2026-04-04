// SPDX-License-Identifier: Apache-2.0

// Tests use unwrap/indexing for brevity since panics are the intended failure mode
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use i0coin_consensus::auxpow::AuxPow;
use i0coin_consensus::consensus::v1::hash::V1Hasher;
use i0coin_consensus::types::{
	block::{Block, BlockHeader, HEADER_SIZE, HeaderCore, V1Header, compute_merkle_root},
	hash::{Hash256, double_sha256},
	transaction::{OutPoint, Transaction, TxIn, TxOut},
};

/// Builds the i0coin mainnet genesis block header from known parameters
const fn i0coin_genesis_header() -> BlockHeader {
	// Mainnet genesis: nTime=1387838302, nNonce=588050, nBits=0x1e0ffff0, nVersion=1
	// merkle root: 4007a33db5d9cdf2aab117335eb8431c8d13fb86e0214031fdaebe69a0f29cf7

	// merkle root in wire order (reverse of display hex)
	let merkle_bytes: [u8; 32] = [
		0x34, 0x40, 0x86, 0x68, 0xaa, 0xec, 0x36, 0x93, 0x0e, 0xe2, 0x79, 0x03, 0x80, 0x52, 0xa8, 0x80, 0x5b, 0x96,
		0x8d, 0x34, 0x15, 0xf8, 0x00, 0xfd, 0x66, 0xef, 0xc2, 0xe5, 0xf8, 0xc5, 0x4f, 0x76,
	];

	BlockHeader::v1(
		1,
		Hash256::ZERO,
		Hash256::from_bytes(merkle_bytes),
		1_313_457_620,
		0x1d00_ffff,
		2_831_549_010,
	)
}

#[test]
fn block_header_roundtrip() {
	let header = i0coin_genesis_header();
	let bytes = header.to_bytes();
	let decoded = BlockHeader::from_bytes(&bytes).unwrap();

	assert_eq!(decoded.version(), header.version());
	assert_eq!(decoded.prev_hash(), header.prev_hash());
	assert_eq!(decoded.merkle_root(), header.merkle_root());
	assert_eq!(decoded.timestamp(), header.timestamp());
	assert_eq!(decoded.bits(), header.bits());
	assert_eq!(decoded.nonce(), header.nonce());
}

#[test]
fn block_header_size_is_80() {
	let header = i0coin_genesis_header();
	assert_eq!(header.to_bytes().len(), HEADER_SIZE);
}

#[test]
fn block_header_rejects_short_input() {
	let bytes = [0u8; 79];
	assert!(BlockHeader::from_bytes(&bytes).is_err());
}

#[test]
fn block_header_hash_deterministic() {
	let header = i0coin_genesis_header();
	let h1 = header.block_hash();
	let h2 = header.block_hash();
	assert_eq!(h1, h2);
}

#[test]
fn block_header_i0coin_genesis() {
	let header = i0coin_genesis_header();
	let hash = header.block_hash();
	// Known mainnet genesis hash (display order, reversed from wire)
	assert_eq!(
		hash.to_string(),
		"00000000de13b7f748fb214e3f9c284fe6a57e1559fee545bfe473f72599c0d1"
	);
}

// --- Block and merkle root tests ---

fn coinbase_tx() -> Transaction {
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
			script_pubkey: vec![0x76, 0xa9, 0x14, 0x01, 0x02, 0x03],
		}],
		0,
	)
}

/// Serializes a block (header + varint `tx_count` + transactions) to bytes
fn serialize_block(header: &BlockHeader, txs: &[Transaction]) -> Vec<u8> {
	let mut bytes = header.to_bytes();
	// tx count as varint -- test blocks always have < 253 txs
	#[allow(clippy::cast_possible_truncation)]
	bytes.push(txs.len() as u8);
	for tx in txs {
		bytes.extend_from_slice(&tx.to_bytes());
	}
	bytes
}

#[test]
fn block_from_bytes_single_tx() {
	let cb = coinbase_tx();
	let (merkle, _) = compute_merkle_root(&V1Hasher, &[cb.txid()]);
	let header = BlockHeader::v1(1, Hash256::ZERO, merkle, 1_000_000, 0x1d00_ffff, 42);
	let bytes = serialize_block(&header, &[cb]);
	let block = Block::from_bytes(&bytes).unwrap();

	assert_eq!(block.header.version(), 1);
	assert_eq!(block.header.merkle_root(), merkle);
	assert_eq!(block.transactions.len(), 1);
	assert_eq!(block.transactions[0].version(), 1);
	assert_eq!(block.transactions[0].vin()[0].prev_output.txid, Hash256::ZERO);
}

#[test]
fn compute_merkle_root_single_tx() {
	let txid = Hash256::from_bytes([0xAA; 32]);
	let (root, mutated) = compute_merkle_root(&V1Hasher, &[txid]);
	assert_eq!(root, txid);
	assert!(!mutated);
}

#[test]
fn compute_merkle_root_two_txs() {
	let tx1 = Hash256::from_bytes([0x01; 32]);
	let tx2 = Hash256::from_bytes([0x02; 32]);

	let mut combined = Vec::with_capacity(64);
	combined.extend_from_slice(tx1.as_bytes());
	combined.extend_from_slice(tx2.as_bytes());
	let expected = double_sha256(&combined);

	let (root, mutated) = compute_merkle_root(&V1Hasher, &[tx1, tx2]);
	assert_eq!(root, expected);
	assert!(!mutated);
}

#[test]
fn compute_merkle_root_odd_duplicates_last() {
	let tx1 = Hash256::from_bytes([0x01; 32]);
	let tx2 = Hash256::from_bytes([0x02; 32]);
	let tx3 = Hash256::from_bytes([0x03; 32]);

	// Level 1: hash(tx1||tx2), hash(tx3||tx3)
	let mut pair_12 = Vec::with_capacity(64);
	pair_12.extend_from_slice(tx1.as_bytes());
	pair_12.extend_from_slice(tx2.as_bytes());
	let h12 = double_sha256(&pair_12);

	let mut pair_33 = Vec::with_capacity(64);
	pair_33.extend_from_slice(tx3.as_bytes());
	pair_33.extend_from_slice(tx3.as_bytes());
	let h33 = double_sha256(&pair_33);

	// Level 2: hash(h12||h33)
	let mut pair_final = Vec::with_capacity(64);
	pair_final.extend_from_slice(h12.as_bytes());
	pair_final.extend_from_slice(h33.as_bytes());
	let expected = double_sha256(&pair_final);

	let (root, mutated) = compute_merkle_root(&V1Hasher, &[tx1, tx2, tx3]);
	assert_eq!(root, expected);
	assert!(!mutated);
}

#[test]
fn block_validates_merkle_root() {
	let cb = coinbase_tx();
	let (correct_merkle, _) = compute_merkle_root(&V1Hasher, &[cb.txid()]);

	// Build block with wrong merkle root
	let bad_header = BlockHeader::v1(
		1,
		Hash256::ZERO,
		Hash256::from_bytes([0xFF; 32]),
		1_000_000,
		0x1d00_ffff,
		42,
	);
	let bytes = serialize_block(&bad_header, std::slice::from_ref(&cb));
	let result = Block::from_bytes_and_validate(&bytes);
	assert!(result.is_err(), "should reject block with wrong merkle root");

	// Build block with correct merkle root
	let good_header = BlockHeader::v1(1, Hash256::ZERO, correct_merkle, 1_000_000, 0x1d00_ffff, 42);
	let bytes = serialize_block(&good_header, std::slice::from_ref(&cb));
	let block = Block::from_bytes_and_validate(&bytes).unwrap();
	assert_eq!(block.header.merkle_root(), correct_merkle);
}

#[test]
fn block_from_bytes_zero_txs() {
	let header = BlockHeader::v1(1, Hash256::ZERO, Hash256::ZERO, 1_000_000, 0x1d00_ffff, 42);
	let mut bytes = header.to_bytes();
	bytes.push(0x00); // varint tx_count = 0
	let block = Block::from_bytes(&bytes).unwrap();
	assert!(block.transactions.is_empty());
}

#[test]
fn block_rejects_excessive_tx_count() {
	let header = BlockHeader::v1(1, Hash256::ZERO, Hash256::ZERO, 1_000_000, 0x1d00_ffff, 42);
	let mut bytes = header.to_bytes();
	// Encode varint 100_001 (0x186A1) using 5-byte varint format (0xFE prefix + u32)
	bytes.push(0xFE);
	bytes.extend_from_slice(&100_001u32.to_le_bytes());
	// No actual tx data follows -- should fail on count check
	let result = Block::from_bytes(&bytes);
	assert!(result.is_err());
}

#[test]
fn block_rejects_duplicate_final_tx() {
	let cb = coinbase_tx();
	let txs = [cb.clone(), cb];
	// The merkle root of [tx, tx] is hash(tx||tx) which is a valid merkle tree,
	// but CVE-2012-2459 means we must reject duplicate final txids
	let txids: Vec<Hash256> = txs.iter().map(Transaction::txid).collect();
	let (merkle, _) = compute_merkle_root(&V1Hasher, &txids);

	let header = BlockHeader::v1(1, Hash256::ZERO, merkle, 1_000_000, 0x1d00_ffff, 42);
	let bytes = serialize_block(&header, &txs);
	let result = Block::from_bytes_and_validate(&bytes);
	assert!(result.is_err());
	let err_msg = result.unwrap_err().to_string();
	assert!(
		err_msg.contains("CVE-2012-2459"),
		"error should mention CVE-2012-2459, got: {err_msg}"
	);
}

#[test]
#[allow(clippy::many_single_char_names)] // single-letter names match the mathematical notation in the comment
fn merkle_mutation_detected_at_inner_level() {
	// CVE-2012-2459: duplicate subtrees at an inner tree level must be detected.
	// [A, B, C, D, E, F] and [A, B, C, D, E, F, E, F] produce the same root
	// because level 1 gets [H(AB), H(CD), H(EF), H(EF)] in both cases.
	// The leaf-level check alone misses this -- the inner-level pair check catches it
	let a = Hash256::from_bytes([0x01; 32]);
	let b = Hash256::from_bytes([0x02; 32]);
	let c = Hash256::from_bytes([0x03; 32]);
	let d = Hash256::from_bytes([0x04; 32]);
	let e = Hash256::from_bytes([0x05; 32]);
	let f = Hash256::from_bytes([0x06; 32]);

	let (root_short, mutated_short) = compute_merkle_root(&V1Hasher, &[a, b, c, d, e, f]);
	assert!(!mutated_short, "original 6-tx tree should not be mutated");

	// The mutated version: duplicate the last two txs
	let (root_long, mutated_long) = compute_merkle_root(&V1Hasher, &[a, b, c, d, e, f, e, f]);
	assert!(
		mutated_long,
		"8-tx tree with duplicate trailing pair must be detected as mutated"
	);

	// Both produce the same root (the attack vector)
	assert_eq!(root_short, root_long, "mutated tree must produce same root as original");
}

#[test]
fn v1_block_rejects_trailing_junk() {
	let cb = coinbase_tx();
	let (merkle, _) = compute_merkle_root(&V1Hasher, &[cb.txid()]);
	let header = BlockHeader::v1(1, Hash256::ZERO, merkle, 1_000_000, 0x1d00_ffff, 42);
	let mut bytes = serialize_block(&header, &[cb]);
	bytes.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
	let result = Block::from_bytes(&bytes);
	assert!(result.is_err(), "should reject block with trailing bytes");
	let err_msg = result.unwrap_err().to_string();
	assert!(
		err_msg.contains("trailing"),
		"error should mention trailing, got: {err_msg}"
	);
}

#[test]
fn v1_block_exact_bytes_accepted() {
	let cb = coinbase_tx();
	let (merkle, _) = compute_merkle_root(&V1Hasher, &[cb.txid()]);
	let header = BlockHeader::v1(1, Hash256::ZERO, merkle, 1_000_000, 0x1d00_ffff, 42);
	let bytes = serialize_block(&header, &[cb]);
	let result = Block::from_bytes(&bytes);
	assert!(result.is_ok(), "exact bytes should be accepted");
}

// --- serialized_size tests ---

fn make_test_auxpow() -> AuxPow {
	let coinbase_tx = Transaction::v1(
		1,
		vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig: vec![0x04, 0xff, 0xff, 0x00, 0x1d],
			sequence: 0xFFFF_FFFF,
		}],
		vec![TxOut {
			value: 5_000_000_000,
			output_type: 0,
			script_pubkey: vec![0x76, 0xa9, 0x14],
		}],
		0,
	);

	let parent_header = BlockHeader::v1(1, Hash256::ZERO, Hash256::ZERO, 1_600_000_000, 0x1d00_ffff, 12345);

	AuxPow {
		coinbase_tx,
		parent_block_hash: Hash256::ZERO,
		coinbase_branch: vec![Hash256::ZERO, Hash256::ZERO],
		coinbase_index: 0,
		chain_branch: vec![Hash256::ZERO],
		chain_index: 0,
		parent_header,
	}
}

#[test]
fn serialized_size_matches_to_bytes_v1_no_auxpow() {
	let cb = coinbase_tx();
	let (merkle, _) = compute_merkle_root(&V1Hasher, &[cb.txid()]);
	let header = BlockHeader::v1(1, Hash256::ZERO, merkle, 1_000_000, 0x1d00_ffff, 42);
	let block = Block {
		header,
		transactions: vec![cb],
	};
	assert_eq!(block.serialized_size(), block.to_bytes().len() as u64);
}

#[test]
fn serialized_size_matches_to_bytes_v1_with_auxpow() {
	let cb = coinbase_tx();
	let (merkle, _) = compute_merkle_root(&V1Hasher, &[cb.txid()]);
	let auxpow = make_test_auxpow();
	let header = BlockHeader::V1(V1Header {
		core: HeaderCore {
			// version & 0x100 signals auxpow; chain ID 2 (i0coin)
			version: 0x0002_0100,
			prev_hash: Hash256::ZERO,
			merkle_root: merkle,
			timestamp: 1_000_000,
			bits: 0x1d00_ffff,
			nonce: 42,
		},
		auxpow: Some(Box::new(auxpow)),
	});
	let block = Block {
		header,
		transactions: vec![cb],
	};
	assert_eq!(block.serialized_size(), block.to_bytes().len() as u64);
}

#[test]
fn serialized_size_no_auxpow_matches_header_size() {
	// Without AuxPoW the header portion should be exactly HEADER_SIZE (80) bytes
	let cb = coinbase_tx();
	let header = BlockHeader::v1(1, Hash256::ZERO, Hash256::ZERO, 0, 0x1d00_ffff, 0);
	let block = Block {
		header,
		transactions: vec![cb],
	};
	let size = block.serialized_size();
	let wire_len = block.to_bytes().len() as u64;
	assert_eq!(size, wire_len);
	// Header contributes exactly 80 bytes in the no-auxpow case
	assert!(size >= HEADER_SIZE as u64);
}
