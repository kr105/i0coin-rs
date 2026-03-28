// SPDX-License-Identifier: Apache-2.0

// Tests use unwrap/indexing for brevity since panics are the intended failure mode
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use i0coin_consensus::consensus::Hasher;
use i0coin_consensus::consensus::v1::hash::V1Hasher;
use i0coin_consensus::consensus::v2::hash::V2Hasher;
use i0coin_consensus::types::block::compute_merkle_root;
use i0coin_consensus::types::hash::Hash256;

// ---------------------------------------------------------------------------
// V2 Merkle tree uses BLAKE3
// ---------------------------------------------------------------------------

#[test]
fn v2_single_tx_returns_txid() {
	let txid = Hash256::from_bytes([0xAA; 32]);
	let (root, mutated) = compute_merkle_root(&V2Hasher, &[txid]);
	assert_eq!(root, txid);
	assert!(!mutated);
}

#[test]
fn v2_two_txs_uses_blake3() {
	let tx1 = Hash256::from_bytes([0x01; 32]);
	let tx2 = Hash256::from_bytes([0x02; 32]);

	let expected = V2Hasher.merkle_pair(&tx1, &tx2);

	let (root, mutated) = compute_merkle_root(&V2Hasher, &[tx1, tx2]);
	assert_eq!(root, expected);
	assert!(!mutated);
}

#[test]
fn v2_odd_count_duplicates_last() {
	let tx1 = Hash256::from_bytes([0x01; 32]);
	let tx2 = Hash256::from_bytes([0x02; 32]);
	let tx3 = Hash256::from_bytes([0x03; 32]);

	// Level 1: merkle_pair(tx1, tx2), merkle_pair(tx3, tx3)
	let h12 = V2Hasher.merkle_pair(&tx1, &tx2);
	let h33 = V2Hasher.merkle_pair(&tx3, &tx3);
	// Level 2: merkle_pair(h12, h33)
	let expected = V2Hasher.merkle_pair(&h12, &h33);

	let (root, mutated) = compute_merkle_root(&V2Hasher, &[tx1, tx2, tx3]);
	assert_eq!(root, expected);
	assert!(!mutated);
}

#[test]
fn v2_differs_from_v1() {
	let tx1 = Hash256::from_bytes([0x01; 32]);
	let tx2 = Hash256::from_bytes([0x02; 32]);

	let (root_v1, _) = compute_merkle_root(&V1Hasher, &[tx1, tx2]);
	let (root_v2, _) = compute_merkle_root(&V2Hasher, &[tx1, tx2]);
	assert_ne!(root_v1, root_v2);
}

#[test]
fn v2_mutation_detected() {
	// Two identical txids at leaf level
	let tx = Hash256::from_bytes([0x42; 32]);
	let (_, mutated) = compute_merkle_root(&V2Hasher, &[tx, tx]);
	assert!(mutated);
}

#[test]
fn v2_mutation_detected_inner_level() {
	let tx1 = Hash256::from_bytes([0x01; 32]);
	let tx2 = Hash256::from_bytes([0x02; 32]);
	let tx3 = Hash256::from_bytes([0x03; 32]);
	let tx4 = Hash256::from_bytes([0x04; 32]);
	let tx5 = Hash256::from_bytes([0x05; 32]);
	let tx6 = Hash256::from_bytes([0x06; 32]);

	let (root_short, mutated_short) = compute_merkle_root(&V2Hasher, &[tx1, tx2, tx3, tx4, tx5, tx6]);
	assert!(!mutated_short);

	let (root_long, mutated_long) = compute_merkle_root(&V2Hasher, &[tx1, tx2, tx3, tx4, tx5, tx6, tx5, tx6]);
	assert!(mutated_long);
	assert_eq!(root_short, root_long);
}

// ---------------------------------------------------------------------------
// V1 backward compatibility (same behavior as before, just generic now)
// ---------------------------------------------------------------------------

#[test]
fn v1_single_tx_returns_txid() {
	let txid = Hash256::from_bytes([0xAA; 32]);
	let (root, mutated) = compute_merkle_root(&V1Hasher, &[txid]);
	assert_eq!(root, txid);
	assert!(!mutated);
}

#[test]
fn v1_two_txs_uses_double_sha256() {
	use i0coin_consensus::types::hash::double_sha256;

	let tx1 = Hash256::from_bytes([0x01; 32]);
	let tx2 = Hash256::from_bytes([0x02; 32]);

	let mut combined = [0u8; 64];
	combined[..32].copy_from_slice(tx1.as_bytes());
	combined[32..].copy_from_slice(tx2.as_bytes());
	let expected = double_sha256(&combined);

	let (root, mutated) = compute_merkle_root(&V1Hasher, &[tx1, tx2]);
	assert_eq!(root, expected);
	assert!(!mutated);
}

// ---------------------------------------------------------------------------
// Pinned vectors
// ---------------------------------------------------------------------------

#[test]
fn pinned_v2_two_tx_root() {
	let tx1 = Hash256::from_bytes([0x01; 32]);
	let tx2 = Hash256::from_bytes([0x02; 32]);

	let (root, _) = compute_merkle_root(&V2Hasher, &[tx1, tx2]);

	// BLAKE3(01*32 || 02*32)
	let mut combined = [0u8; 64];
	combined[..32].copy_from_slice(tx1.as_bytes());
	combined[32..].copy_from_slice(tx2.as_bytes());
	let expected = blake3::hash(&combined);
	assert_eq!(root.as_bytes(), expected.as_bytes());
}
