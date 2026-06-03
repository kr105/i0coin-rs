// SPDX-License-Identifier: Apache-2.0

use i0coin_consensus::consensus::v1::hash::V1Hasher;
use i0coin_consensus::consensus::v2::hash::V2Hasher;
use i0coin_consensus::types::block::compute_merkle_root;
use i0coin_consensus::types::hash::Hash256;

fn make_txid(n: u8) -> Hash256 {
	Hash256::from_bytes([n; 32])
}

#[test]
fn v1_merkle_root_single_tx() {
	let txid = make_txid(1);
	let (root, mutated) = compute_merkle_root(&V1Hasher, &[txid]);
	assert_eq!(root, txid);
	assert!(!mutated);
}

#[test]
fn v2_merkle_root_single_tx() {
	let txid = make_txid(1);
	let (root, mutated) = compute_merkle_root(&V2Hasher, &[txid]);
	assert_eq!(root, txid);
	assert!(!mutated);
}

#[test]
fn v1_merkle_root_two_txs() {
	let txids = [make_txid(1), make_txid(2)];
	let (root, mutated) = compute_merkle_root(&V1Hasher, &txids);
	assert_ne!(root, Hash256::ZERO);
	assert!(!mutated);
}

#[test]
fn v2_merkle_root_two_txs() {
	let txids = [make_txid(1), make_txid(2)];
	let (root, mutated) = compute_merkle_root(&V2Hasher, &txids);
	assert_ne!(root, Hash256::ZERO);
	assert!(!mutated);
}

#[test]
fn v1_merkle_root_odd_count() {
	let txids = [make_txid(1), make_txid(2), make_txid(3)];
	let (root, mutated) = compute_merkle_root(&V1Hasher, &txids);
	assert_ne!(root, Hash256::ZERO);
	assert!(!mutated);
}

#[test]
fn v2_merkle_root_odd_count() {
	let txids = [make_txid(1), make_txid(2), make_txid(3)];
	let (root, mutated) = compute_merkle_root(&V2Hasher, &txids);
	assert_ne!(root, Hash256::ZERO);
	assert!(!mutated);
}

#[test]
fn v1_merkle_root_even_count() {
	let txids = [make_txid(1), make_txid(2), make_txid(3), make_txid(4)];
	let (root, mutated) = compute_merkle_root(&V1Hasher, &txids);
	assert_ne!(root, Hash256::ZERO);
	assert!(!mutated);
}

#[test]
fn v2_merkle_root_even_count() {
	let txids = [make_txid(1), make_txid(2), make_txid(3), make_txid(4)];
	let (root, mutated) = compute_merkle_root(&V2Hasher, &txids);
	assert_ne!(root, Hash256::ZERO);
	assert!(!mutated);
}

#[test]
fn v1_merkle_root_large_set() {
	let txids: Vec<Hash256> = (0u8..32).map(make_txid).collect();
	let (root, mutated) = compute_merkle_root(&V1Hasher, &txids);
	assert_ne!(root, Hash256::ZERO);
	assert!(!mutated);
}

#[test]
fn v2_merkle_root_large_set() {
	let txids: Vec<Hash256> = (0u8..32).map(make_txid).collect();
	let (root, mutated) = compute_merkle_root(&V2Hasher, &txids);
	assert_ne!(root, Hash256::ZERO);
	assert!(!mutated);
}

#[test]
fn cve_2012_2459_duplicate_tx_detected_v1() {
	// [txid1, txid1, txid2] -- the first pair is identical, mutation must be detected
	let txids = [make_txid(1), make_txid(1), make_txid(2)];
	let (_root, mutated) = compute_merkle_root(&V1Hasher, &txids);
	assert!(mutated);
}

#[test]
fn cve_2012_2459_duplicate_tx_detected_v2() {
	let txids = [make_txid(1), make_txid(1), make_txid(2)];
	let (_root, mutated) = compute_merkle_root(&V2Hasher, &txids);
	assert!(mutated);
}

#[test]
fn v1_and_v2_produce_different_roots() {
	// SHA-256d and BLAKE3 must produce distinct roots for the same input
	let txids = [make_txid(10), make_txid(20)];
	let (v1_root, _) = compute_merkle_root(&V1Hasher, &txids);
	let (v2_root, _) = compute_merkle_root(&V2Hasher, &txids);
	assert_ne!(v1_root, v2_root);
}
