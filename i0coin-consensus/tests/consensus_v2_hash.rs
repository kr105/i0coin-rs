// SPDX-License-Identifier: Apache-2.0

//! Tests for V2 BLAKE3-based hashing

use i0coin_consensus::consensus::Hasher;
use i0coin_consensus::consensus::v2::hash::V2Hasher;
use i0coin_consensus::types::hash::Hash256;

/// V2 `block_hash` should use plain BLAKE3
#[test]
fn block_hash_uses_plain_blake3() {
	let data = b"test block header data";
	let hasher = V2Hasher;

	let result = hasher.block_hash(data);

	// Compute expected with blake3 directly
	let expected = blake3::hash(data);
	assert_eq!(result.as_bytes(), expected.as_bytes());
}

/// V2 `txid` should use plain BLAKE3
#[test]
fn txid_uses_plain_blake3() {
	let data = b"test transaction bytes";
	let hasher = V2Hasher;

	let result = hasher.txid(data);

	let expected = blake3::hash(data);
	assert_eq!(result.as_bytes(), expected.as_bytes());
}

/// V2 `merkle_pair` should use plain BLAKE3 over the concatenation of left and right
#[test]
fn merkle_pair_uses_plain_blake3() {
	let left = Hash256::from_bytes([0xaa; 32]);
	let right = Hash256::from_bytes([0xbb; 32]);
	let hasher = V2Hasher;

	let result = hasher.merkle_pair(&left, &right);

	let mut combined = [0u8; 64];
	combined[..32].copy_from_slice(left.as_bytes());
	combined[32..].copy_from_slice(right.as_bytes());
	let expected = blake3::hash(&combined);
	assert_eq!(result.as_bytes(), expected.as_bytes());
}

/// V2 `pow_hash` should use `blake3::derive_key` with context `"i0coin-pow-v1"`
#[test]
fn pow_hash_uses_derive_key() {
	let data = b"test header for pow";
	let hasher = V2Hasher;

	let result = hasher.pow_hash(data);

	let expected = blake3::derive_key("i0coin-pow-v1", data);
	assert_eq!(result, expected);
}

/// `pow_hash` must differ from `block_hash` (`derive_key` vs plain)
#[test]
fn pow_hash_differs_from_block_hash() {
	let data = b"same input different output";
	let hasher = V2Hasher;

	let pow = hasher.pow_hash(data);
	let block = hasher.block_hash(data);

	assert_ne!(&pow, block.as_bytes());
}

/// V2 hashes must differ from V1 hashes (BLAKE3 vs SHA-256d)
#[test]
fn v2_differs_from_v1() {
	use i0coin_consensus::consensus::v1::hash::V1Hasher;

	let data = b"cross-version hash comparison";
	let v1 = V1Hasher;
	let v2 = V2Hasher;

	assert_ne!(v1.block_hash(data), v2.block_hash(data));
	assert_ne!(v1.txid(data), v2.txid(data));
	assert_ne!(v1.pow_hash(data), v2.pow_hash(data));
}

/// Empty input should still produce valid hashes
#[test]
fn empty_input() {
	let hasher = V2Hasher;

	let block = hasher.block_hash(b"");
	let tx = hasher.txid(b"");
	let pow = hasher.pow_hash(b"");

	// Should match blake3 of empty
	let expected_plain = blake3::hash(b"");
	assert_eq!(block.as_bytes(), expected_plain.as_bytes());
	assert_eq!(tx.as_bytes(), expected_plain.as_bytes());

	let expected_pow = blake3::derive_key("i0coin-pow-v1", b"");
	assert_eq!(pow, expected_pow);
}

/// `merkle_pair` with identical inputs (happens when tree has odd leaf count)
#[test]
fn merkle_pair_identical_inputs() {
	let hash = Hash256::from_bytes([0x42; 32]);
	let hasher = V2Hasher;

	let result = hasher.merkle_pair(&hash, &hash);

	let mut combined = [0u8; 64];
	combined[..32].copy_from_slice(hash.as_bytes());
	combined[32..].copy_from_slice(hash.as_bytes());
	let expected = blake3::hash(&combined);
	assert_eq!(result.as_bytes(), expected.as_bytes());
}

// -- Pinned test vectors --
// Hardcoded expected hashes guard against silent blake3 crate behavior changes

const TEST_INPUT: &[u8] = b"i0coin v2 test vector";

#[test]
fn pinned_block_hash() {
	let expected: [u8; 32] = [
		0xf1, 0x36, 0xc2, 0x64, 0x70, 0x9d, 0x3e, 0x65, 0x4f, 0xfe, 0x80, 0x13, 0xfb, 0x36, 0x66, 0xbb, 0x01, 0x2c,
		0xb9, 0xdd, 0x4a, 0x86, 0x06, 0xd4, 0xae, 0x4f, 0xd4, 0x46, 0x93, 0x03, 0xc9, 0x1c,
	];
	assert_eq!(V2Hasher.block_hash(TEST_INPUT).as_bytes(), &expected);
}

#[test]
fn pinned_txid() {
	// txid uses the same plain BLAKE3 as block_hash
	let expected: [u8; 32] = [
		0xf1, 0x36, 0xc2, 0x64, 0x70, 0x9d, 0x3e, 0x65, 0x4f, 0xfe, 0x80, 0x13, 0xfb, 0x36, 0x66, 0xbb, 0x01, 0x2c,
		0xb9, 0xdd, 0x4a, 0x86, 0x06, 0xd4, 0xae, 0x4f, 0xd4, 0x46, 0x93, 0x03, 0xc9, 0x1c,
	];
	assert_eq!(V2Hasher.txid(TEST_INPUT).as_bytes(), &expected);
}

#[test]
fn pinned_pow_hash() {
	let expected: [u8; 32] = [
		0xbf, 0x92, 0x20, 0x0b, 0x25, 0x05, 0xb9, 0x38, 0x91, 0xb9, 0x5e, 0x2b, 0x75, 0xbc, 0x60, 0x6e, 0xe5, 0xa6,
		0xaf, 0x8d, 0x08, 0x5d, 0xb5, 0x5c, 0xef, 0xaa, 0xca, 0xf1, 0x8a, 0x05, 0x78, 0xd3,
	];
	assert_eq!(V2Hasher.pow_hash(TEST_INPUT), expected);
}

#[test]
fn pinned_merkle_pair() {
	let expected: [u8; 32] = [
		0x4d, 0x00, 0x69, 0x76, 0x63, 0x6a, 0x86, 0x96, 0xd9, 0x09, 0xa6, 0x30, 0xa4, 0x08, 0x1a, 0xad, 0x4d, 0x7c,
		0x50, 0xf8, 0x1a, 0xfd, 0xee, 0x04, 0x02, 0x0b, 0xf0, 0x50, 0x86, 0xab, 0x6a, 0x55,
	];
	let zero = Hash256::from_bytes([0u8; 32]);
	assert_eq!(V2Hasher.merkle_pair(&zero, &zero).as_bytes(), &expected);
}
