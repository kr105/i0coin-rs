// SPDX-License-Identifier: Apache-2.0

//! Tests for `BlockHeader::hash_from_network_payload` -- the peer block receive path

#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

mod common;

use i0coin_consensus::consensus::V2_BLOCK_VERSION;
use i0coin_consensus::consensus::v1::hash::V1Hasher;
use i0coin_consensus::consensus::v2::hash::V2Hasher;
use i0coin_consensus::types::block::{Block, BlockHeader, V2_HEADER_SIZE, compute_merkle_root};
use i0coin_consensus::types::hash::{Hash256, double_sha256};

#[test]
fn v1_payload_produces_sha256d_hash() {
	let block = common::make_v1_block(1, 1_700_000_000);
	let payload = block.to_bytes();

	let (header, hash) = BlockHeader::hash_from_network_payload(&payload).unwrap();

	assert!(matches!(header, BlockHeader::V1(_)), "expected V1 header variant");
	assert_eq!(hash, block.header.block_hash());
}

#[test]
fn v2_payload_produces_blake3_hash() {
	let block = common::make_v2_block(100, 1_700_000_000);
	let payload = block.to_bytes();

	let (header, hash) = BlockHeader::hash_from_network_payload(&payload).unwrap();

	assert!(matches!(header, BlockHeader::V2(_)), "expected V2 header variant");
	assert_eq!(hash, block.header.block_hash());

	// Verify hash differs from what SHA256d over the 80-byte core would produce
	let v1_parsed = BlockHeader::from_bytes(&payload).unwrap();
	let sha256d_hash = v1_parsed.block_hash();
	assert_ne!(hash, sha256d_hash, "V2 BLAKE3 hash should differ from V1 SHA256d hash");
}

#[test]
fn v2_payload_below_256_bytes_falls_back_to_v1() {
	// Build a payload that has base version 2 but is too short for a full V2 header
	// Use V2_BLOCK_VERSION but only provide 255 bytes (>= 80 but < 256)
	let mut payload = vec![0u8; V2_HEADER_SIZE - 1];
	// Write V2_BLOCK_VERSION (base version 2) into the first 4 bytes LE
	let version_bytes = V2_BLOCK_VERSION.to_le_bytes();
	payload[0] = version_bytes[0];
	payload[1] = version_bytes[1];
	payload[2] = version_bytes[2];
	payload[3] = version_bytes[3];

	let (header, _hash) = BlockHeader::hash_from_network_payload(&payload).unwrap();

	// Should parse as V1 because payload.len() < V2_HEADER_SIZE
	assert!(
		matches!(header, BlockHeader::V1(_)),
		"expected V1 fallback when payload is shorter than V2_HEADER_SIZE"
	);
}

#[test]
fn short_payload_rejected() {
	let payload = vec![0u8; 79]; // one byte short of minimum
	let result = BlockHeader::hash_from_network_payload(&payload);
	assert!(result.is_err(), "payload shorter than 80 bytes should return an error");
}

#[test]
fn v1_hash_matches_double_sha256_of_80_byte_header() {
	let coinbase = common::v1_coinbase(1, 50_0000_0000);
	let txids = vec![coinbase.txid()];
	let (merkle_root, _) = compute_merkle_root(&V1Hasher, &txids);

	let header = BlockHeader::v1(1, Hash256::ZERO, merkle_root, 1_700_000_000, 0x1d00_ffff, 0);
	let block = Block {
		header,
		transactions: vec![coinbase],
	};
	let payload = block.to_bytes();

	let (_parsed, hash) = BlockHeader::hash_from_network_payload(&payload).unwrap();

	// SHA256d of the first 80 bytes
	let expected = double_sha256(&payload[..80]);
	assert_eq!(hash, expected);
}

#[test]
fn v2_hash_matches_blake3_of_256_byte_header() {
	let coinbase = common::v2_coinbase(100);
	let txids = vec![coinbase.txid()];
	let (merkle_root, _) = compute_merkle_root(&V2Hasher, &txids);

	let header = BlockHeader::v2(
		V2_BLOCK_VERSION,
		Hash256::ZERO,
		merkle_root,
		1_700_000_000,
		0x2100_ffff,
		0,
		100,
		Hash256::ZERO,
		Hash256::ZERO,
		Hash256::ZERO,
		0,
	);
	let block = Block {
		header,
		transactions: vec![coinbase],
	};
	let payload = block.to_bytes();

	let (_parsed, hash) = BlockHeader::hash_from_network_payload(&payload).unwrap();

	// BLAKE3 of the first 256 bytes
	let expected = Hash256::from_bytes(*blake3::hash(&payload[..256]).as_bytes());
	assert_eq!(hash, expected);
}
