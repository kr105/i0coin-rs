// SPDX-License-Identifier: Apache-2.0

//! Tests for V2 block header (256 bytes)

// Tests use unwrap/indexing for brevity since panics are the intended failure mode
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use i0coin::types::block::{BlockHeader, V2_HEADER_SIZE};
use i0coin::types::hash::Hash256;

/// Builds a test V2 header with known values
const fn test_v2_header() -> BlockHeader {
	BlockHeader::v2(
		2,                               // version
		Hash256::from_bytes([0x11; 32]), // prev_hash
		Hash256::from_bytes([0x22; 32]), // merkle_root
		1_700_000_000,                   // timestamp
		0x1C00_FFFF,                     // bits
		42,                              // nonce
		100_000,                         // height
		Hash256::from_bytes([0x33; 32]), // hash_history_root
		Hash256::from_bytes([0x44; 32]), // hash_utxo_commitment
		Hash256::from_bytes([0x55; 32]), // hash_filter_root
		0,                               // signal_bits
	)
}

#[test]
fn v2_header_size_is_256() {
	let header = test_v2_header();
	assert_eq!(header.to_bytes().len(), V2_HEADER_SIZE);
	assert_eq!(V2_HEADER_SIZE, 256);
}

#[test]
fn v2_header_roundtrip() {
	let header = test_v2_header();
	let bytes = header.to_bytes();
	let decoded = BlockHeader::from_v2_bytes(&bytes).unwrap();

	assert_eq!(decoded.version(), header.version());
	assert_eq!(decoded.prev_hash(), header.prev_hash());
	assert_eq!(decoded.merkle_root(), header.merkle_root());
	assert_eq!(decoded.timestamp(), header.timestamp());
	assert_eq!(decoded.bits(), header.bits());
	assert_eq!(decoded.nonce(), header.nonce());

	// V2-specific fields
	let BlockHeader::V2(v2) = &decoded else {
		panic!("expected V2 header")
	};
	assert_eq!(v2.height, 100_000);
	assert_eq!(v2.hash_history_root, Hash256::from_bytes([0x33; 32]));
	assert_eq!(v2.hash_utxo_commitment, Hash256::from_bytes([0x44; 32]));
	assert_eq!(v2.hash_filter_root, Hash256::from_bytes([0x55; 32]));
	assert_eq!(v2.signal_bits, 0);
	assert_eq!(v2.reserved, [0u8; 72]);
}

#[test]
fn v2_header_rejects_short_input() {
	let bytes = [0u8; 255];
	assert!(BlockHeader::from_v2_bytes(&bytes).is_err());
}

#[test]
fn v2_accessors_work_through_enum() {
	let header = test_v2_header();

	assert_eq!(header.version(), 2);
	assert_eq!(header.prev_hash(), Hash256::from_bytes([0x11; 32]));
	assert_eq!(header.merkle_root(), Hash256::from_bytes([0x22; 32]));
	assert_eq!(header.timestamp(), 1_700_000_000);
	assert_eq!(header.bits(), 0x1C00_FFFF);
	assert_eq!(header.nonce(), 42);
}

#[test]
fn v2_has_no_auxpow() {
	let header = test_v2_header();
	assert!(header.auxpow().is_none());
}

#[test]
fn v2_height_accessor() {
	let header = test_v2_header();
	assert_eq!(header.height(), Some(100_000));
}

#[test]
fn v1_height_accessor_returns_none() {
	let header = BlockHeader::v1(1, Hash256::ZERO, Hash256::ZERO, 0, 0x1d00_ffff, 0);
	assert_eq!(header.height(), None);
}

#[test]
fn v2_reserved_rejects_first_byte_nonzero() {
	let header = test_v2_header();
	let mut bytes = header.to_bytes();
	bytes[184] = 0xFF; // first byte of reserved field
	let result = BlockHeader::from_v2_bytes(&bytes);
	assert!(result.is_err(), "non-zero first reserved byte should be rejected");
}

#[test]
fn v2_reserved_rejects_last_byte_nonzero() {
	let header = test_v2_header();
	let mut bytes = header.to_bytes();
	bytes[255] = 0x01; // last byte of reserved field
	let result = BlockHeader::from_v2_bytes(&bytes);
	assert!(result.is_err(), "non-zero last reserved byte should be rejected");
}

#[test]
fn v2_from_bytes_accepts_trailing_data() {
	let header = test_v2_header();
	let mut bytes = header.to_bytes();
	bytes.extend_from_slice(&[0xDE, 0xAD]); // trailing garbage
	// Should succeed -- only reads 256 bytes, ignores the rest
	let decoded = BlockHeader::from_v2_bytes(&bytes).unwrap();
	assert_eq!(decoded.version(), header.version());
}

#[test]
fn v2_signal_bits_any_value_accepted() {
	let header = BlockHeader::v2(
		2,
		Hash256::ZERO,
		Hash256::ZERO,
		0,
		0x1d00_ffff,
		0,
		0,
		Hash256::ZERO,
		Hash256::ZERO,
		Hash256::ZERO,
		0xFFFF_FFFF, // all signal bits set
	);
	let bytes = header.to_bytes();
	let decoded = BlockHeader::from_v2_bytes(&bytes).unwrap();
	let BlockHeader::V2(h) = &decoded else {
		panic!("expected V2")
	};
	assert_eq!(h.signal_bits, 0xFFFF_FFFF);
}

#[test]
fn v2_differs_from_v1_serialization() {
	let v1 = BlockHeader::v1(1, Hash256::ZERO, Hash256::ZERO, 0, 0x1d00_ffff, 0);
	let v2 = BlockHeader::v2(
		1,
		Hash256::ZERO,
		Hash256::ZERO,
		0,
		0x1d00_ffff,
		0,
		0,
		Hash256::ZERO,
		Hash256::ZERO,
		Hash256::ZERO,
		0,
	);

	assert_eq!(v1.to_bytes().len(), 80);
	assert_eq!(v2.to_bytes().len(), 256);
	// First 80 bytes should be identical (same core fields)
	assert_eq!(v1.to_bytes(), v2.to_bytes()[..80]);
}

#[test]
fn v2_core_shared_with_v1() {
	let v2 = test_v2_header();
	let core = v2.core();
	assert_eq!(core.version, 2);
	assert_eq!(core.timestamp, 1_700_000_000);
	assert_eq!(core.bits, 0x1C00_FFFF);
	assert_eq!(core.nonce, 42);
}

#[test]
fn v2_block_hash_uses_blake3() {
	let header = test_v2_header();
	let hash = header.block_hash();
	let expected = Hash256::from_bytes(*blake3::hash(&header.to_bytes()).as_bytes());
	assert_eq!(hash, expected);
}

#[test]
fn v2_block_hash_deterministic() {
	let header = test_v2_header();
	assert_eq!(header.block_hash(), header.block_hash());
}

#[test]
fn v2_block_hash_differs_from_v1_same_core() {
	let v1 = BlockHeader::v1(1, Hash256::ZERO, Hash256::ZERO, 0, 0x1d00_ffff, 0);
	let v2 = BlockHeader::v2(
		1,
		Hash256::ZERO,
		Hash256::ZERO,
		0,
		0x1d00_ffff,
		0,
		0,
		Hash256::ZERO,
		Hash256::ZERO,
		Hash256::ZERO,
		0,
	);
	assert_ne!(v1.block_hash(), v2.block_hash());
}

/// Pinned serialization: byte layout must match the spec exactly
#[test]
fn v2_byte_layout() {
	let header = BlockHeader::v2(
		2,
		Hash256::ZERO,
		Hash256::ZERO,
		1_000_000,
		0x1d00_ffff,
		99,
		500_000,
		Hash256::ZERO,
		Hash256::ZERO,
		Hash256::ZERO,
		7,
	);
	let bytes = header.to_bytes();

	// version at offset 0 (4 bytes LE)
	assert_eq!(&bytes[0..4], &2i32.to_le_bytes());
	// prev_hash at offset 4 (32 bytes)
	assert_eq!(&bytes[4..36], &[0u8; 32]);
	// merkle_root at offset 36 (32 bytes)
	assert_eq!(&bytes[36..68], &[0u8; 32]);
	// timestamp at offset 68 (4 bytes LE)
	assert_eq!(&bytes[68..72], &1_000_000u32.to_le_bytes());
	// bits at offset 72 (4 bytes LE)
	assert_eq!(&bytes[72..76], &0x1d00_ffffu32.to_le_bytes());
	// nonce at offset 76 (4 bytes LE)
	assert_eq!(&bytes[76..80], &99u32.to_le_bytes());
	// height at offset 80 (4 bytes LE)
	assert_eq!(&bytes[80..84], &500_000u32.to_le_bytes());
	// hash_history_root at offset 84 (32 bytes)
	assert_eq!(&bytes[84..116], &[0u8; 32]);
	// hash_utxo_commitment at offset 116 (32 bytes)
	assert_eq!(&bytes[116..148], &[0u8; 32]);
	// hash_filter_root at offset 148 (32 bytes)
	assert_eq!(&bytes[148..180], &[0u8; 32]);
	// signal_bits at offset 180 (4 bytes LE)
	assert_eq!(&bytes[180..184], &7u32.to_le_bytes());
	// reserved at offset 184 (72 bytes, all zero)
	assert_eq!(&bytes[184..256], &[0u8; 72]);
}
