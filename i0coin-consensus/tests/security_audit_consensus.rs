// SPDX-License-Identifier: Apache-2.0

//! Tests for security audit findings in the consensus crate

#![allow(
	clippy::unwrap_used,
	clippy::indexing_slicing,
	clippy::arithmetic_side_effects,
	clippy::cast_possible_truncation
)]

mod common;

use std::io::Cursor;

use i0coin_consensus::codec::decode_varint;
use i0coin_consensus::consensus::BlockRules;
use i0coin_consensus::consensus::fork::ForkAwareBlockRules;
use i0coin_consensus::consensus::v1::block_rules::V1BlockRules;
use i0coin_consensus::consensus::v2::block_rules::{self, V2BlockRules};
use i0coin_consensus::consensus::v2::subsidy::TAIL_EMISSION;
use i0coin_consensus::script::signature::verify_ecdsa_data;
use i0coin_consensus::types::block::{Block, BlockHeader, V2_HEADER_SIZE};
use i0coin_consensus::types::hash::Hash256;
use i0coin_consensus::types::transaction::Transaction;

const COIN: i64 = 100_000_000;

// ---------------------------------------------------------------------------
// M-3: V2 coinbase sanity cap tightened to 50 I0C
// ---------------------------------------------------------------------------

#[test]
fn v2_coinbase_sanity_cap_rejects_above_55_i0c() {
	let height = 100;
	let value = TAIL_EMISSION + 51 * COIN;
	let block = common::make_v2_block_with_coinbase_value(height, 1_700_000_100, value);
	let err = block_rules::check_block_context(&block, height, 1_700_000_000, 1_700_000_200).unwrap_err();
	assert!(
		err.to_string().contains("sanity cap"),
		"expected sanity cap error, got: {err}"
	);
}

#[test]
fn v2_coinbase_at_sanity_cap_boundary_passes() {
	let height = 100;
	// Exactly at the cap: TAIL_EMISSION + 50 * COIN
	let value = TAIL_EMISSION + 50 * COIN;
	let block = common::make_v2_block_with_coinbase_value(height, 1_700_000_100, value);
	block_rules::check_block_context(&block, height, 1_700_000_000, 1_700_000_200).unwrap();
}

// ---------------------------------------------------------------------------
// L-6: V1 block rejects V2 transactions, V2 block rejects V1 transactions
// ---------------------------------------------------------------------------

fn make_fork_block_rules() -> ForkAwareBlockRules {
	ForkAwareBlockRules {
		v1: V1BlockRules,
		v2: V2BlockRules,
		fork_height: 1000,
	}
}

#[test]
fn v1_block_with_v2_transaction_rejected() {
	let rules = make_fork_block_rules();

	// Build a V1-header block with a V2 transaction
	let v2_tx = Transaction::V2(common::make_v2_tx());
	let v1_coinbase = common::v1_coinbase(50, 50 * COIN);

	let block = Block {
		header: BlockHeader::v1(1, Hash256::ZERO, Hash256::ZERO, 1_700_000_100, 0x1d00_ffff, 0),
		transactions: vec![v1_coinbase, v2_tx],
	};

	let err = rules.check_block(&block).unwrap_err();
	assert!(
		err.to_string().contains("v2 transaction"),
		"expected v2 transaction rejection, got: {err}"
	);
}

#[test]
fn v2_block_with_v1_transaction_rejected() {
	let rules = make_fork_block_rules();

	let v1_tx = common::make_tx();
	let v2_coinbase = common::v2_coinbase(1000);

	let block = Block {
		header: BlockHeader::v2(
			0x0000_0002,
			Hash256::ZERO,
			Hash256::ZERO,
			1_700_000_100,
			0x2100_ffff,
			0,
			1000,
			Hash256::ZERO,
			Hash256::ZERO,
			Hash256::ZERO,
			0,
		),
		transactions: vec![v2_coinbase, v1_tx],
	};

	let err = rules.check_block(&block).unwrap_err();
	assert!(
		err.to_string().contains("v1 transaction"),
		"expected v1 transaction rejection, got: {err}"
	);
}

// ---------------------------------------------------------------------------
// M-2: V1/V2 block parsing dispatch with BIP-68 version 2
// ---------------------------------------------------------------------------

#[test]
fn hash_from_network_payload_v1_version2_not_misidentified() {
	// Build a V1 block with version = 2 (BIP-68 style)
	let header = BlockHeader::v1(2, Hash256::ZERO, Hash256::ZERO, 1_700_000_000, 0x1d00_ffff, 0);
	let header_bytes = header.to_bytes();

	// Pad to > V2_HEADER_SIZE to trigger the old heuristic
	let mut payload = header_bytes.clone();
	payload.resize(V2_HEADER_SIZE + 100, 0xAA); // non-zero padding means reserved won't be zero

	let (parsed_header, hash) = BlockHeader::hash_from_network_payload(&payload).unwrap();
	assert!(
		matches!(parsed_header, BlockHeader::V1(_)),
		"V1 block with version=2 should parse as V1, got V2"
	);
	// The hash should match what we'd get from the original V1 header
	let expected_hash = header.block_hash();
	assert_eq!(hash, expected_hash);
}

#[test]
fn hash_from_network_payload_real_v2_parses_correctly() {
	// Build a real V2 block and verify it parses as V2
	let block = common::make_v2_block(100, 1_700_000_100);
	let block_bytes = block.to_bytes();

	let (parsed_header, _hash) = BlockHeader::hash_from_network_payload(&block_bytes).unwrap();
	assert!(
		matches!(parsed_header, BlockHeader::V2(_)),
		"V2 block should parse as V2"
	);
}

// ---------------------------------------------------------------------------
// L-2: verify_ecdsa_data (CHECKDATASIG refactor)
// ---------------------------------------------------------------------------

#[test]
fn verify_ecdsa_data_valid_signature() {
	let seed = [0x42u8; 32];
	let (sk, pk) = common::gen_keypair(&seed);

	// Sign a message hash directly (no hashtype byte)
	let msg_hash = Hash256::from_bytes(*blake3::hash(b"test message").as_bytes());
	let sig: k256::ecdsa::Signature =
		k256::ecdsa::signature::hazmat::PrehashSigner::sign_prehash(&sk, msg_hash.as_bytes()).unwrap();
	let sig = sig.normalize_s().unwrap_or(sig);
	let der = sig.to_der().to_bytes().to_vec();

	assert!(verify_ecdsa_data(&der, &pk, &msg_hash));
}

#[test]
fn verify_ecdsa_data_invalid_signature_fails() {
	let seed = [0x42u8; 32];
	let (_sk, pk) = common::gen_keypair(&seed);

	let msg_hash = Hash256::from_bytes(*blake3::hash(b"test message").as_bytes());
	let wrong_hash = Hash256::from_bytes(*blake3::hash(b"wrong message").as_bytes());

	// Sign the wrong hash
	let other_seed = [0x99u8; 32];
	let (other_sk, _) = common::gen_keypair(&other_seed);
	let sig: k256::ecdsa::Signature =
		k256::ecdsa::signature::hazmat::PrehashSigner::sign_prehash(&other_sk, wrong_hash.as_bytes()).unwrap();
	let der = sig.to_der().to_bytes().to_vec();

	assert!(!verify_ecdsa_data(&der, &pk, &msg_hash));
}

#[test]
fn verify_ecdsa_data_empty_signature_fails() {
	let seed = [0x42u8; 32];
	let (_sk, pk) = common::gen_keypair(&seed);
	let msg_hash = Hash256::from_bytes([0xAA; 32]);

	assert!(!verify_ecdsa_data(&[], &pk, &msg_hash));
}

// ---------------------------------------------------------------------------
// Non-canonical varint rejection
// ---------------------------------------------------------------------------

#[test]
fn non_canonical_varint_3byte_for_small_value_rejected() {
	// Canonical encoding of 1 is a single byte: [0x01]
	// Non-canonical: use 0xFD prefix for value 1: [0xFD, 0x01, 0x00]
	let non_canonical = [0xFD, 0x01, 0x00];
	let mut cursor = Cursor::new(non_canonical.as_slice());
	let result = decode_varint(&mut cursor);
	assert!(result.is_err(), "non-canonical varint should be rejected");
	assert!(
		result.unwrap_err().to_string().contains("non-canonical"),
		"error should mention non-canonical"
	);
}

#[test]
fn non_canonical_varint_5byte_for_small_value_rejected() {
	// 0xFE prefix for value 100: [0xFE, 0x64, 0x00, 0x00, 0x00]
	let non_canonical = [0xFE, 0x64, 0x00, 0x00, 0x00];
	let mut cursor = Cursor::new(non_canonical.as_slice());
	let result = decode_varint(&mut cursor);
	assert!(result.is_err(), "non-canonical varint should be rejected");
}

#[test]
fn canonical_varint_roundtrip() {
	use i0coin_consensus::codec::write_varint;

	for &val in &[0u64, 1, 0xFC, 0xFD, 0xFFFF, 0x1_0000, 0xFFFF_FFFF, 0x1_0000_0000] {
		let mut buf = Vec::new();
		write_varint(&mut buf, val);
		let mut cursor = Cursor::new(buf.as_slice());
		let decoded = decode_varint(&mut cursor).unwrap();
		assert_eq!(decoded, val, "roundtrip failed for {val}");
	}
}
