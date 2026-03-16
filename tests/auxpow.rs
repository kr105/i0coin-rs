// SPDX-License-Identifier: Apache-2.0
#![allow(
	clippy::unwrap_used,
	clippy::indexing_slicing,
	clippy::cast_possible_truncation,
	clippy::missing_const_for_fn
)]

use std::io::Cursor;

use i0coin::auxpow::{AuxPow, check_merkle_branch, get_expected_index};
use i0coin::difficulty::ConsensusParams;
use i0coin::pow::pow_hash;
use i0coin::types::block::BlockHeader;
use i0coin::types::hash::{Hash256, double_sha256};
use i0coin::types::transaction::{OutPoint, Transaction, TxIn, TxOut};

/// Builds a minimal AuxPow with synthetic data for testing parsing
fn make_test_auxpow() -> AuxPow {
	let coinbase_tx = Transaction {
		version: 1,
		vin: vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig: vec![0x04, 0xff, 0xff, 0x00, 0x1d],
			sequence: 0xFFFF_FFFF,
		}],
		vout: vec![TxOut {
			value: 5_000_000_000,
			script_pubkey: vec![0x76, 0xa9, 0x14],
		}],
		locktime: 0,
	};

	let parent_header = BlockHeader {
		version: 1,
		prev_hash: Hash256::ZERO,
		merkle_root: Hash256::ZERO,
		timestamp: 1_600_000_000,
		bits: 0x1d00_ffff,
		nonce: 12345,
		auxpow: None,
	};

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

// -- Parsing roundtrip tests --

#[test]
fn auxpow_roundtrip() {
	let auxpow = make_test_auxpow();
	let bytes = auxpow.to_bytes();
	let mut cursor = Cursor::new(bytes.as_slice());
	let decoded = AuxPow::from_cursor(&mut cursor).unwrap();

	assert_eq!(decoded.coinbase_tx.version, auxpow.coinbase_tx.version);
	assert_eq!(decoded.coinbase_tx.vin.len(), auxpow.coinbase_tx.vin.len());
	assert_eq!(decoded.coinbase_tx.vout.len(), auxpow.coinbase_tx.vout.len());
	assert_eq!(decoded.parent_block_hash, auxpow.parent_block_hash);
	assert_eq!(decoded.coinbase_branch.len(), auxpow.coinbase_branch.len());
	assert_eq!(decoded.coinbase_index, auxpow.coinbase_index);
	assert_eq!(decoded.chain_branch.len(), auxpow.chain_branch.len());
	assert_eq!(decoded.chain_index, auxpow.chain_index);
	assert_eq!(decoded.parent_header.version, auxpow.parent_header.version);
	assert_eq!(decoded.parent_header.nonce, auxpow.parent_header.nonce);
}

#[test]
fn auxpow_empty_branches_roundtrip() {
	let mut auxpow = make_test_auxpow();
	auxpow.coinbase_branch = vec![];
	auxpow.chain_branch = vec![];

	let bytes = auxpow.to_bytes();
	let mut cursor = Cursor::new(bytes.as_slice());
	let decoded = AuxPow::from_cursor(&mut cursor).unwrap();

	assert!(decoded.coinbase_branch.is_empty());
	assert!(decoded.chain_branch.is_empty());
}

#[test]
fn auxpow_full_equality_roundtrip() {
	let auxpow = make_test_auxpow();
	let bytes = auxpow.to_bytes();
	let mut cursor = Cursor::new(bytes.as_slice());
	let decoded = AuxPow::from_cursor(&mut cursor).unwrap();
	assert_eq!(decoded, auxpow);
}

// -- Merkle branch tests --

#[test]
fn check_merkle_branch_empty() {
	let hash = double_sha256(b"alone");
	let root = check_merkle_branch(hash, &[], 0);
	assert_eq!(root, hash);
}

#[test]
fn check_merkle_branch_single_element() {
	let hash = double_sha256(b"leaf");
	let sibling = double_sha256(b"sibling");
	let branch = vec![sibling];

	// index 0: hash is on the left
	let root = check_merkle_branch(hash, &branch, 0);
	let mut combined = [0u8; 64];
	combined[..32].copy_from_slice(hash.as_bytes());
	combined[32..].copy_from_slice(sibling.as_bytes());
	let expected = double_sha256(&combined);
	assert_eq!(root, expected);

	// index 1: hash is on the right
	let root = check_merkle_branch(hash, &branch, 1);
	combined[..32].copy_from_slice(sibling.as_bytes());
	combined[32..].copy_from_slice(hash.as_bytes());
	let expected = double_sha256(&combined);
	assert_eq!(root, expected);
}

// -- Expected index tests --

#[test]
fn expected_index_zero_height() {
	// 1 << 0 = 1, any value mod 1 = 0
	assert_eq!(get_expected_index(0, 2, 0), 0);
	assert_eq!(get_expected_index(42, 2, 0), 0);
	assert_eq!(get_expected_index(u32::MAX, 2, 0), 0);
}

#[test]
fn expected_index_deterministic() {
	// Same inputs always produce same output
	let a = get_expected_index(12345, 2, 4);
	let b = get_expected_index(12345, 2, 4);
	assert_eq!(a, b);
	// Result must be < 2^4 = 16
	assert!(a < 16);
}

#[test]
fn expected_index_different_nonces() {
	// Different nonces should (usually) produce different indices
	let a = get_expected_index(1, 2, 10);
	let b = get_expected_index(2, 2, 10);
	// Not guaranteed to differ, but with 1024 slots it's overwhelmingly likely
	// We just verify they're in range
	assert!(a < 1024);
	assert!(b < 1024);
}

// -- Validation tests --

#[test]
fn validate_rejects_nonzero_coinbase_index() {
	let mut auxpow = make_test_auxpow();
	auxpow.coinbase_index = 1;
	let params = ConsensusParams::mainnet();
	let result = auxpow.validate(Hash256::ZERO, &params);
	assert!(result.is_err());
	assert!(result.unwrap_err().to_string().contains("coinbase index"));
}

#[test]
fn validate_rejects_same_chain_id() {
	let mut auxpow = make_test_auxpow();
	// Set parent header version to have our chain ID (0x0002)
	auxpow.parent_header.version = 0x0002_0000;
	let params = ConsensusParams::mainnet();
	let result = auxpow.validate(Hash256::ZERO, &params);
	assert!(result.is_err());
	assert!(result.unwrap_err().to_string().contains("chain ID"));
}

#[test]
fn validate_rejects_too_long_chain_branch() {
	let mut auxpow = make_test_auxpow();
	auxpow.chain_branch = vec![Hash256::ZERO; 31];
	let params = ConsensusParams::mainnet();
	let result = auxpow.validate(Hash256::ZERO, &params);
	assert!(result.is_err());
	assert!(result.unwrap_err().to_string().contains("too long"));
}

// -- PoW hash tests --

#[test]
fn pow_hash_uses_parent_header_for_auxpow() {
	let auxpow = make_test_auxpow();
	let parent_expected = *double_sha256(&auxpow.parent_header.to_bytes()).as_bytes();

	let header = BlockHeader {
		version: 0x0002_0100,
		prev_hash: Hash256::ZERO,
		merkle_root: Hash256::ZERO,
		timestamp: 1_600_000_000,
		bits: 0x1d00_ffff,
		nonce: 42,
		auxpow: Some(Box::new(auxpow)),
	};

	// PoW hash should be of the parent header, not the i0coin header
	let result = pow_hash(&header);
	assert_eq!(result, parent_expected);
}

#[test]
fn pow_hash_uses_self_for_non_auxpow() {
	let header = BlockHeader {
		version: 1,
		prev_hash: Hash256::ZERO,
		merkle_root: Hash256::ZERO,
		timestamp: 1_600_000_000,
		bits: 0x1d00_ffff,
		nonce: 42,
		auxpow: None,
	};

	let self_expected = *double_sha256(&header.to_bytes()).as_bytes();
	let result = pow_hash(&header);
	assert_eq!(result, self_expected);
}

// -- BlockHeader version helper tests --

#[test]
fn header_version_helpers() {
	let header = BlockHeader {
		version: 0x0002_0100, // chain ID 2, auxpow flag, base version 0
		prev_hash: Hash256::ZERO,
		merkle_root: Hash256::ZERO,
		timestamp: 0,
		bits: 0,
		nonce: 0,
		auxpow: None,
	};

	assert!(header.is_auxpow());
	assert_eq!(header.chain_id(), 2);
	assert_eq!(header.base_version(), 0);
	assert!(!header.is_legacy());
}

#[test]
fn header_legacy_version() {
	let header = BlockHeader {
		version: 1,
		prev_hash: Hash256::ZERO,
		merkle_root: Hash256::ZERO,
		timestamp: 0,
		bits: 0,
		nonce: 0,
		auxpow: None,
	};

	assert!(!header.is_auxpow());
	assert_eq!(header.chain_id(), 0);
	assert_eq!(header.base_version(), 1);
	assert!(header.is_legacy());
}
