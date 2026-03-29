// SPDX-License-Identifier: Apache-2.0
#![allow(
	clippy::unwrap_used,
	clippy::indexing_slicing,
	clippy::cast_possible_truncation,
	clippy::cast_possible_wrap,
	clippy::missing_const_for_fn
)]

use std::io::Cursor;

use i0coin_consensus::auxpow::{AuxPow, check_merkle_branch, get_expected_index};
use i0coin_consensus::consensus::ConsensusParams;
use i0coin_consensus::consensus::v1::pow::pow_hash;
use i0coin_consensus::types::block::{BlockHeader, HeaderCore, V1Header};
use i0coin_consensus::types::hash::{Hash256, double_sha256};
use i0coin_consensus::types::transaction::{OutPoint, Transaction, TxIn, TxOut};

/// Builds a minimal `AuxPow` with synthetic data for testing parsing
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

// -- Parsing roundtrip tests --

#[test]
fn auxpow_roundtrip() {
	let auxpow = make_test_auxpow();
	let bytes = auxpow.to_bytes();
	let mut cursor = Cursor::new(bytes.as_slice());
	let decoded = AuxPow::from_cursor(&mut cursor).unwrap();

	assert_eq!(decoded.coinbase_tx.version(), auxpow.coinbase_tx.version());
	assert_eq!(decoded.coinbase_tx.vin().len(), auxpow.coinbase_tx.vin().len());
	assert_eq!(decoded.coinbase_tx.vout().len(), auxpow.coinbase_tx.vout().len());
	assert_eq!(decoded.parent_block_hash, auxpow.parent_block_hash);
	assert_eq!(decoded.coinbase_branch.len(), auxpow.coinbase_branch.len());
	assert_eq!(decoded.coinbase_index, auxpow.coinbase_index);
	assert_eq!(decoded.chain_branch.len(), auxpow.chain_branch.len());
	assert_eq!(decoded.chain_index, auxpow.chain_index);
	assert_eq!(decoded.parent_header.version(), auxpow.parent_header.version());
	assert_eq!(decoded.parent_header.nonce(), auxpow.parent_header.nonce());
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

// -- Validation helper: builds a valid AuxPoW that passes validate() --

/// Builds a fully valid `AuxPoW` for the given `aux_block_hash` and `params`.
///
/// The proof uses an empty chain branch (solo merge mining: our chain is the
/// only one in the tree). The coinbase embeds the merged mining header + root +
/// nSize + nNonce, and the parent header's merkle root is set to the coinbase
/// txid
fn make_valid_auxpow(aux_block_hash: Hash256, _params: &ConsensusParams) -> AuxPow {
	// With an empty chain branch, the chain merkle root == aux_block_hash
	let chain_merkle_root = aux_block_hash;

	// Reverse to big-endian for embedding in the scriptSig
	let mut root_be = *chain_merkle_root.as_bytes();
	root_be.reverse();

	// nSize = 2^0 = 1, nNonce = 0 (expected_index with height=0 is always 0)
	let n_size: u32 = 1;
	let n_nonce: u32 = 0;

	// Build coinbase scriptSig: [merged mining header][root BE][nSize LE][nNonce LE]
	let mut script_sig = Vec::new();
	script_sig.extend_from_slice(&[0xfa, 0xbe, 0x6d, 0x6d]); // merged mining header
	script_sig.extend_from_slice(&root_be);
	script_sig.extend_from_slice(&n_size.to_le_bytes());
	script_sig.extend_from_slice(&n_nonce.to_le_bytes());

	let coinbase_tx = Transaction::v1(
		1,
		vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig,
			sequence: 0xFFFF_FFFF,
		}],
		vec![TxOut {
			value: 5_000_000_000,
			output_type: 0,
			script_pubkey: vec![0x76, 0xa9, 0x14],
		}],
		0,
	);

	// With an empty coinbase branch, the computed merkle root == coinbase txid
	let coinbase_hash = coinbase_tx.txid();

	// Parent header with a different chain ID and merkle_root = coinbase txid
	let parent_header = BlockHeader::v1(
		0x0001_0000, // chain ID 1 (not ours: 2)
		Hash256::ZERO,
		coinbase_hash, // merkle_root matches the lone coinbase
		1_600_000_000,
		0x1d00_ffff,
		42,
	);

	AuxPow {
		coinbase_tx,
		parent_block_hash: Hash256::ZERO,
		coinbase_branch: vec![], // coinbase is the only tx
		coinbase_index: 0,
		chain_branch: vec![],    // solo merge mining
		chain_index: 0,
		parent_header,
	}
}

/// Like `make_valid_auxpow` but with a 1-level chain branch (2 chains in tree)
fn make_valid_auxpow_with_chain_branch(aux_block_hash: Hash256, params: &ConsensusParams) -> AuxPow {
	// With a 1-level branch, we need: chain_index = expected_index(nonce, chain_id, 1)
	// Try nonce=0 first and compute expected index
	let n_nonce: u32 = 0;
	let merkle_height: u32 = 1;
	let expected_idx = get_expected_index(n_nonce, params.auxpow_chain_id, merkle_height);

	// The sibling hash is arbitrary
	let sibling = double_sha256(b"other-chain");

	// Compute chain merkle root by walking up from aux_block_hash
	let chain_merkle_root = check_merkle_branch(aux_block_hash, &[sibling], expected_idx as i32);

	let mut root_be = *chain_merkle_root.as_bytes();
	root_be.reverse();

	let n_size: u32 = 1 << merkle_height; // 2

	let mut script_sig = Vec::new();
	script_sig.extend_from_slice(&[0xfa, 0xbe, 0x6d, 0x6d]);
	script_sig.extend_from_slice(&root_be);
	script_sig.extend_from_slice(&n_size.to_le_bytes());
	script_sig.extend_from_slice(&n_nonce.to_le_bytes());

	let coinbase_tx = Transaction::v1(
		1,
		vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig,
			sequence: 0xFFFF_FFFF,
		}],
		vec![TxOut {
			value: 5_000_000_000,
			output_type: 0,
			script_pubkey: vec![0x76, 0xa9, 0x14],
		}],
		0,
	);

	let coinbase_hash = coinbase_tx.txid();

	let parent_header = BlockHeader::v1(
		0x0001_0000,
		Hash256::ZERO,
		coinbase_hash,
		1_600_000_000,
		0x1d00_ffff,
		42,
	);

	AuxPow {
		coinbase_tx,
		parent_block_hash: Hash256::ZERO,
		coinbase_branch: vec![],
		coinbase_index: 0,
		chain_branch: vec![sibling],
		chain_index: expected_idx as i32,
		parent_header,
	}
}

// -- Validation happy path tests --

#[test]
fn validate_accepts_valid_solo_auxpow() {
	let params = ConsensusParams::mainnet();
	let aux_hash = double_sha256(b"test-block");
	let auxpow = make_valid_auxpow(aux_hash, &params);
	auxpow.validate(aux_hash, &params).unwrap();
}

#[test]
fn validate_accepts_valid_auxpow_with_chain_branch() {
	let params = ConsensusParams::mainnet();
	let aux_hash = double_sha256(b"test-block-2");
	let auxpow = make_valid_auxpow_with_chain_branch(aux_hash, &params);
	auxpow.validate(aux_hash, &params).unwrap();
}

#[test]
fn validate_accepts_legacy_format_root_in_first_20_bytes() {
	// Legacy format: no merged mining header, root must be in first 20 bytes
	let params = ConsensusParams::mainnet();
	let aux_hash = double_sha256(b"legacy-block");

	let chain_merkle_root = aux_hash; // empty chain branch
	let mut root_be = *chain_merkle_root.as_bytes();
	root_be.reverse();

	let n_size: u32 = 1;
	let n_nonce: u32 = 0;

	// Place root at byte 0 (within first 20 bytes), no merged mining header
	let mut script_sig = Vec::new();
	script_sig.extend_from_slice(&root_be);
	script_sig.extend_from_slice(&n_size.to_le_bytes());
	script_sig.extend_from_slice(&n_nonce.to_le_bytes());

	let coinbase_tx = Transaction::v1(
		1,
		vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig,
			sequence: 0xFFFF_FFFF,
		}],
		vec![TxOut {
			value: 5_000_000_000,
			output_type: 0,
			script_pubkey: vec![0x76, 0xa9, 0x14],
		}],
		0,
	);

	let coinbase_hash = coinbase_tx.txid();

	let parent_header = BlockHeader::v1(
		0x0001_0000,
		Hash256::ZERO,
		coinbase_hash,
		1_600_000_000,
		0x1d00_ffff,
		42,
	);

	let auxpow = AuxPow {
		coinbase_tx,
		parent_block_hash: Hash256::ZERO,
		coinbase_branch: vec![],
		coinbase_index: 0,
		chain_branch: vec![],
		chain_index: 0,
		parent_header,
	};

	auxpow.validate(aux_hash, &params).unwrap();
}

// -- Validation rejection tests --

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
	auxpow.parent_header = BlockHeader::v1(
		0x0002_0000,
		Hash256::ZERO,
		Hash256::ZERO,
		1_600_000_000,
		0x1d00_ffff,
		12345,
	);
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

#[test]
fn validate_rejects_coinbase_merkle_root_mismatch() {
	let params = ConsensusParams::mainnet();
	let aux_hash = double_sha256(b"test-block");
	let mut auxpow = make_valid_auxpow(aux_hash, &params);
	// Corrupt the parent header's merkle root
	auxpow.parent_header = BlockHeader::v1(
		0x0001_0000,
		Hash256::ZERO,
		Hash256::ZERO, // wrong merkle root
		1_600_000_000,
		0x1d00_ffff,
		42,
	);
	let result = auxpow.validate(aux_hash, &params);
	assert!(result.is_err());
	assert!(result.unwrap_err().to_string().contains("merkle root mismatch"));
}

#[test]
fn validate_rejects_root_not_found_in_scriptsig() {
	let params = ConsensusParams::mainnet();
	let aux_hash = double_sha256(b"test-block");
	let auxpow = make_valid_auxpow(aux_hash, &params);
	// Validate with a different aux hash -- the root won't be found
	let wrong_hash = double_sha256(b"wrong-block");
	let result = auxpow.validate(wrong_hash, &params);
	assert!(result.is_err());
	// Either coinbase merkle root mismatch or root not found (depends on order)
	let err = result.unwrap_err().to_string();
	assert!(err.contains("not found") || err.contains("mismatch"));
}

#[test]
fn validate_rejects_header_not_before_root() {
	let params = ConsensusParams::mainnet();
	let aux_hash = double_sha256(b"test-block");

	let chain_merkle_root = aux_hash;
	let mut root_be = *chain_merkle_root.as_bytes();
	root_be.reverse();

	let n_size: u32 = 1;
	let n_nonce: u32 = 0;

	// Place merged mining header NOT directly before root (add padding)
	let mut script_sig = Vec::new();
	script_sig.extend_from_slice(&[0xfa, 0xbe, 0x6d, 0x6d]); // header
	script_sig.push(0x00); // extra byte breaks adjacency
	script_sig.extend_from_slice(&root_be);
	script_sig.extend_from_slice(&n_size.to_le_bytes());
	script_sig.extend_from_slice(&n_nonce.to_le_bytes());

	let coinbase_tx = Transaction::v1(
		1,
		vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig,
			sequence: 0xFFFF_FFFF,
		}],
		vec![TxOut {
			value: 5_000_000_000,
			output_type: 0,
			script_pubkey: vec![0x76, 0xa9, 0x14],
		}],
		0,
	);

	let coinbase_hash = coinbase_tx.txid();
	let parent_header = BlockHeader::v1(
		0x0001_0000,
		Hash256::ZERO,
		coinbase_hash,
		1_600_000_000,
		0x1d00_ffff,
		42,
	);

	let auxpow = AuxPow {
		coinbase_tx,
		parent_block_hash: Hash256::ZERO,
		coinbase_branch: vec![],
		coinbase_index: 0,
		chain_branch: vec![],
		chain_index: 0,
		parent_header,
	};

	let result = auxpow.validate(aux_hash, &params);
	assert!(result.is_err());
	assert!(result.unwrap_err().to_string().contains("not directly before"));
}

#[test]
fn validate_rejects_multiple_merged_mining_headers() {
	let params = ConsensusParams::mainnet();
	let aux_hash = double_sha256(b"test-block");

	let chain_merkle_root = aux_hash;
	let mut root_be = *chain_merkle_root.as_bytes();
	root_be.reverse();

	let n_size: u32 = 1;
	let n_nonce: u32 = 0;

	// Two merged mining headers
	let mut script_sig = Vec::new();
	script_sig.extend_from_slice(&[0xfa, 0xbe, 0x6d, 0x6d]); // first header
	script_sig.extend_from_slice(&root_be);
	script_sig.extend_from_slice(&n_size.to_le_bytes());
	script_sig.extend_from_slice(&n_nonce.to_le_bytes());
	script_sig.extend_from_slice(&[0xfa, 0xbe, 0x6d, 0x6d]); // second header

	let coinbase_tx = Transaction::v1(
		1,
		vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig,
			sequence: 0xFFFF_FFFF,
		}],
		vec![TxOut {
			value: 5_000_000_000,
			output_type: 0,
			script_pubkey: vec![0x76, 0xa9, 0x14],
		}],
		0,
	);

	let coinbase_hash = coinbase_tx.txid();
	let parent_header = BlockHeader::v1(
		0x0001_0000,
		Hash256::ZERO,
		coinbase_hash,
		1_600_000_000,
		0x1d00_ffff,
		42,
	);

	let auxpow = AuxPow {
		coinbase_tx,
		parent_block_hash: Hash256::ZERO,
		coinbase_branch: vec![],
		coinbase_index: 0,
		chain_branch: vec![],
		chain_index: 0,
		parent_header,
	};

	let result = auxpow.validate(aux_hash, &params);
	assert!(result.is_err());
	assert!(result.unwrap_err().to_string().contains("multiple merged mining"));
}

#[test]
fn validate_rejects_nsize_mismatch() {
	let params = ConsensusParams::mainnet();
	let aux_hash = double_sha256(b"test-block");

	let chain_merkle_root = aux_hash;
	let mut root_be = *chain_merkle_root.as_bytes();
	root_be.reverse();

	let wrong_n_size: u32 = 4; // should be 1 for empty chain branch
	let n_nonce: u32 = 0;

	let mut script_sig = Vec::new();
	script_sig.extend_from_slice(&[0xfa, 0xbe, 0x6d, 0x6d]);
	script_sig.extend_from_slice(&root_be);
	script_sig.extend_from_slice(&wrong_n_size.to_le_bytes());
	script_sig.extend_from_slice(&n_nonce.to_le_bytes());

	let coinbase_tx = Transaction::v1(
		1,
		vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig,
			sequence: 0xFFFF_FFFF,
		}],
		vec![TxOut {
			value: 5_000_000_000,
			output_type: 0,
			script_pubkey: vec![0x76, 0xa9, 0x14],
		}],
		0,
	);

	let coinbase_hash = coinbase_tx.txid();
	let parent_header = BlockHeader::v1(
		0x0001_0000,
		Hash256::ZERO,
		coinbase_hash,
		1_600_000_000,
		0x1d00_ffff,
		42,
	);

	let auxpow = AuxPow {
		coinbase_tx,
		parent_block_hash: Hash256::ZERO,
		coinbase_branch: vec![],
		coinbase_index: 0,
		chain_branch: vec![],
		chain_index: 0,
		parent_header,
	};

	let result = auxpow.validate(aux_hash, &params);
	assert!(result.is_err());
	assert!(result.unwrap_err().to_string().contains("nSize"));
}

#[test]
fn validate_rejects_chain_index_mismatch() {
	let params = ConsensusParams::mainnet();
	let aux_hash = double_sha256(b"test-block");
	let mut auxpow = make_valid_auxpow(aux_hash, &params);
	// Force a wrong chain_index (expected is 0 for empty branch)
	auxpow.chain_index = 1;
	let result = auxpow.validate(aux_hash, &params);
	assert!(result.is_err());
	let err = result.unwrap_err().to_string();
	assert!(err.contains("chain index") || err.contains("nSize"));
}

#[test]
fn validate_rejects_missing_nsize_nnonce() {
	let params = ConsensusParams::mainnet();
	let aux_hash = double_sha256(b"test-block");

	let chain_merkle_root = aux_hash;
	let mut root_be = *chain_merkle_root.as_bytes();
	root_be.reverse();

	// Omit nSize and nNonce (script too short after root)
	let mut script_sig = Vec::new();
	script_sig.extend_from_slice(&[0xfa, 0xbe, 0x6d, 0x6d]);
	script_sig.extend_from_slice(&root_be);
	// No nSize/nNonce!

	let coinbase_tx = Transaction::v1(
		1,
		vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig,
			sequence: 0xFFFF_FFFF,
		}],
		vec![TxOut {
			value: 5_000_000_000,
			output_type: 0,
			script_pubkey: vec![0x76, 0xa9, 0x14],
		}],
		0,
	);

	let coinbase_hash = coinbase_tx.txid();
	let parent_header = BlockHeader::v1(
		0x0001_0000,
		Hash256::ZERO,
		coinbase_hash,
		1_600_000_000,
		0x1d00_ffff,
		42,
	);

	let auxpow = AuxPow {
		coinbase_tx,
		parent_block_hash: Hash256::ZERO,
		coinbase_branch: vec![],
		coinbase_index: 0,
		chain_branch: vec![],
		chain_index: 0,
		parent_header,
	};

	let result = auxpow.validate(aux_hash, &params);
	assert!(result.is_err());
	assert!(result.unwrap_err().to_string().contains("missing nSize"));
}

#[test]
fn validate_rejects_legacy_root_after_byte_20() {
	let params = ConsensusParams::mainnet();
	let aux_hash = double_sha256(b"test-block");

	let chain_merkle_root = aux_hash;
	let mut root_be = *chain_merkle_root.as_bytes();
	root_be.reverse();

	let n_size: u32 = 1;
	let n_nonce: u32 = 0;

	// No merged mining header, but root placed at byte 21 (past the 20-byte limit)
	let mut script_sig = vec![0x00; 21]; // 21 padding bytes
	script_sig.extend_from_slice(&root_be);
	script_sig.extend_from_slice(&n_size.to_le_bytes());
	script_sig.extend_from_slice(&n_nonce.to_le_bytes());

	let coinbase_tx = Transaction::v1(
		1,
		vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig,
			sequence: 0xFFFF_FFFF,
		}],
		vec![TxOut {
			value: 5_000_000_000,
			output_type: 0,
			script_pubkey: vec![0x76, 0xa9, 0x14],
		}],
		0,
	);

	let coinbase_hash = coinbase_tx.txid();
	let parent_header = BlockHeader::v1(
		0x0001_0000,
		Hash256::ZERO,
		coinbase_hash,
		1_600_000_000,
		0x1d00_ffff,
		42,
	);

	let auxpow = AuxPow {
		coinbase_tx,
		parent_block_hash: Hash256::ZERO,
		coinbase_branch: vec![],
		coinbase_index: 0,
		chain_branch: vec![],
		chain_index: 0,
		parent_header,
	};

	let result = auxpow.validate(aux_hash, &params);
	assert!(result.is_err());
	assert!(result.unwrap_err().to_string().contains("first 20 bytes"));
}

#[test]
fn validate_rejects_empty_coinbase_inputs() {
	let params = ConsensusParams::mainnet();
	let aux_hash = double_sha256(b"test-block");
	let mut auxpow = make_valid_auxpow(aux_hash, &params);

	// Replace coinbase with a tx that has no inputs
	auxpow.coinbase_tx = Transaction::v1(
		1,
		vec![], // no inputs
		vec![TxOut {
			value: 5_000_000_000,
			output_type: 0,
			script_pubkey: vec![0x76, 0xa9, 0x14],
		}],
		0,
	);

	let result = auxpow.validate(aux_hash, &params);
	assert!(result.is_err(), "expected error for empty coinbase inputs, got Ok");
	let err = result.unwrap_err().to_string();
	// The coinbase merkle root changes because txid changes, so the error
	// may be about the merkle root mismatch or missing inputs depending on
	// validation order. The key point is that it's rejected
	assert!(
		err.contains("no inputs") || err.contains("merkle root mismatch"),
		"unexpected error: {err}"
	);
}

// -- PoW hash tests --

#[test]
fn pow_hash_uses_parent_header_for_auxpow() {
	let auxpow = make_test_auxpow();
	let parent_expected = *double_sha256(&auxpow.parent_header.to_bytes()).as_bytes();

	let header = BlockHeader::V1(V1Header {
		core: HeaderCore {
			version: 0x0002_0100,
			prev_hash: Hash256::ZERO,
			merkle_root: Hash256::ZERO,
			timestamp: 1_600_000_000,
			bits: 0x1d00_ffff,
			nonce: 42,
		},
		auxpow: Some(Box::new(auxpow)),
	});

	// PoW hash should be of the parent header, not the i0coin header
	let result = pow_hash(&header);
	assert_eq!(result, parent_expected);
}

#[test]
fn pow_hash_uses_self_for_non_auxpow() {
	let header = BlockHeader::v1(1, Hash256::ZERO, Hash256::ZERO, 1_600_000_000, 0x1d00_ffff, 42);

	let self_expected = *double_sha256(&header.to_bytes()).as_bytes();
	let result = pow_hash(&header);
	assert_eq!(result, self_expected);
}

// -- BlockHeader version helper tests --

#[test]
fn header_version_helpers() {
	let header = BlockHeader::v1(0x0002_0100, Hash256::ZERO, Hash256::ZERO, 0, 0, 0);

	assert!(header.is_auxpow());
	assert_eq!(header.chain_id(), 2);
	assert_eq!(header.base_version(), 0);
	assert!(!header.is_legacy());
}

#[test]
fn header_legacy_version() {
	let header = BlockHeader::v1(1, Hash256::ZERO, Hash256::ZERO, 0, 0, 0);

	assert!(!header.is_auxpow());
	assert_eq!(header.chain_id(), 0);
	assert_eq!(header.base_version(), 1);
	assert!(header.is_legacy());
}
