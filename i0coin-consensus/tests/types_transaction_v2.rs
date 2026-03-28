// SPDX-License-Identifier: Apache-2.0

//! Tests for V2 transaction format

// Tests use unwrap/indexing for brevity since panics are the intended failure mode
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]

use i0coin_consensus::types::{
	hash::Hash256,
	transaction::{OutPoint, Transaction, TxIn, TxOut, V2Transaction},
};

fn sample_txin() -> TxIn {
	TxIn {
		prev_output: OutPoint {
			txid: Hash256::from_bytes([0xAA; 32]),
			index: 0,
		},
		script_sig: vec![0x48, 0x30, 0x45],
		sequence: 0xFFFF_FFFF,
	}
}

fn sample_txout() -> TxOut {
	TxOut {
		value: 50_0000_0000,
		output_type: 0,
		script_pubkey: vec![0x76, 0xa9, 0x14, 0x01, 0x02, 0x03],
	}
}

const fn sample_data_input() -> OutPoint {
	OutPoint {
		txid: Hash256::from_bytes([0xDD; 32]),
		index: 1,
	}
}

// -- Roundtrip tests --

#[test]
fn v2_roundtrip_no_data_inputs() {
	let tx = Transaction::v2(vec![sample_txin()], vec![sample_txout()], 0);

	let bytes = tx.to_bytes();
	let decoded = Transaction::from_v2_bytes(&bytes).unwrap();

	assert_eq!(decoded.version(), 2);
	assert_eq!(decoded.vin().len(), 1);
	assert_eq!(decoded.vout().len(), 1);
	assert_eq!(decoded.locktime(), 0);
	assert!(decoded.data_inputs().is_empty());
}

#[test]
fn v2_roundtrip_with_data_inputs() {
	let tx = Transaction::V2(V2Transaction {
		version: 2,
		max_fee_cpu: u32::MAX,
		max_fee_storage: u32::MAX,
		max_fee_bandwidth: u32::MAX,
		priority_fee_rate: 0,
		vin: vec![sample_txin()],
		vout: vec![sample_txout()],
		data_inputs: vec![sample_data_input(), sample_data_input()],
		locktime: 42,
	});

	let bytes = tx.to_bytes();
	let decoded = Transaction::from_v2_bytes(&bytes).unwrap();

	assert_eq!(decoded.version(), 2);
	assert_eq!(decoded.data_inputs().len(), 2);
	assert_eq!(decoded.data_inputs()[0].txid, Hash256::from_bytes([0xDD; 32]));
	assert_eq!(decoded.data_inputs()[0].index, 1);
	assert_eq!(decoded.locktime(), 42);
}

// -- Version dispatch --

#[test]
fn version_2_parses_as_v2() {
	let tx = Transaction::v2(vec![sample_txin()], vec![sample_txout()], 0);
	let bytes = tx.to_bytes();
	let decoded = Transaction::from_v2_bytes(&bytes).unwrap();

	let Transaction::V2(_) = &decoded else {
		panic!("version 2 should parse as V2 variant")
	};
}

#[test]
fn version_1_parses_as_v1() {
	let tx = Transaction::v1(1, vec![sample_txin()], vec![sample_txout()], 0);
	let bytes = tx.to_bytes();
	let decoded = Transaction::from_v2_bytes(&bytes).unwrap();

	let Transaction::V1(_) = &decoded else {
		panic!("version 1 should parse as V1 variant")
	};
}

#[test]
fn other_version_parses_as_v1() {
	// Version 3 should go through V1 path (consensus rejects later)
	let tx = Transaction::v1(3, vec![sample_txin()], vec![sample_txout()], 0);
	let bytes = tx.to_bytes();
	let decoded = Transaction::from_v2_bytes(&bytes).unwrap();

	let Transaction::V1(_) = &decoded else {
		panic!("version 3 should parse as V1 variant")
	};
	assert_eq!(decoded.version(), 3);
}

/// V1-format transaction with version=2 (BIP-68) must parse as V1 through
/// the default parser. This is critical for syncing the existing chain
#[test]
fn bip68_version2_parses_as_v1_through_default_parser() {
	let tx = Transaction::v1(2, vec![sample_txin()], vec![sample_txout()], 0);
	let bytes = tx.to_bytes();

	// Default parser (pre-fork) must always produce V1, even for version=2
	let decoded = Transaction::from_bytes(&bytes).unwrap();
	let Transaction::V1(inner) = &decoded else {
		panic!("version=2 V1-format tx must parse as V1 through from_bytes")
	};
	assert_eq!(inner.version, 2);
	assert_eq!(decoded.vin().len(), 1);
}

/// V1-format tx with version=2 will fail the V2 parser because the wire
/// format differs (V2 expects `data_inputs` after vout). This is correct:
/// post-fork, version=2 MUST use V2 format
#[test]
fn v1_format_version2_fails_v2_parser() {
	let tx = Transaction::v1(2, vec![sample_txin()], vec![sample_txout()], 0);
	let bytes = tx.to_bytes();

	// V2 parser interprets locktime bytes as data_in_count, then runs out of
	// bytes trying to read the "real" locktime. Should fail
	assert!(Transaction::from_v2_bytes(&bytes).is_err());
	// The key assertion: from_bytes (default) always works for V1 chains
	assert!(Transaction::from_bytes(&bytes).is_ok());
}

// -- Data inputs in txid --

#[test]
fn data_inputs_affect_txid() {
	let tx_no_di = Transaction::v2(vec![sample_txin()], vec![sample_txout()], 0);

	let tx_with_di = Transaction::V2(V2Transaction {
		version: 2,
		max_fee_cpu: u32::MAX,
		max_fee_storage: u32::MAX,
		max_fee_bandwidth: u32::MAX,
		priority_fee_rate: 0,
		vin: vec![sample_txin()],
		vout: vec![sample_txout()],
		data_inputs: vec![sample_data_input()],
		locktime: 0,
	});

	assert_ne!(tx_no_di.txid(), tx_with_di.txid(), "data inputs should affect txid");
}

#[test]
fn v2_txid_uses_blake3() {
	let tx = Transaction::v2(vec![sample_txin()], vec![sample_txout()], 0);
	let bytes = tx.to_bytes();

	// V2 txid should be BLAKE3, not SHA-256d
	let expected = Hash256::from_bytes(*blake3::hash(&bytes).as_bytes());
	assert_eq!(tx.txid(), expected, "V2 txid should use BLAKE3");
}

#[test]
fn v1_txid_uses_sha256d() {
	use i0coin_consensus::types::hash::double_sha256;

	let tx = Transaction::v1(1, vec![sample_txin()], vec![sample_txout()], 0);
	let bytes = tx.to_bytes();

	let expected = double_sha256(&bytes);
	assert_eq!(tx.txid(), expected, "V1 txid should use SHA-256d");
}

// -- Coinbase --

#[test]
fn v2_coinbase_detection() {
	let tx = Transaction::V2(V2Transaction {
		version: 2,
		max_fee_cpu: u32::MAX,
		max_fee_storage: u32::MAX,
		max_fee_bandwidth: u32::MAX,
		priority_fee_rate: 0,
		vin: vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig: vec![0x03, 0x01, 0x00, 0x00],
			sequence: 0xFFFF_FFFF,
		}],
		vout: vec![sample_txout()],
		data_inputs: vec![],
		locktime: 0,
	});
	assert!(tx.is_coinbase());
}

// -- Accessor consistency --

#[test]
fn v1_data_inputs_is_empty() {
	let tx = Transaction::v1(1, vec![sample_txin()], vec![sample_txout()], 0);
	assert!(tx.data_inputs().is_empty());
}

// -- Wire format --

#[test]
fn v2_wire_format_has_data_inputs_between_vout_and_locktime() {
	let tx = Transaction::V2(V2Transaction {
		version: 2,
		max_fee_cpu: u32::MAX,
		max_fee_storage: u32::MAX,
		max_fee_bandwidth: u32::MAX,
		priority_fee_rate: 0,
		vin: vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig: vec![],
			sequence: 0,
		}],
		vout: vec![TxOut {
			value: 0,
			output_type: 0,
			script_pubkey: vec![],
		}],
		data_inputs: vec![],
		locktime: 0x1234_5678,
	});

	let bytes = tx.to_bytes();

	// Last 4 bytes should be locktime
	let len = bytes.len();
	assert_eq!(
		&bytes[len - 4..],
		&0x1234_5678u32.to_le_bytes(),
		"locktime should be at the end"
	);

	// Fee caps should be at bytes 4..16 (right after version)
	assert_eq!(&bytes[4..8], &u32::MAX.to_le_bytes(), "max_fee_cpu at offset 4");
	assert_eq!(&bytes[8..12], &u32::MAX.to_le_bytes(), "max_fee_storage at offset 8");
	assert_eq!(
		&bytes[12..16],
		&u32::MAX.to_le_bytes(),
		"max_fee_bandwidth at offset 12"
	);

	// Second to last byte before locktime should be data_in_count = 0
	assert_eq!(bytes[len - 5], 0, "data_in_count should be 0");
}
