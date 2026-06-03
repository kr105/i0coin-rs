// SPDX-License-Identifier: Apache-2.0

//! Parsing conformance tests
//!
//! Verifies that byte-level validation enforced during deserialization
//! correctly rejects malformed inputs. These tests exercise validation
//! that lives in serialization types (not `check_*` methods)

use i0coin_consensus::codec::write_varint;
use i0coin_consensus::consensus::V2_BLOCK_VERSION;
use i0coin_consensus::consensus::v2::block_rules::encode_script_height;
use i0coin_consensus::consensus::v2::hash::V2Hasher;
use i0coin_consensus::consensus::v2::subsidy::TAIL_EMISSION;
use i0coin_consensus::types::block::{Block, BlockHeader, V2_RESERVED_SIZE, compute_merkle_root};
use i0coin_consensus::types::hash::Hash256;
use i0coin_consensus::types::transaction::{
	MAX_DATA_INPUTS, MAX_SCRIPT_SIZE, MAX_TX_IN_OUT, OutPoint, Transaction, TxIn, TxOut, V2Transaction,
};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn make_v2_coinbase(height: u32) -> Transaction {
	let mut script_sig = encode_script_height(height);
	while script_sig.len() < 2 {
		script_sig.push(0x00);
	}
	Transaction::V2(V2Transaction {
		version: 2,
		max_fee_cpu: u32::MAX,
		max_fee_storage: u32::MAX,
		max_fee_bandwidth: u32::MAX,
		priority_fee_rate: 0,
		vin: vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig,
			sequence: 0xFFFF_FFFF,
		}],
		vout: vec![TxOut {
			value: TAIL_EMISSION,
			output_type: 0,
			script_pubkey: vec![0x76, 0xa9, 0x14, 0x01, 0x02, 0x03],
		}],
		data_inputs: vec![],
		locktime: 0,
	})
}

fn make_v2_block(height: u32) -> Block {
	let coinbase = make_v2_coinbase(height);
	let txids = vec![coinbase.txid()];
	let (merkle_root, _) = compute_merkle_root(&V2Hasher, &txids);
	let header = BlockHeader::v2(
		V2_BLOCK_VERSION,
		Hash256::ZERO,
		merkle_root,
		1_700_000_000,
		0x2100_ffff,
		0,
		height,
		Hash256::ZERO,
		Hash256::ZERO,
		Hash256::ZERO,
		0,
	);
	Block {
		header,
		transactions: vec![coinbase],
	}
}

// ---------------------------------------------------------------------------
// Test 1: V2 header reserved field must be all-zero
// ---------------------------------------------------------------------------

/// A V2 header with any non-zero byte in the 72-byte reserved field must be rejected
#[test]
fn v2_header_reserved_field_nonzero_rejected() {
	let block = make_v2_block(100);
	let mut bytes = block.header.to_bytes();

	// Reserved field occupies the last V2_RESERVED_SIZE bytes of the 256-byte header.
	// The V2 header layout places reserved at offset 256 - V2_RESERVED_SIZE
	let reserved_start = 256 - V2_RESERVED_SIZE;

	// Corrupt a byte in the middle of the reserved field
	bytes[reserved_start + V2_RESERVED_SIZE / 2] = 0x01;

	let result = BlockHeader::from_v2_bytes(&bytes);
	assert!(result.is_err(), "non-zero reserved byte should be rejected");
}

// ---------------------------------------------------------------------------
// Test 2: wrong merkle root rejected at parse-and-validate level
// ---------------------------------------------------------------------------

/// A V2 block whose header merkle root does not match the computed root is rejected
/// during deserialization by `from_v2_bytes_and_validate`
#[test]
fn block_with_incorrect_merkle_root_rejected() {
	let mut block = make_v2_block(100);

	// Replace merkle root with a wrong value
	block.header = BlockHeader::v2(
		V2_BLOCK_VERSION,
		block.header.prev_hash(),
		Hash256::from_bytes([0xFF; 32]),
		block.header.timestamp(),
		block.header.bits(),
		block.header.nonce(),
		100,
		Hash256::ZERO,
		Hash256::ZERO,
		Hash256::ZERO,
		0,
	);

	let bytes = block.to_bytes();
	let result = Block::from_v2_bytes_and_validate(&bytes);
	assert!(result.is_err(), "block with wrong merkle root should be rejected");
	let msg = result.unwrap_err().to_string();
	assert!(msg.contains("merkle"), "error should mention merkle, got: {msg}");
}

// ---------------------------------------------------------------------------
// Test 3: CVE-2012-2459 -- duplicate transactions detected
// ---------------------------------------------------------------------------

/// A block with duplicate transactions must be rejected.
/// `compute_merkle_root` sets the mutated flag, and `from_v2_bytes_and_validate`
/// returns an error citing CVE-2012-2459
#[test]
fn cve_2012_2459_duplicate_tx_detected() {
	let coinbase = make_v2_coinbase(1);
	let txids = vec![coinbase.txid(), coinbase.txid()]; // duplicate

	let (merkle_root, mutated) = compute_merkle_root(&V2Hasher, &txids);
	assert!(mutated, "duplicate txids should set the mutated flag");

	// Build a block that encodes the (mutated) merkle root so from_v2_bytes passes,
	// but from_v2_bytes_and_validate catches the duplication
	let header = BlockHeader::v2(
		V2_BLOCK_VERSION,
		Hash256::ZERO,
		merkle_root,
		1_700_000_000,
		0x2100_ffff,
		0,
		1,
		Hash256::ZERO,
		Hash256::ZERO,
		Hash256::ZERO,
		0,
	);
	let block = Block {
		header,
		transactions: vec![coinbase.clone(), coinbase],
	};

	let bytes = block.to_bytes();
	let result = Block::from_v2_bytes_and_validate(&bytes);
	assert!(result.is_err(), "block with duplicate transactions should be rejected");
	let msg = result.unwrap_err().to_string();
	assert!(
		msg.contains("CVE-2012-2459") || msg.contains("duplicate"),
		"error should mention duplicate, got: {msg}"
	);
}

// ---------------------------------------------------------------------------
// Test 4: V2 tx with more than MAX_DATA_INPUTS data inputs rejected
// ---------------------------------------------------------------------------

/// Serialized V2 tx claiming more data inputs than the MAX_DATA_INPUTS limit
/// must be rejected by `Transaction::from_v2_bytes`
#[test]
fn v2_tx_exceeds_max_data_inputs_rejected() {
	// Build a minimal valid V2 tx and then manually craft bytes with too many data inputs.
	// We use the wire format directly to avoid actually allocating 257 OutPoints.
	//
	// V2Transaction wire layout:
	//   version (i32 LE) | max_fee_cpu | max_fee_storage | max_fee_bandwidth | priority_fee_rate
	//   varint(vin_count) | [vin...] | varint(vout_count) | [vout...] | varint(data_in_count) | [data_inputs...] | locktime

	let coinbase = make_v2_coinbase(1);
	let serialized = coinbase.to_bytes();

	// Locate the data_inputs varint by building a known-good tx and measuring offsets.
	// Rather than offset arithmetic, we serialize a v2 tx with zero data inputs and
	// replace the trailing "0x00 (data_in_count=0) + locktime" with an oversized count.
	//
	// The last 5 bytes of a V2 coinbase with 0 data inputs are:
	//   [0x00] (data_in_count varint) + [locktime: 4 bytes LE]
	// Replace with MAX_DATA_INPUTS + 1 encoded as a varint, followed by locktime.

	let count_too_large = MAX_DATA_INPUTS + 1;

	// Strip the original data_in_count byte (0x00) and locktime from the end
	let body = &serialized[..serialized.len() - 5];

	let mut crafted = body.to_vec();
	write_varint(&mut crafted, count_too_large);
	// Append zeros for locktime (the parser will error before reading locktime)
	crafted.extend_from_slice(&[0u8; 4]);

	let result = Transaction::from_v2_bytes(&crafted);
	assert!(result.is_err(), "V2 tx with too many data inputs should be rejected");
	let msg = result.unwrap_err().to_string();
	assert!(
		msg.contains("data_in") || msg.contains("data input") || msg.contains("256"),
		"error should mention data inputs, got: {msg}"
	);
}

// ---------------------------------------------------------------------------
// Test 5: transaction with oversized scriptPubKey rejected
// ---------------------------------------------------------------------------

/// A transaction whose scriptPubKey exceeds MAX_SCRIPT_SIZE must be rejected
/// when the serialized bytes are parsed back
#[test]
fn tx_with_oversized_script_rejected() {
	// Build a V2 tx with a scriptPubKey that is exactly one byte over the limit.
	// The oversized script is placed in the output so `to_bytes` will encode it
	// (no validation at build time), and the parser must reject it
	let oversized_script = vec![0x51u8; MAX_SCRIPT_SIZE + 1];

	let tx = Transaction::V2(V2Transaction {
		version: 2,
		max_fee_cpu: u32::MAX,
		max_fee_storage: u32::MAX,
		max_fee_bandwidth: u32::MAX,
		priority_fee_rate: 0,
		vin: vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig: vec![0x01, 0x00],
			sequence: 0xFFFF_FFFF,
		}],
		vout: vec![TxOut {
			value: TAIL_EMISSION,
			output_type: 0,
			script_pubkey: oversized_script,
		}],
		data_inputs: vec![],
		locktime: 0,
	});

	let bytes = tx.to_bytes();
	let result = Transaction::from_v2_bytes(&bytes);
	assert!(result.is_err(), "tx with oversized script should be rejected");
	let msg = result.unwrap_err().to_string();
	assert!(
		msg.contains("script") || msg.contains("10000") || msg.contains("10_000"),
		"error should mention script size, got: {msg}"
	);
}

// ---------------------------------------------------------------------------
// Test 6: transaction with too many inputs rejected
// ---------------------------------------------------------------------------

/// Raw bytes claiming more inputs than MAX_TX_IN_OUT must be rejected by
/// `Transaction::from_v2_bytes`
#[test]
fn tx_with_too_many_inputs_rejected() {
	// Craft the minimal V2 tx header bytes followed by a varint claiming
	// MAX_TX_IN_OUT + 1 inputs.  The parser must reject before attempting
	// to read that many inputs
	let count_too_large = MAX_TX_IN_OUT + 1;

	let mut bytes = Vec::new();
	// version = 2 (i32 LE)
	bytes.extend_from_slice(&2i32.to_le_bytes());
	// max_fee_cpu, max_fee_storage, max_fee_bandwidth, priority_fee_rate
	bytes.extend_from_slice(&u32::MAX.to_le_bytes());
	bytes.extend_from_slice(&u32::MAX.to_le_bytes());
	bytes.extend_from_slice(&u32::MAX.to_le_bytes());
	bytes.extend_from_slice(&0u32.to_le_bytes());
	// vin_count = MAX_TX_IN_OUT + 1
	write_varint(&mut bytes, count_too_large);
	// No actual input bytes follow; the parser should error before reading them

	let result = Transaction::from_v2_bytes(&bytes);
	assert!(result.is_err(), "tx with too many inputs should be rejected");
	let msg = result.unwrap_err().to_string();
	assert!(
		msg.contains("vin") || msg.contains("50000") || msg.contains("50_000") || msg.contains("maximum"),
		"error should mention input count limit, got: {msg}"
	);
}
