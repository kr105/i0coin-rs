// SPDX-License-Identifier: Apache-2.0

// Tests use unwrap/indexing for brevity since panics are the intended failure mode
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use i0coin_consensus::consensus::ChainLookup;
use i0coin_consensus::consensus::compute_median_time_past;
use i0coin_consensus::consensus::v1::block_rules::check_block_context;
use i0coin_consensus::types::{
	block::{Block, BlockHeader},
	hash::Hash256,
	transaction::{OutPoint, Transaction, TxIn, TxOut},
};

/// Mock chain for MTP tests -- stores (timestamp, bits) indexed by height
struct MockChain {
	headers: Vec<(u32, u32)>,
}

impl MockChain {
	fn new(timestamps: &[u32]) -> Self {
		Self {
			headers: timestamps.iter().map(|&ts| (ts, 0x1d00_ffff)).collect(),
		}
	}
}

impl ChainLookup for MockChain {
	fn header_at(&self, height: u32) -> Option<(u32, u32)> {
		self.headers.get(height as usize).copied()
	}
}

/// Encodes a block height as a `CScript` number for BIP34 coinbase
fn encode_script_height(height: u32) -> Vec<u8> {
	if height == 0 {
		return vec![0x00]; // OP_0
	}
	let mut n = height;
	let mut data = Vec::new();
	while n > 0 {
		#[allow(clippy::cast_possible_truncation)] // n & 0xff masks to 8 bits, fits in u8
		data.push((n & 0xff) as u8);
		n >>= 8;
	}
	// If the most significant byte has the sign bit set, append 0x00
	if data.last().unwrap() & 0x80 != 0 {
		data.push(0x00);
	}
	let mut script = Vec::new();
	#[allow(clippy::cast_possible_truncation)] // height encoding is at most 4 bytes, len fits in u8
	script.push(data.len() as u8); // push opcode = length
	script.extend_from_slice(&data);
	script
}

fn coinbase_with_height(height: u32, value: i64) -> Transaction {
	let mut script_sig = encode_script_height(height);
	// Pad to at least 2 bytes for MIN_COINBASE_SCRIPTSIG
	while script_sig.len() < 2 {
		script_sig.push(0x00);
	}
	Transaction::v1(
		1,
		vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig,
			sequence: 0xFFFF_FFFF,
		}],
		vec![TxOut {
			value,
			output_type: 0,
			script_pubkey: vec![0x76, 0xa9],
		}],
		0,
	)
}

fn make_block(version: i32, timestamp: u32, height: u32, value: i64) -> Block {
	Block {
		header: BlockHeader::v1(version, Hash256::ZERO, Hash256::ZERO, timestamp, 0x1d00_ffff, 0),
		transactions: vec![coinbase_with_height(height, value)],
	}
}

// --- MTP tests ---

#[test]
fn mtp_with_11_blocks() {
	let timestamps: Vec<u32> = (0..11).map(|i| (i + 1) * 100).collect();
	let chain = MockChain::new(&timestamps);
	assert_eq!(compute_median_time_past(&chain, 10), Some(600));
}

#[test]
fn mtp_with_fewer_than_11_blocks() {
	// 3 blocks at heights 0,1,2 with timestamps 100, 300, 200
	// Sorted: [100, 200, 300], median (index 1) = 200
	let chain = MockChain::new(&[100, 300, 200]);
	assert_eq!(compute_median_time_past(&chain, 2), Some(200));
}

#[test]
fn mtp_at_genesis() {
	let chain = MockChain::new(&[1_313_457_620]);
	assert_eq!(compute_median_time_past(&chain, 0), Some(1_313_457_620));
}

#[test]
fn mtp_missing_header_returns_none() {
	let chain = MockChain::new(&[100]); // only height 0
	assert_eq!(compute_median_time_past(&chain, 5), None);
}

// --- Contextual validation tests ---

#[test]
fn valid_block_context() {
	let block = make_block(2, 2000, 111, 50_0000_0000);
	assert!(check_block_context(&block, 111, 1000, 2100).is_ok());
}

#[test]
fn reject_timestamp_before_mtp() {
	let block = make_block(2, 999, 111, 50_0000_0000);
	let err = check_block_context(&block, 111, 1000, 2100).unwrap_err();
	assert!(err.to_string().contains("time-too-old"), "{err}");
}

#[test]
fn reject_timestamp_equal_to_mtp() {
	let block = make_block(2, 1000, 111, 50_0000_0000);
	let err = check_block_context(&block, 111, 1000, 2100).unwrap_err();
	assert!(err.to_string().contains("time-too-old"), "{err}");
}

#[test]
fn reject_timestamp_too_far_future() {
	let block = make_block(2, 2151, 111, 50_0000_0000);
	let err = check_block_context(&block, 111, 1000, 2000).unwrap_err();
	assert!(err.to_string().contains("time-too-new"), "{err}");
}

#[test]
fn accept_timestamp_at_future_boundary() {
	let block = make_block(2, 2150, 111, 50_0000_0000);
	assert!(check_block_context(&block, 111, 1000, 2000).is_ok());
}

#[test]
fn accept_version_1_at_any_height() {
	// i0coin does not enforce BIP34 (consensus.BIP34Height = -1)
	let block = make_block(1, 2000, 111, 50_0000_0000);
	assert!(check_block_context(&block, 111, 1000, 2100).is_ok());
	assert!(check_block_context(&block, 500, 1000, 2100).is_ok());
}

#[test]
fn accept_wrong_coinbase_height_encoding() {
	// i0coin does not enforce BIP34 height-in-coinbase
	let block = make_block(2, 2000, 111, 50_0000_0000);
	assert!(check_block_context(&block, 200, 1000, 2100).is_ok());
}

// BIP34 height encoding tests removed -- i0coin does not enforce BIP34

#[test]
fn reject_coinbase_output_exceeds_sanity_cap() {
	let block = make_block(
		2,
		2000,
		111,
		i0coin_consensus::consensus::v1::subsidy::MAX_MONEY
			+ i0coin_consensus::consensus::v1::subsidy::get_block_subsidy(111)
			+ 1,
	);
	let err = check_block_context(&block, 111, 1000, 2100).unwrap_err();
	assert!(err.to_string().contains("coinbase"), "{err}");
}
