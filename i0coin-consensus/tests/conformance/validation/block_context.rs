// SPDX-License-Identifier: Apache-2.0

use i0coin_consensus::consensus::v1::block_rules::MAX_FUTURE_BLOCK_TIME as V1_MAX_FUTURE;
use i0coin_consensus::consensus::v1::hash::V1Hasher;
use i0coin_consensus::consensus::v1::subsidy::{COIN, get_block_subsidy};
use i0coin_consensus::consensus::v2::block_rules::encode_script_height;
use i0coin_consensus::consensus::v2::hash::V2Hasher;
use i0coin_consensus::consensus::v2::subsidy::TAIL_EMISSION;
use i0coin_consensus::consensus::{ConsensusProfile, V2_BLOCK_VERSION};
use i0coin_consensus::types::block::{Block, BlockHeader, compute_merkle_root};
use i0coin_consensus::types::hash::Hash256;
use i0coin_consensus::types::transaction::{OutPoint, Transaction, TxIn, TxOut, V2Transaction};
use i0coin_test_support::conformance::synthetic_chain::*;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Encodes height as a BIP34-style CScript push for V1 coinbase
fn v1_encode_height(height: u32) -> Vec<u8> {
	if height == 0 {
		return vec![0x00];
	}
	if height <= 16 {
		return vec![0x50 + height as u8];
	}
	let mut data = Vec::with_capacity(5);
	let mut val = height;
	while val > 0 {
		data.push((val & 0xff) as u8);
		val >>= 8;
	}
	if data.last().unwrap() & 0x80 != 0 {
		data.push(0x00);
	}
	let mut result = Vec::with_capacity(data.len() + 1);
	result.push(data.len() as u8);
	result.extend_from_slice(&data);
	result
}

/// Builds a minimal V1 coinbase with the given scriptSig and output value
fn v1_coinbase(script_sig: Vec<u8>, value: i64) -> Transaction {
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
			script_pubkey: vec![0x76, 0xa9, 0x14, 0x01, 0x02, 0x03],
		}],
		0,
	)
}

/// Assembles a V1 block from a coinbase tx, with correct merkle root
fn v1_block(chain: &SyntheticChain, coinbase: Transaction, timestamp: u32) -> Block {
	let txids: Vec<Hash256> = vec![coinbase.txid()];
	let (merkle_root, _) = compute_merkle_root(&V1Hasher, &txids);
	let header = BlockHeader::v1(1, chain.tip().block_hash(), merkle_root, timestamp, 0x1d00_ffff, 0);
	Block {
		header,
		transactions: vec![coinbase],
	}
}

/// Builds a minimal V2 coinbase with the given scriptSig and output value
fn v2_coinbase(script_sig: Vec<u8>, value: i64) -> Transaction {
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
			value,
			output_type: 0,
			script_pubkey: vec![0x76, 0xa9, 0x14, 0x01, 0x02, 0x03],
		}],
		data_inputs: vec![],
		locktime: 0,
	})
}

/// Assembles a V2 block from a coinbase tx, with correct merkle root
fn v2_block(chain: &SyntheticChain, height: u32, coinbase: Transaction, timestamp: u32) -> Block {
	let txids: Vec<Hash256> = vec![coinbase.txid()];
	let (merkle_root, _) = compute_merkle_root(&V2Hasher, &txids);
	let header = BlockHeader::v2(
		V2_BLOCK_VERSION,
		chain.tip().block_hash(),
		merkle_root,
		timestamp,
		0x207f_ffff,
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

/// Builds a V1 chain with enough history for a well-defined MTP
fn v1_chain() -> SyntheticChain {
	let mut chain = SyntheticChain::new(SyntheticChainParams::v1_only());
	chain.extend_headers(11);
	chain
}

/// Builds a V2 chain with enough history for a well-defined MTP
fn v2_chain() -> SyntheticChain {
	let mut chain = SyntheticChain::new(SyntheticChainParams::v2_only());
	chain.extend_headers(11);
	chain
}

// ---------------------------------------------------------------------------
// V1: timestamp too far in the future
// ---------------------------------------------------------------------------

#[test]
fn v1_block_timestamp_beyond_future_offset_rejected() {
	let chain = v1_chain();
	let profile = ConsensusProfile::v1();
	let height = chain.height() + 1;
	let mtp = chain.median_time();
	let adjusted = chain.adjusted_time();

	// One second past the allowed window
	let bad_ts = adjusted + V1_MAX_FUTURE + 1;
	let coinbase = v1_coinbase(v1_encode_height(height), get_block_subsidy(height));
	let block = v1_block(&chain, coinbase, bad_ts);

	let result = profile.block_rules.check_block_context(&block, height, mtp, adjusted);
	assert!(
		result.is_err(),
		"expected rejection for V1 block timestamp beyond future offset"
	);
}

// ---------------------------------------------------------------------------
// V1: timestamp not strictly greater than MTP
// ---------------------------------------------------------------------------

#[test]
fn v1_block_timestamp_before_mtp_rejected() {
	let chain = v1_chain();
	let profile = ConsensusProfile::v1();
	let height = chain.height() + 1;
	let mtp = chain.median_time();
	let adjusted = chain.adjusted_time();

	// Timestamp equal to MTP must be rejected (must be strictly greater)
	let coinbase = v1_coinbase(v1_encode_height(height), get_block_subsidy(height));
	let block = v1_block(&chain, coinbase, mtp);

	let result = profile.block_rules.check_block_context(&block, height, mtp, adjusted);
	assert!(
		result.is_err(),
		"expected rejection for V1 block timestamp equal to MTP"
	);
}

// ---------------------------------------------------------------------------
// V1: coinbase output exceeds sanity cap
// ---------------------------------------------------------------------------

#[test]
fn v1_coinbase_output_exceeds_sanity_cap_rejected() {
	let chain = v1_chain();
	let profile = ConsensusProfile::v1();
	let height = chain.height() + 1;
	let mtp = chain.median_time();
	let adjusted = chain.adjusted_time();

	// Sanity cap is subsidy + 100*COIN; use subsidy + 101*COIN to exceed it
	let subsidy = get_block_subsidy(height);
	let value = subsidy + 101 * COIN;
	let coinbase = v1_coinbase(v1_encode_height(height), value);
	// Timestamp must be strictly > mtp and within future window
	let ts = mtp + 1;
	let block = v1_block(&chain, coinbase, ts);

	let result = profile.block_rules.check_block_context(&block, height, mtp, adjusted);
	assert!(
		result.is_err(),
		"expected rejection for V1 coinbase output exceeding sanity cap"
	);
}

// ---------------------------------------------------------------------------
// V2: coinbase height encoding mismatch
// ---------------------------------------------------------------------------

#[test]
fn v2_coinbase_height_encoding_mismatch_rejected() {
	let chain = v2_chain();
	let profile = ConsensusProfile::v2();
	let height = chain.height() + 1;
	let mtp = chain.median_time();
	let adjusted = chain.adjusted_time();

	// Encode a wrong height in the coinbase scriptSig while the block header
	// claims the correct height
	let wrong_height = height + 999;
	let script_sig = encode_script_height(wrong_height);
	let coinbase = v2_coinbase(script_sig, TAIL_EMISSION);
	let ts = mtp + 1;
	let block = v2_block(&chain, height, coinbase, ts);

	let result = profile.block_rules.check_block_context(&block, height, mtp, adjusted);
	assert!(
		result.is_err(),
		"expected rejection for V2 coinbase with mismatched height encoding"
	);
}
