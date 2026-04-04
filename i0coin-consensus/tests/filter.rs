// SPDX-License-Identifier: Apache-2.0

//! Tests for compact block filters (GCS encoding/decoding)

#![allow(
	clippy::unwrap_used,
	clippy::indexing_slicing,
	clippy::arithmetic_side_effects,
	clippy::missing_const_for_fn,
	clippy::unreadable_literal,
	clippy::cast_possible_truncation
)]

use i0coin_consensus::consensus::V2_BLOCK_VERSION;
use i0coin_consensus::filter::{block_filter_elements, filter_hash, gcs_build, gcs_match, gcs_match_any};
use i0coin_consensus::types::block::{Block, BlockHeader};
use i0coin_consensus::types::hash::Hash256;
use i0coin_consensus::types::transaction::{OutPoint, Transaction, TxIn, TxOut, V2Transaction};
use std::collections::BTreeSet;

fn make_key() -> (u64, u64) {
	(0x0706050403020100, 0x0F0E0D0C0B0A0908)
}

#[test]
fn empty_set_produces_empty_filter() {
	let elements = BTreeSet::new();
	let filter = gcs_build(&elements, make_key());
	assert!(filter.is_empty());
}

#[test]
fn single_element_filter_roundtrips() {
	let mut elements = BTreeSet::new();
	elements.insert(b"hello world".to_vec());
	let key = make_key();
	let filter = gcs_build(&elements, key);
	assert!(!filter.is_empty());
	assert!(gcs_match(&filter, 1, key, b"hello world"));
	assert!(!gcs_match(&filter, 1, key, b"goodbye world"));
}

#[test]
fn multiple_elements_all_match() {
	let items: Vec<Vec<u8>> = (0u8..10).map(|i| vec![i; 32]).collect();
	let elements: BTreeSet<Vec<u8>> = items.iter().cloned().collect();
	let key = make_key();
	let filter = gcs_build(&elements, key);
	let n = elements.len() as u32;
	for item in &items {
		assert!(gcs_match(&filter, n, key, item), "should match {item:?}");
	}
}

#[test]
fn non_member_usually_does_not_match() {
	let items: Vec<Vec<u8>> = (0u8..100).map(|i| vec![i; 32]).collect();
	let elements: BTreeSet<Vec<u8>> = items.iter().cloned().collect();
	let key = make_key();
	let filter = gcs_build(&elements, key);
	let n = elements.len() as u32;

	// Test 1000 non-members. With M=784931, expected false positives ~= 1000/784931 ~= 0.1%
	let mut false_positives = 0u32;
	for i in 0u16..1000 {
		let probe = [&[0xFF, 0xFF], &i.to_le_bytes()[..]].concat();
		if gcs_match(&filter, n, key, &probe) {
			false_positives += 1;
		}
	}
	// Should be very few (statistically ~0-3 with this FP rate)
	assert!(false_positives < 20, "too many false positives: {false_positives}/1000");
}

#[test]
fn match_any_finds_present_element() {
	let items: Vec<Vec<u8>> = (0u8..5).map(|i| vec![i; 32]).collect();
	let elements: BTreeSet<Vec<u8>> = items.iter().cloned().collect();
	let key = make_key();
	let filter = gcs_build(&elements, key);
	let n = elements.len() as u32;

	let mut targets = BTreeSet::new();
	targets.insert(vec![0xFF; 32]); // not in filter
	targets.insert(vec![3u8; 32]); // in filter
	assert!(gcs_match_any(&filter, n, key, &targets));
}

#[test]
fn match_any_single_element_filter() {
	let mut elements = BTreeSet::new();
	elements.insert(b"only element".to_vec());
	let key = make_key();
	let filter = gcs_build(&elements, key);

	let mut targets = BTreeSet::new();
	targets.insert(b"only element".to_vec());
	assert!(gcs_match_any(&filter, 1, key, &targets));
}

#[test]
fn match_any_returns_false_for_empty_targets() {
	let mut elements = BTreeSet::new();
	elements.insert(b"test".to_vec());
	let key = make_key();
	let filter = gcs_build(&elements, key);
	let targets = BTreeSet::new();
	assert!(!gcs_match_any(&filter, 1, key, &targets));
}

#[test]
fn deterministic_same_input_same_output() {
	let items: Vec<Vec<u8>> = (0u8..5).map(|i| vec![i; 16]).collect();
	let elements: BTreeSet<Vec<u8>> = items.iter().cloned().collect();
	let key = make_key();
	let filter1 = gcs_build(&elements, key);
	let filter2 = gcs_build(&elements, key);
	assert_eq!(filter1, filter2);
}

#[test]
fn different_keys_produce_different_filters() {
	let mut elements = BTreeSet::new();
	elements.insert(b"test data".to_vec());
	let filter1 = gcs_build(&elements, (1, 2));
	let filter2 = gcs_build(&elements, (3, 4));
	assert_ne!(filter1, filter2);
}

#[test]
fn filter_hash_empty_is_zero() {
	assert_eq!(filter_hash(0, &[]), Hash256::ZERO);
}

#[test]
fn filter_hash_nonempty_is_nonzero() {
	let hash = filter_hash(1, &[0xAB, 0xCD]);
	assert_ne!(hash, Hash256::ZERO);
}

#[test]
fn filter_hash_is_deterministic() {
	let h1 = filter_hash(5, &[1, 2, 3]);
	let h2 = filter_hash(5, &[1, 2, 3]);
	assert_eq!(h1, h2);
}

#[test]
fn filter_hash_different_n_different_hash() {
	let h1 = filter_hash(1, &[1, 2, 3]);
	let h2 = filter_hash(2, &[1, 2, 3]);
	assert_ne!(h1, h2);
}

fn v2_coinbase(height: u32) -> Transaction {
	let mut script_sig = vec![1u8];
	script_sig.push(height as u8);
	Transaction::V2(V2Transaction {
		version: 2,
		max_fee_cpu: 0,
		max_fee_storage: 0,
		max_fee_bandwidth: 0,
		priority_fee_rate: 0,
		vin: vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig,
			sequence: 0xFFFF_FFFF,
		}],
		vout: vec![TxOut {
			value: 100_000,
			output_type: 0,
			script_pubkey: vec![0x76, 0xa9, 0x14, 0x01, 0x02, 0x03],
		}],
		data_inputs: vec![],
		locktime: 0,
	})
}

fn make_block(coinbase: Transaction) -> Block {
	use i0coin_consensus::consensus::v2::hash::V2Hasher;
	use i0coin_consensus::types::block::compute_merkle_root;

	let txids = vec![coinbase.txid()];
	let (merkle_root, _) = compute_merkle_root(&V2Hasher, &txids);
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
	Block {
		header,
		transactions: vec![coinbase],
	}
}

#[test]
fn coinbase_only_block_elements() {
	let coinbase = v2_coinbase(1);
	let txid = coinbase.txid();
	let block = make_block(coinbase);

	let (elements, n) = block_filter_elements(&block, &[]);
	// Should contain: 1 output scriptPubKey + 1 txid = 2 elements
	assert_eq!(n, 2);
	assert!(elements.contains(&vec![0x76, 0xa9, 0x14, 0x01, 0x02, 0x03]));
	assert!(elements.contains(txid.as_bytes().as_slice()));
}

#[test]
fn op_return_output_excluded() {
	let coinbase = Transaction::V2(V2Transaction {
		version: 2,
		max_fee_cpu: 0,
		max_fee_storage: 0,
		max_fee_bandwidth: 0,
		priority_fee_rate: 0,
		vin: vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig: vec![1, 1],
			sequence: 0xFFFF_FFFF,
		}],
		vout: vec![
			TxOut {
				value: 100_000,
				output_type: 0,
				script_pubkey: vec![0x76, 0xa9, 0x14],
			},
			TxOut {
				value: 0,
				output_type: 0,
				// OP_RETURN output
				script_pubkey: vec![0x6a, 0x04, 0xDE, 0xAD],
			},
		],
		data_inputs: vec![],
		locktime: 0,
	});
	let block = make_block(coinbase);

	let (elements, n) = block_filter_elements(&block, &[]);
	// OP_RETURN output should be excluded, but txid still included
	// Elements: 1 scriptPubKey (non-OP_RETURN) + 1 txid = 2
	assert_eq!(n, 2);
	assert!(!elements.iter().any(|e| e.starts_with(&[0x6a])));
}

#[test]
fn op_false_op_return_output_excluded() {
	let coinbase = Transaction::V2(V2Transaction {
		version: 2,
		max_fee_cpu: 0,
		max_fee_storage: 0,
		max_fee_bandwidth: 0,
		priority_fee_rate: 0,
		vin: vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig: vec![1, 1],
			sequence: 0xFFFF_FFFF,
		}],
		vout: vec![TxOut {
			value: 0,
			output_type: 0,
			// OP_FALSE OP_RETURN output
			script_pubkey: vec![0x00, 0x6a, 0x04, 0xBE, 0xEF],
		}],
		data_inputs: vec![],
		locktime: 0,
	});
	let block = make_block(coinbase);

	let (_elements, n) = block_filter_elements(&block, &[]);
	// OP_FALSE OP_RETURN excluded, only txid remains
	assert_eq!(n, 1);
}

#[test]
fn spent_scripts_included() {
	let coinbase = v2_coinbase(1);
	let block = make_block(coinbase);

	let spent = vec![vec![0xAA, 0xBB, 0xCC]];
	let (elements, n) = block_filter_elements(&block, &spent);
	// 1 output script + 1 txid + 1 spent script = 3
	assert_eq!(n, 3);
	assert!(elements.contains(&vec![0xAA, 0xBB, 0xCC]));
}

#[test]
fn empty_script_pubkey_excluded() {
	let coinbase = Transaction::V2(V2Transaction {
		version: 2,
		max_fee_cpu: 0,
		max_fee_storage: 0,
		max_fee_bandwidth: 0,
		priority_fee_rate: 0,
		vin: vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig: vec![1, 1],
			sequence: 0xFFFF_FFFF,
		}],
		vout: vec![TxOut {
			value: 100_000,
			output_type: 0,
			script_pubkey: vec![],
		}],
		data_inputs: vec![],
		locktime: 0,
	});
	let block = make_block(coinbase);

	let (_elements, n) = block_filter_elements(&block, &[]);
	// Empty scriptPubKey excluded, only txid
	assert_eq!(n, 1);
}

#[test]
fn duplicate_scripts_deduplicated() {
	let script = vec![0x76, 0xa9, 0x14];
	let spent = vec![script.clone()]; // same as coinbase output script
	let coinbase = Transaction::V2(V2Transaction {
		version: 2,
		max_fee_cpu: 0,
		max_fee_storage: 0,
		max_fee_bandwidth: 0,
		priority_fee_rate: 0,
		vin: vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig: vec![1, 1],
			sequence: 0xFFFF_FFFF,
		}],
		vout: vec![TxOut {
			value: 100_000,
			output_type: 0,
			script_pubkey: script,
		}],
		data_inputs: vec![],
		locktime: 0,
	});
	let block = make_block(coinbase);

	let (_elements, n) = block_filter_elements(&block, &spent);
	// Duplicate script should be counted once: 1 script + 1 txid = 2
	assert_eq!(n, 2);
}
