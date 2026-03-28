// SPDX-License-Identifier: Apache-2.0

#![allow(
	clippy::unwrap_used,
	clippy::indexing_slicing,
	clippy::arithmetic_side_effects,
	clippy::cast_possible_truncation,
	clippy::cast_possible_wrap,
	clippy::type_complexity
)]

use i0coin_consensus::codec::write_varint;
use i0coin_consensus::script::sighash_v2::{FORK_ID, SighashContext, SpentUtxo};
use i0coin_consensus::types::hash::Hash256;
use i0coin_consensus::types::transaction::{OutPoint, TxIn, TxOut, V2Transaction};

#[test]
fn fork_id_is_i0c2_ascii() {
	assert_eq!(FORK_ID, 0x4930_4332);
	assert_eq!(&FORK_ID.to_be_bytes(), b"I0C2");
}

#[test]
fn spent_utxo_stores_value_and_script() {
	let script = vec![0x76, 0xa9, 0x14];
	let utxo = SpentUtxo {
		value: 50_0000_0000,
		script_pubkey: &script,
	};
	assert_eq!(utxo.value, 50_0000_0000);
	assert_eq!(utxo.script_pubkey, &[0x76, 0xa9, 0x14]);
}

fn make_test_v2_tx(num_inputs: usize, num_outputs: usize) -> V2Transaction {
	let vin: Vec<TxIn> = (0..num_inputs)
		.map(|i| TxIn {
			prev_output: OutPoint {
				txid: Hash256::from_bytes([i as u8; 32]),
				index: 0,
			},
			script_sig: vec![],
			sequence: 0xFFFF_FFFF,
		})
		.collect();

	let vout: Vec<TxOut> = (0..num_outputs)
		.map(|i| TxOut {
			value: ((i + 1) * 1_0000_0000) as i64,
			output_type: 1,
			script_pubkey: vec![0x76, 0xa9, 0x14, i as u8],
		})
		.collect();

	V2Transaction {
		version: 2,
		max_fee_cpu: 1000,
		max_fee_storage: 2000,
		max_fee_bandwidth: 3000,
		priority_fee_rate: 100,
		vin,
		vout,
		data_inputs: vec![],
		locktime: 0,
	}
}

fn make_spent_utxos(n: usize) -> Vec<(i64, Vec<u8>)> {
	(0..n)
		.map(|i| ((i + 1) as i64 * 1_0000_0000, vec![0x76, 0xa9, i as u8]))
		.collect()
}

fn to_spent_utxo_refs(data: &[(i64, Vec<u8>)]) -> Vec<SpentUtxo<'_>> {
	data.iter()
		.map(|(value, script)| SpentUtxo {
			value: *value,
			script_pubkey: script,
		})
		.collect()
}

#[test]
fn context_new_succeeds_with_matching_lengths() {
	let tx = make_test_v2_tx(2, 2);
	let utxo_data = make_spent_utxos(2);
	let utxos = to_spent_utxo_refs(&utxo_data);
	let ctx = SighashContext::new(&tx, &utxos);
	assert!(ctx.is_ok());
}

#[test]
fn context_new_fails_with_mismatched_lengths() {
	let tx = make_test_v2_tx(2, 2);
	let utxo_data = make_spent_utxos(3);
	let utxos = to_spent_utxo_refs(&utxo_data);
	let ctx = SighashContext::new(&tx, &utxos);
	assert!(ctx.is_err());
}

#[test]
fn context_new_rejects_coinbase_transaction() {
	let tx = V2Transaction {
		version: 2,
		max_fee_cpu: 0,
		max_fee_storage: 0,
		max_fee_bandwidth: 0,
		priority_fee_rate: 0,
		vin: vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig: vec![0x03, 0x01, 0x00, 0x00],
			sequence: 0xFFFF_FFFF,
		}],
		vout: vec![TxOut {
			value: 5_0000_0000,
			output_type: 0,
			script_pubkey: vec![0x76, 0xa9],
		}],
		data_inputs: vec![],
		locktime: 0,
	};
	let utxo_data = make_spent_utxos(1);
	let utxos = to_spent_utxo_refs(&utxo_data);
	let ctx = SighashContext::new(&tx, &utxos);
	assert!(ctx.is_err());
}

#[test]
fn hash_prevouts_matches_manual_blake3() {
	let tx = make_test_v2_tx(2, 1);
	let utxo_data = make_spent_utxos(2);
	let utxos = to_spent_utxo_refs(&utxo_data);
	let ctx = SighashContext::new(&tx, &utxos).unwrap();

	let mut buf = Vec::new();
	for input in &tx.vin {
		buf.extend_from_slice(input.prev_output.txid.as_bytes());
		buf.extend_from_slice(&input.prev_output.index.to_le_bytes());
	}
	let expected = Hash256::from_bytes(*blake3::hash(&buf).as_bytes());
	assert_eq!(ctx.hash_prevouts, expected);
}

#[test]
fn hash_sequence_matches_manual_blake3() {
	let tx = make_test_v2_tx(2, 1);
	let utxo_data = make_spent_utxos(2);
	let utxos = to_spent_utxo_refs(&utxo_data);
	let ctx = SighashContext::new(&tx, &utxos).unwrap();

	let mut buf = Vec::new();
	for input in &tx.vin {
		buf.extend_from_slice(&input.sequence.to_le_bytes());
	}
	let expected = Hash256::from_bytes(*blake3::hash(&buf).as_bytes());
	assert_eq!(ctx.hash_sequence, expected);
}

#[test]
fn hash_utxos_serializes_value_varint_script() {
	let tx = make_test_v2_tx(1, 1);
	let utxo_data = make_spent_utxos(1);
	let utxos = to_spent_utxo_refs(&utxo_data);
	let ctx = SighashContext::new(&tx, &utxos).unwrap();

	let mut buf = Vec::new();
	buf.extend_from_slice(&utxo_data[0].0.to_le_bytes());
	write_varint(&mut buf, utxo_data[0].1.len() as u64);
	buf.extend_from_slice(&utxo_data[0].1);
	let expected = Hash256::from_bytes(*blake3::hash(&buf).as_bytes());
	assert_eq!(ctx.hash_utxos, expected);
}

#[test]
fn hash_data_inputs_is_zero_when_empty() {
	let tx = make_test_v2_tx(1, 1);
	let utxo_data = make_spent_utxos(1);
	let utxos = to_spent_utxo_refs(&utxo_data);
	let ctx = SighashContext::new(&tx, &utxos).unwrap();
	assert_eq!(ctx.hash_data_inputs, Hash256::ZERO);
}

#[test]
fn hash_data_inputs_with_entries() {
	let mut tx = make_test_v2_tx(1, 1);
	tx.data_inputs = vec![
		OutPoint {
			txid: Hash256::from_bytes([0xbb; 32]),
			index: 7,
		},
		OutPoint {
			txid: Hash256::from_bytes([0xcc; 32]),
			index: 3,
		},
	];
	let utxo_data = make_spent_utxos(1);
	let utxos = to_spent_utxo_refs(&utxo_data);
	let ctx = SighashContext::new(&tx, &utxos).unwrap();

	let mut buf = Vec::new();
	for di in &tx.data_inputs {
		buf.extend_from_slice(di.txid.as_bytes());
		buf.extend_from_slice(&di.index.to_le_bytes());
	}
	let expected = Hash256::from_bytes(*blake3::hash(&buf).as_bytes());
	assert_eq!(ctx.hash_data_inputs, expected);
	assert_ne!(ctx.hash_data_inputs, Hash256::ZERO);
}

#[test]
fn hash_all_outputs_includes_output_type() {
	let tx = make_test_v2_tx(1, 2);
	let utxo_data = make_spent_utxos(1);
	let utxos = to_spent_utxo_refs(&utxo_data);
	let ctx = SighashContext::new(&tx, &utxos).unwrap();

	let mut buf = Vec::new();
	for output in &tx.vout {
		buf.extend_from_slice(&output.value.to_le_bytes());
		buf.push(output.output_type);
		write_varint(&mut buf, output.script_pubkey.len() as u64);
		buf.extend_from_slice(&output.script_pubkey);
	}
	let expected = Hash256::from_bytes(*blake3::hash(&buf).as_bytes());
	assert_eq!(ctx.hash_all_outputs, expected);
}

#[test]
fn sub_hashes_are_deterministic() {
	let tx = make_test_v2_tx(2, 2);
	let utxo_data = make_spent_utxos(2);
	let utxos = to_spent_utxo_refs(&utxo_data);
	let ctx1 = SighashContext::new(&tx, &utxos).unwrap();
	let ctx2 = SighashContext::new(&tx, &utxos).unwrap();
	assert_eq!(ctx1.hash_prevouts, ctx2.hash_prevouts);
	assert_eq!(ctx1.hash_sequence, ctx2.hash_sequence);
	assert_eq!(ctx1.hash_utxos, ctx2.hash_utxos);
	assert_eq!(ctx1.hash_data_inputs, ctx2.hash_data_inputs);
	assert_eq!(ctx1.hash_all_outputs, ctx2.hash_all_outputs);
}

const SIGHASH_ALL: u8 = 0x01;
const SIGHASH_NONE: u8 = 0x02;
const SIGHASH_SINGLE: u8 = 0x03;
const SIGHASH_ALL_ANYONECANPAY: u8 = 0x81;
const SIGHASH_NONE_ANYONECANPAY: u8 = 0x82;
const SIGHASH_SINGLE_ANYONECANPAY: u8 = 0x83;

#[test]
fn sighash_all_produces_nonzero_digest() {
	let tx = make_test_v2_tx(1, 1);
	let utxo_data = make_spent_utxos(1);
	let utxos = to_spent_utxo_refs(&utxo_data);
	let ctx = SighashContext::new(&tx, &utxos).unwrap();
	let hash = ctx.signature_hash(0, &[0x76, 0xa9, 0x14], SIGHASH_ALL).unwrap();
	assert_ne!(hash, Hash256::ZERO);
}

#[test]
fn sighash_all_is_deterministic() {
	let tx = make_test_v2_tx(1, 1);
	let utxo_data = make_spent_utxos(1);
	let utxos = to_spent_utxo_refs(&utxo_data);
	let ctx = SighashContext::new(&tx, &utxos).unwrap();
	let hash1 = ctx.signature_hash(0, &[0x76, 0xa9, 0x14], SIGHASH_ALL).unwrap();
	let hash2 = ctx.signature_hash(0, &[0x76, 0xa9, 0x14], SIGHASH_ALL).unwrap();
	assert_eq!(hash1, hash2);
}

#[test]
fn two_inputs_same_tx_produce_different_digests() {
	let tx = make_test_v2_tx(2, 2);
	let utxo_data = make_spent_utxos(2);
	let utxos = to_spent_utxo_refs(&utxo_data);
	let ctx = SighashContext::new(&tx, &utxos).unwrap();
	let hash0 = ctx.signature_hash(0, &[0x76, 0xa9, 0x14], SIGHASH_ALL).unwrap();
	let hash1 = ctx.signature_hash(1, &[0x76, 0xa9, 0x14], SIGHASH_ALL).unwrap();
	assert_ne!(hash0, hash1);
}

fn sighash_all_input0(tx: &V2Transaction, utxo_data: &[(i64, Vec<u8>)]) -> Hash256 {
	let utxos = to_spent_utxo_refs(utxo_data);
	let ctx = SighashContext::new(tx, &utxos).unwrap();
	ctx.signature_hash(0, &[0x76, 0xa9], SIGHASH_ALL).unwrap()
}

#[test]
fn all_six_sighash_types_produce_distinct_digests() {
	let tx = make_test_v2_tx(2, 2);
	let utxo_data = make_spent_utxos(2);
	let utxos = to_spent_utxo_refs(&utxo_data);
	let ctx = SighashContext::new(&tx, &utxos).unwrap();
	let sc = &[0x76, 0xa9, 0x14];
	let types = [
		SIGHASH_ALL,
		SIGHASH_NONE,
		SIGHASH_SINGLE,
		SIGHASH_ALL_ANYONECANPAY,
		SIGHASH_NONE_ANYONECANPAY,
		SIGHASH_SINGLE_ANYONECANPAY,
	];
	let hashes: Vec<Hash256> = types.iter().map(|ht| ctx.signature_hash(0, sc, *ht).unwrap()).collect();
	for i in 0..hashes.len() {
		for j in (i + 1)..hashes.len() {
			assert_ne!(
				hashes[i], hashes[j],
				"sighash type 0x{:02x} and 0x{:02x} produced the same digest",
				types[i], types[j]
			);
		}
	}
}

#[test]
fn sighash_none_ignores_output_changes() {
	let mut tx = make_test_v2_tx(1, 1);
	let utxo_data = make_spent_utxos(1);
	let utxos = to_spent_utxo_refs(&utxo_data);
	let sc = &[0x76, 0xa9, 0x14];
	let ctx1 = SighashContext::new(&tx, &utxos).unwrap();
	let hash1 = ctx1.signature_hash(0, sc, SIGHASH_NONE).unwrap();
	tx.vout[0].value = 999;
	let ctx2 = SighashContext::new(&tx, &utxos).unwrap();
	let hash2 = ctx2.signature_hash(0, sc, SIGHASH_NONE).unwrap();
	assert_eq!(hash1, hash2);
}

#[test]
fn sighash_single_only_commits_matching_output() {
	let mut tx = make_test_v2_tx(2, 2);
	let utxo_data = make_spent_utxos(2);
	let utxos = to_spent_utxo_refs(&utxo_data);
	let sc = &[0x76, 0xa9, 0x14];
	let ctx1 = SighashContext::new(&tx, &utxos).unwrap();
	let hash1 = ctx1.signature_hash(0, sc, SIGHASH_SINGLE).unwrap();
	tx.vout[1].value = 999;
	let ctx2 = SighashContext::new(&tx, &utxos).unwrap();
	let hash2 = ctx2.signature_hash(0, sc, SIGHASH_SINGLE).unwrap();
	assert_eq!(hash1, hash2);
}

#[test]
fn anyonecanpay_ignores_other_input_changes() {
	let mut tx = make_test_v2_tx(2, 2);
	let utxo_data = make_spent_utxos(2);
	let utxos = to_spent_utxo_refs(&utxo_data);
	let sc = &[0x76, 0xa9, 0x14];
	let ctx1 = SighashContext::new(&tx, &utxos).unwrap();
	let hash1 = ctx1.signature_hash(0, sc, SIGHASH_ALL_ANYONECANPAY).unwrap();
	tx.vin[1].prev_output.index = 42;
	let ctx2 = SighashContext::new(&tx, &utxos).unwrap();
	let hash2 = ctx2.signature_hash(0, sc, SIGHASH_ALL_ANYONECANPAY).unwrap();
	assert_eq!(hash1, hash2);
}

#[test]
fn anyonecanpay_zeroes_prevouts_sequence_and_utxos() {
	let tx1 = make_test_v2_tx(2, 2);
	let mut tx2 = make_test_v2_tx(2, 2);
	tx2.vin[1].prev_output = OutPoint {
		txid: Hash256::from_bytes([0xff; 32]),
		index: 99,
	};
	tx2.vin[1].sequence = 0;
	let utxo_data1 = make_spent_utxos(2);
	let mut utxo_data2 = make_spent_utxos(2);
	utxo_data2[1] = (99_0000_0000, vec![0xde, 0xad]);
	let utxos1 = to_spent_utxo_refs(&utxo_data1);
	let utxos2 = to_spent_utxo_refs(&utxo_data2);
	let ctx1 = SighashContext::new(&tx1, &utxos1).unwrap();
	let ctx2 = SighashContext::new(&tx2, &utxos2).unwrap();
	// With ALL, digests differ
	let h1_all = ctx1.signature_hash(0, &[0x76], SIGHASH_ALL).unwrap();
	let h2_all = ctx2.signature_hash(0, &[0x76], SIGHASH_ALL).unwrap();
	assert_ne!(h1_all, h2_all);
	// With ANYONECANPAY, zeroed fields make them equal
	let h1_acp = ctx1.signature_hash(0, &[0x76], SIGHASH_ALL_ANYONECANPAY).unwrap();
	let h2_acp = ctx2.signature_hash(0, &[0x76], SIGHASH_ALL_ANYONECANPAY).unwrap();
	assert_eq!(h1_acp, h2_acp);
}

#[test]
fn none_and_single_zero_hash_sequence() {
	let tx1 = make_test_v2_tx(2, 2);
	let mut tx2 = make_test_v2_tx(2, 2);
	tx2.vin[1].sequence = 0;
	let utxo_data = make_spent_utxos(2);
	let utxos = to_spent_utxo_refs(&utxo_data);
	let ctx1 = SighashContext::new(&tx1, &utxos).unwrap();
	let ctx2 = SighashContext::new(&tx2, &utxos).unwrap();
	// ALL sees the difference
	assert_ne!(
		ctx1.signature_hash(0, &[0x76], SIGHASH_ALL).unwrap(),
		ctx2.signature_hash(0, &[0x76], SIGHASH_ALL).unwrap()
	);
	// NONE zeroes hash_sequence
	assert_eq!(
		ctx1.signature_hash(0, &[0x76], SIGHASH_NONE).unwrap(),
		ctx2.signature_hash(0, &[0x76], SIGHASH_NONE).unwrap()
	);
	// SINGLE zeroes hash_sequence
	assert_eq!(
		ctx1.signature_hash(0, &[0x76], SIGHASH_SINGLE).unwrap(),
		ctx2.signature_hash(0, &[0x76], SIGHASH_SINGLE).unwrap()
	);
}

#[test]
fn different_input_ordering_changes_digest() {
	let tx1 = make_test_v2_tx(2, 2);
	let mut tx2 = make_test_v2_tx(2, 2);
	tx2.vin.swap(0, 1);
	let utxo_data1 = make_spent_utxos(2);
	let mut utxo_data2 = make_spent_utxos(2);
	utxo_data2.swap(0, 1);
	let h1 = sighash_all_input0(&tx1, &utxo_data1);
	let h2 = sighash_all_input0(&tx2, &utxo_data2);
	assert_ne!(h1, h2);
}

#[test]
fn invalid_hash_type_returns_error() {
	let tx = make_test_v2_tx(1, 1);
	let utxo_data = make_spent_utxos(1);
	let utxos = to_spent_utxo_refs(&utxo_data);
	let ctx = SighashContext::new(&tx, &utxos).unwrap();
	assert!(ctx.signature_hash(0, &[0x76], 0x00).is_err());
	assert!(ctx.signature_hash(0, &[0x76], 0x04).is_err());
	assert!(ctx.signature_hash(0, &[0x76], 0xFF).is_err());
}

#[test]
fn input_idx_out_of_range_returns_error() {
	let tx = make_test_v2_tx(1, 1);
	let utxo_data = make_spent_utxos(1);
	let utxos = to_spent_utxo_refs(&utxo_data);
	let ctx = SighashContext::new(&tx, &utxos).unwrap();
	assert!(ctx.signature_hash(1, &[0x76], SIGHASH_ALL).is_err());
	assert!(ctx.signature_hash(100, &[0x76], SIGHASH_ALL).is_err());
}

#[test]
fn sighash_single_with_no_matching_output_returns_error() {
	let tx = make_test_v2_tx(2, 1);
	let utxo_data = make_spent_utxos(2);
	let utxos = to_spent_utxo_refs(&utxo_data);
	let ctx = SighashContext::new(&tx, &utxos).unwrap();
	assert!(ctx.signature_hash(0, &[0x76], SIGHASH_SINGLE).is_ok());
	assert!(ctx.signature_hash(1, &[0x76], SIGHASH_SINGLE).is_err());
}

#[test]
fn isolation_version_changes_digest() {
	let mut tx = make_test_v2_tx(1, 1);
	let utxo_data = make_spent_utxos(1);
	let h1 = sighash_all_input0(&tx, &utxo_data);
	tx.version = 3;
	let h2 = sighash_all_input0(&tx, &utxo_data);
	assert_ne!(h1, h2);
}

#[test]
fn isolation_script_code_changes_digest() {
	let tx = make_test_v2_tx(1, 1);
	let utxo_data = make_spent_utxos(1);
	let utxos = to_spent_utxo_refs(&utxo_data);
	let ctx = SighashContext::new(&tx, &utxos).unwrap();
	let h1 = ctx.signature_hash(0, &[0x76, 0xa9], SIGHASH_ALL).unwrap();
	let h2 = ctx.signature_hash(0, &[0x76, 0xaa], SIGHASH_ALL).unwrap();
	assert_ne!(h1, h2);
}

#[test]
fn isolation_sequence_of_other_input_changes_digest() {
	let mut tx = make_test_v2_tx(2, 2);
	let utxo_data = make_spent_utxos(2);
	let h1 = sighash_all_input0(&tx, &utxo_data);
	tx.vin[1].sequence = 0;
	let h2 = sighash_all_input0(&tx, &utxo_data);
	assert_ne!(h1, h2);
}

#[test]
fn isolation_other_output_unchanged_with_single() {
	let mut tx = make_test_v2_tx(2, 2);
	let utxo_data = make_spent_utxos(2);
	let utxos = to_spent_utxo_refs(&utxo_data);
	let ctx1 = SighashContext::new(&tx, &utxos).unwrap();
	let h1 = ctx1.signature_hash(0, &[0x76], SIGHASH_SINGLE).unwrap();
	tx.vout[1].value = 999;
	let ctx2 = SighashContext::new(&tx, &utxos).unwrap();
	let h2 = ctx2.signature_hash(0, &[0x76], SIGHASH_SINGLE).unwrap();
	assert_eq!(h1, h2);
}

#[test]
fn isolation_output_unchanged_with_none() {
	let mut tx = make_test_v2_tx(1, 1);
	let utxo_data = make_spent_utxos(1);
	let utxos = to_spent_utxo_refs(&utxo_data);
	let ctx1 = SighashContext::new(&tx, &utxos).unwrap();
	let h1 = ctx1.signature_hash(0, &[0x76], SIGHASH_NONE).unwrap();
	tx.vout[0].value = 999;
	let ctx2 = SighashContext::new(&tx, &utxos).unwrap();
	let h2 = ctx2.signature_hash(0, &[0x76], SIGHASH_NONE).unwrap();
	assert_eq!(h1, h2);
}

#[test]
fn isolation_data_input_changes_digest_even_with_anyonecanpay() {
	let mut tx = make_test_v2_tx(1, 1);
	tx.data_inputs = vec![OutPoint {
		txid: Hash256::from_bytes([0xdd; 32]),
		index: 0,
	}];
	let utxo_data = make_spent_utxos(1);
	let utxos = to_spent_utxo_refs(&utxo_data);
	let ctx1 = SighashContext::new(&tx, &utxos).unwrap();
	let h1 = ctx1.signature_hash(0, &[0x76], SIGHASH_ALL_ANYONECANPAY).unwrap();
	tx.data_inputs[0].index = 1;
	let ctx2 = SighashContext::new(&tx, &utxos).unwrap();
	let h2 = ctx2.signature_hash(0, &[0x76], SIGHASH_ALL_ANYONECANPAY).unwrap();
	assert_ne!(h1, h2);
}

#[test]
fn isolation_priority_fee_rate_changes_digest() {
	let mut tx = make_test_v2_tx(1, 1);
	let utxo_data = make_spent_utxos(1);
	let h1 = sighash_all_input0(&tx, &utxo_data);
	tx.priority_fee_rate = 9999;
	let h2 = sighash_all_input0(&tx, &utxo_data);
	assert_ne!(h1, h2);
}

#[test]
fn isolation_locktime_changes_digest() {
	let mut tx = make_test_v2_tx(1, 1);
	let utxo_data = make_spent_utxos(1);
	let h1 = sighash_all_input0(&tx, &utxo_data);
	tx.locktime = 500_000;
	let h2 = sighash_all_input0(&tx, &utxo_data);
	assert_ne!(h1, h2);
}

#[test]
fn isolation_value_changes_digest() {
	let tx = make_test_v2_tx(1, 1);
	let utxo_data1 = vec![(1_0000_0000i64, vec![0x76, 0xa9, 0x00])];
	let utxo_data2 = vec![(2_0000_0000i64, vec![0x76, 0xa9, 0x00])];
	let h1 = sighash_all_input0(&tx, &utxo_data1);
	let h2 = sighash_all_input0(&tx, &utxo_data2);
	assert_ne!(h1, h2);
}

#[test]
fn isolation_outpoint_changes_digest() {
	let mut tx = make_test_v2_tx(1, 1);
	let utxo_data = make_spent_utxos(1);
	let h1 = sighash_all_input0(&tx, &utxo_data);
	tx.vin[0].prev_output.index = 42;
	let h2 = sighash_all_input0(&tx, &utxo_data);
	assert_ne!(h1, h2);
}

#[test]
fn isolation_max_fee_storage_changes_digest() {
	let mut tx = make_test_v2_tx(1, 1);
	let utxo_data = make_spent_utxos(1);
	let h1 = sighash_all_input0(&tx, &utxo_data);
	tx.max_fee_storage = 99999;
	let h2 = sighash_all_input0(&tx, &utxo_data);
	assert_ne!(h1, h2);
}

fn pinned_vector_1() -> (V2Transaction, Vec<(i64, Vec<u8>)>, Vec<u8>) {
	let tx = V2Transaction {
		version: 2,
		max_fee_cpu: 500,
		max_fee_storage: 1000,
		max_fee_bandwidth: 750,
		priority_fee_rate: 50,
		vin: vec![TxIn {
			prev_output: OutPoint {
				txid: Hash256::from_bytes([
					0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
					0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20,
				]),
				index: 0,
			},
			script_sig: vec![],
			sequence: 0xFFFF_FFFE,
		}],
		vout: vec![TxOut {
			value: 49_9999_0000,
			output_type: 1,
			script_pubkey: vec![
				0x76, 0xa9, 0x14, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
				0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0x88, 0xac,
			],
		}],
		data_inputs: vec![],
		locktime: 800_000,
	};
	let utxo_data = vec![(
		50_0000_0000i64,
		vec![
			0x76, 0xa9, 0x14, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
			0x00, 0x11, 0x22, 0x33, 0x44, 0x88, 0xac,
		],
	)];
	let script_code = vec![
		0x76, 0xa9, 0x14, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
		0x00, 0x11, 0x22, 0x33, 0x44, 0x88, 0xac,
	];
	(tx, utxo_data, script_code)
}

#[test]
fn pinned_vector_1_sighash_all() {
	let (tx, utxo_data, script_code) = pinned_vector_1();
	let utxos = to_spent_utxo_refs(&utxo_data);
	let ctx = SighashContext::new(&tx, &utxos).unwrap();
	let hash = ctx.signature_hash(0, &script_code, SIGHASH_ALL).unwrap();
	// Pinned digest -- any change to the sighash serialization will break this
	assert_eq!(
		hash.as_bytes(),
		&[
			0x69, 0x77, 0x17, 0x78, 0xb8, 0x25, 0x18, 0xc8, 0xef, 0x09, 0xe9, 0xae, 0xa2, 0xb5, 0xd8, 0x5c, 0xf0, 0xeb,
			0x9e, 0x62, 0xd1, 0x30, 0x72, 0x25, 0xad, 0xb5, 0x63, 0x11, 0x2f, 0x35, 0xc6, 0xd0,
		]
	);
}

fn pinned_vector_2() -> (V2Transaction, Vec<(i64, Vec<u8>)>, Vec<u8>) {
	let tx = V2Transaction {
		version: 2,
		max_fee_cpu: u32::MAX,
		max_fee_storage: u32::MAX,
		max_fee_bandwidth: u32::MAX,
		priority_fee_rate: 0,
		vin: vec![
			TxIn {
				prev_output: OutPoint {
					txid: Hash256::from_bytes([0xaa; 32]),
					index: 0,
				},
				script_sig: vec![],
				sequence: 0xFFFF_FFFF,
			},
			TxIn {
				prev_output: OutPoint {
					txid: Hash256::from_bytes([0xbb; 32]),
					index: 1,
				},
				script_sig: vec![],
				sequence: 0xFFFF_FFFF,
			},
		],
		vout: vec![
			TxOut {
				value: 3_0000_0000,
				output_type: 1,
				script_pubkey: vec![0x76, 0xa9, 0x14, 0x01, 0x02, 0x03],
			},
			TxOut {
				value: 1_5000_0000,
				output_type: 0,
				script_pubkey: vec![0xa9, 0x14, 0x04, 0x05, 0x06],
			},
		],
		data_inputs: vec![OutPoint {
			txid: Hash256::from_bytes([0xdd; 32]),
			index: 5,
		}],
		locktime: 0,
	};
	let utxo_data = vec![
		(3_0000_0000i64, vec![0x76, 0xa9, 0x14, 0x10, 0x20]),
		(2_0000_0000i64, vec![0x76, 0xa9, 0x14, 0x30, 0x40]),
	];
	let script_code = vec![0x76, 0xa9, 0x14, 0x10, 0x20];
	(tx, utxo_data, script_code)
}

#[test]
fn pinned_vector_2_sighash_all() {
	let (tx, utxo_data, script_code) = pinned_vector_2();
	let utxos = to_spent_utxo_refs(&utxo_data);
	let ctx = SighashContext::new(&tx, &utxos).unwrap();
	let hash = ctx.signature_hash(0, &script_code, SIGHASH_ALL).unwrap();
	// Pinned digest -- any change to the sighash serialization will break this
	assert_eq!(
		hash.as_bytes(),
		&[
			0x9f, 0xbc, 0x2a, 0x64, 0x7d, 0x6f, 0x2f, 0x5e, 0x39, 0xae, 0x5a, 0x91, 0x60, 0xb9, 0xd7, 0x00, 0x9b, 0x4b,
			0xf6, 0x73, 0x2b, 0x56, 0x48, 0xe5, 0x9a, 0x08, 0xcf, 0xc2, 0x3c, 0xd8, 0xc5, 0xd1,
		]
	);
}

#[test]
fn edge_empty_script_pubkey() {
	let tx = make_test_v2_tx(1, 1);
	let utxo_data = vec![(1_0000_0000i64, vec![])];
	let utxos = to_spent_utxo_refs(&utxo_data);
	let ctx = SighashContext::new(&tx, &utxos).unwrap();
	let hash = ctx.signature_hash(0, &[], SIGHASH_ALL).unwrap();
	assert_ne!(hash, Hash256::ZERO);
}

#[test]
fn edge_large_script_pubkey() {
	let tx = make_test_v2_tx(1, 1);
	let large_script = vec![0x42; 5000];
	let utxo_data = vec![(1_0000_0000i64, large_script)];
	let utxos = to_spent_utxo_refs(&utxo_data);
	let ctx = SighashContext::new(&tx, &utxos).unwrap();
	let hash = ctx.signature_hash(0, &[0x76], SIGHASH_ALL).unwrap();
	assert_ne!(hash, Hash256::ZERO);
}

#[test]
fn edge_single_input_single_output() {
	let tx = make_test_v2_tx(1, 1);
	let utxo_data = make_spent_utxos(1);
	let utxos = to_spent_utxo_refs(&utxo_data);
	let ctx = SighashContext::new(&tx, &utxos).unwrap();
	for ht in [
		SIGHASH_ALL,
		SIGHASH_NONE,
		SIGHASH_SINGLE,
		SIGHASH_ALL_ANYONECANPAY,
		SIGHASH_NONE_ANYONECANPAY,
		SIGHASH_SINGLE_ANYONECANPAY,
	] {
		assert!(ctx.signature_hash(0, &[0x76], ht).is_ok());
	}
}

#[test]
fn edge_data_inputs_empty_vs_present() {
	let mut tx = make_test_v2_tx(1, 1);
	let utxo_data = make_spent_utxos(1);
	let h1 = sighash_all_input0(&tx, &utxo_data);
	tx.data_inputs = vec![OutPoint {
		txid: Hash256::from_bytes([0xee; 32]),
		index: 0,
	}];
	let h2 = sighash_all_input0(&tx, &utxo_data);
	assert_ne!(h1, h2);
}

#[test]
fn edge_zero_value() {
	let tx = make_test_v2_tx(1, 1);
	let utxo_data = vec![(0i64, vec![0x76])];
	let utxos = to_spent_utxo_refs(&utxo_data);
	let ctx = SighashContext::new(&tx, &utxos).unwrap();
	let hash = ctx.signature_hash(0, &[0x76], SIGHASH_ALL).unwrap();
	assert_ne!(hash, Hash256::ZERO);
}

#[test]
fn edge_locktime_extremes() {
	let mut tx = make_test_v2_tx(1, 1);
	let utxo_data = make_spent_utxos(1);
	tx.locktime = 0;
	let h1 = sighash_all_input0(&tx, &utxo_data);
	tx.locktime = 0xFFFF_FFFF;
	let h2 = sighash_all_input0(&tx, &utxo_data);
	assert_ne!(h1, h2);
}

#[test]
fn edge_fee_caps_extremes() {
	let mut tx = make_test_v2_tx(1, 1);
	let utxo_data = make_spent_utxos(1);
	tx.max_fee_cpu = 0;
	tx.max_fee_storage = 0;
	tx.max_fee_bandwidth = 0;
	let h1 = sighash_all_input0(&tx, &utxo_data);
	tx.max_fee_cpu = u32::MAX;
	tx.max_fee_storage = u32::MAX;
	tx.max_fee_bandwidth = u32::MAX;
	let h2 = sighash_all_input0(&tx, &utxo_data);
	assert_ne!(h1, h2);
}
