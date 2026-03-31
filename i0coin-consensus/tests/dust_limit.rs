// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::unwrap_used)]

use i0coin_consensus::consensus::BlockRules;
use i0coin_consensus::consensus::fee::{BaseFees, compute_dust_limit};
use i0coin_consensus::consensus::v1::block_rules::V1BlockRules;
use i0coin_consensus::consensus::v2::block_rules::V2BlockRules;
use i0coin_consensus::types::hash::Hash256;
use i0coin_consensus::types::transaction::{OutPoint, Transaction, TxIn, TxOut};

#[test]
fn dust_limit_at_initial_fees() {
	let base = BaseFees::initial();
	// 8 * 148 + 8 * 50 = 1184 + 400 = 1584
	assert_eq!(compute_dust_limit(&base), 1_584);
}

#[test]
fn dust_limit_scales_with_fees() {
	let base = BaseFees {
		bandwidth: 16,
		storage: 100,
		cpu: 16,
	};
	// 16 * 148 + 16 * 50 = 2368 + 800 = 3168
	assert_eq!(compute_dust_limit(&base), 3_168);
}

#[test]
fn dust_limit_asymmetric_bandwidth_high() {
	let base = BaseFees {
		bandwidth: 100,
		storage: 8,
		cpu: 8,
	};
	// 100 * 148 + 8 * 50 = 14800 + 400 = 15200
	assert_eq!(compute_dust_limit(&base), 15_200);
}

#[test]
fn dust_limit_asymmetric_cpu_high() {
	let base = BaseFees {
		bandwidth: 8,
		storage: 8,
		cpu: 100,
	};
	// 8 * 148 + 100 * 50 = 1184 + 5000 = 6184
	assert_eq!(compute_dust_limit(&base), 6_184);
}

fn coinbase_tx(value: i64) -> Transaction {
	Transaction::v2(
		vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig: vec![0x01, 0x01],
			sequence: 0xFFFF_FFFF,
		}],
		vec![TxOut {
			value,
			output_type: 0,
			script_pubkey: vec![0x76, 0xa9], // dummy
		}],
		0,
	)
}

fn regular_tx(output_value: i64) -> Transaction {
	Transaction::v2(
		vec![TxIn {
			prev_output: OutPoint {
				txid: Hash256::from_bytes([1u8; 32]),
				index: 0,
			},
			script_sig: vec![0x00],
			sequence: 0xFFFF_FFFF,
		}],
		vec![TxOut {
			value: output_value,
			output_type: 0,
			script_pubkey: vec![0x76, 0xa9],
		}],
		0,
	)
}

fn v1_regular_tx(output_value: i64) -> Transaction {
	Transaction::v1(
		1,
		vec![TxIn {
			prev_output: OutPoint {
				txid: Hash256::from_bytes([1u8; 32]),
				index: 0,
			},
			script_sig: vec![0x00],
			sequence: 0xFFFF_FFFF,
		}],
		vec![TxOut {
			value: output_value,
			output_type: 0,
			script_pubkey: vec![0x76, 0xa9],
		}],
		0,
	)
}

#[test]
fn output_at_dust_limit_accepted() {
	let base = BaseFees::initial();
	let dust = compute_dust_limit(&base);
	let tx = regular_tx(dust);
	let rules = V2BlockRules;
	assert!(rules.check_transaction_context(&tx, &base).is_ok());
}

#[test]
fn output_below_dust_limit_rejected() {
	let base = BaseFees::initial();
	let dust = compute_dust_limit(&base);
	let tx = regular_tx(dust - 1);
	let rules = V2BlockRules;
	assert!(rules.check_transaction_context(&tx, &base).is_err());
}

#[test]
fn coinbase_outputs_exempt() {
	let base = BaseFees::initial();
	let tx = coinbase_tx(1); // 1 sat, way below dust
	let rules = V2BlockRules;
	assert!(rules.check_transaction_context(&tx, &base).is_ok());
}

#[test]
fn zero_value_output_rejected() {
	let base = BaseFees::initial();
	let tx = regular_tx(0);
	let rules = V2BlockRules;
	assert!(rules.check_transaction_context(&tx, &base).is_err());
}

#[test]
fn multi_output_rejects_if_any_below_dust() {
	let base = BaseFees::initial();
	let dust = compute_dust_limit(&base);
	let tx = Transaction::v2(
		vec![TxIn {
			prev_output: OutPoint {
				txid: Hash256::from_bytes([1u8; 32]),
				index: 0,
			},
			script_sig: vec![0x00],
			sequence: 0xFFFF_FFFF,
		}],
		vec![
			TxOut {
				value: dust,
				output_type: 0,
				script_pubkey: vec![0x76, 0xa9],
			},
			TxOut {
				value: dust - 1,
				output_type: 0,
				script_pubkey: vec![0x76, 0xa9],
			},
		],
		0,
	);
	let rules = V2BlockRules;
	let err = rules.check_transaction_context(&tx, &base).unwrap_err();
	assert!(
		err.to_string().contains("output 1"),
		"error should identify the second output: {err}"
	);
}

#[test]
fn v1_transactions_exempt() {
	let base = BaseFees::initial();
	let tx = v1_regular_tx(1); // 1 sat, way below dust
	let rules = V1BlockRules;
	assert!(rules.check_transaction_context(&tx, &base).is_ok());
}
