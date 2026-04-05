// SPDX-License-Identifier: Apache-2.0

//! V2 `check_transaction` validation tests

// Tests use unwrap/indexing for brevity since panics are the intended failure mode
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use i0coin_consensus::consensus::v2::block_rules::{MAX_OUTPUT_VALUE, check_transaction};
use i0coin_consensus::types::hash::Hash256;
use i0coin_consensus::types::transaction::{OutPoint, Transaction, TxIn, TxOut, V2Transaction};

/// Build a V2 transaction with the given outputs
fn make_v2_regular(outputs: Vec<TxOut>) -> Transaction {
	Transaction::V2(V2Transaction {
		version: 2,
		max_fee_cpu: u32::MAX,
		max_fee_storage: u32::MAX,
		max_fee_bandwidth: u32::MAX,
		priority_fee_rate: 0,
		vin: vec![TxIn {
			prev_output: OutPoint {
				txid: Hash256::from_bytes([0xaa; 32]),
				index: 0,
			},
			script_sig: vec![0x00],
			sequence: 0xFFFF_FFFF,
		}],
		vout: outputs,
		data_inputs: vec![],
		locktime: 0,
	})
}

#[test]
fn total_output_sum_within_max_passes() {
	let tx = make_v2_regular(vec![TxOut {
		value: 1_000_000,
		output_type: 0,
		script_pubkey: vec![0x51],
	}]);
	check_transaction(&tx).unwrap();
}

#[test]
fn total_output_sum_exceeding_max_rejected() {
	// Two outputs that individually pass MAX_OUTPUT_VALUE but sum exceeds it
	let half = MAX_OUTPUT_VALUE / 2 + 1;
	let tx = make_v2_regular(vec![
		TxOut {
			value: half,
			output_type: 0,
			script_pubkey: vec![0x51],
		},
		TxOut {
			value: half,
			output_type: 0,
			script_pubkey: vec![0x51],
		},
	]);
	let err = check_transaction(&tx).unwrap_err();
	assert!(
		err.to_string().contains("total output value"),
		"expected total output error, got: {err}"
	);
}

#[test]
fn total_output_at_exactly_max_passes() {
	// Single output at MAX_OUTPUT_VALUE should pass
	let tx = make_v2_regular(vec![TxOut {
		value: MAX_OUTPUT_VALUE,
		output_type: 0,
		script_pubkey: vec![0x51],
	}]);
	check_transaction(&tx).unwrap();
}
