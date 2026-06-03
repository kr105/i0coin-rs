// SPDX-License-Identifier: Apache-2.0

use i0coin_consensus::consensus::ConsensusProfile;
use i0coin_consensus::consensus::v1::subsidy::MAX_MONEY;
use i0coin_consensus::consensus::v2::block_rules::MAX_OUTPUT_VALUE;
use i0coin_consensus::types::hash::Hash256;
use i0coin_consensus::types::transaction::{OutPoint, Transaction, TxIn, TxOut, V2Transaction};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn dummy_outpoint(n: u32) -> OutPoint {
	OutPoint {
		txid: Hash256::from_bytes([n as u8; 32]),
		index: 0,
	}
}

fn dummy_input(n: u32) -> TxIn {
	TxIn {
		prev_output: dummy_outpoint(n),
		script_sig: vec![],
		sequence: 0xFFFF_FFFF,
	}
}

fn dummy_output(value: i64) -> TxOut {
	TxOut {
		value,
		output_type: 0,
		script_pubkey: vec![],
	}
}

fn minimal_v1(vin: Vec<TxIn>, vout: Vec<TxOut>) -> Transaction {
	Transaction::v1(1, vin, vout, 0)
}

fn minimal_v2(vin: Vec<TxIn>, vout: Vec<TxOut>) -> Transaction {
	Transaction::V2(V2Transaction {
		version: 2,
		max_fee_cpu: u32::MAX,
		max_fee_storage: u32::MAX,
		max_fee_bandwidth: u32::MAX,
		priority_fee_rate: 0,
		vin,
		vout,
		data_inputs: vec![],
		locktime: 0,
	})
}

// ---------------------------------------------------------------------------
// V1: no inputs
// ---------------------------------------------------------------------------

#[test]
fn v1_tx_no_inputs_rejected() {
	let profile = ConsensusProfile::v1();
	let tx = minimal_v1(vec![], vec![dummy_output(1000)]);
	assert!(profile.block_rules.check_transaction(&tx).is_err());
}

// ---------------------------------------------------------------------------
// V1: no outputs
// ---------------------------------------------------------------------------

#[test]
fn v1_tx_no_outputs_rejected() {
	let profile = ConsensusProfile::v1();
	let tx = minimal_v1(vec![dummy_input(1)], vec![]);
	assert!(profile.block_rules.check_transaction(&tx).is_err());
}

// ---------------------------------------------------------------------------
// V1: duplicate inputs
// ---------------------------------------------------------------------------

#[test]
fn v1_tx_duplicate_inputs_rejected() {
	let profile = ConsensusProfile::v1();
	let input = dummy_input(1);
	let tx = minimal_v1(vec![input.clone(), input], vec![dummy_output(1000)]);
	assert!(profile.block_rules.check_transaction(&tx).is_err());
}

// ---------------------------------------------------------------------------
// V1: negative output value
// ---------------------------------------------------------------------------

#[test]
fn v1_negative_output_value_rejected() {
	let profile = ConsensusProfile::v1();
	let tx = minimal_v1(vec![dummy_input(1)], vec![dummy_output(-1)]);
	assert!(profile.block_rules.check_transaction(&tx).is_err());
}

// ---------------------------------------------------------------------------
// V1: single output exceeds MAX_MONEY
// ---------------------------------------------------------------------------

#[test]
fn v1_output_exceeds_max_money_rejected() {
	let profile = ConsensusProfile::v1();
	let tx = minimal_v1(vec![dummy_input(1)], vec![dummy_output(MAX_MONEY + 1)]);
	assert!(profile.block_rules.check_transaction(&tx).is_err());
}

// ---------------------------------------------------------------------------
// V1: sum of outputs overflows / exceeds MAX_MONEY
// ---------------------------------------------------------------------------

#[test]
fn v1_sum_of_outputs_overflow_rejected() {
	let profile = ConsensusProfile::v1();
	// Each output is at MAX_MONEY; the per-output check passes but the sum exceeds it
	let tx = minimal_v1(
		vec![dummy_input(1)],
		vec![dummy_output(MAX_MONEY), dummy_output(MAX_MONEY)],
	);
	assert!(profile.block_rules.check_transaction(&tx).is_err());
}

// ---------------------------------------------------------------------------
// V2: no inputs
// ---------------------------------------------------------------------------

#[test]
fn v2_tx_no_inputs_rejected() {
	let profile = ConsensusProfile::v2();
	let tx = minimal_v2(vec![], vec![dummy_output(1000)]);
	assert!(profile.block_rules.check_transaction(&tx).is_err());
}

// ---------------------------------------------------------------------------
// V2: no outputs
// ---------------------------------------------------------------------------

#[test]
fn v2_tx_no_outputs_rejected() {
	let profile = ConsensusProfile::v2();
	let tx = minimal_v2(vec![dummy_input(1)], vec![]);
	assert!(profile.block_rules.check_transaction(&tx).is_err());
}

// ---------------------------------------------------------------------------
// V2: duplicate inputs
// ---------------------------------------------------------------------------

#[test]
fn v2_tx_duplicate_inputs_rejected() {
	let profile = ConsensusProfile::v2();
	let input = dummy_input(1);
	let tx = minimal_v2(vec![input.clone(), input], vec![dummy_output(1000)]);
	assert!(profile.block_rules.check_transaction(&tx).is_err());
}

// ---------------------------------------------------------------------------
// V2: negative output value
// ---------------------------------------------------------------------------

#[test]
fn v2_negative_output_value_rejected() {
	let profile = ConsensusProfile::v2();
	let tx = minimal_v2(vec![dummy_input(1)], vec![dummy_output(-1)]);
	assert!(profile.block_rules.check_transaction(&tx).is_err());
}

// ---------------------------------------------------------------------------
// V2: single output exceeds MAX_OUTPUT_VALUE
// ---------------------------------------------------------------------------

#[test]
fn v2_output_exceeds_max_output_value_rejected() {
	let profile = ConsensusProfile::v2();
	let tx = minimal_v2(vec![dummy_input(1)], vec![dummy_output(MAX_OUTPUT_VALUE + 1)]);
	assert!(profile.block_rules.check_transaction(&tx).is_err());
}

// ---------------------------------------------------------------------------
// V2: sum of outputs overflows / exceeds MAX_OUTPUT_VALUE
// ---------------------------------------------------------------------------

#[test]
fn v2_sum_of_outputs_overflow_rejected() {
	let profile = ConsensusProfile::v2();
	// Each output is at MAX_OUTPUT_VALUE; per-output check passes but sum exceeds it
	let tx = minimal_v2(
		vec![dummy_input(1)],
		vec![dummy_output(MAX_OUTPUT_VALUE), dummy_output(MAX_OUTPUT_VALUE)],
	);
	assert!(profile.block_rules.check_transaction(&tx).is_err());
}

// ---------------------------------------------------------------------------
// V2: reserved output type
// ---------------------------------------------------------------------------

#[test]
fn v2_reserved_output_type_rejected() {
	let profile = ConsensusProfile::v2();
	let out = TxOut {
		value: 1000,
		output_type: 2, // reserved; only 0 (ECDSA) and 1 (Schnorr) are valid
		script_pubkey: vec![],
	};
	let tx = minimal_v2(vec![dummy_input(1)], vec![out]);
	assert!(profile.block_rules.check_transaction(&tx).is_err());
}
