// SPDX-License-Identifier: Apache-2.0

use i0coin_consensus::consensus::ConsensusProfile;
use i0coin_consensus::consensus::fee::BaseFees;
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
// V2: output below dust limit
// ---------------------------------------------------------------------------

#[test]
fn v2_output_below_dust_limit_rejected() {
	let profile = ConsensusProfile::v2();
	// dust limit with BaseFees::initial() (8 sat/unit) is 8*148 + 8*50 = 1584 sat;
	// a 1-satoshi output is well below the dust threshold
	let base_fees = BaseFees::initial();
	let out = TxOut {
		value: 1,
		output_type: 0,
		script_pubkey: vec![],
	};
	let tx = minimal_v2(vec![dummy_input(1)], vec![out]);
	assert!(profile.block_rules.check_transaction_context(&tx, &base_fees).is_err());
}
