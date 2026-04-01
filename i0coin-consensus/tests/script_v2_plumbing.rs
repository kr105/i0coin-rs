// SPDX-License-Identifier: Apache-2.0

//! Tests for V2 script verification plumbing (step 13)
//!
//! Validates that `V2ScriptConfig` correctly builds `SighashContext` from spent
//! outputs, extracts `OutputType` from the UTXO, and delegates to
//! `verify_script::<V2Rules>`. Also tests fork dispatch and V1 tx post-fork

#![allow(
	clippy::unwrap_used,
	clippy::indexing_slicing,
	clippy::arithmetic_side_effects,
	clippy::cast_possible_truncation
)]

mod common;

use i0coin_consensus::consensus::v2::script_config::V2ScriptConfig;
use i0coin_consensus::consensus::{ConsensusParams, ConsensusProfile, ScriptConfig};
use i0coin_consensus::script::sighash_v2::{SighashContext, SpentUtxo};
use i0coin_consensus::types::hash::Hash256;
use i0coin_consensus::types::transaction::{OutPoint, Transaction, TxIn, TxOut, V2Transaction};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const FORK_HEIGHT: u32 = 100;

fn test_params() -> ConsensusParams {
	let mut params = ConsensusParams::testing();
	params.v2_fork_height = FORK_HEIGHT;
	params
}

fn fork_profile() -> ConsensusProfile {
	ConsensusProfile::fork(&test_params())
}

/// Build a V2 transaction with N inputs (non-coinbase) and one output
fn make_v2_tx_n_inputs(n: usize) -> V2Transaction {
	let vin: Vec<TxIn> = (0..n)
		.map(|i| TxIn {
			prev_output: OutPoint {
				txid: Hash256::from_bytes([(i + 1) as u8; 32]),
				index: 0,
			},
			script_sig: vec![],
			sequence: 0xFFFF_FFFF,
		})
		.collect();

	V2Transaction {
		version: 2,
		max_fee_cpu: u32::MAX,
		max_fee_storage: u32::MAX,
		max_fee_bandwidth: u32::MAX,
		priority_fee_rate: 0,
		vin,
		vout: vec![TxOut {
			value: 49_0000_0000,
			output_type: 0,
			script_pubkey: vec![],
		}],
		data_inputs: vec![],
		locktime: 0,
	}
}

/// Build a P2PK-Schnorr scriptPubKey: <32-byte-pk> `OP_CHECKSIG`
fn schnorr_p2pk_script_pubkey(pk: &[u8]) -> Vec<u8> {
	let mut s = vec![0x20]; // PUSH(32)
	s.extend_from_slice(pk);
	s.push(0xac); // OP_CHECKSIG
	s
}

/// Build a P2PKH scriptPubKey using BLAKE3 hash:
/// `OP_DUP` `OP_BLAKE3` PUSH(32) <hash> `OP_EQUALVERIFY` `OP_CHECKSIG`
fn v2_p2pkh_script_pubkey(pubkey: &[u8]) -> Vec<u8> {
	let hash = blake3::hash(pubkey);
	let mut s = vec![0x76, 0xb3, 0x20]; // OP_DUP, OP_BLAKE3, PUSH(32)
	s.extend_from_slice(hash.as_bytes());
	s.push(0x88); // OP_EQUALVERIFY
	s.push(0xac); // OP_CHECKSIG
	s
}

/// Sign a V2 tx input with ECDSA using V2 sighash (BLAKE3)
fn ecdsa_sign_v2(
	sk: &k256::ecdsa::SigningKey,
	v2_tx: &V2Transaction,
	input_idx: usize,
	script_code: &[u8],
	spent_outputs: &[TxOut],
) -> Vec<u8> {
	use k256::ecdsa::signature::hazmat::PrehashSigner;

	let spent_utxos: Vec<SpentUtxo<'_>> = spent_outputs
		.iter()
		.map(|o| SpentUtxo {
			value: o.value,
			script_pubkey: &o.script_pubkey,
		})
		.collect();
	let ctx = SighashContext::new(v2_tx, &spent_utxos).unwrap();
	let sighash = ctx.signature_hash(input_idx, script_code, 0x01).unwrap();

	let sig: k256::ecdsa::Signature = sk.sign_prehash(sighash.as_bytes()).unwrap();
	let sig = sig.normalize_s().unwrap_or(sig);
	let mut der = sig.to_der().to_bytes().to_vec();
	der.push(0x01); // SIGHASH_ALL
	der
}

/// Sign a V2 tx input with Schnorr using V2 sighash (BLAKE3)
fn schnorr_sign_v2(
	sk: &k256::schnorr::SigningKey,
	v2_tx: &V2Transaction,
	input_idx: usize,
	script_code: &[u8],
	spent_outputs: &[TxOut],
) -> Vec<u8> {
	let spent_utxos: Vec<SpentUtxo<'_>> = spent_outputs
		.iter()
		.map(|o| SpentUtxo {
			value: o.value,
			script_pubkey: &o.script_pubkey,
		})
		.collect();
	let ctx = SighashContext::new(v2_tx, &spent_utxos).unwrap();
	let sighash = ctx.signature_hash(input_idx, script_code, 0x01).unwrap();
	common::schnorr_sign_prehash(sk, &sighash)
}

// ---------------------------------------------------------------------------
// Test 1: V2 P2PK-ECDSA with output_type=0 through V2ScriptConfig
// ---------------------------------------------------------------------------

#[test]
fn v2_p2pk_ecdsa_valid() {
	let (sk, pk) = common::gen_keypair(&[0x10; 32]);

	// P2PK scriptPubKey: <33-byte-pk> OP_CHECKSIG
	let mut script_pubkey = vec![pk.len() as u8];
	script_pubkey.extend_from_slice(&pk);
	script_pubkey.push(0xac); // OP_CHECKSIG

	let mut v2_tx = make_v2_tx_n_inputs(1);
	let spent_outputs = vec![TxOut {
		value: 50_0000_0000,
		output_type: 0, // ECDSA
		script_pubkey: script_pubkey.clone(),
	}];

	// Sign and set scriptSig
	let sig = ecdsa_sign_v2(&sk, &v2_tx, 0, &script_pubkey, &spent_outputs);
	let mut script_sig = vec![sig.len() as u8];
	script_sig.extend_from_slice(&sig);
	v2_tx.vin[0].script_sig = script_sig.clone();

	let tx = Transaction::V2(v2_tx);
	let config = V2ScriptConfig;
	let result = config.verify_script(&script_sig, &script_pubkey, &tx, 0, &spent_outputs, FORK_HEIGHT);
	assert!(result.is_ok(), "V2 P2PK ECDSA should pass: {result:?}");
}

// ---------------------------------------------------------------------------
// Test 2: V2 P2PK-Schnorr with output_type=1 through V2ScriptConfig
// ---------------------------------------------------------------------------

#[test]
fn v2_p2pk_schnorr_valid() {
	let (sk, pk) = common::gen_schnorr_keypair(&[0x20; 32]);
	let script_pubkey = schnorr_p2pk_script_pubkey(&pk);

	let mut v2_tx = make_v2_tx_n_inputs(1);
	let spent_outputs = vec![TxOut {
		value: 50_0000_0000,
		output_type: 1, // Schnorr
		script_pubkey: script_pubkey.clone(),
	}];

	let sig = schnorr_sign_v2(&sk, &v2_tx, 0, &script_pubkey, &spent_outputs);
	let mut script_sig = vec![sig.len() as u8];
	script_sig.extend_from_slice(&sig);
	v2_tx.vin[0].script_sig = script_sig.clone();

	let tx = Transaction::V2(v2_tx);
	let config = V2ScriptConfig;
	let result = config.verify_script(&script_sig, &script_pubkey, &tx, 0, &spent_outputs, FORK_HEIGHT);
	assert!(result.is_ok(), "V2 P2PK Schnorr should pass: {result:?}");
}

// ---------------------------------------------------------------------------
// Test 3: V2 P2SH with ECDSA (redeem script inherits output_type)
// ---------------------------------------------------------------------------

#[test]
fn v2_p2sh_ecdsa_valid() {
	let (sk, pk) = common::gen_keypair(&[0x30; 32]);

	// Redeem script: <33-byte-pk> OP_CHECKSIG
	let mut redeem_script = vec![pk.len() as u8];
	redeem_script.extend_from_slice(&pk);
	redeem_script.push(0xac);

	// P2SH scriptPubKey: OP_BLAKE3 PUSH(32) <blake3(redeem)> OP_EQUAL
	let redeem_hash = blake3::hash(&redeem_script);
	let mut script_pubkey = vec![0xb3, 0x20]; // OP_BLAKE3, PUSH(32)
	script_pubkey.extend_from_slice(redeem_hash.as_bytes());
	script_pubkey.push(0x87); // OP_EQUAL

	let mut v2_tx = make_v2_tx_n_inputs(1);
	let spent_outputs = vec![TxOut {
		value: 50_0000_0000,
		output_type: 0, // ECDSA
		script_pubkey: script_pubkey.clone(),
	}];

	// Sign against the redeem script (script_code for P2SH)
	let sig = ecdsa_sign_v2(&sk, &v2_tx, 0, &redeem_script, &spent_outputs);

	// scriptSig: <sig> <redeem_script>
	let mut script_sig = vec![sig.len() as u8];
	script_sig.extend_from_slice(&sig);
	script_sig.push(redeem_script.len() as u8);
	script_sig.extend_from_slice(&redeem_script);
	v2_tx.vin[0].script_sig = script_sig.clone();

	let tx = Transaction::V2(v2_tx);
	let config = V2ScriptConfig;
	let result = config.verify_script(&script_sig, &script_pubkey, &tx, 0, &spent_outputs, FORK_HEIGHT);
	assert!(result.is_ok(), "V2 P2SH ECDSA should pass: {result:?}");
}

// ---------------------------------------------------------------------------
// Test 4: V2 P2SH with Schnorr
// ---------------------------------------------------------------------------

#[test]
fn v2_p2sh_schnorr_valid() {
	let (sk, pk) = common::gen_schnorr_keypair(&[0x40; 32]);

	// Redeem script: <32-byte-pk> OP_CHECKSIG
	let mut redeem_script = vec![0x20]; // PUSH(32)
	redeem_script.extend_from_slice(&pk);
	redeem_script.push(0xac);

	// P2SH scriptPubKey
	let redeem_hash = blake3::hash(&redeem_script);
	let mut script_pubkey = vec![0xb3, 0x20];
	script_pubkey.extend_from_slice(redeem_hash.as_bytes());
	script_pubkey.push(0x87);

	let mut v2_tx = make_v2_tx_n_inputs(1);
	let spent_outputs = vec![TxOut {
		value: 50_0000_0000,
		output_type: 1, // Schnorr
		script_pubkey: script_pubkey.clone(),
	}];

	let sig = schnorr_sign_v2(&sk, &v2_tx, 0, &redeem_script, &spent_outputs);

	// scriptSig: <sig> <redeem_script>
	let mut script_sig = vec![sig.len() as u8];
	script_sig.extend_from_slice(&sig);
	script_sig.push(redeem_script.len() as u8);
	script_sig.extend_from_slice(&redeem_script);
	v2_tx.vin[0].script_sig = script_sig.clone();

	let tx = Transaction::V2(v2_tx);
	let config = V2ScriptConfig;
	let result = config.verify_script(&script_sig, &script_pubkey, &tx, 0, &spent_outputs, FORK_HEIGHT);
	assert!(result.is_ok(), "V2 P2SH Schnorr should pass: {result:?}");
}

// ---------------------------------------------------------------------------
// Test 5: Multiple inputs in one tx
// ---------------------------------------------------------------------------

#[test]
fn v2_multiple_inputs() {
	let (sk0, pk0) = common::gen_schnorr_keypair(&[0x50; 32]);
	let (sk1, pk1) = common::gen_schnorr_keypair(&[0x51; 32]);

	let script_pubkey0 = schnorr_p2pk_script_pubkey(&pk0);
	let script_pubkey1 = schnorr_p2pk_script_pubkey(&pk1);

	let mut v2_tx = make_v2_tx_n_inputs(2);
	let spent_outputs = vec![
		TxOut {
			value: 25_0000_0000,
			output_type: 1,
			script_pubkey: script_pubkey0.clone(),
		},
		TxOut {
			value: 25_0000_0000,
			output_type: 1,
			script_pubkey: script_pubkey1.clone(),
		},
	];

	// Sign both inputs
	let sig0 = schnorr_sign_v2(&sk0, &v2_tx, 0, &script_pubkey0, &spent_outputs);
	let sig1 = schnorr_sign_v2(&sk1, &v2_tx, 1, &script_pubkey1, &spent_outputs);

	let mut ss0 = vec![sig0.len() as u8];
	ss0.extend_from_slice(&sig0);
	v2_tx.vin[0].script_sig = ss0.clone();

	let mut ss1 = vec![sig1.len() as u8];
	ss1.extend_from_slice(&sig1);
	v2_tx.vin[1].script_sig = ss1.clone();

	let tx = Transaction::V2(v2_tx);
	let config = V2ScriptConfig;

	// Verify each input
	let r0 = config.verify_script(&ss0, &script_pubkey0, &tx, 0, &spent_outputs, FORK_HEIGHT);
	assert!(r0.is_ok(), "input 0 should pass: {r0:?}");

	let r1 = config.verify_script(&ss1, &script_pubkey1, &tx, 1, &spent_outputs, FORK_HEIGHT);
	assert!(r1.is_ok(), "input 1 should pass: {r1:?}");
}

// ---------------------------------------------------------------------------
// Test 6: Reject unknown output_type
// ---------------------------------------------------------------------------

#[test]
fn v2_unknown_output_type_rejected() {
	let v2_tx = make_v2_tx_n_inputs(1);
	let spent_outputs = vec![TxOut {
		value: 50_0000_0000,
		output_type: 2,            // Unknown
		script_pubkey: vec![0x51], // OP_1
	}];

	let tx = Transaction::V2(v2_tx);
	let config = V2ScriptConfig;
	let result = config.verify_script(&[], &[0x51], &tx, 0, &spent_outputs, FORK_HEIGHT);
	assert!(result.is_err(), "unknown output_type=2 must be rejected");
	let err = result.unwrap_err().to_string();
	assert!(
		err.contains("unknown output_type"),
		"error should mention output_type: {err}"
	);
}

// ---------------------------------------------------------------------------
// Test 7: Fork dispatch -- v1 rules below fork, v2 at/above
// ---------------------------------------------------------------------------

#[test]
fn fork_dispatch_v1_below_v2_at_fork() {
	let profile = fork_profile();

	// Simple OP_1 script (no sig, so both v1 and v2 accept it)
	let v2_tx = make_v2_tx_n_inputs(1);
	let tx = Transaction::V2(v2_tx);
	let spent_outputs = vec![TxOut {
		value: 50_0000_0000,
		output_type: 0,
		script_pubkey: vec![0x51],
	}];

	// Pre-fork: V1 rules
	let r1 = profile
		.script_config
		.verify_script(&[], &[0x51], &tx, 0, &spent_outputs, FORK_HEIGHT - 1);
	assert!(r1.is_ok(), "pre-fork should use V1 rules and pass: {r1:?}");

	// At fork: V2 rules
	let r2 = profile
		.script_config
		.verify_script(&[], &[0x51], &tx, 0, &spent_outputs, FORK_HEIGHT);
	assert!(r2.is_ok(), "at fork should use V2 rules and pass: {r2:?}");
}

// ---------------------------------------------------------------------------
// Test 8: V1 tx at post-fork height -- V2Rules, legacy sighash, output_type from UTXO
// ---------------------------------------------------------------------------

#[test]
fn v1_tx_post_fork_uses_v2_rules_legacy_sighash() {
	let profile = fork_profile();

	let (sk, pk) = common::gen_keypair(&[0x80; 32]);

	// P2PK: <compressed-pubkey> OP_CHECKSIG
	let mut script_pubkey = vec![pk.len() as u8];
	script_pubkey.extend_from_slice(&pk);
	script_pubkey.push(0xac);

	// Build a V1 transaction
	let tx = Transaction::v1(
		1,
		vec![TxIn {
			prev_output: OutPoint {
				txid: Hash256::from_bytes([0xbb; 32]),
				index: 0,
			},
			script_sig: vec![],
			sequence: 0xFFFF_FFFF,
		}],
		vec![TxOut {
			value: 49_0000_0000,
			output_type: 0,
			script_pubkey: vec![],
		}],
		0,
	);

	let spent_outputs = vec![TxOut {
		value: 50_0000_0000,
		output_type: 0, // ECDSA from UTXO
		script_pubkey: script_pubkey.clone(),
	}];

	// Sign with legacy sighash (V1 tx uses legacy sighash even post-fork)
	let sig = common::sign_tx(&sk, &tx, 0, &script_pubkey);
	let mut script_sig = vec![sig.len() as u8];
	script_sig.extend_from_slice(&sig);

	// Mutate the tx to include the scriptSig
	let tx = Transaction::v1(
		1,
		vec![TxIn {
			prev_output: OutPoint {
				txid: Hash256::from_bytes([0xbb; 32]),
				index: 0,
			},
			script_sig: script_sig.clone(),
			sequence: 0xFFFF_FFFF,
		}],
		vec![TxOut {
			value: 49_0000_0000,
			output_type: 0,
			script_pubkey: vec![],
		}],
		0,
	);

	// Post-fork height: V2Rules apply, but V1 tx uses legacy sighash (SighashContext=None)
	let result = profile
		.script_config
		.verify_script(&script_sig, &script_pubkey, &tx, 0, &spent_outputs, FORK_HEIGHT);
	assert!(
		result.is_ok(),
		"V1 tx at post-fork should verify with V2Rules + legacy sighash: {result:?}"
	);
}

// ---------------------------------------------------------------------------
// Test 9: V2 P2PKH ECDSA with BLAKE3 hash (full P2PKH pattern)
// ---------------------------------------------------------------------------

#[test]
fn v2_p2pkh_ecdsa_blake3_valid() {
	let (sk, pk) = common::gen_keypair(&[0x90; 32]);
	let script_pubkey = v2_p2pkh_script_pubkey(&pk);

	let mut v2_tx = make_v2_tx_n_inputs(1);
	let spent_outputs = vec![TxOut {
		value: 50_0000_0000,
		output_type: 0,
		script_pubkey: script_pubkey.clone(),
	}];

	// For P2PKH, the script_code used in sighash is the scriptPubKey itself
	let sig = ecdsa_sign_v2(&sk, &v2_tx, 0, &script_pubkey, &spent_outputs);

	// scriptSig: <sig> <pubkey>
	let mut script_sig = vec![sig.len() as u8];
	script_sig.extend_from_slice(&sig);
	script_sig.push(pk.len() as u8);
	script_sig.extend_from_slice(&pk);
	v2_tx.vin[0].script_sig = script_sig.clone();

	let tx = Transaction::V2(v2_tx);
	let config = V2ScriptConfig;
	let result = config.verify_script(&script_sig, &script_pubkey, &tx, 0, &spent_outputs, FORK_HEIGHT);
	assert!(
		result.is_ok(),
		"V2 P2PKH ECDSA with BLAKE3 hash should pass: {result:?}"
	);
}

// ---------------------------------------------------------------------------
// Test 10: spent_outputs shorter than input_idx fails gracefully
// ---------------------------------------------------------------------------

#[test]
fn spent_outputs_too_short_fails() {
	let v2_tx = make_v2_tx_n_inputs(1);
	let tx = Transaction::V2(v2_tx);
	let config = V2ScriptConfig;

	// Empty spent_outputs
	let result = config.verify_script(&[], &[0x51], &tx, 0, &[], FORK_HEIGHT);
	assert!(result.is_err());
}

// ---------------------------------------------------------------------------
// Test 11: Wrong signature fails through V2ScriptConfig
// ---------------------------------------------------------------------------

#[test]
fn v2_wrong_signature_fails() {
	let (sk, _pk) = common::gen_schnorr_keypair(&[0xa0; 32]);
	let (_sk2, pk2) = common::gen_schnorr_keypair(&[0xa1; 32]);

	// scriptPubKey locks to pk2, but we sign with sk (wrong key)
	let script_pubkey = schnorr_p2pk_script_pubkey(&pk2);

	let mut v2_tx = make_v2_tx_n_inputs(1);
	let spent_outputs = vec![TxOut {
		value: 50_0000_0000,
		output_type: 1,
		script_pubkey: script_pubkey.clone(),
	}];

	let sig = schnorr_sign_v2(&sk, &v2_tx, 0, &script_pubkey, &spent_outputs);
	let mut script_sig = vec![sig.len() as u8];
	script_sig.extend_from_slice(&sig);
	v2_tx.vin[0].script_sig = script_sig.clone();

	let tx = Transaction::V2(v2_tx);
	let config = V2ScriptConfig;
	let result = config.verify_script(&script_sig, &script_pubkey, &tx, 0, &spent_outputs, FORK_HEIGHT);
	assert!(result.is_err(), "wrong key should fail verification");
}
