// SPDX-License-Identifier: Apache-2.0

use i0coin_consensus::consensus::ConsensusProfile;
use i0coin_consensus::types::hash::Hash256;
use i0coin_consensus::types::transaction::{OutPoint, Transaction, TxIn, TxOut};
use i0coin_test_support::conformance::builders::*;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Builds a dummy outpoint for tests that don't care about UTXO identity
fn dummy_outpoint() -> OutPoint {
	OutPoint {
		txid: Hash256::from_bytes([0xaa; 32]),
		index: 0,
	}
}

// ---------------------------------------------------------------------------
// P2PKH ECDSA
// ---------------------------------------------------------------------------

#[test]
fn p2pkh_valid_ecdsa_signature_accepted() {
	let mut keys = KeyStore::default();
	let (sk, pk) = keys.next_keypair();
	let script_pubkey = p2pkh_script(&pk);

	let outpoint = dummy_outpoint();
	let prev_output = TxOut {
		value: 50_0000_0000,
		output_type: 0,
		script_pubkey: script_pubkey.clone(),
	};

	let tx = TxBuilder::v1()
		.add_input(outpoint, prev_output.clone(), SigningMaterial::Ecdsa(sk))
		.add_output(49_0000_0000, script_pubkey)
		.sign_and_build();

	let profile = ConsensusProfile::v1();
	let result = profile.script_config.verify_script(
		&tx.vin()[0].script_sig,
		&prev_output.script_pubkey.clone(),
		&tx,
		0,
		&[prev_output],
		1,
	);
	assert!(result.is_ok(), "expected valid P2PKH ECDSA to pass: {result:?}");
}

#[test]
fn p2pkh_invalid_signature_rejected() {
	let mut keys = KeyStore::default();
	let (sk, pk) = keys.next_keypair();
	let script_pubkey = p2pkh_script(&pk);

	let outpoint = dummy_outpoint();
	let prev_output = TxOut {
		value: 50_0000_0000,
		output_type: 0,
		script_pubkey: script_pubkey.clone(),
	};

	let tx = TxBuilder::v1()
		.add_input(outpoint.clone(), prev_output.clone(), SigningMaterial::Ecdsa(sk))
		.add_output(49_0000_0000, script_pubkey)
		.sign_and_build();

	// Corrupt a byte in the signature to invalidate it
	let mut corrupted_sig = tx.vin()[0].script_sig.clone();
	corrupted_sig[5] ^= 0xFF;

	let corrupted_vin = vec![TxIn {
		prev_output: outpoint,
		script_sig: corrupted_sig.clone(),
		sequence: tx.vin()[0].sequence,
	}];
	let corrupted_tx = Transaction::v1(tx.version(), corrupted_vin, tx.vout().to_vec(), tx.locktime());

	let script_pubkey_ref = prev_output.script_pubkey.clone();
	let prev_outputs = vec![prev_output];
	let profile = ConsensusProfile::v1();
	let result =
		profile
			.script_config
			.verify_script(&corrupted_sig, &script_pubkey_ref, &corrupted_tx, 0, &prev_outputs, 1);
	assert!(result.is_err(), "expected corrupted P2PKH signature to fail");
}

#[test]
fn p2pkh_wrong_key_rejected() {
	let mut keys = KeyStore::default();
	let (sk_a, _pk_a) = keys.next_keypair();
	let (_sk_b, pk_b) = keys.next_keypair();

	// Script expects key B, but we sign with key A
	let script_pubkey = p2pkh_script(&pk_b);

	let outpoint = dummy_outpoint();
	let prev_output = TxOut {
		value: 50_0000_0000,
		output_type: 0,
		script_pubkey: script_pubkey.clone(),
	};

	// TxBuilder signs with key A, but the scriptPubKey hashes key B
	let tx = TxBuilder::v1()
		.add_input(outpoint, prev_output.clone(), SigningMaterial::Ecdsa(sk_a))
		.add_output(49_0000_0000, script_pubkey)
		.sign_and_build();

	let script_pubkey_ref = prev_output.script_pubkey.clone();
	let prev_outputs = vec![prev_output];
	let profile = ConsensusProfile::v1();
	let result =
		profile
			.script_config
			.verify_script(&tx.vin()[0].script_sig, &script_pubkey_ref, &tx, 0, &prev_outputs, 1);
	assert!(result.is_err(), "expected wrong-key P2PKH to fail");
}

// ---------------------------------------------------------------------------
// P2PKH Schnorr (V2)
// ---------------------------------------------------------------------------

#[test]
fn schnorr_v2_valid_signature_accepted() {
	let mut keys = KeyStore::default();
	let (sk, pk) = keys.next_schnorr_keypair();
	let script_pubkey = p2pkh_schnorr_script(&pk);

	let outpoint = dummy_outpoint();
	let prev_output = TxOut {
		value: 50_0000_0000,
		output_type: 1,
		script_pubkey: script_pubkey.clone(),
	};

	let tx = TxBuilder::v2()
		.add_input(outpoint, prev_output.clone(), SigningMaterial::Schnorr(sk))
		.add_typed_output(49_0000_0000, 1, script_pubkey)
		.sign_and_build();

	let script_pubkey_ref = prev_output.script_pubkey.clone();
	let prev_outputs = vec![prev_output];
	let profile = ConsensusProfile::v2();
	let result =
		profile
			.script_config
			.verify_script(&tx.vin()[0].script_sig, &script_pubkey_ref, &tx, 0, &prev_outputs, 1);
	assert!(result.is_ok(), "expected valid Schnorr V2 to pass: {result:?}");
}

// ---------------------------------------------------------------------------
// OP_RETURN
// ---------------------------------------------------------------------------

#[test]
fn op_return_output_is_unspendable() {
	let mut keys = KeyStore::default();
	let (sk, pk) = keys.next_keypair();
	let change_script = p2pkh_script(&pk);

	// OP_RETURN script that is unspendable
	let op_return_script = vec![0x6a, 0x04, 0xDE, 0xAD, 0xBE, 0xEF];

	let outpoint = dummy_outpoint();
	let prev_output = TxOut {
		value: 50_0000_0000,
		output_type: 0,
		script_pubkey: op_return_script.clone(),
	};

	// Build a tx that tries to spend the OP_RETURN output
	let tx = TxBuilder::v1()
		.add_input(outpoint, prev_output.clone(), SigningMaterial::Ecdsa(sk))
		.add_output(49_0000_0000, change_script)
		.sign_and_build();

	let profile = ConsensusProfile::v1();
	let result =
		profile
			.script_config
			.verify_script(&tx.vin()[0].script_sig, &op_return_script, &tx, 0, &[prev_output], 1);
	assert!(result.is_err(), "expected OP_RETURN to be unspendable");
}
