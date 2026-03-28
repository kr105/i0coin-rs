// SPDX-License-Identifier: Apache-2.0

#![allow(
	clippy::unwrap_used,
	clippy::indexing_slicing,
	clippy::arithmetic_side_effects,
	clippy::cast_possible_truncation
)]

mod common;

use common::gen_schnorr_keypair;
use i0coin_consensus::script::ScriptError;
use i0coin_consensus::script::engine::{Engine, OutputType, SignatureContext};
use i0coin_consensus::script::rules::V1Rules;
use i0coin_consensus::script::schnorr::verify_schnorr;
use i0coin_consensus::script::sighash_v2::{SighashContext, SpentUtxo};
use i0coin_consensus::types::hash::Hash256;
use i0coin_consensus::types::transaction::Transaction;
use k256::schnorr::SigningKey;
use k256::schnorr::signature::hazmat::PrehashSigner;

fn schnorr_sign(sk: &SigningKey, message: &[u8; 32]) -> Vec<u8> {
	let sig: k256::schnorr::Signature = sk.sign_prehash(message).unwrap();
	sig.to_bytes().to_vec()
}

#[test]
fn valid_schnorr_signature_verifies() {
	let seed = [1u8; 32];
	let (sk, pk) = gen_schnorr_keypair(&seed);
	let msg = Hash256::from_bytes([0xab; 32]);
	let sig = schnorr_sign(&sk, msg.as_bytes());
	assert!(verify_schnorr(&sig, &pk, &msg));
}

#[test]
fn invalid_sig_bit_flipped() {
	let seed = [2u8; 32];
	let (sk, pk) = gen_schnorr_keypair(&seed);
	let msg = Hash256::from_bytes([0xcd; 32]);
	let mut sig = schnorr_sign(&sk, msg.as_bytes());
	sig[0] ^= 0x01;
	assert!(!verify_schnorr(&sig, &pk, &msg));
}

#[test]
fn wrong_pubkey_fails() {
	let seed_a = [3u8; 32];
	let seed_b = [4u8; 32];
	let (sk_a, _) = gen_schnorr_keypair(&seed_a);
	let (_, pk_b) = gen_schnorr_keypair(&seed_b);
	let msg = Hash256::from_bytes([0xef; 32]);
	let sig = schnorr_sign(&sk_a, msg.as_bytes());
	assert!(!verify_schnorr(&sig, &pk_b, &msg));
}

#[test]
fn wrong_message_fails() {
	let seed = [5u8; 32];
	let (sk, pk) = gen_schnorr_keypair(&seed);
	let msg1 = Hash256::from_bytes([0x11; 32]);
	let msg2 = Hash256::from_bytes([0x22; 32]);
	let sig = schnorr_sign(&sk, msg1.as_bytes());
	assert!(!verify_schnorr(&sig, &pk, &msg2));
}

#[test]
fn sig_wrong_length_63_bytes() {
	let seed = [6u8; 32];
	let (sk, pk) = gen_schnorr_keypair(&seed);
	let msg = Hash256::from_bytes([0x33; 32]);
	let sig = schnorr_sign(&sk, msg.as_bytes());
	assert!(!verify_schnorr(&sig[..63], &pk, &msg));
}

#[test]
fn sig_wrong_length_65_bytes() {
	let seed = [7u8; 32];
	let (sk, pk) = gen_schnorr_keypair(&seed);
	let msg = Hash256::from_bytes([0x44; 32]);
	let mut sig = schnorr_sign(&sk, msg.as_bytes());
	sig.push(0x00);
	assert!(!verify_schnorr(&sig, &pk, &msg));
}

#[test]
fn pubkey_33_bytes_fails() {
	let seed = [8u8; 32];
	let (sk, _) = gen_schnorr_keypair(&seed);
	let msg = Hash256::from_bytes([0x55; 32]);
	let sig = schnorr_sign(&sk, msg.as_bytes());
	let bad_pk = vec![0x02; 33];
	assert!(!verify_schnorr(&sig, &bad_pk, &msg));
}

#[test]
fn pubkey_empty_fails() {
	let seed = [9u8; 32];
	let (sk, _) = gen_schnorr_keypair(&seed);
	let msg = Hash256::from_bytes([0x66; 32]);
	let sig = schnorr_sign(&sk, msg.as_bytes());
	assert!(!verify_schnorr(&sig, &[], &msg));
}

#[test]
fn deterministic_signatures() {
	let seed = [10u8; 32];
	let (sk, _) = gen_schnorr_keypair(&seed);
	let msg = Hash256::from_bytes([0x77; 32]);
	let sig1 = schnorr_sign(&sk, msg.as_bytes());
	let sig2 = schnorr_sign(&sk, msg.as_bytes());
	assert_eq!(sig1, sig2);
}

#[test]
fn different_messages_different_sigs() {
	let seed = [11u8; 32];
	let (sk, _) = gen_schnorr_keypair(&seed);
	let msg1 = Hash256::from_bytes([0x88; 32]);
	let msg2 = Hash256::from_bytes([0x99; 32]);
	let sig1 = schnorr_sign(&sk, msg1.as_bytes());
	let sig2 = schnorr_sign(&sk, msg2.as_bytes());
	assert_ne!(sig1, sig2);
}

#[test]
fn sig_all_zeros_fails() {
	let seed = [12u8; 32];
	let (_, pk) = gen_schnorr_keypair(&seed);
	let msg = Hash256::from_bytes([0xaa; 32]);
	let sig = vec![0u8; 64];
	assert!(!verify_schnorr(&sig, &pk, &msg));
}

#[test]
fn pubkey_all_zeros_fails() {
	let seed = [13u8; 32];
	let (sk, _) = gen_schnorr_keypair(&seed);
	let msg = Hash256::from_bytes([0xbb; 32]);
	let sig = schnorr_sign(&sk, msg.as_bytes());
	let bad_pk = vec![0u8; 32];
	assert!(!verify_schnorr(&sig, &bad_pk, &msg));
}

#[test]
fn pubkey_x_above_field_order_fails() {
	let seed = [14u8; 32];
	let (sk, _) = gen_schnorr_keypair(&seed);
	let msg = Hash256::from_bytes([0xcc; 32]);
	let sig = schnorr_sign(&sk, msg.as_bytes());
	let bad_pk = vec![0xff; 32];
	assert!(!verify_schnorr(&sig, &bad_pk, &msg));
}

#[test]
fn sig_s_zero_fails() {
	let seed = [15u8; 32];
	let (sk, pk) = gen_schnorr_keypair(&seed);
	let msg = Hash256::from_bytes([0xdd; 32]);
	let mut sig = schnorr_sign(&sk, msg.as_bytes());
	// Zero out the s portion (last 32 bytes)
	for b in &mut sig[32..64] {
		*b = 0;
	}
	assert!(!verify_schnorr(&sig, &pk, &msg));
}

use i0coin_consensus::script::schnorr::{check_schnorr_pubkey_encoding, check_schnorr_signature_encoding};

#[test]
fn encoding_65_bytes_valid_hashtype() {
	let mut sig = vec![0xab; 64];
	sig.push(0x01); // SIGHASH_ALL
	assert!(check_schnorr_signature_encoding(&sig).is_ok());
}

#[test]
fn encoding_all_valid_hashtypes() {
	for ht in [0x01, 0x02, 0x03, 0x81, 0x82, 0x83] {
		let mut sig = vec![0xab; 64];
		sig.push(ht);
		assert!(
			check_schnorr_signature_encoding(&sig).is_ok(),
			"hashtype 0x{ht:02x} should be valid"
		);
	}
}

#[test]
fn encoding_64_bytes_fails() {
	let sig = vec![0xab; 64];
	assert_eq!(
		check_schnorr_signature_encoding(&sig),
		Err(ScriptError::InvalidSignatureEncoding)
	);
}

#[test]
fn encoding_66_bytes_fails() {
	let sig = vec![0xab; 66];
	assert_eq!(
		check_schnorr_signature_encoding(&sig),
		Err(ScriptError::InvalidSignatureEncoding)
	);
}

#[test]
fn encoding_invalid_hashtype_0x00() {
	let mut sig = vec![0xab; 64];
	sig.push(0x00);
	assert_eq!(
		check_schnorr_signature_encoding(&sig),
		Err(ScriptError::InvalidSignatureEncoding)
	);
}

#[test]
fn encoding_empty_sig_ok() {
	assert!(check_schnorr_signature_encoding(&[]).is_ok());
}

#[test]
fn pubkey_encoding_32_bytes_ok() {
	let pk = vec![0x01; 32];
	assert!(check_schnorr_pubkey_encoding(&pk).is_ok());
}

#[test]
fn pubkey_encoding_33_bytes_fails() {
	let pk = vec![0x01; 33];
	assert_eq!(check_schnorr_pubkey_encoding(&pk), Err(ScriptError::InvalidPubKey));
}

#[test]
fn pubkey_encoding_empty_fails() {
	assert_eq!(check_schnorr_pubkey_encoding(&[]), Err(ScriptError::InvalidPubKey));
}

#[test]
fn engine_checksig_schnorr_valid() {
	// Full P2PKH-Schnorr flow: build v2 tx, compute sighash v2, sign with Schnorr,
	// execute scriptSig+scriptPubKey through engine with output_type 1
	let (sk, pk) = common::gen_schnorr_keypair(&[0x42; 32]);

	// P2PK-Schnorr scriptPubKey: <32-byte-pk> OP_CHECKSIG
	let mut script_pubkey = vec![0x20]; // PUSH(32)
	script_pubkey.extend_from_slice(&pk);
	script_pubkey.push(0xac); // OP_CHECKSIG

	let v2_tx = common::make_v2_tx();
	let spent_utxos = [SpentUtxo {
		value: 50_0000_0000,
		script_pubkey: &script_pubkey,
	}];
	let sighash_ctx = SighashContext::new(&v2_tx, &spent_utxos).unwrap();

	// Compute sighash and sign
	let sighash = sighash_ctx.signature_hash(0, &script_pubkey, 0x01).unwrap();
	let sig = common::schnorr_sign_prehash(&sk, &sighash);

	// Build scriptSig: <65-byte sig>
	let mut script_sig = vec![sig.len() as u8];
	script_sig.extend_from_slice(&sig);

	// Wrap v2 tx in Transaction enum for SignatureContext
	let tx = Transaction::V2(v2_tx.clone());

	// Execute scriptSig
	let sig_ctx = SignatureContext {
		tx: &tx,
		input_idx: 0,
		output_type: OutputType::Schnorr,
		sighash_ctx: Some(&sighash_ctx),
	};
	let mut engine = Engine::<V1Rules>::with_sig_context(&script_sig, sig_ctx);
	let sig_stack = engine.execute().unwrap();

	// Execute scriptPubKey with sig_stack
	let sig_ctx2 = SignatureContext {
		tx: &tx,
		input_idx: 0,
		output_type: OutputType::Schnorr,
		sighash_ctx: Some(&sighash_ctx),
	};
	let mut engine2 = Engine::<V1Rules>::with_stack_and_sig_context(&script_pubkey, sig_stack, sig_ctx2);
	let final_stack = engine2.execute().unwrap();

	let top = final_stack.last().unwrap();
	assert_eq!(*top, vec![1u8]);
}

#[test]
fn engine_checksigverify_schnorr_valid() {
	// OP_CHECKSIGVERIFY with a valid Schnorr sig should leave stack clean
	let (sk, pk) = common::gen_schnorr_keypair(&[0x42; 32]);

	// P2PK-Schnorr with CHECKSIGVERIFY + OP_1 (so stack has a truthy top)
	let mut script_pubkey = vec![0x20]; // PUSH(32)
	script_pubkey.extend_from_slice(&pk);
	script_pubkey.push(0xad); // OP_CHECKSIGVERIFY
	script_pubkey.push(0x51); // OP_1

	let v2_tx = common::make_v2_tx();
	let spent_utxos = [SpentUtxo {
		value: 50_0000_0000,
		script_pubkey: &script_pubkey,
	}];
	let sighash_ctx = SighashContext::new(&v2_tx, &spent_utxos).unwrap();
	let sighash = sighash_ctx.signature_hash(0, &script_pubkey, 0x01).unwrap();
	let sig = common::schnorr_sign_prehash(&sk, &sighash);

	let mut script_sig = vec![sig.len() as u8];
	script_sig.extend_from_slice(&sig);

	let tx = Transaction::V2(v2_tx.clone());

	let sig_ctx = SignatureContext {
		tx: &tx,
		input_idx: 0,
		output_type: OutputType::Schnorr,
		sighash_ctx: Some(&sighash_ctx),
	};
	let mut engine = Engine::<V1Rules>::with_sig_context(&script_sig, sig_ctx);
	let sig_stack = engine.execute().unwrap();

	let sig_ctx2 = SignatureContext {
		tx: &tx,
		input_idx: 0,
		output_type: OutputType::Schnorr,
		sighash_ctx: Some(&sighash_ctx),
	};
	let mut engine2 = Engine::<V1Rules>::with_stack_and_sig_context(&script_pubkey, sig_stack, sig_ctx2);
	let final_stack = engine2.execute().unwrap();

	// CHECKSIGVERIFY consumed the sig result, OP_1 pushed 1
	let top = final_stack.last().unwrap();
	assert_eq!(*top, vec![1u8]);
}

#[test]
fn engine_checksigverify_schnorr_wrong_key_errors() {
	// OP_CHECKSIGVERIFY with wrong key should return CheckSigFailed
	let (sk, _) = common::gen_schnorr_keypair(&[0x42; 32]);
	let (_, wrong_pk) = common::gen_schnorr_keypair(&[0x99; 32]);

	let mut script_pubkey = vec![0x20];
	script_pubkey.extend_from_slice(&wrong_pk);
	script_pubkey.push(0xad); // OP_CHECKSIGVERIFY

	let v2_tx = common::make_v2_tx();
	let spent_utxos = [SpentUtxo {
		value: 50_0000_0000,
		script_pubkey: &script_pubkey,
	}];
	let sighash_ctx = SighashContext::new(&v2_tx, &spent_utxos).unwrap();
	let sighash = sighash_ctx.signature_hash(0, &script_pubkey, 0x01).unwrap();
	let sig = common::schnorr_sign_prehash(&sk, &sighash);

	let mut script_sig = vec![sig.len() as u8];
	script_sig.extend_from_slice(&sig);

	let tx = Transaction::V2(v2_tx.clone());

	let sig_ctx = SignatureContext {
		tx: &tx,
		input_idx: 0,
		output_type: OutputType::Schnorr,
		sighash_ctx: Some(&sighash_ctx),
	};
	let mut engine = Engine::<V1Rules>::with_sig_context(&script_sig, sig_ctx);
	let sig_stack = engine.execute().unwrap();

	let sig_ctx2 = SignatureContext {
		tx: &tx,
		input_idx: 0,
		output_type: OutputType::Schnorr,
		sighash_ctx: Some(&sighash_ctx),
	};
	let mut engine2 = Engine::<V1Rules>::with_stack_and_sig_context(&script_pubkey, sig_stack, sig_ctx2);
	assert_eq!(engine2.execute().unwrap_err(), ScriptError::CheckSigFailed);
}

#[test]
fn engine_checksig_schnorr_wrong_key_pushes_false() {
	// OP_CHECKSIG with wrong Schnorr key should push false (empty vec)
	let (sk, _) = common::gen_schnorr_keypair(&[0x42; 32]);
	let (_, wrong_pk) = common::gen_schnorr_keypair(&[0x99; 32]);

	let mut script_pubkey = vec![0x20];
	script_pubkey.extend_from_slice(&wrong_pk);
	script_pubkey.push(0xac); // OP_CHECKSIG

	let v2_tx = common::make_v2_tx();
	let spent_utxos = [SpentUtxo {
		value: 50_0000_0000,
		script_pubkey: &script_pubkey,
	}];
	let sighash_ctx = SighashContext::new(&v2_tx, &spent_utxos).unwrap();
	let sighash = sighash_ctx.signature_hash(0, &script_pubkey, 0x01).unwrap();
	let sig = common::schnorr_sign_prehash(&sk, &sighash);

	let mut script_sig = vec![sig.len() as u8];
	script_sig.extend_from_slice(&sig);

	let tx = Transaction::V2(v2_tx.clone());

	let sig_ctx = SignatureContext {
		tx: &tx,
		input_idx: 0,
		output_type: OutputType::Schnorr,
		sighash_ctx: Some(&sighash_ctx),
	};
	let mut engine = Engine::<V1Rules>::with_sig_context(&script_sig, sig_ctx);
	let sig_stack = engine.execute().unwrap();

	let sig_ctx2 = SignatureContext {
		tx: &tx,
		input_idx: 0,
		output_type: OutputType::Schnorr,
		sighash_ctx: Some(&sighash_ctx),
	};
	let mut engine2 = Engine::<V1Rules>::with_stack_and_sig_context(&script_pubkey, sig_stack, sig_ctx2);
	let final_stack = engine2.execute().unwrap();

	// Wrong key -> push false (empty vec)
	let top = final_stack.last().unwrap();
	assert!(top.is_empty(), "expected empty vec for false, got {top:?}");
}

#[test]
fn engine_checkmultisig_rejected_for_output_type_1() {
	// OP_CHECKMULTISIG with output_type 1 should return DisabledOpcode
	let tx = Transaction::V2(common::make_v2_tx());

	// scriptPubKey: OP_0 OP_0 OP_CHECKMULTISIG (0-of-0 multisig)
	let script = vec![0x00, 0x00, 0xae];

	let sig_ctx = SignatureContext {
		tx: &tx,
		input_idx: 0,
		output_type: OutputType::Schnorr,
		sighash_ctx: None,
	};
	// Need a dummy element on stack for the multisig dummy pop
	let mut engine = Engine::<V1Rules>::with_stack_and_sig_context(&script, vec![vec![0x00]], sig_ctx);
	let err = engine.execute().unwrap_err();
	assert_eq!(err, ScriptError::DisabledOpcode(0xae));
}

#[test]
fn engine_checkmultisigverify_rejected_for_output_type_1() {
	// OP_CHECKMULTISIGVERIFY with output_type 1 should return DisabledOpcode(0xaf)
	let tx = Transaction::V2(common::make_v2_tx());

	// scriptPubKey: OP_0 OP_0 OP_CHECKMULTISIGVERIFY (0-of-0 multisig)
	let script = vec![0x00, 0x00, 0xaf];

	let sig_ctx = SignatureContext {
		tx: &tx,
		input_idx: 0,
		output_type: OutputType::Schnorr,
		sighash_ctx: None,
	};
	let mut engine = Engine::<V1Rules>::with_stack_and_sig_context(&script, vec![vec![0x00]], sig_ctx);
	let err = engine.execute().unwrap_err();
	assert_eq!(err, ScriptError::DisabledOpcode(0xaf));
}

#[test]
fn output_type_from_byte_rejects_unknown() {
	// Known types parse correctly
	assert_eq!(OutputType::from_byte(0), Some(OutputType::Ecdsa));
	assert_eq!(OutputType::from_byte(1), Some(OutputType::Schnorr));

	// Reserved values (2-255) are rejected at parse time
	for b in 2..=255u8 {
		assert_eq!(OutputType::from_byte(b), None, "output_type {b} should be rejected");
	}
}

#[test]
fn engine_empty_sig_pushes_false() {
	// Empty sig with output_type 1 pushes false (canonical empty vec)
	let tx = Transaction::V2(common::make_v2_tx());

	let (_, pk) = common::gen_schnorr_keypair(&[0x42; 32]);

	// P2PK-Schnorr: <32-byte-pk> OP_CHECKSIG
	let mut script_pubkey = vec![0x20];
	script_pubkey.extend_from_slice(&pk);
	script_pubkey.push(0xac);

	// scriptSig: OP_0 (empty sig)
	let script_sig = vec![0x00];

	let sig_ctx = SignatureContext {
		tx: &tx,
		input_idx: 0,
		output_type: OutputType::Schnorr,
		sighash_ctx: None,
	};
	let mut engine = Engine::<V1Rules>::with_sig_context(&script_sig, sig_ctx);
	let sig_stack = engine.execute().unwrap();

	let sig_ctx2 = SignatureContext {
		tx: &tx,
		input_idx: 0,
		output_type: OutputType::Schnorr,
		sighash_ctx: None,
	};
	let mut engine2 = Engine::<V1Rules>::with_stack_and_sig_context(&script_pubkey, sig_stack, sig_ctx2);
	let final_stack = engine2.execute().unwrap();

	let top = final_stack.last().unwrap();
	assert!(top.is_empty(), "expected empty vec for false, got {top:?}");
}

#[test]
fn isolation_sighash_byte_change_invalidates() {
	let (sk, pk) = gen_schnorr_keypair(&[0x42; 32]);
	let msg = Hash256::from_bytes([0xab; 32]);
	let sig = schnorr_sign(&sk, msg.as_bytes());
	assert!(verify_schnorr(&sig, &pk, &msg));
	let mut bad_msg = *msg.as_bytes();
	bad_msg[0] ^= 0x01;
	assert!(!verify_schnorr(&sig, &pk, &Hash256::from_bytes(bad_msg)));
}

#[test]
fn isolation_pubkey_byte_change_invalidates() {
	let (sk, pk) = gen_schnorr_keypair(&[0x42; 32]);
	let msg = Hash256::from_bytes([0xab; 32]);
	let sig = schnorr_sign(&sk, msg.as_bytes());
	let mut bad_pk = pk;
	bad_pk[0] ^= 0x01;
	assert!(!verify_schnorr(&sig, &bad_pk, &msg));
}

#[test]
fn isolation_same_sig_different_output_type() {
	// A valid Schnorr sig must not accidentally verify under ECDSA
	let (sk, pk) = gen_schnorr_keypair(&[0x42; 32]);
	let msg = Hash256::from_bytes([0xab; 32]);
	let sig = schnorr_sign(&sk, msg.as_bytes());
	assert!(verify_schnorr(&sig, &pk, &msg));
	assert!(!i0coin_consensus::script::signature::verify_ecdsa(&sig, &pk, &msg));
}

#[test]
fn bip340_test_vector_0() {
	// BIP-340 test vector 0: sk=0x03, msg=0x00*32
	let pk: [u8; 32] = [
		0xf9, 0x30, 0x8a, 0x01, 0x92, 0x58, 0xc3, 0x10, 0x49, 0x34, 0x4f, 0x85, 0xf8, 0x9d, 0x52, 0x29, 0xb5, 0x31,
		0xc8, 0x45, 0x83, 0x6f, 0x99, 0xb0, 0x86, 0x01, 0xf1, 0x13, 0xbc, 0xe0, 0x36, 0xf9,
	];
	let msg = Hash256::from_bytes([0x00; 32]);
	let sig: [u8; 64] = [
		0xe9, 0x07, 0x83, 0x1f, 0x80, 0x84, 0x8d, 0x10, 0x69, 0xa5, 0x37, 0x1b, 0x40, 0x24, 0x10, 0x36, 0x4b, 0xdf,
		0x1c, 0x5f, 0x83, 0x07, 0xb0, 0x08, 0x4c, 0x55, 0xf1, 0xce, 0x2d, 0xca, 0x82, 0x15, 0x25, 0xf6, 0x6a, 0x4a,
		0x85, 0xea, 0x8b, 0x71, 0xe4, 0x82, 0xa7, 0x4f, 0x38, 0x2d, 0x2c, 0xe5, 0xeb, 0xee, 0xe8, 0xfd, 0xb2, 0x17,
		0x2f, 0x47, 0x7d, 0xf4, 0x90, 0x0d, 0x31, 0x05, 0x36, 0xc0,
	];
	assert!(verify_schnorr(&sig, &pk, &msg));
}

#[test]
fn pinned_e2e_schnorr_sighash_v2_simple() {
	// Simple v2 tx: seed [0x42; 32], make_v2_tx(), p2pkh script
	let (sk, pk) = common::gen_schnorr_keypair(&[0x42; 32]);
	let script_pubkey = common::p2pkh_script_pubkey(&pk);

	let v2_tx = common::make_v2_tx();
	let spent_utxos = [SpentUtxo {
		value: 50_0000_0000,
		script_pubkey: &script_pubkey,
	}];
	let sighash_ctx = SighashContext::new(&v2_tx, &spent_utxos).unwrap();
	let sighash = sighash_ctx.signature_hash(0, &script_pubkey, 0x01).unwrap();
	let sig = common::schnorr_sign_prehash(&sk, &sighash);

	// Pinned sighash digest
	let expected_sighash: [u8; 32] = [
		0xf7, 0xea, 0xf7, 0x4d, 0x1f, 0xff, 0x44, 0xbc, 0x44, 0x0b, 0x6d, 0x8f, 0xe5, 0x21, 0xdd, 0x04, 0xf7, 0x9b,
		0x5b, 0xc6, 0x7a, 0x0a, 0xb0, 0xe7, 0xaa, 0x12, 0xae, 0x36, 0xe1, 0xe0, 0x5e, 0x36,
	];
	assert_eq!(*sighash.as_bytes(), expected_sighash);

	// Pinned signature (64 bytes, without hashtype suffix)
	let expected_sig: [u8; 64] = [
		0xfa, 0x0d, 0xa2, 0x2e, 0x1e, 0xa7, 0x4a, 0x41, 0x84, 0x52, 0x47, 0x05, 0xf5, 0x74, 0x58, 0x0b, 0x74, 0xba,
		0x50, 0xa3, 0xe4, 0x33, 0x10, 0x92, 0xa6, 0x48, 0x84, 0x84, 0x8e, 0xc2, 0x57, 0xf3, 0x50, 0xd6, 0xb9, 0x5a,
		0x39, 0x1c, 0x87, 0xe3, 0xc6, 0x0c, 0x3d, 0x3b, 0xdc, 0x1f, 0xe7, 0x00, 0xdc, 0xa2, 0x9c, 0x3d, 0x0f, 0x36,
		0xdc, 0x91, 0xa8, 0xa3, 0x93, 0x66, 0xc6, 0x36, 0xca, 0xe6,
	];
	assert_eq!(sig[..64], expected_sig);

	// Verify round-trip: signature must verify against the sighash
	assert!(verify_schnorr(&sig[..64], &pk, &sighash));
}

#[test]
fn pinned_e2e_schnorr_sighash_v2_with_data_inputs() {
	use i0coin_consensus::types::transaction::OutPoint;

	// seed [0x99; 32], locktime=500_000, data_input txid=[0xdd;32] index=3
	let (sk, pk) = common::gen_schnorr_keypair(&[0x99; 32]);
	let script_pubkey = common::p2pkh_script_pubkey(&pk);

	let mut v2_tx = common::make_v2_tx();
	v2_tx.locktime = 500_000;
	v2_tx.data_inputs.push(OutPoint {
		txid: Hash256::from_bytes([0xdd; 32]),
		index: 3,
	});

	let spent_utxos = [SpentUtxo {
		value: 50_0000_0000,
		script_pubkey: &script_pubkey,
	}];
	let sighash_ctx = SighashContext::new(&v2_tx, &spent_utxos).unwrap();
	let sighash = sighash_ctx.signature_hash(0, &script_pubkey, 0x01).unwrap();
	let sig = common::schnorr_sign_prehash(&sk, &sighash);

	// Pinned sighash digest
	let expected_sighash: [u8; 32] = [
		0x45, 0xe5, 0x35, 0xba, 0x5c, 0xaa, 0xcb, 0xe3, 0x96, 0xaf, 0x4e, 0x0c, 0x9a, 0x6e, 0xfe, 0xca, 0x0d, 0xb7,
		0xf3, 0x43, 0x9c, 0xda, 0x76, 0x38, 0xbb, 0xea, 0x47, 0xa1, 0xee, 0x84, 0x73, 0x16,
	];
	assert_eq!(*sighash.as_bytes(), expected_sighash);

	// Pinned signature (64 bytes, without hashtype suffix)
	let expected_sig: [u8; 64] = [
		0x9b, 0x4b, 0xf7, 0x8a, 0xae, 0x1b, 0xb4, 0x7a, 0x97, 0x39, 0x66, 0x6f, 0x94, 0xe6, 0x31, 0x0a, 0x92, 0xb0,
		0x55, 0xf5, 0xbf, 0x83, 0x73, 0x9c, 0x42, 0x59, 0x07, 0x70, 0x6f, 0xcb, 0x80, 0xed, 0x20, 0xf6, 0xd6, 0xc3,
		0x59, 0xde, 0x6f, 0x1d, 0xff, 0xc6, 0x5e, 0x22, 0xd6, 0x00, 0x00, 0x23, 0xc9, 0x35, 0xf8, 0x4f, 0x98, 0xfc,
		0xd7, 0xa8, 0x73, 0x28, 0xb4, 0x64, 0x3b, 0xfe, 0x02, 0xa9,
	];
	assert_eq!(sig[..64], expected_sig);

	// Verify round-trip: signature must verify against the sighash
	assert!(verify_schnorr(&sig[..64], &pk, &sighash));
}
