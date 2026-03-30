// SPDX-License-Identifier: Apache-2.0

#![allow(
	clippy::unwrap_used,
	clippy::indexing_slicing,
	clippy::arithmetic_side_effects,
	clippy::cast_possible_truncation
)]

mod common;

use i0coin_consensus::script::ScriptError;
use i0coin_consensus::script::engine::{Engine, OutputType, SignatureContext};
use i0coin_consensus::script::rules::{V1Rules, V2Rules};
use i0coin_consensus::script::sighash_v2::{SighashContext, SpentUtxo};
use i0coin_consensus::script::signature::signature_hash;
use i0coin_consensus::types::transaction::Transaction;
use k256::ecdsa::signature::hazmat::PrehashSigner;

#[test]
fn sighash_v2_matches_context() {
	let v2_tx = common::make_v2_tx();
	let script_code: &[u8] = &[0x51, 0xb5];

	let spent_utxo = SpentUtxo {
		value: 50_0000_0000,
		script_pubkey: script_code,
	};
	let spent_utxos = [spent_utxo];
	let sighash_ctx = SighashContext::new(&v2_tx, &spent_utxos).unwrap();
	let expected = sighash_ctx.signature_hash(0, script_code, 0x01).unwrap();

	let tx = Transaction::V2(v2_tx.clone());
	let sig_ctx = SignatureContext {
		tx: &tx,
		input_idx: 0,
		output_type: OutputType::Ecdsa,
		sighash_ctx: Some(&sighash_ctx),
	};

	let mut engine = Engine::<V2Rules>::with_sig_context(script_code, sig_ctx);
	let stack = engine.execute().unwrap();

	assert_eq!(stack.len(), 1);
	assert_eq!(stack[0].len(), 32);
	assert_eq!(stack[0], expected.as_bytes().to_vec());
}

#[test]
fn sighash_v1_legacy() {
	let tx = common::make_tx();
	let script_code: &[u8] = &[0x51, 0xb5];
	let expected = signature_hash(&tx, 0, script_code, 0x01);

	let sig_ctx = SignatureContext {
		tx: &tx,
		input_idx: 0,
		output_type: OutputType::Ecdsa,
		sighash_ctx: None,
	};

	let mut engine = Engine::<V2Rules>::with_sig_context(script_code, sig_ctx);
	let stack = engine.execute().unwrap();

	assert_eq!(stack.len(), 1);
	assert_eq!(stack[0].len(), 32);
	assert_eq!(stack[0], expected.as_bytes().to_vec());
}

#[test]
fn sighash_v1_rules_is_nop() {
	let script: &[u8] = &[0x51, 0xb5];
	let mut engine = Engine::<V1Rules>::new(script);
	let stack = engine.execute().unwrap();

	assert_eq!(stack, vec![vec![0x01]]);
}

// ---------------------------------------------------------------------------
// Helper: push data into a script (handles length prefix)
// ---------------------------------------------------------------------------

fn push_script_data(script: &mut Vec<u8>, data: &[u8]) {
	let len = data.len();
	if len <= 75 {
		script.push(len as u8);
	} else if len <= 255 {
		script.push(0x4c); // OP_PUSHDATA1
		script.push(len as u8);
	} else {
		script.push(0x4d); // OP_PUSHDATA2
		script.extend_from_slice(&(len as u16).to_le_bytes());
	}
	script.extend_from_slice(data);
}

// ---------------------------------------------------------------------------
// OP_CHECKDATASIG / OP_CHECKDATASIGVERIFY tests
// ---------------------------------------------------------------------------

#[test]
fn checkdatasig_ecdsa_valid() {
	let (sk, pk) = common::gen_keypair(&[0x50; 32]);

	// Hash a message with blake3
	let msg_hash = blake3::hash(b"checkdatasig test message");
	let msg_hash_bytes = msg_hash.as_bytes();

	// Sign the 32-byte hash directly
	let sig: k256::ecdsa::Signature = sk.sign_prehash(msg_hash_bytes).unwrap();
	let sig = sig.normalize_s().unwrap_or(sig);
	let mut der_sig = sig.to_der().to_bytes().to_vec();
	der_sig.push(0x00); // dummy hashtype byte for verify_ecdsa compatibility

	// Build script: <sig> <msg_hash> <pubkey> OP_CHECKDATASIG
	let mut script = Vec::new();
	push_script_data(&mut script, &der_sig);
	push_script_data(&mut script, msg_hash_bytes);
	push_script_data(&mut script, &pk);
	script.push(0xba); // OP_CHECKDATASIG

	let v2_tx = common::make_v2_tx();
	let spent_utxo = SpentUtxo {
		value: 50_0000_0000,
		script_pubkey: &script,
	};
	let spent_utxos = [spent_utxo];
	let sighash_ctx = SighashContext::new(&v2_tx, &spent_utxos).unwrap();
	let tx = Transaction::V2(v2_tx.clone());
	let sig_ctx = SignatureContext {
		tx: &tx,
		input_idx: 0,
		output_type: OutputType::Ecdsa,
		sighash_ctx: Some(&sighash_ctx),
	};

	let mut engine = Engine::<V2Rules>::with_sig_context(&script, sig_ctx);
	let stack = engine.execute().unwrap();
	assert_eq!(stack, vec![vec![1]]);
}

#[test]
fn checkdatasig_schnorr_valid() {
	let (sk, pk) = common::gen_schnorr_keypair(&[0x60; 32]);

	let msg_hash = blake3::hash(b"schnorr checkdatasig test");
	let msg_hash_bytes = msg_hash.as_bytes();

	// Sign and strip trailing hashtype byte (take first 64 bytes)
	let msg_hash256 = i0coin_consensus::types::hash::Hash256::from_bytes(*msg_hash_bytes);
	let full_sig = common::schnorr_sign_prehash(&sk, &msg_hash256);
	let sig_64 = &full_sig[..64];

	// Build script: <sig_64> <msg_hash> <pubkey> OP_CHECKDATASIG
	let mut script = Vec::new();
	push_script_data(&mut script, sig_64);
	push_script_data(&mut script, msg_hash_bytes);
	push_script_data(&mut script, &pk);
	script.push(0xba); // OP_CHECKDATASIG

	let v2_tx = common::make_v2_tx();
	let spent_utxo = SpentUtxo {
		value: 50_0000_0000,
		script_pubkey: &script,
	};
	let spent_utxos = [spent_utxo];
	let sighash_ctx = SighashContext::new(&v2_tx, &spent_utxos).unwrap();
	let tx = Transaction::V2(v2_tx.clone());
	let sig_ctx = SignatureContext {
		tx: &tx,
		input_idx: 0,
		output_type: OutputType::Schnorr,
		sighash_ctx: Some(&sighash_ctx),
	};

	let mut engine = Engine::<V2Rules>::with_sig_context(&script, sig_ctx);
	let stack = engine.execute().unwrap();
	assert_eq!(stack, vec![vec![1]]);
}

#[test]
fn checkdatasig_empty_sig_pushes_false() {
	let (_, pk) = common::gen_keypair(&[0x50; 32]);
	let msg_hash = blake3::hash(b"whatever");

	// Build script: OP_0 <msg_hash> <pubkey> OP_CHECKDATASIG
	let mut script = Vec::new();
	script.push(0x00); // OP_0 (empty sig)
	push_script_data(&mut script, msg_hash.as_bytes());
	push_script_data(&mut script, &pk);
	script.push(0xba); // OP_CHECKDATASIG

	let v2_tx = common::make_v2_tx();
	let spent_utxo = SpentUtxo {
		value: 50_0000_0000,
		script_pubkey: &script,
	};
	let spent_utxos = [spent_utxo];
	let sighash_ctx = SighashContext::new(&v2_tx, &spent_utxos).unwrap();
	let tx = Transaction::V2(v2_tx.clone());
	let sig_ctx = SignatureContext {
		tx: &tx,
		input_idx: 0,
		output_type: OutputType::Ecdsa,
		sighash_ctx: Some(&sighash_ctx),
	};

	let mut engine = Engine::<V2Rules>::with_sig_context(&script, sig_ctx);
	let stack = engine.execute().unwrap();
	assert_eq!(stack, vec![vec![]]);
}

#[test]
fn checkdatasig_wrong_key_nullfail_v2() {
	// Sign with key A, verify against key B
	let (sk_a, _) = common::gen_keypair(&[0x50; 32]);
	let (_, pk_b) = common::gen_keypair(&[0x51; 32]);

	let msg_hash = blake3::hash(b"nullfail test");
	let msg_hash_bytes = msg_hash.as_bytes();

	let sig: k256::ecdsa::Signature = sk_a.sign_prehash(msg_hash_bytes).unwrap();
	let sig = sig.normalize_s().unwrap_or(sig);
	let mut der_sig = sig.to_der().to_bytes().to_vec();
	der_sig.push(0x00); // dummy hashtype

	// Build script: <sig_A> <msg_hash> <pubkey_B> OP_CHECKDATASIG
	let mut script = Vec::new();
	push_script_data(&mut script, &der_sig);
	push_script_data(&mut script, msg_hash_bytes);
	push_script_data(&mut script, &pk_b);
	script.push(0xba); // OP_CHECKDATASIG

	let v2_tx = common::make_v2_tx();
	let spent_utxo = SpentUtxo {
		value: 50_0000_0000,
		script_pubkey: &script,
	};
	let spent_utxos = [spent_utxo];
	let sighash_ctx = SighashContext::new(&v2_tx, &spent_utxos).unwrap();
	let tx = Transaction::V2(v2_tx.clone());
	let sig_ctx = SignatureContext {
		tx: &tx,
		input_idx: 0,
		output_type: OutputType::Ecdsa,
		sighash_ctx: Some(&sighash_ctx),
	};

	let mut engine = Engine::<V2Rules>::with_sig_context(&script, sig_ctx);
	let err = engine.execute().unwrap_err();
	assert!(matches!(err, ScriptError::NullFailViolation));
}

#[test]
fn checkdatasig_msg_not_32_bytes_fails() {
	let (_, pk) = common::gen_keypair(&[0x50; 32]);
	let short_msg = [0xab; 31]; // 31 bytes, not 32

	// Build script: OP_0 <31-byte-msg> <pubkey> OP_CHECKDATASIG
	let mut script = Vec::new();
	script.push(0x00); // OP_0 (empty sig)
	push_script_data(&mut script, &short_msg);
	push_script_data(&mut script, &pk);
	script.push(0xba); // OP_CHECKDATASIG

	let v2_tx = common::make_v2_tx();
	let spent_utxo = SpentUtxo {
		value: 50_0000_0000,
		script_pubkey: &script,
	};
	let spent_utxos = [spent_utxo];
	let sighash_ctx = SighashContext::new(&v2_tx, &spent_utxos).unwrap();
	let tx = Transaction::V2(v2_tx.clone());
	let sig_ctx = SignatureContext {
		tx: &tx,
		input_idx: 0,
		output_type: OutputType::Ecdsa,
		sighash_ctx: Some(&sighash_ctx),
	};

	let mut engine = Engine::<V2Rules>::with_sig_context(&script, sig_ctx);
	let err = engine.execute().unwrap_err();
	assert!(matches!(err, ScriptError::CheckDataSigFailed));
}

// ---------------------------------------------------------------------------
// OP_SIGHASH invalid hashtype tests
// ---------------------------------------------------------------------------

#[test]
fn sighash_invalid_hashtype_zero() {
	// OP_0 OP_SIGHASH -- hashtype 0 is invalid
	let script: &[u8] = &[0x00, 0xb5];
	let tx = common::make_tx();
	let sig_ctx = SignatureContext {
		tx: &tx,
		input_idx: 0,
		output_type: OutputType::Ecdsa,
		sighash_ctx: None,
	};
	let mut engine = Engine::<V2Rules>::with_sig_context(script, sig_ctx);
	let err = engine.execute().unwrap_err();
	assert!(matches!(err, ScriptError::Eval(_)));
}

#[test]
fn sighash_invalid_hashtype_multibyte() {
	// PUSH2(0x01, 0x00) OP_SIGHASH -- 2-byte hashtype is invalid
	let script: &[u8] = &[0x02, 0x01, 0x00, 0xb5];
	let tx = common::make_tx();
	let sig_ctx = SignatureContext {
		tx: &tx,
		input_idx: 0,
		output_type: OutputType::Ecdsa,
		sighash_ctx: None,
	};
	let mut engine = Engine::<V2Rules>::with_sig_context(script, sig_ctx);
	let err = engine.execute().unwrap_err();
	assert!(matches!(err, ScriptError::Eval(_)));
}

// ---------------------------------------------------------------------------
// CHECKDATASIG additional edge cases
// ---------------------------------------------------------------------------

#[test]
fn checkdatasig_msg_33_bytes_fails() {
	let (_, pk) = common::gen_keypair(&[0x50; 32]);
	let long_msg = [0xab; 33]; // 33 bytes, not 32

	let mut script = Vec::new();
	script.push(0x00); // OP_0 (empty sig)
	push_script_data(&mut script, &long_msg);
	push_script_data(&mut script, &pk);
	script.push(0xba); // OP_CHECKDATASIG

	let v2_tx = common::make_v2_tx();
	let spent_utxo = SpentUtxo {
		value: 50_0000_0000,
		script_pubkey: &script,
	};
	let spent_utxos = [spent_utxo];
	let sighash_ctx = SighashContext::new(&v2_tx, &spent_utxos).unwrap();
	let tx = Transaction::V2(v2_tx.clone());
	let sig_ctx = SignatureContext {
		tx: &tx,
		input_idx: 0,
		output_type: OutputType::Ecdsa,
		sighash_ctx: Some(&sighash_ctx),
	};

	let mut engine = Engine::<V2Rules>::with_sig_context(&script, sig_ctx);
	let err = engine.execute().unwrap_err();
	assert!(matches!(err, ScriptError::CheckDataSigFailed));
}

#[test]
fn checkdatasig_cat_blake3_composition() {
	// Real-world flow: concatenate two halves, hash with BLAKE3,
	// then verify signature over the hash with CHECKDATASIG
	//
	// Script: <sig> <half1> <half2> OP_CAT OP_BLAKE3 <pubkey> OP_CHECKDATASIG
	let (sk, pk) = common::gen_keypair(&[0xcc; 32]);

	// The message is "hello world" split in two, CATed, then BLAKE3 hashed
	let half1 = b"hello ";
	let half2 = b"world";
	let full_msg = b"hello world";
	let msg_hash = blake3::hash(full_msg);
	let msg_hash_bytes = msg_hash.as_bytes();

	// Sign the expected hash
	let sig: k256::ecdsa::Signature = sk.sign_prehash(msg_hash_bytes).unwrap();
	let sig = sig.normalize_s().unwrap_or(sig);
	let mut der_sig = sig.to_der().to_bytes().to_vec();
	der_sig.push(0x00); // dummy hashtype

	// Build script: <sig> <half1> <half2> OP_CAT OP_BLAKE3 <pubkey> OP_CHECKDATASIG
	let mut script = Vec::new();
	push_script_data(&mut script, &der_sig);
	push_script_data(&mut script, half1);
	push_script_data(&mut script, half2);
	script.push(0x7e); // OP_CAT
	script.push(0xb3); // OP_BLAKE3
	push_script_data(&mut script, &pk);
	script.push(0xba); // OP_CHECKDATASIG

	let v2_tx = common::make_v2_tx();
	let spent_utxo = SpentUtxo {
		value: 50_0000_0000,
		script_pubkey: &script,
	};
	let spent_utxos = [spent_utxo];
	let sighash_ctx = SighashContext::new(&v2_tx, &spent_utxos).unwrap();
	let tx = Transaction::V2(v2_tx.clone());
	let sig_ctx = SignatureContext {
		tx: &tx,
		input_idx: 0,
		output_type: OutputType::Ecdsa,
		sighash_ctx: Some(&sighash_ctx),
	};

	let mut engine = Engine::<V2Rules>::with_sig_context(&script, sig_ctx);
	let stack = engine.execute().unwrap();
	assert_eq!(stack, vec![vec![1]]);
}

#[test]
fn checkdatasigverify_valid_passes() {
	let (sk, pk) = common::gen_keypair(&[0x50; 32]);

	let msg_hash = blake3::hash(b"checkdatasigverify test");
	let msg_hash_bytes = msg_hash.as_bytes();

	let sig: k256::ecdsa::Signature = sk.sign_prehash(msg_hash_bytes).unwrap();
	let sig = sig.normalize_s().unwrap_or(sig);
	let mut der_sig = sig.to_der().to_bytes().to_vec();
	der_sig.push(0x00); // dummy hashtype

	// Build script: <sig> <msg_hash> <pubkey> OP_CHECKDATASIGVERIFY OP_1
	let mut script = Vec::new();
	push_script_data(&mut script, &der_sig);
	push_script_data(&mut script, msg_hash_bytes);
	push_script_data(&mut script, &pk);
	script.push(0xbb); // OP_CHECKDATASIGVERIFY
	script.push(0x51); // OP_1

	let v2_tx = common::make_v2_tx();
	let spent_utxo = SpentUtxo {
		value: 50_0000_0000,
		script_pubkey: &script,
	};
	let spent_utxos = [spent_utxo];
	let sighash_ctx = SighashContext::new(&v2_tx, &spent_utxos).unwrap();
	let tx = Transaction::V2(v2_tx.clone());
	let sig_ctx = SignatureContext {
		tx: &tx,
		input_idx: 0,
		output_type: OutputType::Ecdsa,
		sighash_ctx: Some(&sighash_ctx),
	};

	let mut engine = Engine::<V2Rules>::with_sig_context(&script, sig_ctx);
	let stack = engine.execute().unwrap();
	assert_eq!(stack, vec![vec![1]]);
}

#[test]
fn checkdatasigverify_empty_sig_fails() {
	let (_, pk) = common::gen_keypair(&[0x50; 32]);
	let msg_hash = blake3::hash(b"verify empty sig");

	// Build script: OP_0 <msg_hash> <pubkey> OP_CHECKDATASIGVERIFY
	let mut script = Vec::new();
	script.push(0x00); // OP_0 (empty sig)
	push_script_data(&mut script, msg_hash.as_bytes());
	push_script_data(&mut script, &pk);
	script.push(0xbb); // OP_CHECKDATASIGVERIFY

	let v2_tx = common::make_v2_tx();
	let spent_utxo = SpentUtxo {
		value: 50_0000_0000,
		script_pubkey: &script,
	};
	let spent_utxos = [spent_utxo];
	let sighash_ctx = SighashContext::new(&v2_tx, &spent_utxos).unwrap();
	let tx = Transaction::V2(v2_tx.clone());
	let sig_ctx = SignatureContext {
		tx: &tx,
		input_idx: 0,
		output_type: OutputType::Ecdsa,
		sighash_ctx: Some(&sighash_ctx),
	};

	let mut engine = Engine::<V2Rules>::with_sig_context(&script, sig_ctx);
	let err = engine.execute().unwrap_err();
	assert!(matches!(err, ScriptError::CheckDataSigFailed));
}
