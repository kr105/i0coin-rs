// SPDX-License-Identifier: Apache-2.0

#![allow(
	clippy::unwrap_used,
	clippy::indexing_slicing,
	clippy::arithmetic_side_effects,
	clippy::cast_possible_truncation
)]

mod common;

use common::{gen_keypair, make_tx, p2pkh_script_pubkey, sign_tx, sign_tx_high_s};
use i0coin::script::ScriptError;
use i0coin::script::engine::{Engine, OutputType, SignatureContext};
use i0coin::script::rules::{V1Rules, V2Rules};
use i0coin::script::signature::{check_low_s, check_signature_encoding};

/// Builds a DER-encoded signature with given R and S byte values plus hashtype
fn build_der_sig(r: &[u8], s: &[u8], hashtype: u8) -> Vec<u8> {
	let total_len = 2 + r.len() + 2 + s.len();
	let mut sig = Vec::with_capacity(3 + total_len);
	sig.push(0x30);
	sig.push(total_len as u8);
	sig.push(0x02);
	sig.push(r.len() as u8);
	sig.extend_from_slice(r);
	sig.push(0x02);
	sig.push(s.len() as u8);
	sig.extend_from_slice(s);
	sig.push(hashtype);
	sig
}

// --- Strict DER tests ---

#[test]
fn strict_der_valid_minimal() {
	// 9-byte sig: R=1, S=1
	let sig = build_der_sig(&[0x01], &[0x01], 0x01);
	assert_eq!(sig.len(), 9);
	assert!(check_signature_encoding(&sig).is_ok());
}

#[test]
fn strict_der_valid_max_length() {
	// 73-byte sig: R=33 bytes (0x00 prefix + 32 bytes with high bit), S=33 bytes
	let mut r = vec![0x00];
	r.extend_from_slice(&[0x80; 1]);
	r.extend_from_slice(&[0x01; 31]);
	let mut s = vec![0x00];
	s.extend_from_slice(&[0x80; 1]);
	s.extend_from_slice(&[0x01; 31]);
	let sig = build_der_sig(&r, &s, 0x01);
	assert_eq!(sig.len(), 73);
	assert!(check_signature_encoding(&sig).is_ok());
}

#[test]
fn strict_der_empty_sig_is_valid() {
	assert!(check_signature_encoding(&[]).is_ok());
}

#[test]
fn strict_der_rejects_too_short() {
	// 8 bytes is too short (minimum is 9)
	let sig = build_der_sig(&[0x01], &[0x01], 0x01);
	// Take first 8 bytes (drop the last byte)
	let short = &sig[..8];
	assert_eq!(short.len(), 8);
	assert_eq!(
		check_signature_encoding(short),
		Err(ScriptError::InvalidSignatureEncoding)
	);
}

#[test]
fn strict_der_rejects_too_long() {
	// 74 bytes: R=33, S=34 (too long)
	let r = vec![0x00; 1]
		.into_iter()
		.chain([0x80])
		.chain([0x01; 31])
		.collect::<Vec<_>>();
	let s = vec![0x00; 1]
		.into_iter()
		.chain([0x80])
		.chain([0x01; 32])
		.collect::<Vec<_>>();
	let sig = build_der_sig(&r, &s, 0x01);
	assert_eq!(sig.len(), 74);
	assert_eq!(
		check_signature_encoding(&sig),
		Err(ScriptError::InvalidSignatureEncoding)
	);
}

#[test]
fn strict_der_rejects_wrong_sequence_tag() {
	let mut sig = build_der_sig(&[0x01], &[0x01], 0x01);
	sig[0] = 0x31;
	assert_eq!(
		check_signature_encoding(&sig),
		Err(ScriptError::InvalidSignatureEncoding)
	);
}

#[test]
fn strict_der_rejects_wrong_total_length() {
	let mut sig = build_der_sig(&[0x01], &[0x01], 0x01);
	sig[1] = 0x10; // wrong total_len
	assert_eq!(
		check_signature_encoding(&sig),
		Err(ScriptError::InvalidSignatureEncoding)
	);
}

#[test]
fn strict_der_rejects_wrong_r_integer_tag() {
	let mut sig = build_der_sig(&[0x01], &[0x01], 0x01);
	sig[2] = 0x03;
	assert_eq!(
		check_signature_encoding(&sig),
		Err(ScriptError::InvalidSignatureEncoding)
	);
}

#[test]
fn strict_der_rejects_wrong_s_integer_tag() {
	let mut sig = build_der_sig(&[0x01], &[0x01], 0x01);
	// S integer tag is at position 4 + r_len = 4 + 1 = 5
	sig[5] = 0x03;
	assert_eq!(
		check_signature_encoding(&sig),
		Err(ScriptError::InvalidSignatureEncoding)
	);
}

#[test]
fn strict_der_rejects_r_length_zero() {
	// Manually build: 0x30 total_len 0x02 0x00 0x02 0x01 0x01 hashtype
	let sig = vec![0x30, 0x05, 0x02, 0x00, 0x02, 0x01, 0x01, 0x01];
	// This is only 8 bytes which is too short, but the R length zero check
	// should also fire. Let's build a 9-byte version
	let sig = vec![0x30, 0x06, 0x02, 0x00, 0x00, 0x02, 0x01, 0x01, 0x01];
	assert_eq!(
		check_signature_encoding(&sig),
		Err(ScriptError::InvalidSignatureEncoding)
	);
}

#[test]
fn strict_der_rejects_s_length_zero() {
	// 0x30 total_len 0x02 0x01 R 0x02 0x00 hashtype -- need 9 bytes minimum
	let sig = vec![0x30, 0x05, 0x02, 0x01, 0x01, 0x02, 0x00, 0x00, 0x01];
	assert_eq!(
		check_signature_encoding(&sig),
		Err(ScriptError::InvalidSignatureEncoding)
	);
}

#[test]
fn strict_der_rejects_negative_r() {
	// R first byte has 0x80 high bit set (negative)
	let sig = build_der_sig(&[0x80], &[0x01], 0x01);
	assert_eq!(
		check_signature_encoding(&sig),
		Err(ScriptError::InvalidSignatureEncoding)
	);
}

#[test]
fn strict_der_rejects_negative_s() {
	// S first byte has 0x80 high bit set (negative)
	let sig = build_der_sig(&[0x01], &[0x80], 0x01);
	assert_eq!(
		check_signature_encoding(&sig),
		Err(ScriptError::InvalidSignatureEncoding)
	);
}

#[test]
fn strict_der_accepts_necessary_zero_prefix_r() {
	// R = [0x00, 0x80] -- the 0x00 is needed because 0x80 has high bit set
	let sig = build_der_sig(&[0x00, 0x80], &[0x01], 0x01);
	assert!(check_signature_encoding(&sig).is_ok());
}

#[test]
fn strict_der_rejects_unnecessary_zero_prefix_r() {
	// R = [0x00, 0x01] -- 0x00 is unnecessary because 0x01 doesn't have high bit
	let sig = build_der_sig(&[0x00, 0x01], &[0x01], 0x01);
	assert_eq!(
		check_signature_encoding(&sig),
		Err(ScriptError::InvalidSignatureEncoding)
	);
}

#[test]
fn strict_der_accepts_necessary_zero_prefix_s() {
	// S = [0x00, 0x80] -- the 0x00 is needed
	let sig = build_der_sig(&[0x01], &[0x00, 0x80], 0x01);
	assert!(check_signature_encoding(&sig).is_ok());
}

#[test]
fn strict_der_rejects_unnecessary_zero_prefix_s() {
	// S = [0x00, 0x01] -- 0x00 is unnecessary
	let sig = build_der_sig(&[0x01], &[0x00, 0x01], 0x01);
	assert_eq!(
		check_signature_encoding(&sig),
		Err(ScriptError::InvalidSignatureEncoding)
	);
}

#[test]
fn strict_der_rejects_trailing_garbage() {
	let mut sig = build_der_sig(&[0x01], &[0x01], 0x01);
	// Insert garbage byte before hashtype (push hashtype back)
	let hashtype = sig.pop().unwrap();
	sig.push(0xDE);
	sig.push(hashtype);
	// Now r_len + s_len + 7 != sig.len()
	assert_eq!(
		check_signature_encoding(&sig),
		Err(ScriptError::InvalidSignatureEncoding)
	);
}

#[test]
fn strict_der_rejects_invalid_hashtype_0x00() {
	let sig = build_der_sig(&[0x01], &[0x01], 0x00);
	assert_eq!(
		check_signature_encoding(&sig),
		Err(ScriptError::InvalidSignatureEncoding)
	);
}

#[test]
fn strict_der_rejects_invalid_hashtype_0x04() {
	let sig = build_der_sig(&[0x01], &[0x01], 0x04);
	assert_eq!(
		check_signature_encoding(&sig),
		Err(ScriptError::InvalidSignatureEncoding)
	);
}

#[test]
fn strict_der_rejects_invalid_hashtype_0x84() {
	let sig = build_der_sig(&[0x01], &[0x01], 0x84);
	assert_eq!(
		check_signature_encoding(&sig),
		Err(ScriptError::InvalidSignatureEncoding)
	);
}

#[test]
fn strict_der_accepts_all_valid_hashtypes() {
	for hashtype in [0x01, 0x02, 0x03, 0x81, 0x82, 0x83] {
		let sig = build_der_sig(&[0x01], &[0x01], hashtype);
		assert!(
			check_signature_encoding(&sig).is_ok(),
			"hashtype {hashtype:#04x} should be valid"
		);
	}
}

// --- Low-S tests ---

#[test]
fn low_s_accepts_minimum() {
	// S = 1 (well below half_order)
	let sig = build_der_sig(&[0x01], &[0x01], 0x01);
	assert!(check_low_s(&sig).is_ok());
}

#[test]
fn low_s_accepts_at_boundary() {
	// S = half_order exactly (should be accepted, <= is valid)
	let half_order: [u8; 32] = [
		0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x5D, 0x57,
		0x6E, 0x73, 0x57, 0xA4, 0x50, 0x1D, 0xDF, 0xE9, 0x2F, 0x46, 0x68, 0x1B, 0x20, 0xA0,
	];
	// half_order starts with 0x7F so no 0x00 prefix needed
	let sig = build_der_sig(&[0x01], &half_order, 0x01);
	assert!(check_low_s(&sig).is_ok());
}

#[test]
fn low_s_rejects_one_past_boundary() {
	// S = half_order + 1
	let mut s: [u8; 32] = [
		0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x5D, 0x57,
		0x6E, 0x73, 0x57, 0xA4, 0x50, 0x1D, 0xDF, 0xE9, 0x2F, 0x46, 0x68, 0x1B, 0x20, 0xA0,
	];
	// Add 1 to the last byte
	s[31] = 0xA1;
	let sig = build_der_sig(&[0x01], &s, 0x01);
	assert_eq!(check_low_s(&sig), Err(ScriptError::InvalidSignatureEncoding));
}

#[test]
fn low_s_rejects_near_maximum() {
	// S = full_order - 1
	let s: [u8; 32] = [
		0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0xBA, 0xAE,
		0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x40,
	];
	// High bit is set, so need 0x00 prefix in DER
	let mut s_der = vec![0x00];
	s_der.extend_from_slice(&s);
	let sig = build_der_sig(&[0x01], &s_der, 0x01);
	assert_eq!(check_low_s(&sig), Err(ScriptError::InvalidSignatureEncoding));
}

#[test]
fn low_s_accepts_short_s() {
	// S with fewer than 32 bytes -- always less than half_order
	let sig = build_der_sig(&[0x01], &[0x7F, 0x01, 0x02], 0x01);
	assert!(check_low_s(&sig).is_ok());
}

#[test]
fn low_s_empty_sig_is_valid() {
	assert!(check_low_s(&[]).is_ok());
}

// --- Engine-level tests ---

/// Build a P2PKH scriptSig from a signature and pubkey
fn p2pkh_script_sig(sig: &[u8], pubkey: &[u8]) -> Vec<u8> {
	let mut s = Vec::new();
	s.push(sig.len() as u8);
	s.extend_from_slice(sig);
	s.push(pubkey.len() as u8);
	s.extend_from_slice(pubkey);
	s
}

#[test]
fn v2_engine_rejects_high_s() {
	let (sk, pk) = gen_keypair(&[0x01; 32]);
	let tx = make_tx();
	let script_pubkey = p2pkh_script_pubkey(&pk);
	let sig = sign_tx_high_s(&sk, &tx, 0, &script_pubkey);
	let script_sig = p2pkh_script_sig(&sig, &pk);

	// Execute scriptSig to load stack
	let mut engine = Engine::<V2Rules>::with_sig_context(
		&script_sig,
		SignatureContext {
			tx: &tx,
			input_idx: 0,
			output_type: OutputType::Ecdsa,
			sighash_ctx: None,
		},
	);
	let stack = engine.execute().unwrap();

	// Execute scriptPubKey with that stack
	let mut engine = Engine::<V2Rules>::with_stack_and_sig_context(
		&script_pubkey,
		stack,
		SignatureContext {
			tx: &tx,
			input_idx: 0,
			output_type: OutputType::Ecdsa,
			sighash_ctx: None,
		},
	);
	let result = engine.execute();
	assert_eq!(result, Err(ScriptError::InvalidSignatureEncoding));
}

#[test]
fn v1_engine_accepts_high_s() {
	let (sk, pk) = gen_keypair(&[0x01; 32]);
	let tx = make_tx();
	let script_pubkey = p2pkh_script_pubkey(&pk);
	let sig = sign_tx_high_s(&sk, &tx, 0, &script_pubkey);
	let script_sig = p2pkh_script_sig(&sig, &pk);

	let mut engine = Engine::<V1Rules>::with_sig_context(
		&script_sig,
		SignatureContext {
			tx: &tx,
			input_idx: 0,
			output_type: OutputType::Ecdsa,
			sighash_ctx: None,
		},
	);
	let stack = engine.execute().unwrap();

	let mut engine = Engine::<V1Rules>::with_stack_and_sig_context(
		&script_pubkey,
		stack,
		SignatureContext {
			tx: &tx,
			input_idx: 0,
			output_type: OutputType::Ecdsa,
			sighash_ctx: None,
		},
	);
	let result = engine.execute();
	assert!(result.is_ok());
}

#[test]
fn v2_engine_valid_canonical_sig() {
	let (sk, pk) = gen_keypair(&[0x02; 32]);
	let tx = make_tx();
	let script_pubkey = p2pkh_script_pubkey(&pk);
	let sig = sign_tx(&sk, &tx, 0, &script_pubkey);
	let script_sig = p2pkh_script_sig(&sig, &pk);

	let mut engine = Engine::<V2Rules>::with_sig_context(
		&script_sig,
		SignatureContext {
			tx: &tx,
			input_idx: 0,
			output_type: OutputType::Ecdsa,
			sighash_ctx: None,
		},
	);
	let stack = engine.execute().unwrap();

	let mut engine = Engine::<V2Rules>::with_stack_and_sig_context(
		&script_pubkey,
		stack,
		SignatureContext {
			tx: &tx,
			input_idx: 0,
			output_type: OutputType::Ecdsa,
			sighash_ctx: None,
		},
	);
	let result = engine.execute();
	assert!(result.is_ok());
}

#[test]
fn cross_version_same_canonical_sig() {
	let (sk, pk) = gen_keypair(&[0x03; 32]);
	let tx = make_tx();
	let script_pubkey = p2pkh_script_pubkey(&pk);
	let sig = sign_tx(&sk, &tx, 0, &script_pubkey);
	let script_sig = p2pkh_script_sig(&sig, &pk);

	// V1
	let mut engine = Engine::<V1Rules>::with_sig_context(
		&script_sig,
		SignatureContext {
			tx: &tx,
			input_idx: 0,
			output_type: OutputType::Ecdsa,
			sighash_ctx: None,
		},
	);
	let stack = engine.execute().unwrap();
	let mut engine = Engine::<V1Rules>::with_stack_and_sig_context(
		&script_pubkey,
		stack,
		SignatureContext {
			tx: &tx,
			input_idx: 0,
			output_type: OutputType::Ecdsa,
			sighash_ctx: None,
		},
	);
	assert!(engine.execute().is_ok());

	// V2
	let mut engine = Engine::<V2Rules>::with_sig_context(
		&script_sig,
		SignatureContext {
			tx: &tx,
			input_idx: 0,
			output_type: OutputType::Ecdsa,
			sighash_ctx: None,
		},
	);
	let stack = engine.execute().unwrap();
	let mut engine = Engine::<V2Rules>::with_stack_and_sig_context(
		&script_pubkey,
		stack,
		SignatureContext {
			tx: &tx,
			input_idx: 0,
			output_type: OutputType::Ecdsa,
			sighash_ctx: None,
		},
	);
	assert!(engine.execute().is_ok());
}

#[test]
fn v2_engine_rejects_non_strict_der() {
	let (sk, pk) = gen_keypair(&[0x04; 32]);
	let tx = make_tx();
	let script_pubkey = p2pkh_script_pubkey(&pk);
	let mut sig = sign_tx(&sk, &tx, 0, &script_pubkey);
	// Corrupt the DER total_length byte (index 1)
	sig[1] = sig[1].wrapping_sub(1);
	let script_sig = p2pkh_script_sig(&sig, &pk);

	let mut engine = Engine::<V2Rules>::with_sig_context(
		&script_sig,
		SignatureContext {
			tx: &tx,
			input_idx: 0,
			output_type: OutputType::Ecdsa,
			sighash_ctx: None,
		},
	);
	let stack = engine.execute().unwrap();

	let mut engine = Engine::<V2Rules>::with_stack_and_sig_context(
		&script_pubkey,
		stack,
		SignatureContext {
			tx: &tx,
			input_idx: 0,
			output_type: OutputType::Ecdsa,
			sighash_ctx: None,
		},
	);
	let result = engine.execute();
	assert_eq!(result, Err(ScriptError::InvalidSignatureEncoding));
}

// --- NULLFAIL tests ---

#[test]
fn nullfail_v2_checksig_empty_sig_pushes_false() {
	// OP_0 pushes empty vec, which is an empty sig
	// NULLFAIL is satisfied because sig IS empty -- short-circuits before push_checksig_result
	let (_, pk) = gen_keypair(&[0x10; 32]);
	let tx = make_tx();

	// Script: OP_0 <pubkey> OP_CHECKSIG
	let mut script = Vec::new();
	script.push(0x00); // OP_0
	script.push(pk.len() as u8);
	script.extend_from_slice(&pk);
	script.push(0xac); // OP_CHECKSIG

	let mut engine = Engine::<V2Rules>::with_sig_context(
		&script,
		SignatureContext {
			tx: &tx,
			input_idx: 0,
			output_type: OutputType::Ecdsa,
			sighash_ctx: None,
		},
	);
	let result = engine.execute();
	assert!(result.is_ok());
	let stack = result.unwrap();
	assert_eq!(stack.last().unwrap(), &Vec::<u8>::new());
}

#[test]
fn nullfail_v2_checksig_nonempty_wrong_sig() {
	// Sign with one key, verify against a different pubkey
	// Sig is valid DER + low-S but wrong key -> NULLFAIL fires
	let (signer_sk, _) = gen_keypair(&[0x11; 32]);
	let (_, wrong_pk) = gen_keypair(&[0x12; 32]);
	let tx = make_tx();
	let sig = sign_tx(&signer_sk, &tx, 0, &[]);

	// Script: <sig> <wrong_pubkey> OP_CHECKSIG
	let mut script = Vec::new();
	script.push(sig.len() as u8);
	script.extend_from_slice(&sig);
	script.push(wrong_pk.len() as u8);
	script.extend_from_slice(&wrong_pk);
	script.push(0xac); // OP_CHECKSIG

	let mut engine = Engine::<V2Rules>::with_sig_context(
		&script,
		SignatureContext {
			tx: &tx,
			input_idx: 0,
			output_type: OutputType::Ecdsa,
			sighash_ctx: None,
		},
	);
	let result = engine.execute();
	assert_eq!(result, Err(ScriptError::NullFailViolation));
}

#[test]
fn nullfail_v2_checksigverify_nonempty_wrong_sig() {
	// Same as above but OP_CHECKSIGVERIFY -- NULLFAIL takes precedence over CheckSigFailed
	let (signer_sk, _) = gen_keypair(&[0x13; 32]);
	let (_, wrong_pk) = gen_keypair(&[0x14; 32]);
	let tx = make_tx();
	let sig = sign_tx(&signer_sk, &tx, 0, &[]);

	// Script: <sig> <wrong_pubkey> OP_CHECKSIGVERIFY
	let mut script = Vec::new();
	script.push(sig.len() as u8);
	script.extend_from_slice(&sig);
	script.push(wrong_pk.len() as u8);
	script.extend_from_slice(&wrong_pk);
	script.push(0xad); // OP_CHECKSIGVERIFY

	let mut engine = Engine::<V2Rules>::with_sig_context(
		&script,
		SignatureContext {
			tx: &tx,
			input_idx: 0,
			output_type: OutputType::Ecdsa,
			sighash_ctx: None,
		},
	);
	let result = engine.execute();
	assert_eq!(result, Err(ScriptError::NullFailViolation));
}

#[test]
fn nullfail_v2_checksigverify_empty_sig() {
	// Empty sig is fine for NULLFAIL, but CHECKSIGVERIFY still fails
	let (_, pk) = gen_keypair(&[0x15; 32]);
	let tx = make_tx();

	// Script: OP_0 <pubkey> OP_CHECKSIGVERIFY
	let mut script = Vec::new();
	script.push(0x00); // OP_0
	script.push(pk.len() as u8);
	script.extend_from_slice(&pk);
	script.push(0xad); // OP_CHECKSIGVERIFY

	let mut engine = Engine::<V2Rules>::with_sig_context(
		&script,
		SignatureContext {
			tx: &tx,
			input_idx: 0,
			output_type: OutputType::Ecdsa,
			sighash_ctx: None,
		},
	);
	let result = engine.execute();
	assert_eq!(result, Err(ScriptError::CheckSigFailed));
}

#[test]
fn nullfail_v1_checksig_nonempty_wrong_sig_pushes_false() {
	// V1Rules has no NULLFAIL -- non-empty wrong sig just pushes false
	let (signer_sk, _) = gen_keypair(&[0x16; 32]);
	let (_, wrong_pk) = gen_keypair(&[0x17; 32]);
	let tx = make_tx();
	let sig = sign_tx(&signer_sk, &tx, 0, &[]);

	// Script: <sig> <wrong_pubkey> OP_CHECKSIG
	let mut script = Vec::new();
	script.push(sig.len() as u8);
	script.extend_from_slice(&sig);
	script.push(wrong_pk.len() as u8);
	script.extend_from_slice(&wrong_pk);
	script.push(0xac); // OP_CHECKSIG

	let mut engine = Engine::<V1Rules>::with_sig_context(
		&script,
		SignatureContext {
			tx: &tx,
			input_idx: 0,
			output_type: OutputType::Ecdsa,
			sighash_ctx: None,
		},
	);
	let result = engine.execute();
	assert!(result.is_ok());
	let stack = result.unwrap();
	assert_eq!(stack.last().unwrap(), &Vec::<u8>::new());
}

// --- Multisig tests ---

/// Build a 1-of-1 multisig script: <dummy> <sig> OP_1 <pubkey> OP_1 OP_CHECKMULTISIG
fn multisig_1of1_script(dummy: &[u8], sig: &[u8], pubkey: &[u8]) -> Vec<u8> {
	let mut s = Vec::new();
	// Push dummy
	if dummy.is_empty() {
		s.push(0x00); // OP_0
	} else {
		s.push(dummy.len() as u8);
		s.extend_from_slice(dummy);
	}
	// Push sig
	if sig.is_empty() {
		s.push(0x00); // OP_0
	} else {
		s.push(sig.len() as u8);
		s.extend_from_slice(sig);
	}
	// OP_1 (n_sigs)
	s.push(0x51);
	// Push pubkey
	s.push(pubkey.len() as u8);
	s.extend_from_slice(pubkey);
	// OP_1 (n_keys)
	s.push(0x51);
	// OP_CHECKMULTISIG
	s.push(0xae);
	s
}

#[test]
fn nulldummy_v2_rejects_nonempty_dummy() {
	let (sk, pk) = gen_keypair(&[0x20; 32]);
	let tx = make_tx();
	let sig = sign_tx(&sk, &tx, 0, &[]);
	let script = multisig_1of1_script(&[0x42], &sig, &pk);

	let mut engine = Engine::<V2Rules>::with_sig_context(
		&script,
		SignatureContext {
			tx: &tx,
			input_idx: 0,
			output_type: OutputType::Ecdsa,
			sighash_ctx: None,
		},
	);
	let result = engine.execute();
	assert_eq!(result, Err(ScriptError::NullDummyViolation));
}

#[test]
fn nulldummy_v1_accepts_nonempty_dummy() {
	let (sk, pk) = gen_keypair(&[0x21; 32]);
	let tx = make_tx();
	let sig = sign_tx(&sk, &tx, 0, &[]);
	let script = multisig_1of1_script(&[0x42], &sig, &pk);

	let mut engine = Engine::<V1Rules>::with_sig_context(
		&script,
		SignatureContext {
			tx: &tx,
			input_idx: 0,
			output_type: OutputType::Ecdsa,
			sighash_ctx: None,
		},
	);
	let result = engine.execute();
	// V1 has no NULLDUMMY -- may fail for other reasons but NOT NullDummyViolation
	assert_ne!(result, Err(ScriptError::NullDummyViolation));
}

#[test]
fn nullfail_v2_multisig_all_empty_sigs_pushes_false() {
	let (_, pk) = gen_keypair(&[0x22; 32]);
	let tx = make_tx();
	let script = multisig_1of1_script(&[], &[], &pk);

	let mut engine = Engine::<V2Rules>::with_sig_context(
		&script,
		SignatureContext {
			tx: &tx,
			input_idx: 0,
			output_type: OutputType::Ecdsa,
			sighash_ctx: None,
		},
	);
	let result = engine.execute();
	// NULLFAIL ok because sig is empty -- pushes false
	assert!(result.is_ok());
	let stack = result.unwrap();
	assert_eq!(stack.last().unwrap(), &Vec::<u8>::new());
}

#[test]
fn nullfail_v2_multisig_nonempty_failed_sig() {
	// Valid DER low-S sig but wrong key
	let (signer_sk, _) = gen_keypair(&[0x23; 32]);
	let (_, wrong_pk) = gen_keypair(&[0x24; 32]);
	let tx = make_tx();
	let sig = sign_tx(&signer_sk, &tx, 0, &[]);
	let script = multisig_1of1_script(&[], &sig, &wrong_pk);

	let mut engine = Engine::<V2Rules>::with_sig_context(
		&script,
		SignatureContext {
			tx: &tx,
			input_idx: 0,
			output_type: OutputType::Ecdsa,
			sighash_ctx: None,
		},
	);
	let result = engine.execute();
	assert_eq!(result, Err(ScriptError::NullFailViolation));
}

#[test]
fn nullfail_v2_checkmultisigverify_nonempty_failed_sig() {
	let (signer_sk, _) = gen_keypair(&[0x25; 32]);
	let (_, wrong_pk) = gen_keypair(&[0x26; 32]);
	let tx = make_tx();
	let sig = sign_tx(&signer_sk, &tx, 0, &[]);

	// Same as 1-of-1 but with OP_CHECKMULTISIGVERIFY (0xaf)
	let mut script = multisig_1of1_script(&[], &sig, &wrong_pk);
	// Replace last byte (OP_CHECKMULTISIG) with OP_CHECKMULTISIGVERIFY
	*script.last_mut().unwrap() = 0xaf;

	let mut engine = Engine::<V2Rules>::with_sig_context(
		&script,
		SignatureContext {
			tx: &tx,
			input_idx: 0,
			output_type: OutputType::Ecdsa,
			sighash_ctx: None,
		},
	);
	let result = engine.execute();
	// NULLFAIL takes precedence over CheckMultiSigFailed
	assert_eq!(result, Err(ScriptError::NullFailViolation));
}

#[test]
fn nullfail_v2_multisig_early_break_unchecked_nonempty_sig() {
	// 2-of-2 multisig where sig[0] is empty (causes early break)
	// and sig[1] is non-empty. NULLFAIL must catch sig[1]
	let (signer_sk, _) = gen_keypair(&[0x27; 32]);
	let (_, pk1) = gen_keypair(&[0x28; 32]);
	let (_, pk2) = gen_keypair(&[0x29; 32]);
	let tx = make_tx();
	let sig1 = sign_tx(&signer_sk, &tx, 0, &[]);

	// OP_0 (dummy) OP_0 (sig0=empty) <sig1> OP_2 <pk1> <pk2> OP_2 OP_CHECKMULTISIG
	let mut script = Vec::new();
	script.push(0x00); // OP_0 dummy
	script.push(0x00); // OP_0 sig0 (empty)
	script.push(sig1.len() as u8);
	script.extend_from_slice(&sig1); // sig1 (non-empty)
	script.push(0x52); // OP_2 (n_sigs)
	script.push(pk1.len() as u8);
	script.extend_from_slice(&pk1);
	script.push(pk2.len() as u8);
	script.extend_from_slice(&pk2);
	script.push(0x52); // OP_2 (n_keys)
	script.push(0xae); // OP_CHECKMULTISIG

	let mut engine = Engine::<V2Rules>::with_sig_context(
		&script,
		SignatureContext {
			tx: &tx,
			input_idx: 0,
			output_type: OutputType::Ecdsa,
			sighash_ctx: None,
		},
	);
	let result = engine.execute();
	assert_eq!(result, Err(ScriptError::NullFailViolation));
}

#[test]
fn v2_multisig_rejects_high_s() {
	// High-S signature rejected by DER/low-S checks inlined in the multisig loop
	let seed = [0x30; 32];
	let (sk, pubkey) = gen_keypair(&seed);
	let tx = make_tx();
	let sig = sign_tx_high_s(&sk, &tx, 0, &[]);

	let script = multisig_1of1_script(&[], &sig, &pubkey);

	let mut engine = Engine::<V2Rules>::with_sig_context(
		&script,
		SignatureContext {
			tx: &tx,
			input_idx: 0,
			output_type: OutputType::Ecdsa,
			sighash_ctx: None,
		},
	);
	assert_eq!(engine.execute(), Err(ScriptError::InvalidSignatureEncoding));
}

#[test]
fn v1_multisig_accepts_high_s() {
	// V1 multisig path: high-S normalized silently, no rejection
	let seed = [0x31; 32];
	let (sk, pubkey) = gen_keypair(&seed);
	let tx = make_tx();
	let sig = sign_tx_high_s(&sk, &tx, 0, &[]);

	let script = multisig_1of1_script(&[], &sig, &pubkey);

	let mut engine = Engine::<V1Rules>::with_sig_context(
		&script,
		SignatureContext {
			tx: &tx,
			input_idx: 0,
			output_type: OutputType::Ecdsa,
			sighash_ctx: None,
		},
	);
	let result = engine.execute();
	// Should not be InvalidSignatureEncoding -- V1 has no strict checks
	assert_ne!(result, Err(ScriptError::InvalidSignatureEncoding));
}
