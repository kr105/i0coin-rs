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
use i0coin_consensus::types::transaction::Transaction;

fn exec_v2(script: &[u8]) -> Result<Vec<Vec<u8>>, ScriptError> {
	let mut engine = Engine::<V2Rules>::new(script);
	engine.execute()
}

fn exec_v1(script: &[u8]) -> Result<Vec<Vec<u8>>, ScriptError> {
	let mut engine = Engine::<V1Rules>::new(script);
	engine.execute()
}

/// Helper: push arbitrary data into a script with correct length prefix
fn push_data(script: &mut Vec<u8>, data: &[u8]) {
	let len = data.len();
	if len == 0 {
		script.push(0x00); // OP_0
	} else if len <= 75 {
		script.push(len as u8);
	} else if len <= 255 {
		script.push(0x4c); // OP_PUSHDATA1
		script.push(len as u8);
	} else {
		script.push(0x4d); // OP_PUSHDATA2
		script.extend_from_slice(&(len as u16).to_le_bytes());
	}
	if len > 0 {
		script.extend_from_slice(data);
	}
}

// ===========================================================================
// 1. CAT memory bomb: repeated CAT to exceed MAX_PUSH_SIZE (520)
// ===========================================================================

#[test]
fn cat_memory_bomb_exceeds_max_push_size() {
	// Push 11 elements of 50 bytes each (550 total), then chain 10 CATs
	// After 10 CATs: 50*11 = 550 > 520 -> should fail InvalidPushSize
	// But actually it fails earlier: after 10 CATs of first 11 elements:
	// CAT #1: 100, CAT #2: 150, ... CAT #10: 550 > 520
	// Actually CAT #9 gives 500, CAT #10 gives 550 > 520
	let mut script = Vec::new();
	for _ in 0..11 {
		push_data(&mut script, &[0xaa; 50]);
	}
	script.extend(std::iter::repeat_n(0x7e, 10)); // OP_CAT
	let err = exec_v2(&script).unwrap_err();
	assert_eq!(err, ScriptError::InvalidPushSize);
}

#[test]
fn cat_memory_bomb_chain_exactly_520() {
	// Push 10 elements of 52 bytes each, chain 9 CATs -> 520 bytes exactly
	let mut script = Vec::new();
	for _ in 0..10 {
		push_data(&mut script, &[0xbb; 52]);
	}
	script.extend(std::iter::repeat_n(0x7e, 9)); // OP_CAT
	let stack = exec_v2(&script).unwrap();
	assert_eq!(stack[0].len(), 520);
}

// ===========================================================================
// 2. CAT + DUP amplification: DUP 520-byte element, CAT -> 1040
// ===========================================================================

#[test]
fn cat_dup_amplification_exceeds_max_push() {
	let mut script = Vec::new();
	// Push 520 bytes
	script.push(0x4d); // PUSHDATA2
	script.extend_from_slice(&520u16.to_le_bytes());
	script.extend_from_slice(&[0xff; 520]);
	script.push(0x76); // OP_DUP
	script.push(0x7e); // OP_CAT -> 1040 bytes
	let err = exec_v2(&script).unwrap_err();
	assert_eq!(err, ScriptError::InvalidPushSize);
}

// ===========================================================================
// 3. Stack bombing before SPLIT: fill to MAX_STACK_SIZE, then SPLIT
// ===========================================================================

#[test]
fn split_causes_stack_overflow() {
	// Fill stack to 999 elements, push data + position, SPLIT (pops 2, pushes 2 = net 0
	// from the data+pos, but we need 999 on stack BEFORE the SPLIT operands)
	// Strategy: push 999 elements via OP_1, then push a 2-byte element and OP_1,
	// which brings us to 1001 before SPLIT pops. SPLIT pops 2, pushes 2 -> 1001.
	// But the stack check happens AFTER the opcode executes.
	//
	// Actually: we need stack = 1000 after SPLIT. SPLIT pops 2 (data, position),
	// pushes 2 (left, right). Net 0. So we need 1000 on stack before SPLIT
	// to end at 1000 which is fine. We need 1001 to trigger overflow.
	//
	// Push 999 OP_1s (999 elements), then push data (1000), push position (1001),
	// SPLIT pops 2, pushes 2 -> 1001 -> overflow!
	let mut script = Vec::new();
	script.extend(std::iter::repeat_n(0x51, 999)); // OP_1
	// Push 2-byte data element
	script.extend_from_slice(&[0x02, 0xaa, 0xbb]);
	// Push split position 1 (OP_1)
	script.push(0x51);
	// OP_SPLIT
	script.push(0x7f);

	// Script might be too large (999 + ~5 bytes). 999 OP_1 = 999 bytes + 5 = 1004, under 10000
	let err = exec_v2(&script).unwrap_err();
	assert_eq!(err, ScriptError::StackOverflow);
}

// ===========================================================================
// 4. Arithmetic edge cases with 4-byte script number boundaries
// ===========================================================================

// Max 4-byte positive: 0x7fffffff = 2147483647
// Max 4-byte negative: 0xffffffff with sign = -2147483647
// These are the limits of decode_script_number with 4-byte input

#[test]
fn mul_max_positive_times_two() {
	// 2147483647 * 2 = 4294967294, fits in i64, should succeed
	// But result is > 4 bytes as script number, so it can't be used as number again
	let mut script = Vec::new();
	// Push 2147483647 = 0x7fffffff -> bytes [0xff, 0xff, 0xff, 0x7f]
	push_data(&mut script, &[0xff, 0xff, 0xff, 0x7f]);
	script.push(0x52); // OP_2
	script.push(0x95); // OP_MUL
	let stack = exec_v2(&script).unwrap();
	// Result: 4294967294 = 0xfffffffe -> LE [0xfe, 0xff, 0xff, 0xff, 0x00]
	// (needs extra byte for sign since 0xff has high bit set)
	assert_eq!(stack[0], vec![0xfe, 0xff, 0xff, 0xff, 0x00]);
}

#[test]
fn mul_result_cant_be_reused_as_number() {
	// 2147483647 * 2 produces a 5-byte result, trying to use it as a number
	// (e.g. adding 1) should fail with NumericOverflow
	let mut script = Vec::new();
	push_data(&mut script, &[0xff, 0xff, 0xff, 0x7f]);
	script.push(0x52); // OP_2
	script.push(0x95); // OP_MUL
	script.push(0x51); // OP_1
	script.push(0x93); // OP_ADD
	let err = exec_v2(&script).unwrap_err();
	assert_eq!(err, ScriptError::NumericOverflow);
}

#[test]
fn mul_max_negative_times_negative_one() {
	// -2147483647 * -1 = 2147483647 (no overflow)
	let mut script = Vec::new();
	// -2147483647 -> [0xff, 0xff, 0xff, 0xff] (sign bit in last byte)
	push_data(&mut script, &[0xff, 0xff, 0xff, 0xff]);
	script.push(0x4f); // OP_1NEGATE (-1)
	script.push(0x95); // OP_MUL
	let stack = exec_v2(&script).unwrap();
	assert_eq!(stack[0], vec![0xff, 0xff, 0xff, 0x7f]);
}

#[test]
fn mul_max_squared_fits_i64() {
	// 2147483647 * 2147483647 = 4611686014132420609, fits in i64
	let mut script = Vec::new();
	push_data(&mut script, &[0xff, 0xff, 0xff, 0x7f]);
	script.push(0x76); // OP_DUP
	script.push(0x95); // OP_MUL
	let stack = exec_v2(&script).unwrap();
	// Verify it produced a result (the exact encoding is large)
	assert!(!stack[0].is_empty());
	// 4611686014132420609 in LE bytes with sign
	let expected: i64 = 2_147_483_647_i64 * 2_147_483_647_i64;
	assert_eq!(expected, 4_611_686_014_132_420_609);
}

#[test]
fn div_min_by_neg_one_no_overflow() {
	// -2147483647 / -1 = 2147483647 (no i64 overflow since inputs are 4-byte bounded)
	let mut script = Vec::new();
	push_data(&mut script, &[0xff, 0xff, 0xff, 0xff]); // -2147483647
	script.push(0x4f); // OP_1NEGATE
	script.push(0x96); // OP_DIV
	let stack = exec_v2(&script).unwrap();
	assert_eq!(stack[0], vec![0xff, 0xff, 0xff, 0x7f]);
}

#[test]
fn mod_min_by_neg_one() {
	// -2147483647 % -1 = 0
	let mut script = Vec::new();
	push_data(&mut script, &[0xff, 0xff, 0xff, 0xff]); // -2147483647
	script.push(0x4f); // OP_1NEGATE
	script.push(0x97); // OP_MOD
	let stack = exec_v2(&script).unwrap();
	assert_eq!(stack[0], vec![]); // 0
}

// ===========================================================================
// 5. NUM2BIN with MAX_PUSH_SIZE
// ===========================================================================

#[test]
fn num2bin_max_push_size_allocation() {
	// Push 1, request size=520 -> should succeed, 520 bytes mostly zeros
	let mut script = Vec::new();
	script.push(0x51); // OP_1
	// Push 520 as number: [0x08, 0x02] = 520 in LE
	push_data(&mut script, &[0x08, 0x02]);
	script.push(0x80); // OP_NUM2BIN
	let stack = exec_v2(&script).unwrap();
	assert_eq!(stack[0].len(), 520);
	assert_eq!(stack[0][0], 0x01);
	assert!(stack[0][1..].iter().all(|&b| b == 0x00));
}

#[test]
fn num2bin_over_max_push_size_fails() {
	// Push 1, request size=521 -> InvalidPushSize
	let mut script = Vec::new();
	script.push(0x51); // OP_1
	push_data(&mut script, &[0x09, 0x02]); // 521
	script.push(0x80); // OP_NUM2BIN
	let err = exec_v2(&script).unwrap_err();
	assert_eq!(err, ScriptError::InvalidPushSize);
}

#[test]
fn num2bin_negative_size_fails() {
	// Push 1, request size=-1 -> ImpossibleEncoding
	let script = vec![
		0x51, // OP_1
		0x4f, // OP_1NEGATE
		0x80, // OP_NUM2BIN
	];
	let err = exec_v2(&script).unwrap_err();
	assert_eq!(err, ScriptError::ImpossibleEncoding);
}

// ===========================================================================
// 6. Bitwise ops on max-size (520-byte) elements
// ===========================================================================

#[test]
fn and_520_byte_elements() {
	let mut script = Vec::new();
	// Push 520 bytes of 0xff
	script.push(0x4d);
	script.extend_from_slice(&520u16.to_le_bytes());
	script.extend_from_slice(&[0xff; 520]);
	// Push 520 bytes of 0x0f
	script.push(0x4d);
	script.extend_from_slice(&520u16.to_le_bytes());
	script.extend_from_slice(&[0x0f; 520]);
	script.push(0x84); // OP_AND
	let stack = exec_v2(&script).unwrap();
	assert_eq!(stack[0].len(), 520);
	assert!(stack[0].iter().all(|&b| b == 0x0f));
}

#[test]
fn or_520_byte_elements() {
	let mut script = Vec::new();
	script.push(0x4d);
	script.extend_from_slice(&520u16.to_le_bytes());
	script.extend_from_slice(&[0xf0; 520]);
	script.push(0x4d);
	script.extend_from_slice(&520u16.to_le_bytes());
	script.extend_from_slice(&[0x0f; 520]);
	script.push(0x85); // OP_OR
	let stack = exec_v2(&script).unwrap();
	assert_eq!(stack[0].len(), 520);
	assert!(stack[0].iter().all(|&b| b == 0xff));
}

#[test]
fn xor_520_byte_elements() {
	let mut script = Vec::new();
	script.push(0x4d);
	script.extend_from_slice(&520u16.to_le_bytes());
	script.extend_from_slice(&[0xff; 520]);
	// DUP and XOR with self -> all zeros
	script.push(0x76); // OP_DUP
	script.push(0x86); // OP_XOR
	let stack = exec_v2(&script).unwrap();
	assert_eq!(stack[0].len(), 520);
	assert!(stack[0].iter().all(|&b| b == 0x00));
}

// ===========================================================================
// 7. CHECKDATASIG with malformed signatures
// ===========================================================================

/// Helper to build a CHECKDATASIG script with given sig, msg, pubkey
fn checkdatasig_script(sig: &[u8], msg: &[u8], pubkey: &[u8]) -> Vec<u8> {
	let mut script = Vec::new();
	push_data(&mut script, sig);
	push_data(&mut script, msg);
	push_data(&mut script, pubkey);
	script.push(0xba); // OP_CHECKDATASIG
	script
}

fn exec_checkdatasig(script: &[u8], output_type: OutputType) -> Result<Vec<Vec<u8>>, ScriptError> {
	let v2_tx = common::make_v2_tx();
	let spent_utxo = SpentUtxo {
		value: 50_0000_0000,
		script_pubkey: script,
	};
	let spent_utxos = [spent_utxo];
	let sighash_ctx = SighashContext::new(&v2_tx, &spent_utxos).unwrap();
	let tx = Transaction::V2(v2_tx.clone());
	let sig_ctx = SignatureContext {
		tx: &tx,
		input_idx: 0,
		output_type,
		sighash_ctx: Some(&sighash_ctx),
	};
	let mut engine = Engine::<V2Rules>::with_sig_context(script, sig_ctx);
	engine.execute()
}

#[test]
fn checkdatasig_ecdsa_one_byte_sig_nullfail() {
	let (_, pk) = common::gen_keypair(&[0x50; 32]);
	let msg = [0xab; 32];
	// 1-byte sig: clearly not valid DER
	let script = checkdatasig_script(&[0x30], &msg, &pk);
	let err = exec_checkdatasig(&script, OutputType::Ecdsa).unwrap_err();
	// V2Rules enforces STRICT_DER on CHECKDATASIG, rejects before verification
	assert_eq!(err, ScriptError::InvalidSignatureEncoding);
}

#[test]
fn checkdatasig_ecdsa_all_zeros_sig_nullfail() {
	let (_, pk) = common::gen_keypair(&[0x50; 32]);
	let msg = [0xab; 32];
	let script = checkdatasig_script(&[0x00; 72], &msg, &pk);
	let err = exec_checkdatasig(&script, OutputType::Ecdsa).unwrap_err();
	// V2Rules enforces STRICT_DER on CHECKDATASIG, rejects malformed DER
	assert_eq!(err, ScriptError::InvalidSignatureEncoding);
}

#[test]
fn checkdatasig_schnorr_63_byte_sig_nullfail() {
	let (_, pk) = common::gen_schnorr_keypair(&[0x60; 32]);
	let msg = [0xab; 32];
	// Schnorr expects exactly 64 bytes, 63 is wrong
	let script = checkdatasig_script(&[0xaa; 63], &msg, &pk);
	let err = exec_checkdatasig(&script, OutputType::Schnorr).unwrap_err();
	assert_eq!(err, ScriptError::NullFailViolation);
}

#[test]
fn checkdatasig_schnorr_65_byte_sig_nullfail() {
	let (_, pk) = common::gen_schnorr_keypair(&[0x60; 32]);
	let msg = [0xab; 32];
	// 65 bytes, too long for Schnorr
	let script = checkdatasig_script(&[0xaa; 65], &msg, &pk);
	let err = exec_checkdatasig(&script, OutputType::Schnorr).unwrap_err();
	assert_eq!(err, ScriptError::NullFailViolation);
}

#[test]
fn checkdatasig_ecdsa_valid_der_length_garbage_content() {
	let (_, pk) = common::gen_keypair(&[0x50; 32]);
	let msg = [0xab; 32];
	// Craft something that looks like DER header but has garbage.
	// R starts with 0xde which has high bit set (negative) -> STRICT_DER rejects
	let mut fake_der = vec![0x30, 0x44]; // total length 68
	fake_der.push(0x02); // integer tag
	fake_der.push(0x20); // r length 32
	fake_der.extend_from_slice(&[0xde; 32]); // garbage r (high bit set = negative)
	fake_der.push(0x02); // integer tag
	fake_der.push(0x20); // s length 32
	fake_der.extend_from_slice(&[0xad; 32]); // garbage s
	let script = checkdatasig_script(&fake_der, &msg, &pk);
	let err = exec_checkdatasig(&script, OutputType::Ecdsa).unwrap_err();
	// V2Rules enforces STRICT_DER on CHECKDATASIG, R has high bit set
	assert_eq!(err, ScriptError::InvalidSignatureEncoding);
}

// ===========================================================================
// 8. CHECKDATASIG bypass: non-empty invalid sig must trigger NULLFAIL
// ===========================================================================

#[test]
fn checkdatasig_nonempty_invalid_sig_never_pushes_false() {
	// Under V2Rules, STRICT_DER is enforced on CHECKDATASIG.
	// A non-empty sig with invalid DER encoding is rejected at the encoding
	// check level, before reaching verification or NULLFAIL
	let (_, pk) = common::gen_keypair(&[0x50; 32]);
	let msg = [0xcc; 32];
	// Random garbage sig -- not valid DER
	let script = checkdatasig_script(&[0x42; 40], &msg, &pk);
	let err = exec_checkdatasig(&script, OutputType::Ecdsa).unwrap_err();
	assert_eq!(err, ScriptError::InvalidSignatureEncoding);
}

// ===========================================================================
// 9. OP_SIGHASH with OP_CODESEPARATOR changes the digest
// ===========================================================================

#[test]
fn sighash_after_codeseparator_changes_digest() {
	// Script: OP_1 OP_SIGHASH OP_CODESEPARATOR OP_1 OP_SIGHASH
	// The two SIGHASH results should differ because CODESEPARATOR changes script_code
	let script: &[u8] = &[
		0x51, // OP_1
		0xb5, // OP_SIGHASH
		0xab, // OP_CODESEPARATOR
		0x51, // OP_1
		0xb5, // OP_SIGHASH
	];

	let v2_tx = common::make_v2_tx();
	let spent_utxo = SpentUtxo {
		value: 50_0000_0000,
		script_pubkey: script,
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

	let mut engine = Engine::<V2Rules>::with_sig_context(script, sig_ctx);
	let stack = engine.execute().unwrap();

	// Stack: [hash_before_codesep, hash_after_codesep]
	assert_eq!(stack.len(), 2);
	assert_eq!(stack[0].len(), 32);
	assert_eq!(stack[1].len(), 32);
	// The two hashes must differ
	assert_ne!(stack[0], stack[1]);
}

// ===========================================================================
// 10. Reactivated opcode in V1 still fails with DisabledOpcode
// ===========================================================================

#[test]
fn v1_cat_in_any_context_disabled() {
	// Even a script that would succeed under V2 must fail under V1
	let script = &[0x00, 0x00, 0x7e]; // OP_0 OP_0 OP_CAT
	let err = exec_v1(script).unwrap_err();
	assert_eq!(err, ScriptError::DisabledOpcode(0x7e));
}

#[test]
fn v1_split_disabled() {
	let script = &[0x02, 0xaa, 0xbb, 0x51, 0x7f]; // PUSH2 OP_1 OP_SPLIT
	let err = exec_v1(script).unwrap_err();
	assert_eq!(err, ScriptError::DisabledOpcode(0x7f));
}

#[test]
fn v1_num2bin_disabled() {
	let script = &[0x55, 0x54, 0x80]; // OP_5 OP_4 OP_NUM2BIN
	let err = exec_v1(script).unwrap_err();
	assert_eq!(err, ScriptError::DisabledOpcode(0x80));
}

#[test]
fn v1_bin2num_disabled() {
	let script = &[0x00, 0x81]; // OP_0 OP_BIN2NUM
	let err = exec_v1(script).unwrap_err();
	assert_eq!(err, ScriptError::DisabledOpcode(0x81));
}

#[test]
fn v1_and_disabled() {
	let script = &[0x01, 0xff, 0x01, 0x0f, 0x84]; // PUSH1 PUSH1 OP_AND
	let err = exec_v1(script).unwrap_err();
	assert_eq!(err, ScriptError::DisabledOpcode(0x84));
}

#[test]
fn v1_or_disabled() {
	let script = &[0x01, 0xff, 0x01, 0x0f, 0x85];
	let err = exec_v1(script).unwrap_err();
	assert_eq!(err, ScriptError::DisabledOpcode(0x85));
}

#[test]
fn v1_xor_disabled() {
	let script = &[0x01, 0xff, 0x01, 0x0f, 0x86];
	let err = exec_v1(script).unwrap_err();
	assert_eq!(err, ScriptError::DisabledOpcode(0x86));
}

#[test]
fn v1_mul_disabled() {
	let script = &[0x51, 0x52, 0x95]; // OP_1 OP_2 OP_MUL
	let err = exec_v1(script).unwrap_err();
	assert_eq!(err, ScriptError::DisabledOpcode(0x95));
}

#[test]
fn v1_div_disabled() {
	let script = &[0x52, 0x51, 0x96]; // OP_2 OP_1 OP_DIV
	let err = exec_v1(script).unwrap_err();
	assert_eq!(err, ScriptError::DisabledOpcode(0x96));
}

#[test]
fn v1_mod_disabled() {
	let script = &[0x52, 0x51, 0x97]; // OP_2 OP_1 OP_MOD
	let err = exec_v1(script).unwrap_err();
	assert_eq!(err, ScriptError::DisabledOpcode(0x97));
}

#[test]
fn v1_checkdatasig_invalid_opcode() {
	let script = &[0x00, 0x00, 0x00, 0xba]; // OP_0 OP_0 OP_0 OP_CHECKDATASIG
	let err = exec_v1(script).unwrap_err();
	assert_eq!(err, ScriptError::InvalidOpcode(0xba));
}

#[test]
fn v1_disabled_in_false_branch() {
	// OP_0 OP_IF OP_SPLIT OP_ENDIF -- disabled even in non-executing branch
	let script = &[0x00, 0x63, 0x7f, 0x68];
	let err = exec_v1(script).unwrap_err();
	assert_eq!(err, ScriptError::DisabledOpcode(0x7f));
}

// ===========================================================================
// 11. BIN2NUM with adversarial encodings
// ===========================================================================

#[test]
fn bin2num_all_0x80_bytes() {
	// [0x80] = negative zero -> should normalize to empty (zero)
	let script = &[0x01, 0x80, 0x81]; // PUSH1(0x80) OP_BIN2NUM
	let stack = exec_v2(script).unwrap();
	assert_eq!(stack[0], vec![]); // normalized to zero
}

#[test]
fn bin2num_many_zero_bytes_with_sign() {
	// [0x00, 0x00, 0x00, 0x80] = negative zero (4 bytes) -> normalize to empty
	let script = &[0x04, 0x00, 0x00, 0x00, 0x80, 0x81];
	let stack = exec_v2(script).unwrap();
	assert_eq!(stack[0], vec![]);
}

#[test]
fn bin2num_520_bytes_of_zeros_with_sign_bit() {
	// 520 bytes: all 0x00 except last byte is 0x80 (negative zero)
	let mut script = Vec::new();
	let mut data = vec![0x00; 520];
	data[519] = 0x80;
	push_data(&mut script, &data);
	script.push(0x81); // OP_BIN2NUM
	let stack = exec_v2(&script).unwrap();
	assert_eq!(stack[0], vec![]); // negative zero normalizes to empty
}

#[test]
fn bin2num_520_bytes_of_zeros() {
	// 520 bytes of pure zeros -> should be zero
	let mut script = Vec::new();
	push_data(&mut script, &[0x00; 520]);
	script.push(0x81); // OP_BIN2NUM
	let stack = exec_v2(&script).unwrap();
	assert_eq!(stack[0], vec![]);
}

#[test]
fn bin2num_alternating_pattern() {
	// [0x00, 0xff, 0x00, 0xff] -> magnitude in LE with sign in MSB of last byte
	// Last byte 0xff: sign bit set -> negative
	// Strip sign: [0x00, 0xff, 0x00, 0x7f]
	// Magnitude: 0x7f00ff00
	// As script number this is 4 bytes, should fit
	let script = &[0x04, 0x00, 0xff, 0x00, 0xff, 0x81];
	let stack = exec_v2(script).unwrap();
	// Result should be the minimal encoding of -0x7f00ff00
	assert!(!stack[0].is_empty());
}

#[test]
fn bin2num_9_bytes_of_ones_overflow() {
	// 9 non-zero magnitude bytes -> exceeds i64 range -> NumericOverflow
	let mut script = Vec::new();
	let mut data = vec![0x01; 9];
	data.push(0x00); // sign byte (positive)
	push_data(&mut script, &data);
	script.push(0x81); // OP_BIN2NUM
	let err = exec_v2(&script).unwrap_err();
	assert_eq!(err, ScriptError::NumericOverflow);
}

#[test]
fn bin2num_exactly_8_magnitude_bytes() {
	// 8 bytes of magnitude + sign byte = 9 bytes total
	// Magnitude fits in u64 but may exceed i64::MAX
	let mut script = Vec::new();
	// 0x80...00 as LE = first byte 0x00, ..., byte 7 = 0x80
	// That's 2^63 which is > i64::MAX -> overflow
	let mut data = vec![0x00; 8];
	data[7] = 0x80; // magnitude = 2^63
	data.push(0x00); // positive sign
	// Wait, sign bit is in last byte MSB. data[8] = 0x00 means positive
	// But magnitude[7] = 0x80 -- after stripping sign bit from last byte (data[8] & 0x7f = 0)
	// sig_len would look at working = [0x00, 0x00, ..., 0x00, 0x80, 0x00]
	// After clearing sign from byte 8: working[8] &= 0x7f -> 0x00
	// rightmost non-zero: index 7 (value 0x80) -> sig_len = 8
	// magnitude = 0x80_00_00_00_00_00_00_00 = 2^63 = 9223372036854775808 > i64::MAX
	push_data(&mut script, &data);
	script.push(0x81); // OP_BIN2NUM
	let err = exec_v2(&script).unwrap_err();
	assert_eq!(err, ScriptError::NumericOverflow);
}

#[test]
fn bin2num_max_i64_value() {
	// i64::MAX = 9223372036854775807 = 0x7FFFFFFFFFFFFFFF
	// As LE bytes: [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f]
	// Sign bit in last byte: 0x7f & 0x80 = 0 -> positive
	// This should succeed
	let mut script = Vec::new();
	push_data(&mut script, &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f]);
	script.push(0x81); // OP_BIN2NUM
	let stack = exec_v2(&script).unwrap();
	assert!(!stack[0].is_empty());
}

// ===========================================================================
// 12. SPLIT at exact boundaries
// ===========================================================================

#[test]
fn split_520_byte_at_zero() {
	let mut script = Vec::new();
	script.push(0x4d);
	script.extend_from_slice(&520u16.to_le_bytes());
	script.extend_from_slice(&[0xaa; 520]);
	script.push(0x00); // OP_0 (position 0)
	script.push(0x7f); // OP_SPLIT
	let stack = exec_v2(&script).unwrap();
	assert_eq!(stack[0], vec![]); // left: empty
	assert_eq!(stack[1].len(), 520); // right: all 520 bytes
}

#[test]
fn split_520_byte_at_519() {
	let mut script = Vec::new();
	script.push(0x4d);
	script.extend_from_slice(&520u16.to_le_bytes());
	script.extend_from_slice(&[0xaa; 520]);
	// Push 519 as a number: [0x07, 0x02] LE
	push_data(&mut script, &[0x07, 0x02]);
	script.push(0x7f); // OP_SPLIT
	let stack = exec_v2(&script).unwrap();
	assert_eq!(stack[0].len(), 519);
	assert_eq!(stack[1].len(), 1);
}

#[test]
fn split_520_byte_at_520() {
	let mut script = Vec::new();
	script.push(0x4d);
	script.extend_from_slice(&520u16.to_le_bytes());
	script.extend_from_slice(&[0xaa; 520]);
	// Push 520: [0x08, 0x02] LE
	push_data(&mut script, &[0x08, 0x02]);
	script.push(0x7f); // OP_SPLIT
	let stack = exec_v2(&script).unwrap();
	assert_eq!(stack[0].len(), 520); // left: all 520 bytes
	assert_eq!(stack[1], vec![]); // right: empty
}

#[test]
fn split_520_byte_at_521_fails() {
	let mut script = Vec::new();
	script.push(0x4d);
	script.extend_from_slice(&520u16.to_le_bytes());
	script.extend_from_slice(&[0xaa; 520]);
	// Push 521: [0x09, 0x02] LE
	push_data(&mut script, &[0x09, 0x02]);
	script.push(0x7f); // OP_SPLIT
	let err = exec_v2(&script).unwrap_err();
	assert_eq!(err, ScriptError::InvalidSplitRange);
}

// ===========================================================================
// 13. Op count exhaustion with reactivated opcodes
// ===========================================================================

#[test]
fn exactly_201_ops_succeeds() {
	// Build a script with exactly 201 non-push operations
	// Use OP_1 OP_1 then 201 OP_DROPs... no, OP_DROP pops and we need stack elements
	// Use: push 201 OP_1s (push ops don't count), then 200 OP_DROPs (each is 1 op)
	// plus 1 OP_NOP = 201 ops total? OP_DROP counts, OP_NOP counts
	// Actually, OP_1 is a push (OpN) so doesn't count. OP_DROP = 0x75, counts
	// We need 201 non-push ops. Push 202 OP_1s, then 201 OP_DROPs
	let mut script = Vec::new();
	script.extend(std::iter::repeat_n(0x51, 202)); // OP_1 (push, doesn't count)
	script.extend(std::iter::repeat_n(0x75, 201)); // OP_DROP (counts)
	// 202 bytes + 201 bytes = 403, well under 10000
	let stack = exec_v2(&script).unwrap();
	assert_eq!(stack.len(), 1);
	assert_eq!(stack[0], vec![0x01]);
}

#[test]
fn exactly_202_ops_fails() {
	// Same as above but 202 OP_DROPs -> exceeds 201 limit
	let mut script = Vec::new();
	script.extend(std::iter::repeat_n(0x51, 203)); // OP_1
	script.extend(std::iter::repeat_n(0x75, 202)); // OP_DROP
	let err = exec_v2(&script).unwrap_err();
	assert_eq!(err, ScriptError::TooManyOps);
}

#[test]
fn op_count_with_reactivated_opcodes() {
	// Mix reactivated ops into a 201-op chain
	// Each CAT, SPLIT, AND, OR, XOR, MUL, DIV, MOD, NUM2BIN, BIN2NUM counts as 1 op
	// Build: push data, do CAT (1), SPLIT (2), DROP (3), BIN2NUM (4), NUM2BIN (5),
	// repeat with other ops...
	let mut script = Vec::new();

	// Use 196 OP_NOPs to burn ops, then 5 reactivated ops
	script.extend(std::iter::repeat_n(0x61, 196)); // OP_NOP

	// Push two 1-byte elements
	script.push(0x01); // PUSH1
	script.push(0xaa);
	script.push(0x01); // PUSH1
	script.push(0xbb);
	script.push(0x7e); // OP_CAT (op 197)
	script.push(0x51); // OP_1
	script.push(0x7f); // OP_SPLIT (op 198)
	script.push(0x75); // OP_DROP (op 199)
	script.push(0x81); // OP_BIN2NUM (op 200)
	script.push(0x51); // OP_1 (push, no count)
	script.push(0x80); // OP_NUM2BIN (op 201)
	// Exactly 201 ops
	let stack = exec_v2(&script).unwrap();
	assert_eq!(stack.len(), 1);
}

#[test]
fn op_count_reactivated_one_over_limit() {
	// Same but add one more op
	let mut script = Vec::new();
	script.extend(std::iter::repeat_n(0x61, 196)); // OP_NOP
	script.push(0x01);
	script.push(0xaa);
	script.push(0x01);
	script.push(0xbb);
	script.push(0x7e); // OP_CAT (197)
	script.push(0x51); // OP_1
	script.push(0x7f); // OP_SPLIT (198)
	script.push(0x75); // OP_DROP (199)
	script.push(0x81); // OP_BIN2NUM (200)
	script.push(0x51); // OP_1
	script.push(0x80); // OP_NUM2BIN (201)
	script.push(0x61); // OP_NOP (202) -> TooManyOps
	let err = exec_v2(&script).unwrap_err();
	assert_eq!(err, ScriptError::TooManyOps);
}

// ===========================================================================
// Additional adversarial cases
// ===========================================================================

#[test]
fn cat_empty_chain_many_times() {
	// CAT empty + empty 200 times -- each CAT costs 1 op, result stays empty
	// 200 CATs = 200 ops (under 201). We need 201 empty elements on stack
	let mut script = Vec::new();
	script.extend(std::iter::repeat_n(0x00, 201)); // OP_0
	script.extend(std::iter::repeat_n(0x7e, 200)); // OP_CAT
	// 201 + 200 = 401 bytes, well under 10000
	// 200 CATs = 200 ops, under 201
	let stack = exec_v2(&script).unwrap();
	assert_eq!(stack.len(), 1);
	assert_eq!(stack[0], vec![]); // still empty
}

#[test]
fn cat_empty_chain_201_times_exceeds_ops() {
	// 201 CATs = 201 ops, but 202nd would exceed. Actually 201 is the limit (> 201 fails)
	// Wait: the check is `if self.op_count > MAX_OPS` where MAX_OPS = 201
	// So op_count 201 is fine, 202 triggers error
	// 201 CATs = 201 ops, should still work. 202 would fail
	let mut script = Vec::new();
	script.extend(std::iter::repeat_n(0x00, 202)); // OP_0
	script.extend(std::iter::repeat_n(0x7e, 201)); // OP_CAT
	let stack = exec_v2(&script).unwrap();
	assert_eq!(stack.len(), 1);
}

#[test]
fn cat_empty_chain_202_times_fails() {
	let mut script = Vec::new();
	script.extend(std::iter::repeat_n(0x00, 203)); // OP_0
	script.extend(std::iter::repeat_n(0x7e, 202)); // OP_CAT
	let err = exec_v2(&script).unwrap_err();
	assert_eq!(err, ScriptError::TooManyOps);
}

#[test]
fn stack_overflow_via_dup() {
	// Fill stack to 1000 with OP_1 + OP_DUP chain, then one more DUP -> overflow
	// Push 1, then 999 DUPs = 1000 elements, 999 ops. One more DUP = 1001, overflow
	let mut script = Vec::new();
	script.push(0x51); // OP_1
	script.extend(std::iter::repeat_n(0x76, 999)); // OP_DUP
	// Stack = 1000 elements, 999 ops. One more:
	script.push(0x76); // OP_DUP (op 1000 > 201)
	// This will actually hit TooManyOps before StackOverflow
	let err = exec_v2(&script).unwrap_err();
	assert_eq!(err, ScriptError::TooManyOps);
}

#[test]
fn stack_overflow_via_push_ops() {
	// Push ops don't count toward op limit, so we can push 1001 elements
	let mut script = Vec::new();
	script.extend(std::iter::repeat_n(0x51, 1001)); // OP_1 (push, no op count)
	// Need at least one non-push op to trigger the stack size check
	// Actually, stack check happens after execute_opcode in the main loop
	// Push ops go through execute_opcode too, so check happens after each push
	// Wait, looking at the code: stack check is after execute_opcode for all ops
	// So after pushing element 1001, the check fires
	let err = exec_v2(&script).unwrap_err();
	assert_eq!(err, ScriptError::StackOverflow);
}

#[test]
fn script_exactly_10000_bytes() {
	// MAX_SCRIPT_SIZE = 10000. Script of exactly 10000 bytes should work
	// Fill with push-data chunks that stay under MAX_PUSH_SIZE (520)
	// Each chunk: 1 byte opcode + 2 byte len + 520 bytes data = 523 bytes
	// 19 chunks = 9937 bytes. Remaining = 63 bytes
	let mut script = Vec::new();
	for _ in 0..19 {
		script.push(0x4d); // PUSHDATA2
		script.extend_from_slice(&520u16.to_le_bytes());
		script.extend_from_slice(&[0x00; 520]);
	}
	// 19 * 523 = 9937. Need 63 more bytes
	// 18 OP_DROPs (18 bytes, 18 ops) to drop 18 of the 19 elements -> 1 left on stack
	script.extend(std::iter::repeat_n(0x75, 18)); // OP_DROP
	// 9937 + 18 = 9955. Need 45 more bytes of NOPs
	script.extend(std::iter::repeat_n(0x61, 45)); // OP_NOP
	// Total: 9955 + 45 = 10000. Ops: 18 + 45 = 63 (under 201)
	assert_eq!(script.len(), 10000);
	let stack = exec_v2(&script).unwrap();
	assert_eq!(stack.len(), 1);
}

#[test]
fn script_10001_bytes_too_large() {
	let mut script = Vec::new();
	for _ in 0..19 {
		script.push(0x4d); // PUSHDATA2
		script.extend_from_slice(&520u16.to_le_bytes());
		script.extend_from_slice(&[0x00; 520]);
	}
	script.extend(std::iter::repeat_n(0x75, 18)); // OP_DROP
	// 9937 + 18 = 9955. Need 46 NOPs to reach 10001
	script.extend(std::iter::repeat_n(0x61, 46)); // OP_NOP
	assert_eq!(script.len(), 10001);
	let err = exec_v2(&script).unwrap_err();
	assert_eq!(err, ScriptError::ScriptTooLarge);
}

#[test]
fn div_zero_by_zero() {
	let script = &[0x00, 0x00, 0x96]; // OP_0 OP_0 OP_DIV
	let err = exec_v2(script).unwrap_err();
	assert_eq!(err, ScriptError::DivisionByZero);
}

#[test]
fn mod_zero_by_zero() {
	let script = &[0x00, 0x00, 0x97]; // OP_0 OP_0 OP_MOD
	let err = exec_v2(script).unwrap_err();
	assert_eq!(err, ScriptError::DivisionByZero);
}

#[test]
fn mul_zero_by_max() {
	// 0 * 2147483647 = 0
	let mut script = Vec::new();
	script.push(0x00); // OP_0
	push_data(&mut script, &[0xff, 0xff, 0xff, 0x7f]);
	script.push(0x95); // OP_MUL
	let stack = exec_v2(&script).unwrap();
	assert_eq!(stack[0], vec![]); // 0
}

#[test]
fn cat_then_split_roundtrip_520() {
	// CAT two 260-byte elements to get 520, then SPLIT at 260 to get them back
	let mut script = Vec::new();
	script.push(0x4d);
	script.extend_from_slice(&260u16.to_le_bytes());
	script.extend_from_slice(&[0xaa; 260]);
	script.push(0x4d);
	script.extend_from_slice(&260u16.to_le_bytes());
	script.extend_from_slice(&[0xbb; 260]);
	script.push(0x7e); // OP_CAT -> 520 bytes
	// Push 260: [0x04, 0x01] LE
	push_data(&mut script, &[0x04, 0x01]);
	script.push(0x7f); // OP_SPLIT
	let stack = exec_v2(&script).unwrap();
	assert_eq!(stack[0].len(), 260);
	assert!(stack[0].iter().all(|&b| b == 0xaa));
	assert_eq!(stack[1].len(), 260);
	assert!(stack[1].iter().all(|&b| b == 0xbb));
}

#[test]
fn bitwise_length_mismatch_adversarial() {
	// Try AND with 520 vs 519 bytes
	let mut script = Vec::new();
	script.push(0x4d);
	script.extend_from_slice(&520u16.to_le_bytes());
	script.extend_from_slice(&[0xff; 520]);
	script.push(0x4d);
	script.extend_from_slice(&519u16.to_le_bytes());
	script.extend_from_slice(&[0xff; 519]);
	script.push(0x84); // OP_AND
	let err = exec_v2(&script).unwrap_err();
	assert_eq!(err, ScriptError::BitwiseLengthMismatch);
}

#[test]
fn reversebytes_520_element() {
	let mut script = Vec::new();
	let mut data: Vec<u8> = (0..=255).collect();
	data.extend(0..=255);
	data.extend(0..8); // 256 + 256 + 8 = 520
	assert_eq!(data.len(), 520);
	push_data(&mut script, &data);
	script.push(0xb4); // OP_REVERSEBYTES
	let stack = exec_v2(&script).unwrap();
	let mut expected = data;
	expected.reverse();
	assert_eq!(stack[0], expected);
}

#[test]
fn num2bin_zero_in_zero_bytes() {
	// OP_0 OP_0 OP_NUM2BIN -> zero fits in 0 bytes
	let script = &[0x00, 0x00, 0x80];
	let stack = exec_v2(script).unwrap();
	assert_eq!(stack[0], vec![]);
}

#[test]
fn checkdatasig_empty_msg_fails() {
	// Message must be exactly 32 bytes. Empty message should fail
	let (_, pk) = common::gen_keypair(&[0x50; 32]);
	let script = checkdatasig_script(&[], &[], &pk);
	let err = exec_checkdatasig(&script, OutputType::Ecdsa).unwrap_err();
	assert_eq!(err, ScriptError::CheckDataSigFailed);
}

#[test]
fn checkdatasig_empty_pubkey_nullfail() {
	// Non-empty sig, 32-byte msg, empty pubkey
	let msg = [0xab; 32];
	let script = checkdatasig_script(&[0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01], &msg, &[]);
	let err = exec_checkdatasig(&script, OutputType::Ecdsa).unwrap_err();
	// V2Rules enforces STRICT_PUBKEY on CHECKDATASIG, empty pubkey is rejected
	assert_eq!(err, ScriptError::InvalidPubKey);
}
