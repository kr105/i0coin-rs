// SPDX-License-Identifier: Apache-2.0

#![allow(
	clippy::unwrap_used,
	clippy::indexing_slicing,
	clippy::arithmetic_side_effects,
	clippy::cast_possible_truncation
)]

use i0coin_consensus::script::ScriptError;
use i0coin_consensus::script::engine::Engine;
use i0coin_consensus::script::rules::{V1Rules, V2Rules};

fn exec_v2(script: &[u8]) -> Result<Vec<Vec<u8>>, ScriptError> {
	let mut engine = Engine::<V2Rules>::new(script);
	engine.execute()
}

fn exec_v1(script: &[u8]) -> Result<Vec<Vec<u8>>, ScriptError> {
	let mut engine = Engine::<V1Rules>::new(script);
	engine.execute()
}

// ---------- OP_CAT (0x7e) ----------

#[test]
fn cat_empty_empty() {
	// OP_0 OP_0 OP_CAT
	let stack = exec_v2(&[0x00, 0x00, 0x7e]).unwrap();
	assert_eq!(stack, vec![Vec::<u8>::new()]);
}

#[test]
fn cat_empty_plus_data() {
	// OP_0 PUSH2(0xaa, 0xbb) OP_CAT
	let stack = exec_v2(&[0x00, 0x02, 0xaa, 0xbb, 0x7e]).unwrap();
	assert_eq!(stack, vec![vec![0xaa, 0xbb]]);
}

#[test]
fn cat_data_plus_empty() {
	// PUSH2(0xaa, 0xbb) OP_0 OP_CAT
	let stack = exec_v2(&[0x02, 0xaa, 0xbb, 0x00, 0x7e]).unwrap();
	assert_eq!(stack, vec![vec![0xaa, 0xbb]]);
}

#[test]
fn cat_260_plus_260_ok() {
	// Push 260-byte a, push 260-byte b, OP_CAT -> 520 bytes (exactly MAX_PUSH_SIZE)
	let mut script = Vec::new();
	// PUSHDATA2 260
	script.push(0x4d);
	script.extend_from_slice(&260u16.to_le_bytes());
	script.extend_from_slice(&vec![0xaa; 260]);
	// PUSHDATA2 260
	script.push(0x4d);
	script.extend_from_slice(&260u16.to_le_bytes());
	script.extend_from_slice(&vec![0xbb; 260]);
	// OP_CAT
	script.push(0x7e);

	let stack = exec_v2(&script).unwrap();
	assert_eq!(stack[0].len(), 520);
	assert!(stack[0][..260].iter().all(|&b| b == 0xaa));
	assert!(stack[0][260..].iter().all(|&b| b == 0xbb));
}

#[test]
fn cat_260_plus_261_fails() {
	let mut script = Vec::new();
	// PUSHDATA2 260
	script.push(0x4d);
	script.extend_from_slice(&260u16.to_le_bytes());
	script.extend_from_slice(&vec![0xaa; 260]);
	// PUSHDATA2 261
	script.push(0x4d);
	script.extend_from_slice(&261u16.to_le_bytes());
	script.extend_from_slice(&vec![0xbb; 261]);
	// OP_CAT
	script.push(0x7e);

	let err = exec_v2(&script).unwrap_err();
	assert_eq!(err, ScriptError::InvalidPushSize);
}

// ---------- OP_SPLIT (0x7f) ----------

#[test]
fn split_at_zero() {
	// PUSH3(0xaa, 0xbb, 0xcc) OP_0 OP_SPLIT
	let stack = exec_v2(&[0x03, 0xaa, 0xbb, 0xcc, 0x00, 0x7f]).unwrap();
	assert_eq!(stack, vec![Vec::<u8>::new(), vec![0xaa, 0xbb, 0xcc]]);
}

#[test]
fn split_at_len() {
	// PUSH3(0xaa, 0xbb, 0xcc) OP_3 OP_SPLIT
	let stack = exec_v2(&[0x03, 0xaa, 0xbb, 0xcc, 0x53, 0x7f]).unwrap();
	assert_eq!(stack, vec![vec![0xaa, 0xbb, 0xcc], Vec::<u8>::new()]);
}

#[test]
fn split_at_middle() {
	// PUSH3(0xaa, 0xbb, 0xcc) OP_1 OP_SPLIT
	let stack = exec_v2(&[0x03, 0xaa, 0xbb, 0xcc, 0x51, 0x7f]).unwrap();
	assert_eq!(stack, vec![vec![0xaa], vec![0xbb, 0xcc]]);
}

#[test]
fn split_past_end_fails() {
	// PUSH3(0xaa, 0xbb, 0xcc) OP_4 OP_SPLIT
	let err = exec_v2(&[0x03, 0xaa, 0xbb, 0xcc, 0x54, 0x7f]).unwrap_err();
	assert_eq!(err, ScriptError::InvalidSplitRange);
}

#[test]
fn split_negative_fails() {
	// PUSH3(0xaa, 0xbb, 0xcc) OP_1NEGATE OP_SPLIT
	let err = exec_v2(&[0x03, 0xaa, 0xbb, 0xcc, 0x4f, 0x7f]).unwrap_err();
	assert_eq!(err, ScriptError::InvalidSplitRange);
}

// ---------- OP_AND (0x84) ----------

#[test]
fn and_equal_length() {
	// PUSH2(0xff, 0x0f) PUSH2(0x0f, 0xff) OP_AND -> [0x0f, 0x0f]
	let stack = exec_v2(&[0x02, 0xff, 0x0f, 0x02, 0x0f, 0xff, 0x84]).unwrap();
	assert_eq!(stack, vec![vec![0x0f, 0x0f]]);
}

#[test]
fn and_different_length_fails() {
	// PUSH2(0xff, 0x0f) PUSH1(0x0f) OP_AND
	let err = exec_v2(&[0x02, 0xff, 0x0f, 0x01, 0x0f, 0x84]).unwrap_err();
	assert_eq!(err, ScriptError::BitwiseLengthMismatch);
}

#[test]
fn and_empty_arrays() {
	// OP_0 OP_0 OP_AND
	let stack = exec_v2(&[0x00, 0x00, 0x84]).unwrap();
	assert_eq!(stack, vec![Vec::<u8>::new()]);
}

// ---------- OP_OR (0x85) ----------

#[test]
fn or_equal_length() {
	// PUSH2(0xf0, 0x00) PUSH2(0x0f, 0xff) OP_OR -> [0xff, 0xff]
	let stack = exec_v2(&[0x02, 0xf0, 0x00, 0x02, 0x0f, 0xff, 0x85]).unwrap();
	assert_eq!(stack, vec![vec![0xff, 0xff]]);
}

#[test]
fn or_different_length_fails() {
	let err = exec_v2(&[0x02, 0xf0, 0x00, 0x01, 0x0f, 0x85]).unwrap_err();
	assert_eq!(err, ScriptError::BitwiseLengthMismatch);
}

#[test]
fn or_empty_arrays() {
	let stack = exec_v2(&[0x00, 0x00, 0x85]).unwrap();
	assert_eq!(stack, vec![Vec::<u8>::new()]);
}

// ---------- OP_XOR (0x86) ----------

#[test]
fn xor_equal_length() {
	// PUSH2(0xff, 0x0f) PUSH2(0x0f, 0xff) OP_XOR -> [0xf0, 0xf0]
	let stack = exec_v2(&[0x02, 0xff, 0x0f, 0x02, 0x0f, 0xff, 0x86]).unwrap();
	assert_eq!(stack, vec![vec![0xf0, 0xf0]]);
}

#[test]
fn xor_different_length_fails() {
	let err = exec_v2(&[0x02, 0xff, 0x0f, 0x01, 0x0f, 0x86]).unwrap_err();
	assert_eq!(err, ScriptError::BitwiseLengthMismatch);
}

#[test]
fn xor_empty_arrays() {
	let stack = exec_v2(&[0x00, 0x00, 0x86]).unwrap();
	assert_eq!(stack, vec![Vec::<u8>::new()]);
}

#[test]
fn xor_self_is_zeros() {
	// PUSH2(0xab, 0xcd) OP_DUP OP_XOR -> [0x00, 0x00]
	let stack = exec_v2(&[0x02, 0xab, 0xcd, 0x76, 0x86]).unwrap();
	assert_eq!(stack, vec![vec![0x00, 0x00]]);
}

// ---------- OP_REVERSEBYTES (0xb4) ----------

#[test]
fn reversebytes_empty() {
	// OP_0 OP_REVERSEBYTES
	let stack = exec_v2(&[0x00, 0xb4]).unwrap();
	assert_eq!(stack, vec![Vec::<u8>::new()]);
}

#[test]
fn reversebytes_single() {
	// PUSH1(0xab) OP_REVERSEBYTES
	let stack = exec_v2(&[0x01, 0xab, 0xb4]).unwrap();
	assert_eq!(stack, vec![vec![0xab]]);
}

#[test]
fn reversebytes_multi() {
	// PUSH4(0x01, 0x02, 0x03, 0x04) OP_REVERSEBYTES
	let stack = exec_v2(&[0x04, 0x01, 0x02, 0x03, 0x04, 0xb4]).unwrap();
	assert_eq!(stack, vec![vec![0x04, 0x03, 0x02, 0x01]]);
}

// ---------- OP_NUM2BIN (0x80) ----------

#[test]
fn num2bin_positive() {
	// OP_5 OP_4 OP_NUM2BIN -> [0x05, 0x00, 0x00, 0x00]
	let stack = exec_v2(&[0x55, 0x54, 0x80]).unwrap();
	assert_eq!(stack, vec![vec![0x05, 0x00, 0x00, 0x00]]);
}

#[test]
fn num2bin_negative() {
	// Push -5 (0x85), OP_4, OP_NUM2BIN -> [0x05, 0x00, 0x00, 0x80]
	let stack = exec_v2(&[0x01, 0x85, 0x54, 0x80]).unwrap();
	assert_eq!(stack, vec![vec![0x05, 0x00, 0x00, 0x80]]);
}

#[test]
fn num2bin_zero() {
	// OP_0 OP_4 OP_NUM2BIN -> [0x00, 0x00, 0x00, 0x00]
	let stack = exec_v2(&[0x00, 0x54, 0x80]).unwrap();
	assert_eq!(stack, vec![vec![0x00, 0x00, 0x00, 0x00]]);
}

#[test]
fn num2bin_too_small_fails() {
	// OP_16 (value 16 = 0x10) OP_0 OP_NUM2BIN -- can't fit 16 in 0 bytes
	// Actually need a number that doesn't fit. OP_5 OP_0 NUM2BIN
	// Wait -- 5 needs at least 1 byte [0x05]. If size=0, it fails
	let err = exec_v2(&[0x55, 0x00, 0x80]).unwrap_err();
	assert_eq!(err, ScriptError::ImpossibleEncoding);
}

// ---------- OP_BIN2NUM (0x81) ----------

#[test]
fn bin2num_strips_zeros() {
	// PUSH4(0x05, 0x00, 0x00, 0x00) OP_BIN2NUM -> [0x05]
	let stack = exec_v2(&[0x04, 0x05, 0x00, 0x00, 0x00, 0x81]).unwrap();
	assert_eq!(stack, vec![vec![0x05]]);
}

#[test]
fn bin2num_empty_returns_empty() {
	// OP_0 OP_BIN2NUM -> []
	let stack = exec_v2(&[0x00, 0x81]).unwrap();
	assert_eq!(stack, vec![Vec::<u8>::new()]);
}

#[test]
fn bin2num_oversized_fails() {
	// 9 bytes of magnitude -> exceeds i64 range -> NumericOverflow
	let mut script = Vec::new();
	script.push(0x4c); // PUSHDATA1
	script.push(10); // 10 bytes
	script.extend_from_slice(&[0x01; 9]); // 9 bytes of 0x01
	script.push(0x00); // last byte (sign=0, no magnitude)
	script.push(0x81); // OP_BIN2NUM
	assert_eq!(exec_v2(&script), Err(ScriptError::NumericOverflow));
}

// ---------- NUM2BIN / BIN2NUM roundtrip ----------

#[test]
fn num2bin_bin2num_roundtrip() {
	// OP_7 OP_4 OP_NUM2BIN OP_BIN2NUM -> [0x07]
	let stack = exec_v2(&[0x57, 0x54, 0x80, 0x81]).unwrap();
	assert_eq!(stack, vec![vec![0x07]]);
}

// ---------- V1 gate tests ----------

#[test]
fn v1_cat_disabled() {
	// OP_0 OP_0 OP_CAT -> DisabledOpcode(0x7e)
	let err = exec_v1(&[0x00, 0x00, 0x7e]).unwrap_err();
	assert_eq!(err, ScriptError::DisabledOpcode(0x7e));
}

#[test]
fn v1_mul_disabled() {
	// OP_1 OP_1 OP_MUL -> DisabledOpcode(0x95)
	let err = exec_v1(&[0x51, 0x51, 0x95]).unwrap_err();
	assert_eq!(err, ScriptError::DisabledOpcode(0x95));
}

#[test]
fn v1_cat_disabled_in_false_branch() {
	// OP_0 OP_IF OP_CAT OP_ENDIF
	// Even inside a non-executing branch, disabled opcodes abort
	let err = exec_v1(&[0x00, 0x63, 0x7e, 0x68]).unwrap_err();
	assert_eq!(err, ScriptError::DisabledOpcode(0x7e));
}

#[test]
fn v1_reversebytes_nop() {
	// OP_5 OP_REVERSEBYTES -> NOP, stack has [0x05]
	let stack = exec_v1(&[0x55, 0xb4]).unwrap();
	assert_eq!(stack, vec![vec![0x05]]);
}

#[test]
fn v1_checkdatasig_invalid() {
	// OP_0 OP_0 OP_0 OP_CHECKDATASIG -> InvalidOpcode(0xba)
	let err = exec_v1(&[0x00, 0x00, 0x00, 0xba]).unwrap_err();
	assert_eq!(err, ScriptError::InvalidOpcode(0xba));
}

// ---- OP_MUL (0x95) ----

#[test]
fn mul_basic() {
	// OP_3 OP_7 OP_MUL -> 21 (0x15)
	let script = [0x53, 0x57, 0x95];
	let stack = exec_v2(&script).unwrap();
	assert_eq!(stack, vec![vec![0x15]]);
}

#[test]
fn mul_zero() {
	// OP_0 OP_7 OP_MUL -> 0
	let script = [0x00, 0x57, 0x95];
	let stack = exec_v2(&script).unwrap();
	assert_eq!(stack, vec![vec![]]);
}

#[test]
fn mul_negative_times_negative() {
	// Push -3 (0x83), Push -2 (0x82), OP_MUL -> 6
	let script = [0x01, 0x83, 0x01, 0x82, 0x95];
	let stack = exec_v2(&script).unwrap();
	assert_eq!(stack, vec![vec![0x06]]);
}

#[test]
fn mul_overflow_fails() {
	// Push a large number * 2 -> overflow
	// Use 0x08 (PUSH8) followed by 8 bytes of i64::MAX, then OP_2 OP_MUL
	let mut script = vec![0x08]; // PUSH8
	// i64::MAX = 0x7fffffffffffffff, but in script number encoding the last byte
	// has MSB as sign. i64::MAX as script number = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f]
	// which is just the LE bytes of 0x7fffffffffffffff
	script.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f]);
	script.push(0x52); // OP_2
	script.push(0x95); // OP_MUL
	assert_eq!(exec_v2(&script), Err(ScriptError::NumericOverflow));
}

// ---- OP_DIV (0x96) ----

#[test]
fn div_basic() {
	// OP_7 OP_2 OP_DIV -> 3
	let script = [0x57, 0x52, 0x96];
	let stack = exec_v2(&script).unwrap();
	assert_eq!(stack, vec![vec![0x03]]);
}

#[test]
fn div_truncates_toward_zero() {
	// -7 / 2 = -3 (truncate toward zero, not -4)
	let script = [0x01, 0x87, 0x52, 0x96];
	let stack = exec_v2(&script).unwrap();
	assert_eq!(stack, vec![vec![0x83]]); // -3
}

#[test]
fn div_by_zero_fails() {
	let script = [0x57, 0x00, 0x96];
	assert_eq!(exec_v2(&script), Err(ScriptError::DivisionByZero));
}

// ---- OP_MOD (0x97) ----

#[test]
fn mod_basic() {
	// OP_7 OP_3 OP_MOD -> 1
	let script = [0x57, 0x53, 0x97];
	let stack = exec_v2(&script).unwrap();
	assert_eq!(stack, vec![vec![0x01]]);
}

#[test]
fn mod_sign_follows_dividend() {
	// -7 % 2 = -1 (sign follows dividend)
	let script = [0x01, 0x87, 0x52, 0x97];
	let stack = exec_v2(&script).unwrap();
	assert_eq!(stack, vec![vec![0x81]]); // -1
}

#[test]
fn mod_by_zero_fails() {
	let script = [0x57, 0x00, 0x97];
	assert_eq!(exec_v2(&script), Err(ScriptError::DivisionByZero));
}

// ---- NUM2BIN / BIN2NUM negative roundtrip ----

#[test]
fn num2bin_bin2num_roundtrip_negative() {
	// Push -7 (0x87), OP_4 OP_NUM2BIN OP_BIN2NUM
	// -7 as 4 bytes = [0x07, 0x00, 0x00, 0x80], BIN2NUM = [0x87] = -7
	let stack = exec_v2(&[0x01, 0x87, 0x54, 0x80, 0x81]).unwrap();
	assert_eq!(stack, vec![vec![0x87]]);
}

#[test]
fn bin2num_negative_value() {
	// PUSH4(0x05, 0x00, 0x00, 0x80) OP_BIN2NUM -> [0x85] = -5
	let stack = exec_v2(&[0x04, 0x05, 0x00, 0x00, 0x80, 0x81]).unwrap();
	assert_eq!(stack, vec![vec![0x85]]);
}

#[test]
fn cat_stack_underflow() {
	// OP_1 OP_CAT -- only one element, need two
	assert_eq!(exec_v2(&[0x51, 0x7e]), Err(ScriptError::StackUnderflow));
}

#[test]
fn split_empty_at_zero() {
	// OP_0 OP_0 OP_SPLIT -> [[], []]
	let stack = exec_v2(&[0x00, 0x00, 0x7f]).unwrap();
	assert_eq!(stack, vec![Vec::<u8>::new(), Vec::<u8>::new()]);
}

#[test]
fn num2bin_exact_fit() {
	// OP_5 OP_1 OP_NUM2BIN -> [0x05] (5 fits exactly in 1 byte)
	let stack = exec_v2(&[0x55, 0x51, 0x80]).unwrap();
	assert_eq!(stack, vec![vec![0x05]]);
}

#[test]
fn div_negative_by_negative() {
	// -7 / -2 = 3 (truncate toward zero)
	let stack = exec_v2(&[0x01, 0x87, 0x01, 0x82, 0x96]).unwrap();
	assert_eq!(stack, vec![vec![0x03]]);
}

#[test]
fn mod_negative_divisor() {
	// 7 % -3 = 1 (sign follows dividend, dividend is positive)
	let stack = exec_v2(&[0x57, 0x01, 0x83, 0x97]).unwrap();
	assert_eq!(stack, vec![vec![0x01]]);
}
