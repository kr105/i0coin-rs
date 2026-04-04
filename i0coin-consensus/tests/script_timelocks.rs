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
use i0coin_consensus::types::hash::Hash256;
use i0coin_consensus::types::transaction::{OutPoint, Transaction, TxIn, TxOut};

/// Build a V2 tx with the given locktime and input sequences
fn make_locktime_tx(locktime: u32, sequences: &[u32]) -> Transaction {
	Transaction::v2(
		sequences
			.iter()
			.map(|&seq| TxIn {
				prev_output: OutPoint {
					txid: Hash256::from_bytes([0xaa; 32]),
					index: 0,
				},
				script_sig: vec![],
				sequence: seq,
			})
			.collect(),
		vec![TxOut {
			value: 49_0000_0000,
			output_type: 0,
			script_pubkey: vec![],
		}],
		locktime,
	)
}

/// Encode an i64 as a script number (little-endian with sign bit)
fn encode_script_number(value: i64) -> Vec<u8> {
	if value == 0 {
		return Vec::new();
	}
	let negative = value < 0;
	let mut abs_value = value.unsigned_abs();
	let mut result = Vec::new();
	while abs_value > 0 {
		result.push((abs_value & 0xff) as u8);
		abs_value >>= 8;
	}
	if result.last().unwrap() & 0x80 != 0 {
		result.push(if negative { 0x80 } else { 0x00 });
	} else if negative {
		let last = result.len() - 1;
		result[last] |= 0x80;
	}
	result
}

/// Build a script that pushes a script number then executes CLTV
fn cltv_script(value: i64) -> Vec<u8> {
	let num = encode_script_number(value);
	let mut script = Vec::new();
	if num.is_empty() {
		script.push(0x00); // OP_0
	} else if num.len() == 1 && num[0] >= 1 && num[0] <= 16 {
		script.push(0x50 + num[0]); // OP_1..OP_16
	} else {
		script.push(num.len() as u8); // push N bytes
		script.extend_from_slice(&num);
	}
	script.push(0xb1); // OP_CHECKLOCKTIMEVERIFY
	script
}

/// Build a script that pushes a script number then executes CSV
fn csv_script(value: i64) -> Vec<u8> {
	let num = encode_script_number(value);
	let mut script = Vec::new();
	if num.is_empty() {
		script.push(0x00); // OP_0
	} else if num.len() == 1 && num[0] >= 1 && num[0] <= 16 {
		script.push(0x50 + num[0]); // OP_1..OP_16
	} else {
		script.push(num.len() as u8); // push N bytes
		script.extend_from_slice(&num);
	}
	script.push(0xb2); // OP_CHECKSEQUENCEVERIFY
	script
}

/// Push a raw u32 onto the script as a 4-byte push
fn csv_script_raw(value: u32) -> Vec<u8> {
	let bytes = value.to_le_bytes();
	let mut script = Vec::new();
	script.push(0x04); // push 4 bytes
	script.extend_from_slice(&bytes);
	script.push(0xb2); // OP_CHECKSEQUENCEVERIFY
	script
}

/// Push a raw byte vector then execute CSV
fn csv_script_bytes(bytes: &[u8]) -> Vec<u8> {
	let mut script = Vec::new();
	script.push(bytes.len() as u8);
	script.extend_from_slice(bytes);
	script.push(0xb2);
	script
}

fn run_cltv(script: &[u8], locktime: u32, sequence: u32) -> Result<Vec<Vec<u8>>, ScriptError> {
	let tx = make_locktime_tx(locktime, &[sequence]);
	let sig_ctx = SignatureContext {
		tx: &tx,
		input_idx: 0,
		output_type: OutputType::Ecdsa,
		sighash_ctx: None,
	};
	let mut engine = Engine::<V2Rules>::with_sig_context(script, sig_ctx);
	engine.execute()
}

fn run_csv(script: &[u8], sequence: u32) -> Result<Vec<Vec<u8>>, ScriptError> {
	let tx = make_locktime_tx(0, &[sequence]);
	let sig_ctx = SignatureContext {
		tx: &tx,
		input_idx: 0,
		output_type: OutputType::Ecdsa,
		sighash_ctx: None,
	};
	let mut engine = Engine::<V2Rules>::with_sig_context(script, sig_ctx);
	engine.execute()
}

// ---------------------------------------------------------------------------
// CLTV tests
// ---------------------------------------------------------------------------

#[test]
fn cltv_passes_when_locktime_gte_stack_value() {
	// locktime=100, stack=100, sequence != 0xFFFFFFFF (locktime active)
	let script = cltv_script(100);
	let stack = run_cltv(&script, 100, 0).unwrap();
	// Value stays on stack (peek, not pop)
	assert_eq!(stack.len(), 1);
}

#[test]
fn cltv_passes_when_locktime_greater_than_stack_value() {
	let script = cltv_script(50);
	let stack = run_cltv(&script, 100, 0).unwrap();
	assert_eq!(stack.len(), 1);
}

#[test]
fn cltv_fails_when_locktime_less_than_stack_value() {
	let script = cltv_script(100);
	let err = run_cltv(&script, 99, 0).unwrap_err();
	assert_eq!(err, ScriptError::UnsatisfiedLocktime);
}

#[test]
fn cltv_fails_when_stack_value_negative() {
	let script = cltv_script(-1);
	let err = run_cltv(&script, 100, 0).unwrap_err();
	assert_eq!(err, ScriptError::NegativeLocktime);
}

#[test]
fn cltv_fails_when_locktime_disabled() {
	// All sequences 0xFFFFFFFF means locktime is disabled
	let script = cltv_script(0);
	let err = run_cltv(&script, 0, 0xFFFF_FFFF).unwrap_err();
	assert_eq!(err, ScriptError::UnsatisfiedLocktime);
}

#[test]
fn cltv_fails_on_empty_stack() {
	let script = vec![0xb1]; // just OP_CHECKLOCKTIMEVERIFY, nothing on stack
	let err = run_cltv(&script, 100, 0).unwrap_err();
	assert_eq!(err, ScriptError::StackUnderflow);
}

#[test]
fn cltv_is_nop_under_v1() {
	// Under V1Rules, CLTV is treated as NOP
	let script = cltv_script(100);
	let tx = make_locktime_tx(0, &[0xFFFF_FFFF]); // locktime disabled, would fail under V2
	let sig_ctx = SignatureContext {
		tx: &tx,
		input_idx: 0,
		output_type: OutputType::Ecdsa,
		sighash_ctx: None,
	};
	let mut engine = Engine::<V1Rules>::with_sig_context(&script, sig_ctx);
	let stack = engine.execute().unwrap();
	// Value still on stack, no error
	assert_eq!(stack.len(), 1);
}

#[test]
fn cltv_leaves_value_on_stack() {
	let script = cltv_script(42);
	let stack = run_cltv(&script, 100, 0).unwrap();
	assert_eq!(stack.len(), 1);
	assert_eq!(stack[0], encode_script_number(42));
}

#[test]
fn cltv_zero_locktime_zero_stack() {
	// Both 0: 0 < 0 is false, so passes
	let script = cltv_script(0);
	let stack = run_cltv(&script, 0, 0).unwrap();
	assert_eq!(stack.len(), 1);
}

// ---------------------------------------------------------------------------
// CSV tests
// ---------------------------------------------------------------------------

#[test]
fn csv_passes_when_input_lock_gte_stack_value() {
	// input sequence = 10 (relative lock 10), stack = 10
	let script = csv_script(10);
	let stack = run_csv(&script, 10).unwrap();
	assert_eq!(stack.len(), 1);
}

#[test]
fn csv_passes_when_input_lock_greater_than_stack() {
	let script = csv_script(5);
	let stack = run_csv(&script, 10).unwrap();
	assert_eq!(stack.len(), 1);
}

#[test]
fn csv_fails_when_input_lock_less_than_stack() {
	let script = csv_script(10);
	let err = run_csv(&script, 5).unwrap_err();
	assert_eq!(err, ScriptError::UnsatisfiedLocktime);
}

#[test]
fn csv_fails_when_stack_value_negative() {
	let script = csv_script(-1);
	let err = run_csv(&script, 10).unwrap_err();
	assert_eq!(err, ScriptError::NegativeLocktime);
}

#[test]
fn csv_rejects_five_byte_stack_number() {
	// CSV operands are decoded as script numbers and remain limited to 4 bytes.
	let script = csv_script_bytes(&[0x00, 0x00, 0x00, 0x00, 0x01]);
	let err = run_csv(&script, 0).unwrap_err();
	assert_eq!(err, ScriptError::NumericOverflow);
}

#[test]
fn csv_fails_when_input_disabled_but_stack_requires() {
	// Input sequence has bit 31 set (disabled), stack requires lock
	let script = csv_script(10);
	let err = run_csv(&script, 0x8000_000A).unwrap_err();
	assert_eq!(err, ScriptError::UnsatisfiedLocktime);
}

#[test]
fn csv_fails_when_stack_has_reserved_bits() {
	// Stack value has bits 16-30 set (reserved)
	let script = csv_script_raw(0x0001_0005); // bit 16 set + lock of 5
	let err = run_csv(&script, 10).unwrap_err();
	assert_eq!(err, ScriptError::UnsatisfiedLocktime);
}

#[test]
fn csv_fails_on_empty_stack() {
	let script = vec![0xb2]; // just OP_CHECKSEQUENCEVERIFY
	let err = run_csv(&script, 10).unwrap_err();
	assert_eq!(err, ScriptError::StackUnderflow);
}

#[test]
fn csv_is_nop_under_v1() {
	let script = csv_script(10);
	let tx = make_locktime_tx(0, &[0]); // would fail under V2 (0 < 10)
	let sig_ctx = SignatureContext {
		tx: &tx,
		input_idx: 0,
		output_type: OutputType::Ecdsa,
		sighash_ctx: None,
	};
	let mut engine = Engine::<V1Rules>::with_sig_context(&script, sig_ctx);
	let stack = engine.execute().unwrap();
	assert_eq!(stack.len(), 1);
}

#[test]
fn csv_leaves_value_on_stack() {
	let script = csv_script(3);
	let stack = run_csv(&script, 5).unwrap();
	assert_eq!(stack.len(), 1);
	assert_eq!(stack[0], encode_script_number(3));
}

#[test]
fn csv_zero_relative_lock_always_passes() {
	// stack=0, input sequence=0 -> 0 >= 0, passes
	let script = csv_script(0);
	let stack = run_csv(&script, 0).unwrap();
	assert_eq!(stack.len(), 1);
}

// ---------------------------------------------------------------------------
// CLTV type-mixing tests
// ---------------------------------------------------------------------------

#[test]
fn cltv_type_mismatch_height_stack_time_locktime() {
	// V2 rejects time-based locktimes entirely
	let script = cltv_script(100);
	let err = run_cltv(&script, 500_000_000, 0).unwrap_err();
	assert_eq!(err, ScriptError::TimeBasedLocktimeUnsupported);
}

#[test]
fn cltv_type_mismatch_time_stack_height_locktime() {
	// Time-based CLTV operands are not supported in V2
	let script = cltv_script(500_000_000);
	let err = run_cltv(&script, 100, 0).unwrap_err();
	assert_eq!(err, ScriptError::TimeBasedLocktimeUnsupported);
}

#[test]
fn cltv_rejects_time_based_locktime_even_when_both_operands_match() {
	let script = cltv_script(500_000_000);
	let err = run_cltv(&script, 500_000_001, 0).unwrap_err();
	assert_eq!(err, ScriptError::TimeBasedLocktimeUnsupported);
}

#[test]
fn cltv_rejects_time_based_locktime_at_upper_boundary() {
	// 0x7FFFFFFF is the largest 4-byte script number and is still time-based.
	let script = cltv_script(0x7FFF_FFFF);
	let err = run_cltv(&script, 0xFFFF_FFFF, 0).unwrap_err();
	assert_eq!(err, ScriptError::TimeBasedLocktimeUnsupported);
}

#[test]
fn cltv_at_threshold_boundary() {
	// Threshold itself is time-based and therefore rejected in V2
	let script = cltv_script(499_999_999);
	let err = run_cltv(&script, 500_000_000, 0).unwrap_err();
	assert_eq!(err, ScriptError::TimeBasedLocktimeUnsupported);
}
