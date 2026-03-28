// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

use i0coin_consensus::script::engine::Engine;
use i0coin_consensus::script::rules::{V1Rules, V2Rules};

#[test]
fn op_blake3_empty_input() {
	// OP_0 OP_BLAKE3
	let script = vec![0x00, 0xb3];
	let mut engine = Engine::<V2Rules>::new(&script);
	let stack = engine.execute().unwrap();
	assert_eq!(stack.len(), 1);
	let expected = blake3::hash(b"");
	assert_eq!(stack[0], expected.as_bytes().to_vec());
}

#[test]
fn op_blake3_one_byte() {
	// PUSH(1) 0x42 OP_BLAKE3
	let script = vec![0x01, 0x42, 0xb3];
	let mut engine = Engine::<V2Rules>::new(&script);
	let stack = engine.execute().unwrap();
	assert_eq!(stack.len(), 1);
	let expected = blake3::hash(&[0x42]);
	assert_eq!(stack[0], expected.as_bytes().to_vec());
}

#[test]
fn op_blake3_output_32_bytes() {
	// OP_0 OP_BLAKE3
	let script = vec![0x00, 0xb3];
	let mut engine = Engine::<V2Rules>::new(&script);
	let stack = engine.execute().unwrap();
	assert_eq!(stack[0].len(), 32);
}

#[test]
fn op_blake3_max_push_size() {
	// 520 bytes input via OP_PUSHDATA2
	let input = vec![0xab; 520];
	let mut script = vec![0x4d]; // OP_PUSHDATA2
	script.extend_from_slice(&520u16.to_le_bytes());
	script.extend_from_slice(&input);
	script.push(0xb3); // OP_BLAKE3
	let mut engine = Engine::<V2Rules>::new(&script);
	let stack = engine.execute().unwrap();
	assert_eq!(stack.len(), 1);
	let expected = blake3::hash(&input);
	assert_eq!(stack[0], expected.as_bytes().to_vec());
}

#[test]
fn op_blake3_double() {
	// OP_0 OP_BLAKE3 OP_BLAKE3 -> BLAKE3(BLAKE3(empty))
	let script = vec![0x00, 0xb3, 0xb3];
	let mut engine = Engine::<V2Rules>::new(&script);
	let stack = engine.execute().unwrap();
	assert_eq!(stack.len(), 1);
	let first = blake3::hash(b"");
	let expected = blake3::hash(first.as_bytes());
	assert_eq!(stack[0], expected.as_bytes().to_vec());
}

#[test]
fn op_blake3_v1_is_nop() {
	// Under V1Rules, 0xb3 is NOP4 -- does nothing, doesn't fail
	// OP_1 0xb3 -> stack has 1 element
	let script = vec![0x51, 0xb3];
	let mut engine = Engine::<V1Rules>::new(&script);
	let stack = engine.execute().unwrap();
	assert_eq!(stack.len(), 1);
	assert_eq!(stack[0], vec![0x01]);
}

/// `OP_BLAKE3` on empty stack under `V2Rules` fails with `StackUnderflow`
#[test]
fn op_blake3_v2_empty_stack_fails() {
	let script = vec![0xb3];
	let mut engine = Engine::<V2Rules>::new(&script);
	let result = engine.execute();
	assert_eq!(result, Err(i0coin_consensus::script::ScriptError::StackUnderflow));
}
