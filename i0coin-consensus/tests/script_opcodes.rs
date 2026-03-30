// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::unwrap_used)]

use i0coin_consensus::script::opcodes::Opcode;

#[test]
fn parse_known_opcodes() {
	assert_eq!(Opcode::from(0x00), Opcode::Op0);
	assert_eq!(Opcode::from(0x76), Opcode::OpDup);
	assert_eq!(Opcode::from(0xa9), Opcode::OpHash160);
	assert_eq!(Opcode::from(0x88), Opcode::OpEqualVerify);
	assert_eq!(Opcode::from(0xac), Opcode::OpCheckSig);
	assert_eq!(Opcode::from(0x6a), Opcode::OpReturn);
}

#[test]
fn parse_push_data_bytes() {
	assert_eq!(Opcode::from(0x01), Opcode::PushBytes(1));
	assert_eq!(Opcode::from(0x4b), Opcode::PushBytes(75));
}

#[test]
fn parse_op_n_values() {
	assert_eq!(Opcode::from(0x51), Opcode::OpN(1));
	assert_eq!(Opcode::from(0x60), Opcode::OpN(16));
}

#[test]
fn disabled_opcodes_identified() {
	// Permanently disabled opcodes use Disabled(u8) variant
	assert!(Opcode::from(0x83).is_disabled()); // OP_2MUL (permanently disabled)
	assert!(Opcode::from(0x8d).is_disabled()); // OP_INVERT (permanently disabled)
	assert!(!Opcode::from(0x76).is_disabled()); // OP_DUP should not be disabled
}

#[test]
fn reactivated_opcodes_identified() {
	// Reactivated opcodes (ex-Disabled) have named variants and return true for is_reactivated()
	assert!(Opcode::from(0x7e).is_reactivated()); // OP_CAT
	assert!(Opcode::from(0x95).is_reactivated()); // OP_MUL
	assert!(!Opcode::from(0x76).is_reactivated()); // OP_DUP is not reactivated
	assert!(!Opcode::from(0x83).is_reactivated()); // permanently disabled is not reactivated
	// Native V2 opcodes (ex-NOP/ex-Invalid) are NOT in the reactivated set --
	// they use NOP or InvalidOpcode fallback under V1, not the abort-in-false-branch rule
	assert!(!Opcode::from(0xba).is_reactivated()); // OP_CHECKDATASIG (ex-Invalid, separate fallback)
	assert!(!Opcode::from(0xb4).is_reactivated()); // OP_REVERSEBYTES (ex-NOP, separate fallback)
}
