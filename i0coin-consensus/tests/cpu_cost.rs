// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::unwrap_used)]

use i0coin_consensus::script::cpu_cost::opcode_cost;
use i0coin_consensus::script::engine::OutputType;

#[test]
fn basic_ops_cost_1() {
	assert_eq!(opcode_cost(0x00, OutputType::Ecdsa), 1); // OP_0
	assert_eq!(opcode_cost(0x01, OutputType::Ecdsa), 1); // PUSH1
	assert_eq!(opcode_cost(0x4b, OutputType::Ecdsa), 1); // PUSH75
	assert_eq!(opcode_cost(0x4c, OutputType::Ecdsa), 1); // PUSHDATA1
	assert_eq!(opcode_cost(0x51, OutputType::Ecdsa), 1); // OP_1
	assert_eq!(opcode_cost(0x76, OutputType::Ecdsa), 1); // OP_DUP
	assert_eq!(opcode_cost(0x75, OutputType::Ecdsa), 1); // OP_DROP
	assert_eq!(opcode_cost(0x93, OutputType::Ecdsa), 1); // OP_ADD
	assert_eq!(opcode_cost(0x95, OutputType::Ecdsa), 1); // OP_MUL
	assert_eq!(opcode_cost(0x7e, OutputType::Ecdsa), 1); // OP_CAT
	assert_eq!(opcode_cost(0x63, OutputType::Ecdsa), 1); // OP_IF
	assert_eq!(opcode_cost(0x69, OutputType::Ecdsa), 1); // OP_VERIFY
	assert_eq!(opcode_cost(0x87, OutputType::Ecdsa), 1); // OP_EQUAL
	assert_eq!(opcode_cost(0x6a, OutputType::Ecdsa), 1); // OP_RETURN
}

#[test]
fn hash_ops_cost_2() {
	assert_eq!(opcode_cost(0xa8, OutputType::Ecdsa), 2); // OP_SHA256
	assert_eq!(opcode_cost(0xa9, OutputType::Ecdsa), 2); // OP_HASH160
	assert_eq!(opcode_cost(0xaa, OutputType::Ecdsa), 2); // OP_HASH256
	assert_eq!(opcode_cost(0xa6, OutputType::Ecdsa), 2); // OP_RIPEMD160
	assert_eq!(opcode_cost(0xa7, OutputType::Ecdsa), 2); // OP_SHA1
	assert_eq!(opcode_cost(0xb3, OutputType::Ecdsa), 2); // OP_BLAKE3
	assert_eq!(opcode_cost(0xb5, OutputType::Ecdsa), 2); // OP_SIGHASH
}

#[test]
fn checksig_cost_depends_on_output_type() {
	assert_eq!(opcode_cost(0xac, OutputType::Ecdsa), 50);
	assert_eq!(opcode_cost(0xac, OutputType::Schnorr), 30);
	assert_eq!(opcode_cost(0xad, OutputType::Ecdsa), 50);
	assert_eq!(opcode_cost(0xad, OutputType::Schnorr), 30);
}

#[test]
fn checkdatasig_cost_depends_on_output_type() {
	assert_eq!(opcode_cost(0xba, OutputType::Ecdsa), 50);
	assert_eq!(opcode_cost(0xba, OutputType::Schnorr), 30);
	assert_eq!(opcode_cost(0xbb, OutputType::Ecdsa), 50);
	assert_eq!(opcode_cost(0xbb, OutputType::Schnorr), 30);
}

#[test]
fn checkmultisig_per_key_cost() {
	assert_eq!(opcode_cost(0xae, OutputType::Ecdsa), 50);
	assert_eq!(opcode_cost(0xaf, OutputType::Ecdsa), 50);
}

use i0coin_consensus::script::engine::Engine;
use i0coin_consensus::script::rules::V2Rules;
use i0coin_consensus::script::verify::verify_script_with_cost;
use i0coin_consensus::types::hash::Hash256;
use i0coin_consensus::types::transaction::{OutPoint, Transaction, TxIn, TxOut};

#[test]
fn engine_accumulates_basic_ops() {
	// OP_1 OP_2 OP_ADD: 3 basic ops = cost 3
	let mut engine = Engine::<V2Rules>::new(&[0x51, 0x52, 0x93]);
	engine.execute().unwrap();
	assert_eq!(engine.cpu_cost(), 3);
}

#[test]
fn engine_accumulates_hash_ops() {
	// OP_1 OP_SHA256: 1 basic + 1 hash(2) = 3
	let mut engine = Engine::<V2Rules>::new(&[0x51, 0xa8]);
	engine.execute().unwrap();
	assert_eq!(engine.cpu_cost(), 3);
}

#[test]
fn engine_accumulates_on_abort() {
	// OP_1 OP_SHA256 OP_RETURN: 1 + 2 + 1 = 4 (includes the abort opcode)
	let mut engine = Engine::<V2Rules>::new(&[0x51, 0xa8, 0x6a]);
	let _ = engine.execute();
	assert_eq!(engine.cpu_cost(), 4);
}

#[test]
fn engine_cost_zero_for_empty_script() {
	let mut engine = Engine::<V2Rules>::new(&[]);
	engine.execute().unwrap();
	assert_eq!(engine.cpu_cost(), 0);
}

#[test]
fn engine_skipped_branch_no_cost() {
	// OP_0 OP_IF OP_SHA256 OP_ENDIF OP_1
	// SHA256 and OP_ENDIF are in the false branch (not executing), no cost
	// Executed: OP_0(1) + OP_IF(1) + OP_1(1) = 3
	let mut engine = Engine::<V2Rules>::new(&[0x00, 0x63, 0xa8, 0x68, 0x51]);
	engine.execute().unwrap();
	assert_eq!(engine.cpu_cost(), 3);
}

#[test]
fn verify_with_cost_basic_script() {
	// Simple OP_1 script: scriptSig empty, scriptPubKey = OP_1 (0x51)
	// Cost: scriptSig(0) + scriptPubKey(1 for OP_1) = 1
	let tx = Transaction::v1(
		1,
		vec![TxIn {
			prev_output: OutPoint {
				txid: Hash256::from_bytes([0xaa; 32]),
				index: 0,
			},
			script_sig: vec![],
			sequence: 0xFFFF_FFFF,
		}],
		vec![TxOut {
			value: 100,
			output_type: 0,
			script_pubkey: vec![],
		}],
		0,
	);
	let cost = verify_script_with_cost::<V2Rules>(&[], &[0x51], &tx, 0, OutputType::Ecdsa, None).unwrap();
	assert_eq!(cost, 1);
}

#[test]
fn verify_with_cost_multi_phase() {
	// scriptSig: OP_2 (cost 1)
	// scriptPubKey: OP_3 OP_ADD OP_5 OP_EQUAL (cost 4)
	// Total: 1 + 4 = 5
	let tx = Transaction::v1(
		1,
		vec![TxIn {
			prev_output: OutPoint {
				txid: Hash256::from_bytes([0xaa; 32]),
				index: 0,
			},
			script_sig: vec![0x52], // OP_2
			sequence: 0xFFFF_FFFF,
		}],
		vec![TxOut {
			value: 100,
			output_type: 0,
			script_pubkey: vec![],
		}],
		0,
	);
	let cost = verify_script_with_cost::<V2Rules>(
		&[0x52],                   // OP_2
		&[0x53, 0x93, 0x55, 0x87], // OP_3 OP_ADD OP_5 OP_EQUAL
		&tx,
		0,
		OutputType::Ecdsa,
		None,
	)
	.unwrap();
	assert_eq!(cost, 5); // 1 (scriptSig) + 4 (scriptPubKey)
}
