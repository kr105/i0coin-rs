// SPDX-License-Identifier: Apache-2.0

#![allow(
	clippy::unwrap_used,
	clippy::indexing_slicing,
	clippy::arithmetic_side_effects,
	clippy::cast_possible_truncation
)]

mod common;

use i0coin_consensus::script::ScriptError;
use i0coin_consensus::script::engine::OutputType;
use i0coin_consensus::script::rules::{V1Rules, V2Rules};
use i0coin_consensus::script::verify::{is_p2sh_for_rules, verify_script};

use common::make_tx;

/// Build a V1 P2SH pattern: `OP_HASH160` PUSH(20) <20 bytes> `OP_EQUAL` (23 bytes)
fn v1_p2sh_script() -> Vec<u8> {
	let mut script = vec![0xa9, 0x14]; // OP_HASH160, PUSH(20)
	script.extend_from_slice(&[0xab; 20]); // 20-byte hash
	script.push(0x87); // OP_EQUAL
	assert_eq!(script.len(), 23);
	script
}

/// Build a V2 P2SH pattern: `OP_BLAKE3` PUSH(32) <32 bytes> `OP_EQUAL` (35 bytes)
fn v2_p2sh_script() -> Vec<u8> {
	let mut script = vec![0xb3, 0x20]; // OP_BLAKE3, PUSH(32)
	script.extend_from_slice(&[0xcd; 32]); // 32-byte hash
	script.push(0x87); // OP_EQUAL
	assert_eq!(script.len(), 35);
	script
}

/// Build a V2 P2SH scriptPubKey for a given redeem script
///
/// Computes `BLAKE3(redeem_script)` and wraps it in `OP_BLAKE3` PUSH(32) <hash> `OP_EQUAL`
fn v2_p2sh_script_for_redeem(redeem_script: &[u8]) -> Vec<u8> {
	let hash = blake3::hash(redeem_script);
	let mut script = vec![0xb3, 0x20]; // OP_BLAKE3, PUSH(32)
	script.extend_from_slice(hash.as_bytes());
	script.push(0x87); // OP_EQUAL
	script
}

/// Build a V1 P2SH scriptPubKey for a given redeem script
///
/// Computes `RIPEMD160(SHA256(redeem_script))` and wraps it in
/// `OP_HASH160` PUSH(20) <hash> `OP_EQUAL`
fn v1_p2sh_script_for_redeem(redeem_script: &[u8]) -> Vec<u8> {
	use ripemd::Ripemd160;
	use sha2::{Digest, Sha256};
	let sha = Sha256::digest(redeem_script);
	let hash = Ripemd160::digest(sha);
	let mut script = vec![0xa9, 0x14]; // OP_HASH160, PUSH(20)
	script.extend_from_slice(&hash);
	script.push(0x87); // OP_EQUAL
	script
}

/// Build a push-only scriptSig that pushes the given redeem script
fn push_redeem_script_sig(redeem_script: &[u8]) -> Vec<u8> {
	let len = redeem_script.len();
	assert!(len <= 75, "test helper only supports OP_PUSHBYTES_1..75");
	let mut sig = vec![len as u8];
	sig.extend_from_slice(redeem_script);
	sig
}

#[test]
fn is_p2sh_v1_pattern_matches_v1_rules() {
	let script = v1_p2sh_script();
	assert!(is_p2sh_for_rules::<V1Rules>(&script));
}

#[test]
fn is_p2sh_v1_pattern_no_match_v2_rules() {
	let script = v1_p2sh_script();
	assert!(!is_p2sh_for_rules::<V2Rules>(&script));
}

#[test]
fn is_p2sh_v2_pattern_matches_v2_rules() {
	let script = v2_p2sh_script();
	assert!(is_p2sh_for_rules::<V2Rules>(&script));
}

#[test]
fn is_p2sh_v2_pattern_no_match_v1_rules() {
	let script = v2_p2sh_script();
	assert!(!is_p2sh_for_rules::<V1Rules>(&script));
}

#[test]
fn is_p2sh_v2_wrong_length_short() {
	// 34 bytes: OP_BLAKE3 PUSH(32) <31 bytes> OP_EQUAL
	let mut script = vec![0xb3, 0x20];
	script.extend_from_slice(&[0xcd; 31]);
	script.push(0x87);
	assert_eq!(script.len(), 34);
	assert!(!is_p2sh_for_rules::<V2Rules>(&script));
}

#[test]
fn is_p2sh_v2_wrong_length_long() {
	// 36 bytes: OP_BLAKE3 PUSH(32) <33 bytes> OP_EQUAL
	let mut script = vec![0xb3, 0x20];
	script.extend_from_slice(&[0xcd; 33]);
	script.push(0x87);
	assert_eq!(script.len(), 36);
	assert!(!is_p2sh_for_rules::<V2Rules>(&script));
}

#[test]
fn is_p2sh_v2_wrong_first_byte() {
	// OP_HASH160 instead of OP_BLAKE3
	let mut script = vec![0xa9, 0x20];
	script.extend_from_slice(&[0xcd; 32]);
	script.push(0x87);
	assert_eq!(script.len(), 35);
	assert!(!is_p2sh_for_rules::<V2Rules>(&script));
}

#[test]
fn is_p2sh_v2_wrong_last_byte() {
	// OP_EQUALVERIFY (0x88) instead of OP_EQUAL (0x87)
	let mut script = vec![0xb3, 0x20];
	script.extend_from_slice(&[0xcd; 32]);
	script.push(0x88);
	assert_eq!(script.len(), 35);
	assert!(!is_p2sh_for_rules::<V2Rules>(&script));
}

// --- P2SH execution tests ---

#[test]
fn p2sh_v2_simple_script() {
	// Redeem script is just OP_1 (0x51) -- always succeeds
	let redeem_script = vec![0x51]; // OP_1
	let script_pubkey = v2_p2sh_script_for_redeem(&redeem_script);
	let script_sig = push_redeem_script_sig(&redeem_script);
	let tx = make_tx();

	let result = verify_script::<V2Rules>(&script_sig, &script_pubkey, &tx, 0, OutputType::Ecdsa, None);
	assert!(
		result.is_ok(),
		"P2SH v2 with OP_1 redeem script should pass: {result:?}"
	);
}

#[test]
fn p2sh_v2_non_push_only_fails() {
	// scriptSig with a non-push opcode should trigger InvalidRedeemScript
	// Use OP_1 OP_DROP <push redeem> so the scriptSig executes successfully
	// (OP_1 pushes 1, OP_DROP removes it, then we push the redeem script)
	// but is_push_only rejects OP_DROP (0x75)
	let redeem_script = vec![0x51]; // OP_1
	let script_pubkey = v2_p2sh_script_for_redeem(&redeem_script);

	let mut script_sig = vec![0x51, 0x75]; // OP_1, OP_DROP
	script_sig.push(redeem_script.len() as u8);
	script_sig.extend_from_slice(&redeem_script);

	let tx = make_tx();
	let result = verify_script::<V2Rules>(&script_sig, &script_pubkey, &tx, 0, OutputType::Ecdsa, None);
	assert_eq!(result, Err(ScriptError::InvalidRedeemScript));
}

#[test]
fn p2sh_v1_regression() {
	// V1 P2SH with OP_1 redeem script under V1Rules -- must still work
	let redeem_script = vec![0x51]; // OP_1
	let script_pubkey = v1_p2sh_script_for_redeem(&redeem_script);
	let script_sig = push_redeem_script_sig(&redeem_script);
	let tx = make_tx();

	let result = verify_script::<V1Rules>(&script_sig, &script_pubkey, &tx, 0, OutputType::Ecdsa, None);
	assert!(
		result.is_ok(),
		"V1 P2SH with OP_1 redeem script should pass: {result:?}"
	);
}

#[test]
fn p2sh_v2_empty_redeem_fails() {
	// Empty redeem script -> stack has no truthy top after execution
	let redeem_script: Vec<u8> = vec![];
	let script_pubkey = v2_p2sh_script_for_redeem(&redeem_script);

	// scriptSig: push empty bytes (OP_0 = 0x00)
	let script_sig = vec![0x00]; // OP_0 pushes empty

	let tx = make_tx();
	let result = verify_script::<V2Rules>(&script_sig, &script_pubkey, &tx, 0, OutputType::Ecdsa, None);
	assert_eq!(result, Err(ScriptError::FalseReturned));
}
