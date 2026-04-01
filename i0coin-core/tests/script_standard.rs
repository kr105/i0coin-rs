// SPDX-License-Identifier: Apache-2.0

#![allow(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::arithmetic_side_effects
)]

use i0coin_core::script_standard::{self, ScriptType};

// === V1 classification tests ===

#[test]
fn classify_v1_p2pkh() {
	// OP_DUP OP_HASH160 PUSH20 <20 bytes> OP_EQUALVERIFY OP_CHECKSIG
	let script = hex("76a91489abcdefabbaabbaabbaabbaabbaabbaabbaabba88ac");
	let result = script_standard::classify(&script, 0);
	assert_eq!(result.script_type, ScriptType::PubKeyHash);
	assert_eq!(result.req_sigs, 1);
	assert_eq!(result.addresses.len(), 1);
	// i0coin P2PKH addresses start with 'j' (version byte 105 = 0x69)
	assert!(
		result.addresses[0].starts_with('j'),
		"P2PKH address should start with 'j'"
	);
}

#[test]
fn classify_v1_p2sh() {
	// OP_HASH160 PUSH20 <20 bytes> OP_EQUAL
	let script = hex("a91489abcdefabbaabbaabbaabbaabbaabbaabbaabba87");
	let result = script_standard::classify(&script, 0);
	assert_eq!(result.script_type, ScriptType::ScriptHash);
	assert_eq!(result.req_sigs, 1);
	assert_eq!(result.addresses.len(), 1);
	// i0coin P2SH version byte is 5, same as Bitcoin, addresses start with '3'
	assert!(
		result.addresses[0].starts_with('3'),
		"P2SH address should start with '3'"
	);
}

#[test]
fn classify_p2pk_compressed() {
	// PUSH33 <33-byte compressed pubkey> OP_CHECKSIG
	let mut script = vec![0x21]; // push 33 bytes
	script.push(0x02);
	script.extend_from_slice(&[0xab; 32]);
	script.push(0xac); // OP_CHECKSIG
	assert_eq!(script.len(), 35);

	let result = script_standard::classify(&script, 0);
	assert_eq!(result.script_type, ScriptType::PubKey);
	assert_eq!(result.req_sigs, 1);
	assert_eq!(result.addresses.len(), 1);
}

#[test]
fn classify_p2pk_uncompressed() {
	// PUSH65 <65-byte uncompressed pubkey> OP_CHECKSIG
	let mut script = vec![0x41]; // push 65 bytes
	script.push(0x04);
	script.extend_from_slice(&[0xab; 64]);
	script.push(0xac); // OP_CHECKSIG
	assert_eq!(script.len(), 67);

	let result = script_standard::classify(&script, 0);
	assert_eq!(result.script_type, ScriptType::PubKey);
	assert_eq!(result.req_sigs, 1);
	assert_eq!(result.addresses.len(), 1);
}

#[test]
fn classify_nulldata() {
	// OP_RETURN <data>
	let script = hex("6a0461626364");
	let result = script_standard::classify(&script, 0);
	assert_eq!(result.script_type, ScriptType::NullData);
	assert_eq!(result.req_sigs, 0);
	assert!(result.addresses.is_empty());
}

#[test]
fn classify_nonstandard() {
	let script = hex("0102030405");
	let result = script_standard::classify(&script, 0);
	assert_eq!(result.script_type, ScriptType::NonStandard);
	assert_eq!(result.req_sigs, 0);
	assert!(result.addresses.is_empty());
}

#[test]
fn classify_empty() {
	let result = script_standard::classify(&[], 0);
	assert_eq!(result.script_type, ScriptType::NonStandard);
}

#[test]
fn classify_multisig_1of2() {
	// OP_1 <compressed pubkey1> <compressed pubkey2> OP_2 OP_CHECKMULTISIG
	let mut script = vec![0x51]; // OP_1

	script.push(0x21); // push 33
	script.push(0x02);
	script.extend_from_slice(&[0x11; 32]);

	script.push(0x21); // push 33
	script.push(0x03);
	script.extend_from_slice(&[0x22; 32]);

	script.push(0x52); // OP_2
	script.push(0xae); // OP_CHECKMULTISIG

	let result = script_standard::classify(&script, 0);
	assert_eq!(result.script_type, ScriptType::Multisig);
	assert_eq!(result.req_sigs, 1);
	assert_eq!(result.addresses.len(), 2);
}

// === V2 classification tests ===

#[test]
fn classify_v2_p2pkh_ecdsa() {
	// OP_DUP OP_BLAKE3 PUSH32 <32 bytes> OP_EQUALVERIFY OP_CHECKSIG (37 bytes)
	let mut script = vec![0x76, 0xb3, 0x20];
	script.extend_from_slice(&[0xaa; 32]);
	script.push(0x88);
	script.push(0xac);
	assert_eq!(script.len(), 37);

	let result = script_standard::classify(&script, 0); // ECDSA
	assert_eq!(result.script_type, ScriptType::PubKeyHash);
	assert_eq!(result.req_sigs, 1);
	assert_eq!(result.addresses.len(), 1);
	// v2 bech32m address starts with "i0c1"
	assert!(
		result.addresses[0].starts_with("i0c1"),
		"v2 address should start with 'i0c1', got: {}",
		result.addresses[0]
	);
}

#[test]
fn classify_v2_p2pkh_schnorr() {
	// Same pattern but output_type=1 (Schnorr)
	let mut script = vec![0x76, 0xb3, 0x20];
	script.extend_from_slice(&[0xbb; 32]);
	script.push(0x88);
	script.push(0xac);

	let result = script_standard::classify(&script, 1); // Schnorr
	assert_eq!(result.script_type, ScriptType::PubKeyHash);
	assert_eq!(result.addresses.len(), 1);
	assert!(
		result.addresses[0].starts_with("i0c1"),
		"v2 schnorr address should start with 'i0c1', got: {}",
		result.addresses[0]
	);
}

#[test]
fn classify_v2_p2sh_ecdsa() {
	// OP_BLAKE3 PUSH32 <32 bytes> OP_EQUAL (35 bytes)
	let mut script = vec![0xb3, 0x20];
	script.extend_from_slice(&[0xcc; 32]);
	script.push(0x87);
	assert_eq!(script.len(), 35);

	let result = script_standard::classify(&script, 0); // ECDSA
	assert_eq!(result.script_type, ScriptType::ScriptHash);
	assert_eq!(result.req_sigs, 1);
	assert_eq!(result.addresses.len(), 1);
	assert!(
		result.addresses[0].starts_with("i0c1"),
		"v2 P2SH address should start with 'i0c1', got: {}",
		result.addresses[0]
	);
}

#[test]
fn classify_v2_p2sh_schnorr() {
	let mut script = vec![0xb3, 0x20];
	script.extend_from_slice(&[0xdd; 32]);
	script.push(0x87);

	let result = script_standard::classify(&script, 1); // Schnorr
	assert_eq!(result.script_type, ScriptType::ScriptHash);
	assert_eq!(result.addresses.len(), 1);
	assert!(result.addresses[0].starts_with("i0c1"));
}

#[test]
fn v2_p2pkh_address_version_differs_by_output_type() {
	let mut script = vec![0x76, 0xb3, 0x20];
	script.extend_from_slice(&[0xee; 32]);
	script.push(0x88);
	script.push(0xac);

	let ecdsa = script_standard::classify(&script, 0);
	let schnorr = script_standard::classify(&script, 1);

	// Same script, different output_type -> different address
	assert_ne!(ecdsa.addresses[0], schnorr.addresses[0]);
}

// === ASM tests ===

#[test]
fn asm_p2pkh() {
	let script = hex("76a91489abcdefabbaabbaabbaabbaabbaabbaabbaabba88ac");
	let asm = script_standard::script_to_asm(&script);
	assert_eq!(
		asm,
		"OP_DUP OP_HASH160 89abcdefabbaabbaabbaabbaabbaabbaabbaabba OP_EQUALVERIFY OP_CHECKSIG"
	);
}

#[test]
fn asm_nulldata() {
	let script = hex("6a0461626364");
	let asm = script_standard::script_to_asm(&script);
	assert_eq!(asm, "OP_RETURN 61626364");
}

#[test]
fn asm_op_numbers() {
	let script = vec![0x00, 0x51, 0x60];
	let asm = script_standard::script_to_asm(&script);
	assert_eq!(asm, "0 1 16");
}

#[test]
fn asm_op1negate() {
	let script = vec![0x4f];
	let asm = script_standard::script_to_asm(&script);
	assert_eq!(asm, "-1");
}

#[test]
fn asm_truncated_push_shows_error() {
	let script = vec![0x05, 0xaa, 0xbb, 0xcc];
	let asm = script_standard::script_to_asm(&script);
	assert_eq!(asm, "[error]");
}

#[test]
fn asm_empty_script() {
	assert_eq!(script_standard::script_to_asm(&[]), "");
}

#[test]
fn asm_v2_p2pkh() {
	// OP_DUP OP_BLAKE3 PUSH32 <32 bytes> OP_EQUALVERIFY OP_CHECKSIG
	let mut script = vec![0x76, 0xb3, 0x20];
	script.extend_from_slice(&[0xaa; 32]);
	script.push(0x88);
	script.push(0xac);
	let asm = script_standard::script_to_asm(&script);
	// 0xb3 = OP_NOP4 in Bitcoin Core naming (OP_BLAKE3 is v2-specific)
	assert!(asm.starts_with("OP_DUP OP_NOP4"));
	assert!(asm.ends_with("OP_EQUALVERIFY OP_CHECKSIG"));
}

// === Misc ===

#[test]
fn script_type_names() {
	assert_eq!(ScriptType::PubKeyHash.as_str(), "pubkeyhash");
	assert_eq!(ScriptType::ScriptHash.as_str(), "scripthash");
	assert_eq!(ScriptType::PubKey.as_str(), "pubkey");
	assert_eq!(ScriptType::Multisig.as_str(), "multisig");
	assert_eq!(ScriptType::NullData.as_str(), "nulldata");
	assert_eq!(ScriptType::NonStandard.as_str(), "nonstandard");
}

/// Helper to decode hex strings
fn hex(s: &str) -> Vec<u8> {
	(0..s.len())
		.step_by(2)
		.map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
		.collect()
}
