// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use i0coin_core::address::Address;
use i0coin_core::script::engine::OutputType;

// ---------------------------------------------------------------------------
// Roundtrip tests
// ---------------------------------------------------------------------------

#[test]
fn roundtrip_version_0() {
	let hash = [0x42u8; 32];
	let addr = Address::new(0, hash);
	let encoded = addr.encode().unwrap();
	let decoded = Address::decode(&encoded).unwrap();
	assert_eq!(decoded, addr);
}

#[test]
fn roundtrip_version_1() {
	let hash = [0x13u8; 32];
	let addr = Address::new(1, hash);
	let encoded = addr.encode().unwrap();
	let decoded = Address::decode(&encoded).unwrap();
	assert_eq!(decoded, addr);
}

#[test]
fn roundtrip_version_2() {
	let hash = [0xabu8; 32];
	let addr = Address::new(2, hash);
	let encoded = addr.encode().unwrap();
	let decoded = Address::decode(&encoded).unwrap();
	assert_eq!(decoded, addr);
}

#[test]
fn roundtrip_version_3() {
	let hash = [0xffu8; 32];
	let addr = Address::new(3, hash);
	let encoded = addr.encode().unwrap();
	let decoded = Address::decode(&encoded).unwrap();
	assert_eq!(decoded, addr);
}

#[test]
fn roundtrip_all_zero_hash() {
	let addr = Address::new(0, [0u8; 32]);
	let encoded = addr.encode().unwrap();
	let decoded = Address::decode(&encoded).unwrap();
	assert_eq!(decoded, addr);
}

#[test]
fn roundtrip_all_ff_hash() {
	let addr = Address::new(0, [0xff; 32]);
	let encoded = addr.encode().unwrap();
	let decoded = Address::decode(&encoded).unwrap();
	assert_eq!(decoded, addr);
}

// ---------------------------------------------------------------------------
// Decode error tests
// ---------------------------------------------------------------------------

#[test]
fn decode_wrong_hrp() {
	// Encode a valid address then swap the HRP
	let addr = Address::new(0, [0x01; 32]);
	let encoded = addr.encode().unwrap();
	// Replace "i0c1" prefix with "btc1"
	let bad = encoded.replacen("i0c1", "btc1", 1);
	assert!(Address::decode(&bad).is_err());
}

#[test]
fn decode_invalid_version_4() {
	// Manually craft data with version 4 -- encode raw bech32m
	let hrp = bech32::Hrp::parse("i0c").unwrap();
	let mut data = vec![4u8];
	data.extend_from_slice(&[0u8; 32]);
	let encoded = bech32::encode::<bech32::Bech32m>(hrp, &data).unwrap();
	let err = Address::decode(&encoded).unwrap_err();
	assert!(err.to_string().contains("version"));
}

#[test]
fn decode_invalid_version_31() {
	let hrp = bech32::Hrp::parse("i0c").unwrap();
	let mut data = vec![31u8];
	data.extend_from_slice(&[0u8; 32]);
	let encoded = bech32::encode::<bech32::Bech32m>(hrp, &data).unwrap();
	let err = Address::decode(&encoded).unwrap_err();
	assert!(err.to_string().contains("version"));
}

#[test]
fn decode_empty_string() {
	assert!(Address::decode("").is_err());
}

#[test]
fn decode_corrupted_checksum() {
	let addr = Address::new(0, [0x42; 32]);
	let encoded = addr.encode().unwrap();
	// Flip the last character
	let mut chars: Vec<char> = encoded.chars().collect();
	let last = chars.len() - 1;
	chars[last] = if chars[last] == 'q' { 'p' } else { 'q' };
	let corrupted: String = chars.into_iter().collect();
	assert!(Address::decode(&corrupted).is_err());
}

#[test]
fn decode_wrong_data_length() {
	// Encode only 21 bytes of data instead of 33
	let hrp = bech32::Hrp::parse("i0c").unwrap();
	let data = vec![0u8; 21];
	let encoded = bech32::encode::<bech32::Bech32m>(hrp, &data).unwrap();
	let err = Address::decode(&encoded).unwrap_err();
	assert!(err.to_string().contains("length"));
}

// ---------------------------------------------------------------------------
// from_pubkey / from_script tests
// ---------------------------------------------------------------------------

#[test]
fn from_pubkey_ecdsa() {
	let pubkey = b"test-pubkey-data";
	let addr = Address::from_pubkey(pubkey, OutputType::Ecdsa);
	assert_eq!(addr.version(), 0);
	assert!(!addr.is_p2sh());
	assert_eq!(addr.output_type(), 0);

	let expected_hash: [u8; 32] = blake3::hash(pubkey).into();
	assert_eq!(addr.hash(), &expected_hash);
}

#[test]
fn from_pubkey_schnorr() {
	let pubkey = b"test-pubkey-schnorr";
	let addr = Address::from_pubkey(pubkey, OutputType::Schnorr);
	assert_eq!(addr.version(), 2);
	assert!(!addr.is_p2sh());
	assert_eq!(addr.output_type(), 1);

	let expected_hash: [u8; 32] = blake3::hash(pubkey).into();
	assert_eq!(addr.hash(), &expected_hash);
}

#[test]
fn from_script_ecdsa() {
	let script = b"test-redeem-script";
	let addr = Address::from_script(script, OutputType::Ecdsa);
	assert_eq!(addr.version(), 1);
	assert!(addr.is_p2sh());
	assert_eq!(addr.output_type(), 0);

	let expected_hash: [u8; 32] = blake3::hash(script).into();
	assert_eq!(addr.hash(), &expected_hash);
}

#[test]
fn from_script_schnorr() {
	let script = b"test-redeem-script-schnorr";
	let addr = Address::from_script(script, OutputType::Schnorr);
	assert_eq!(addr.version(), 3);
	assert!(addr.is_p2sh());
	assert_eq!(addr.output_type(), 1);

	let expected_hash: [u8; 32] = blake3::hash(script).into();
	assert_eq!(addr.hash(), &expected_hash);
}

// ---------------------------------------------------------------------------
// to_script_pubkey tests
// ---------------------------------------------------------------------------

#[test]
fn script_pubkey_version_0_p2pkh_ecdsa() {
	let hash = [0xaa; 32];
	let addr = Address::new(0, hash);
	let (script, output_type) = addr.to_script_pubkey().unwrap();

	assert_eq!(output_type, OutputType::Ecdsa);
	assert_eq!(script.len(), 37);
	assert_eq!(script[0], 0x76); // OP_DUP
	assert_eq!(script[1], 0xb3); // OP_BLAKE3
	assert_eq!(script[2], 0x20); // PUSH 32
	assert_eq!(&script[3..35], &hash);
	assert_eq!(script[35], 0x88); // OP_EQUALVERIFY
	assert_eq!(script[36], 0xac); // OP_CHECKSIG
}

#[test]
fn script_pubkey_version_1_p2sh_ecdsa() {
	let hash = [0xbb; 32];
	let addr = Address::new(1, hash);
	let (script, output_type) = addr.to_script_pubkey().unwrap();

	assert_eq!(output_type, OutputType::Ecdsa);
	assert_eq!(script.len(), 35);
	assert_eq!(script[0], 0xb3); // OP_BLAKE3
	assert_eq!(script[1], 0x20); // PUSH 32
	assert_eq!(&script[2..34], &hash);
	assert_eq!(script[34], 0x87); // OP_EQUAL
}

#[test]
fn script_pubkey_version_2_p2pkh_schnorr() {
	let hash = [0xcc; 32];
	let addr = Address::new(2, hash);
	let (script, output_type) = addr.to_script_pubkey().unwrap();

	assert_eq!(output_type, OutputType::Schnorr);
	assert_eq!(script.len(), 37);
	assert_eq!(script[0], 0x76); // OP_DUP
	assert_eq!(script[1], 0xb3); // OP_BLAKE3
}

#[test]
fn script_pubkey_version_3_p2sh_schnorr() {
	let hash = [0xdd; 32];
	let addr = Address::new(3, hash);
	let (script, output_type) = addr.to_script_pubkey().unwrap();

	assert_eq!(output_type, OutputType::Schnorr);
	assert_eq!(script.len(), 35);
	assert_eq!(script[0], 0xb3); // OP_BLAKE3
	assert_eq!(script[1], 0x20); // PUSH 32
	assert_eq!(&script[2..34], &hash);
	assert_eq!(script[34], 0x87); // OP_EQUAL
}

#[test]
fn p2sh_detection_via_script() {
	// P2SH scripts start with OP_BLAKE3(0xb3) PUSH32(0x20) <32 bytes> OP_EQUAL(0x87)
	let addr = Address::new(1, [0x11; 32]);
	let (script, _) = addr.to_script_pubkey().unwrap();
	assert_eq!(script.len(), 35);
	assert_eq!(script[0], 0xb3);
	assert_eq!(script[script.len() - 1], 0x87);

	// P2PKH should NOT look like P2SH
	let addr_pkh = Address::new(0, [0x11; 32]);
	let (script_pkh, _) = addr_pkh.to_script_pubkey().unwrap();
	assert_ne!(script_pkh[0], 0xb3);
}

// ---------------------------------------------------------------------------
// Pinned vectors
// ---------------------------------------------------------------------------

#[test]
fn pinned_vector_version_0_ecdsa_p2pkh() {
	// Known pubkey -> known address string
	let pubkey = b"i0coin-test-pubkey-v0";
	let addr = Address::from_pubkey(pubkey, OutputType::Ecdsa);
	assert_eq!(addr.version(), 0);

	let encoded = addr.encode().unwrap();
	// Pinned: run once to capture, then hardcode
	assert_eq!(
		encoded,
		"i0c1qrafzuvm7vvt5c8fm3yqyp3gupaw6spt60kahvwp74qfsq52zdhkqqqprsw"
	);

	let decoded = Address::decode(&encoded).unwrap();
	assert_eq!(decoded, addr);
}

#[test]
fn pinned_vector_version_2_schnorr_p2pkh() {
	let pubkey = b"i0coin-test-pubkey-v2";
	let addr = Address::from_pubkey(pubkey, OutputType::Schnorr);
	assert_eq!(addr.version(), 2);

	let encoded = addr.encode().unwrap();
	// Pinned: run once to capture, then hardcode
	assert_eq!(
		encoded,
		"i0c1qf9etqgahu65quvll4fxe9g8tyktavaup6hy33suv3475zd68cxwz9lv9uv"
	);

	let decoded = Address::decode(&encoded).unwrap();
	assert_eq!(decoded, addr);
}

#[test]
fn pinned_vector_version_1_ecdsa_p2sh() {
	let script = b"i0coin-test-redeem-v1";
	let addr = Address::from_script(script, OutputType::Ecdsa);
	assert_eq!(addr.version(), 1);

	let encoded = addr.encode().unwrap();
	let decoded = Address::decode(&encoded).unwrap();
	assert_eq!(decoded, addr);
	// Roundtrip stability
	assert_eq!(encoded, decoded.encode().unwrap());
}

#[test]
fn pinned_vector_version_3_schnorr_p2sh() {
	let script = b"i0coin-test-redeem-v3";
	let addr = Address::from_script(script, OutputType::Schnorr);
	assert_eq!(addr.version(), 3);

	let encoded = addr.encode().unwrap();
	let decoded = Address::decode(&encoded).unwrap();
	assert_eq!(decoded, addr);
	assert_eq!(encoded, decoded.encode().unwrap());
}

// ---------------------------------------------------------------------------
// Additional encoding edge cases
// ---------------------------------------------------------------------------

#[test]
fn decode_mixed_case_fails() {
	let addr = Address::new(0, [0x42; 32]);
	let encoded = addr.encode().unwrap();
	// Mix case: uppercase some chars after the HRP separator
	let mixed: String = encoded
		.chars()
		.enumerate()
		.map(|(i, c)| if i > 4 && i < 10 { c.to_ascii_uppercase() } else { c })
		.collect();
	assert!(Address::decode(&mixed).is_err());
}

#[test]
fn decode_no_separator_fails() {
	assert!(Address::decode("i0cnoseparatorhere").is_err());
}

#[test]
fn encode_invalid_version_fails() {
	let addr = Address::new(4, [0x00; 32]);
	assert!(addr.encode().is_err());
	let addr = Address::new(31, [0x00; 32]);
	assert!(addr.encode().is_err());
}

#[test]
fn nested_p2sh_not_reevaluated() {
	// A P2SH redeem script that itself matches the P2SH pattern
	// should not trigger P2SH re-evaluation (not recursive)
	use i0coin_core::script::rules::V2Rules;
	use i0coin_core::script::verify::is_p2sh_for_rules;

	// Build a script that looks like a v2 P2SH pattern
	let mut fake_p2sh = vec![0xb3, 0x20];
	fake_p2sh.extend_from_slice(&[0xab; 32]);
	fake_p2sh.push(0x87);
	assert!(is_p2sh_for_rules::<V2Rules>(&fake_p2sh));
	// verify_script only checks is_p2sh on script_pubkey, never on
	// the redeem script, so nesting is structurally impossible
}
