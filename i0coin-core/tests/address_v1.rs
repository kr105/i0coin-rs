// Tests use unwrap for brevity since panics are the intended failure mode
#![allow(clippy::unwrap_used)]

use i0coin_core::address::Address;

#[test]
fn v1_p2pkh_roundtrip() {
	let hash = [0xab; 20];
	let addr = Address::from_v1_pubkey_hash(&hash);
	let encoded = addr.encode_v1().unwrap();
	assert!(!encoded.is_empty());

	let decoded = Address::decode_v1(&encoded).unwrap();
	assert_eq!(decoded.version(), addr.version());
	assert_eq!(decoded.hash(), addr.hash());
}

#[test]
fn v1_p2pkh_version_byte() {
	let hash = [0x00; 20];
	let addr = Address::from_v1_pubkey_hash(&hash);
	let encoded = addr.encode_v1().unwrap();
	let (version, _) = i0coin_core::base58::check_decode(&encoded).unwrap();
	assert_eq!(version, 0x69);
}

#[test]
fn v1_p2sh_roundtrip() {
	let hash = [0xcd; 20];
	let addr = Address::from_v1_script_hash(&hash);
	let encoded = addr.encode_v1().unwrap();
	let (version, payload) = i0coin_core::base58::check_decode(&encoded).unwrap();
	assert_eq!(version, 0x05);
	assert_eq!(payload.len(), 20);
	assert_eq!(payload, vec![0xcd; 20]);
}

#[test]
fn v1_decode_rejects_unknown_version() {
	let encoded = i0coin_core::base58::check_encode(0x00, &[0u8; 20]);
	assert!(Address::decode_v1(&encoded).is_err());
}

#[test]
fn v1_decode_rejects_bech32m() {
	assert!(Address::decode_v1("i0c1qtest").is_err());
}

#[test]
fn v1_encode_returns_none_for_schnorr() {
	// Schnorr addresses (version 2, 3) have no v1 representation
	let addr = Address::new(2, [0xab; 32]);
	assert!(addr.encode_v1().is_none());

	let addr = Address::new(3, [0xab; 32]);
	assert!(addr.encode_v1().is_none());
}

#[test]
fn v1_encode_rejects_full_blake3_hash() {
	// A v2 address with full 32-byte hash should not encode as v1
	let addr = Address::new(0, [0xab; 32]);
	assert!(addr.encode_v1().is_none(), "should reject non-zero bytes 20..32");
}

#[test]
fn v1_decode_rejects_wrong_payload_length() {
	// Encode with correct version (0x69) but only 16 bytes of payload
	let encoded = i0coin_core::base58::check_encode(0x69, &[0u8; 16]);
	assert!(Address::decode_v1(&encoded).is_err());
}
