// Tests use unwrap for brevity since panics are the intended failure mode
#![allow(clippy::unwrap_used)]

use i0coin_core::base58;

#[test]
fn encode_empty() {
	assert_eq!(base58::encode(&[]), "");
}

#[test]
fn encode_single_zero() {
	assert_eq!(base58::encode(&[0]), "1");
}

#[test]
fn encode_hello_world() {
	assert_eq!(base58::encode(b"Hello World"), "JxF12TrwUP45BMd");
}

#[test]
fn encode_leading_zeros() {
	assert_eq!(base58::encode(&[0, 0, 0, 1]), "1112");
}

#[test]
fn decode_empty() {
	assert_eq!(base58::decode("").unwrap(), Vec::<u8>::new());
}

#[test]
fn decode_hello_world() {
	assert_eq!(base58::decode("JxF12TrwUP45BMd").unwrap(), b"Hello World");
}

#[test]
fn decode_leading_ones() {
	assert_eq!(base58::decode("1112").unwrap(), vec![0, 0, 0, 1]);
}

#[test]
fn decode_invalid_char() {
	assert!(base58::decode("0OIl").is_err());
}

#[test]
fn roundtrip_random_bytes() {
	let data = vec![0, 0, 42, 255, 0, 128, 1];
	let encoded = base58::encode(&data);
	let decoded = base58::decode(&encoded).unwrap();
	assert_eq!(decoded, data);
}

#[test]
fn check_encode_version_0() {
	// Version 0x00 + 20 zero bytes = Bitcoin mainnet address for null pubkey hash
	let payload = [0u8; 20];
	let result = base58::check_encode(0x00, &payload);
	assert_eq!(result, "1111111111111111111114oLvT2");
}

#[test]
fn check_decode_valid() {
	let (version, payload) = base58::check_decode("1111111111111111111114oLvT2").unwrap();
	assert_eq!(version, 0x00);
	assert_eq!(payload, vec![0u8; 20]);
}

#[test]
fn check_decode_bad_checksum() {
	assert!(base58::check_decode("1111111111111111111114oLvT3").is_err());
}

#[test]
fn check_decode_too_short() {
	assert!(base58::check_decode("1").is_err());
}

#[test]
fn check_encode_i0coin_address() {
	let hash = [0xab; 20];
	let encoded = base58::check_encode(0x69, &hash);
	let (version, decoded) = base58::check_decode(&encoded).unwrap();
	assert_eq!(version, 0x69);
	assert_eq!(decoded, hash);
}

#[test]
fn check_roundtrip_wif() {
	let secret = [0x42; 32];
	let mut payload = Vec::with_capacity(33);
	payload.extend_from_slice(&secret);
	payload.push(0x01);
	let encoded = base58::check_encode(0x80, &payload);
	let (version, decoded) = base58::check_decode(&encoded).unwrap();
	assert_eq!(version, 0x80);
	assert_eq!(decoded, payload);
}

#[test]
fn wif_encode_compressed() {
	let secret = [0x01; 32];
	let wif = base58::wif_encode(&secret, true);
	let first = wif.chars().next().unwrap();
	assert!(
		first == 'L' || first == 'K',
		"compressed WIF should start with L or K, got {first}"
	);

	let (decoded_secret, compressed) = base58::wif_decode(&wif).unwrap();
	assert_eq!(decoded_secret, secret);
	assert!(compressed);
}

#[test]
fn wif_encode_uncompressed() {
	let secret = [0x01; 32];
	let wif = base58::wif_encode(&secret, false);
	assert!(wif.starts_with('5'), "uncompressed WIF should start with 5");

	let (decoded_secret, compressed) = base58::wif_decode(&wif).unwrap();
	assert_eq!(decoded_secret, secret);
	assert!(!compressed);
}

#[test]
fn wif_decode_invalid_version() {
	let encoded = base58::check_encode(0x01, &[0x42; 32]);
	assert!(base58::wif_decode(&encoded).is_err());
}

#[test]
fn wif_decode_wrong_length() {
	let encoded = base58::check_encode(0x80, &[0x42; 16]);
	assert!(base58::wif_decode(&encoded).is_err());
}

#[test]
fn wif_decode_wrong_compression_flag() {
	// 33-byte payload but trailing byte is 0x02 instead of 0x01
	let mut payload = vec![0x42; 32];
	payload.push(0x02);
	let encoded = base58::check_encode(0x80, &payload);
	let err = base58::wif_decode(&encoded).unwrap_err();
	assert!(
		err.to_string().contains("compression flag"),
		"error should mention compression flag, got: {err}"
	);
}

#[test]
fn wif_roundtrip_zero_key() {
	// Edge case: all-zero secret key exercises leading-zeros path
	let secret = [0u8; 32];
	let wif = base58::wif_encode(&secret, true);
	let (decoded, compressed) = base58::wif_decode(&wif).unwrap();
	assert_eq!(decoded, secret);
	assert!(compressed);
}
