//! Base58 and `Base58Check` encoding/decoding
//!
//! Standard Bitcoin base58 alphabet with double-SHA256 checksum.
//! Used for v1 legacy addresses and WIF private key encoding

use anyhow::{Result, bail};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;

/// Bitcoin base58 alphabet (no 0, O, I, l)
const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// Reverse lookup table: ASCII byte -> alphabet index (255 = invalid)
// Const context: indexing is bounded by the while condition (i < 58) and ALPHABET
// values are all valid ASCII, so all accesses are in-bounds. Truncation is safe
// because i never exceeds 57
#[allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]
const DECODE_TABLE: [u8; 128] = {
	let mut table = [255u8; 128];
	let mut i = 0;
	while i < 58 {
		table[ALPHABET[i] as usize] = i as u8;
		i += 1;
	}
	table
};

/// Encode bytes to base58 string
// Dense numerical encoding: arithmetic, indexing, and cast lints fire on nearly
// every line but all values are bounded by the base58 algorithm invariants
#[allow(
	clippy::arithmetic_side_effects,
	clippy::indexing_slicing,
	clippy::cast_possible_truncation
)]
pub fn encode(data: &[u8]) -> String {
	if data.is_empty() {
		return String::new();
	}

	// Count leading zeros -> each becomes '1'
	let leading_zeros = data.iter().take_while(|&&b| b == 0).count();

	// Convert to base58 using repeated division
	// Over-allocate: base58 is ~137% of byte length
	let mut digits: Vec<u8> = Vec::with_capacity(data.len() * 138 / 100 + 1);

	for &byte in data {
		let mut carry = u32::from(byte);
		for digit in &mut digits {
			carry += u32::from(*digit) << 8;
			*digit = (carry % 58) as u8;
			carry /= 58;
		}
		while carry > 0 {
			digits.push((carry % 58) as u8);
			carry /= 58;
		}
	}

	let mut result = String::with_capacity(leading_zeros + digits.len());
	for _ in 0..leading_zeros {
		result.push('1');
	}
	for &d in digits.iter().rev() {
		result.push(ALPHABET[d as usize] as char);
	}
	result
}

/// Decode base58 string to bytes
// Dense numerical encoding: arithmetic, indexing, and cast lints fire on nearly
// every line but all values are bounded by the base58 algorithm invariants
#[allow(
	clippy::arithmetic_side_effects,
	clippy::indexing_slicing,
	clippy::cast_possible_truncation,
	clippy::same_item_push
)]
pub fn decode(s: &str) -> Result<Vec<u8>> {
	if s.is_empty() {
		return Ok(Vec::new());
	}

	// Count leading '1's -> each becomes a zero byte
	let leading_ones = s.bytes().take_while(|&b| b == b'1').count();

	// Convert from base58 using repeated multiplication
	let mut digits: Vec<u8> = Vec::with_capacity(s.len() * 733 / 1000 + 1);

	for ch in s.bytes() {
		if ch >= 128 {
			bail!("invalid base58 character: non-ASCII byte 0x{ch:02x}");
		}
		let val = DECODE_TABLE[ch as usize];
		if val == 255 {
			bail!("invalid base58 character: '{}'", ch as char);
		}

		let mut carry = u32::from(val);
		for digit in &mut digits {
			carry += u32::from(*digit) * 58;
			*digit = (carry & 0xff) as u8;
			carry >>= 8;
		}
		while carry > 0 {
			digits.push((carry & 0xff) as u8);
			carry >>= 8;
		}
	}

	let mut result = vec![0u8; leading_ones];
	for &d in digits.iter().rev() {
		result.push(d);
	}
	Ok(result)
}

/// Compute double-SHA256 checksum (first 4 bytes)
fn checksum(data: &[u8]) -> [u8; 4] {
	let hash1 = Sha256::digest(data);
	let hash2 = Sha256::digest(hash1);
	let mut result = [0u8; 4];
	// SHA256 always produces 32 bytes, slicing first 4 is safe
	#[allow(clippy::indexing_slicing)]
	result.copy_from_slice(&hash2[..4]);
	result
}

/// Encode with version byte and double-SHA256 checksum
pub fn check_encode(version: u8, payload: &[u8]) -> String {
	// 1 version byte + payload + 4 checksum bytes; payload.len() is bounded by memory
	#[allow(clippy::arithmetic_side_effects)]
	let capacity = 1 + payload.len() + 4;
	let mut data = Vec::with_capacity(capacity);
	data.push(version);
	data.extend_from_slice(payload);
	let check = checksum(&data);
	data.extend_from_slice(&check);
	encode(&data)
}

/// Decode and verify checksum, returning (version, payload)
pub fn check_decode(s: &str) -> Result<(u8, Vec<u8>)> {
	let data = decode(s)?;
	if data.len() < 5 {
		bail!("base58check too short: {} bytes (need at least 5)", data.len());
	}

	// Length >= 5 guaranteed by check above, so subtraction and indexing are safe
	#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
	let (payload_with_version, expected_check) = data.split_at(data.len() - 4);
	let actual_check = checksum(payload_with_version);

	if expected_check != actual_check {
		bail!("base58check checksum mismatch");
	}

	// payload_with_version has at least 1 byte (total >= 5, minus 4 checksum)
	#[allow(clippy::indexing_slicing)]
	let version = payload_with_version[0];
	#[allow(clippy::indexing_slicing)]
	let payload = payload_with_version[1..].to_vec();
	Ok((version, payload))
}

/// WIF version byte for i0coin mainnet
const WIF_VERSION: u8 = 0x80;

/// Encode a 32-byte secret key as WIF (Wallet Import Format)
pub fn wif_encode(secret: &[u8; 32], compressed: bool) -> String {
	if compressed {
		let mut payload = Vec::with_capacity(33);
		payload.extend_from_slice(secret);
		payload.push(0x01);
		check_encode(WIF_VERSION, &payload)
	} else {
		check_encode(WIF_VERSION, secret)
	}
}

/// Decode a WIF string, returning (`secret_key`, compressed)
pub fn wif_decode(wif: &str) -> Result<([u8; 32], bool)> {
	let (version, mut payload) = check_decode(wif)?;
	if version != WIF_VERSION {
		payload.zeroize();
		bail!("invalid WIF version byte: 0x{version:02x} (expected 0x{WIF_VERSION:02x})");
	}

	// Payload length 33 with trailing 0x01 = compressed, 32 = uncompressed
	#[allow(clippy::indexing_slicing)]
	let result = match payload.len() {
		33 if payload[32] == 0x01 => {
			let mut secret = [0u8; 32];
			secret.copy_from_slice(&payload[..32]);
			Ok((secret, true))
		}
		33 => bail!("invalid WIF compression flag: 0x{:02x} (expected 0x01)", payload[32]),
		32 => {
			let mut secret = [0u8; 32];
			secret.copy_from_slice(&payload);
			Ok((secret, false))
		}
		n => bail!("invalid WIF payload length: {n} (expected 32 or 33)"),
	};
	payload.zeroize();
	result
}
