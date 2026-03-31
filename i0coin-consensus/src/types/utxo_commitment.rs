// SPDX-License-Identifier: Apache-2.0

//! UTXO leaf serialization for commitment computation
//!
//! Provides the canonical serialization format for UTXO entries.
//! The serialized form is used as input to `MuHash`'s `hash_to_element`

use crate::codec::write_varint;

/// Serializes a single UTXO into its canonical leaf format
///
/// Format:
/// - `txid` (32 bytes, LE wire order)
/// - `output_index` (4 bytes, LE)
/// - `height_and_coinbase` (4 bytes, LE): height in low 31 bits, coinbase flag in bit 31
/// - `value` (8 bytes, LE)
/// - `script_pubkey_len` (varint)
/// - `script_pubkey` (variable)
///
/// # Panics
///
/// Panics if `height >= 2^31` (`0x8000_0000`), which would collide with
/// the coinbase flag bit and produce ambiguous serializations
pub fn serialize_utxo_leaf(
	txid: &[u8; 32],
	output_index: u32,
	height: u32,
	is_coinbase: bool,
	value: i64,
	script_pubkey: &[u8],
) -> Vec<u8> {
	// 32 + 4 + 4 + 8 + 1(varint min) + script
	#[allow(clippy::arithmetic_side_effects)] // all constants + bounded script len
	let capacity = 49 + script_pubkey.len();
	let mut buf = Vec::with_capacity(capacity);

	buf.extend_from_slice(txid);
	buf.extend_from_slice(&output_index.to_le_bytes());

	// Pack height (low 31 bits) + coinbase flag (bit 31).
	// Heights >= 2^31 would collide with the coinbase flag.
	// This is a hard assertion (not debug_assert) because silent
	// corruption here would produce ambiguous leaf serializations
	// and break consensus
	assert!(
		height < 0x8000_0000,
		"height {height} exceeds 31-bit maximum for UTXO leaf encoding"
	);
	let height_and_coinbase = if is_coinbase { height | 0x8000_0000 } else { height };
	buf.extend_from_slice(&height_and_coinbase.to_le_bytes());

	buf.extend_from_slice(&value.to_le_bytes());

	// script_pubkey.len() fits in u64 on any platform
	#[allow(clippy::cast_possible_truncation)]
	write_varint(&mut buf, script_pubkey.len() as u64);
	buf.extend_from_slice(script_pubkey);

	buf
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)] // test assertions index known-length slices
mod tests {
	use super::*;

	#[test]
	fn leaf_serialization_format() {
		let txid = [0xAA; 32];
		let leaf = serialize_utxo_leaf(&txid, 7, 100_000, false, 50_0000_0000, &[0x76, 0xa9]);
		assert_eq!(leaf.len(), 51);
		assert_eq!(&leaf[..32], &[0xAA; 32]);
		assert_eq!(&leaf[32..36], &7u32.to_le_bytes());
		assert_eq!(&leaf[36..40], &100_000u32.to_le_bytes());
		assert_eq!(&leaf[40..48], &50_0000_0000i64.to_le_bytes());
		assert_eq!(leaf[48], 0x02);
		assert_eq!(&leaf[49..51], &[0x76, 0xa9]);
	}

	#[test]
	fn leaf_serialization_coinbase_flag() {
		let txid = [0x00; 32];
		let leaf = serialize_utxo_leaf(&txid, 0, 500, true, 1000, &[]);
		let h = u32::from_le_bytes([leaf[36], leaf[37], leaf[38], leaf[39]]);
		assert_eq!(h & 0x7FFF_FFFF, 500);
		assert_ne!(h & 0x8000_0000, 0);
	}
}
