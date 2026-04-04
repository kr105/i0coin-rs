// SPDX-License-Identifier: Apache-2.0

//! Compact block filters (BIP-158 variant with BLAKE3)
//!
//! Implements Golomb-Coded Set (GCS) filters for light client block scanning.
//! Each V2 block commits to its filter hash in `hash_filter_root`

use std::collections::BTreeSet;

use siphasher::sip::SipHasher24;
use std::hash::Hasher;

use crate::types::block::Block;
use crate::types::hash::Hash256;

/// Golomb-Rice parameter: bits per remainder
const P: u8 = 19;

/// False positive parameter (BIP-158)
const M: u64 = 784_931;

/// Writes individual bits into a byte vector (MSB first)
struct BitWriter {
	bytes: Vec<u8>,
	/// Current byte being assembled
	current: u8,
	/// Number of bits written into `current` (0..8)
	bits: u8,
}

impl BitWriter {
	// Arithmetic and shift operations throughout this impl are bit manipulation
	// on bounded values (bits 0..8, bytes vec) -- blanket allow is appropriate
	#[allow(clippy::missing_const_for_fn)]
	fn new() -> Self {
		Self {
			bytes: Vec::new(),
			current: 0,
			bits: 0,
		}
	}

	/// Writes a single bit (0 or 1)
	#[allow(clippy::arithmetic_side_effects)] // bits is 0..8, bounded by reset at 8
	fn write_bit(&mut self, bit: bool) {
		self.current = (self.current << 1) | u8::from(bit);
		self.bits += 1;
		if self.bits == 8 {
			self.bytes.push(self.current);
			self.current = 0;
			self.bits = 0;
		}
	}

	/// Writes `count` bits from `value` (MSB first)
	fn write_bits(&mut self, value: u64, count: u8) {
		for i in (0..count).rev() {
			self.write_bit((value >> i) & 1 == 1);
		}
	}

	/// Writes a Golomb-Rice encoded value: unary quotient + P-bit remainder
	fn write_golomb_rice(&mut self, value: u64) {
		let q = value >> P;
		let r = value & ((1u64 << P) - 1);
		// Quotient in unary: q ones followed by a zero
		for _ in 0..q {
			self.write_bit(true);
		}
		self.write_bit(false);
		// Remainder in P bits
		self.write_bits(r, P);
	}

	/// Flushes any partial byte and returns the encoded bytes
	#[allow(clippy::arithmetic_side_effects)] // bits is 1..7 here, shift cannot overflow
	fn finish(mut self) -> Vec<u8> {
		if self.bits > 0 {
			self.current <<= 8 - self.bits;
			self.bytes.push(self.current);
		}
		self.bytes
	}
}

/// Reads individual bits from a byte slice (MSB first)
struct BitReader<'a> {
	bytes: &'a [u8],
	/// Byte index into `bytes`
	pos: usize,
	/// Bit index within current byte (0 = MSB, 7 = LSB)
	bit: u8,
}

impl<'a> BitReader<'a> {
	#[allow(clippy::missing_const_for_fn)]
	fn new(bytes: &'a [u8]) -> Self {
		Self { bytes, pos: 0, bit: 0 }
	}

	/// Reads a single bit, returns None at end of stream
	// Arithmetic ops here are bounded: bit 0..7, pos advances only after bit wraps
	#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
	fn read_bit(&mut self) -> Option<bool> {
		if self.pos >= self.bytes.len() {
			return None;
		}
		let val = (self.bytes[self.pos] >> (7 - self.bit)) & 1 == 1;
		self.bit += 1;
		if self.bit == 8 {
			self.bit = 0;
			self.pos += 1;
		}
		Some(val)
	}

	/// Reads `count` bits as a u64 (MSB first)
	fn read_bits(&mut self, count: u8) -> Option<u64> {
		let mut val = 0u64;
		for _ in 0..count {
			val = (val << 1) | u64::from(self.read_bit()?);
		}
		Some(val)
	}

	/// Reads a Golomb-Rice encoded value
	#[allow(clippy::arithmetic_side_effects)] // q accumulates unary count, bounded by input
	fn read_golomb_rice(&mut self) -> Option<u64> {
		// Read unary quotient: count ones until zero
		let mut q = 0u64;
		loop {
			if self.read_bit()? {
				q += 1;
			} else {
				break;
			}
		}
		let r = self.read_bits(P)?;
		Some((q << P) | r)
	}
}

/// Hashes an element with SipHash-2-4 and maps to `[0, F)`
#[allow(clippy::arithmetic_side_effects)] // F = n * M, bounded by u64
fn hash_to_range(key: (u64, u64), element: &[u8], f: u64) -> u64 {
	let mut hasher = SipHasher24::new_with_keys(key.0, key.1);
	hasher.write(element);
	let hash = hasher.finish();
	// Map to [0, F) using 128-bit multiply + shift (same as BIP-158)
	((u128::from(hash) * u128::from(f)) >> 64) as u64
}

/// Builds a compact block filter from the deduplicated element set
///
/// Returns the raw GCS-encoded filter bytes. Returns an empty
/// Vec if the element set is empty
#[allow(clippy::arithmetic_side_effects)] // delta encoding on sorted values cannot underflow
pub fn gcs_build(elements: &BTreeSet<Vec<u8>>, key: (u64, u64)) -> Vec<u8> {
	if elements.is_empty() {
		return Vec::new();
	}
	let n = elements.len() as u64;
	let f = n * M;

	// Hash and map all elements to [0, F)
	let mut mapped: Vec<u64> = elements.iter().map(|e| hash_to_range(key, e, f)).collect();
	mapped.sort_unstable();

	// Delta-encode and Golomb-Rice compress
	let mut writer = BitWriter::new();
	let mut prev = 0u64;
	for val in mapped {
		let delta = val - prev;
		writer.write_golomb_rice(delta);
		prev = val;
	}
	writer.finish()
}

/// Tests whether a single element may be in the filter
///
/// Returns true if the element matches (may be false positive).
/// Returns false if the element is definitely not in the filter
#[allow(clippy::arithmetic_side_effects)]
pub fn gcs_match(filter: &[u8], n: u32, key: (u64, u64), target: &[u8]) -> bool {
	if n == 0 || filter.is_empty() {
		return false;
	}
	let f = u64::from(n) * M;
	let target_val = hash_to_range(key, target, f);

	let mut reader = BitReader::new(filter);
	let mut value = 0u64;
	for _ in 0..n {
		let Some(delta) = reader.read_golomb_rice() else {
			return false;
		};
		value += delta;
		match value.cmp(&target_val) {
			std::cmp::Ordering::Equal => return true,
			std::cmp::Ordering::Greater => return false,
			std::cmp::Ordering::Less => {}
		}
	}
	false
}

/// Tests whether any element in `targets` may be in the filter
///
/// Uses sorted zip-merge for efficiency: both the filter values
/// and the target hashes are sorted, so a single linear pass
/// suffices. Returns true on first match
#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
// indexing_slicing: target_vals[target_idx] is always bounds-checked above
pub fn gcs_match_any(filter: &[u8], n: u32, key: (u64, u64), targets: &BTreeSet<Vec<u8>>) -> bool {
	if n == 0 || filter.is_empty() || targets.is_empty() {
		return false;
	}
	let f = u64::from(n) * M;

	// Hash all targets and sort
	let mut target_vals: Vec<u64> = targets.iter().map(|t| hash_to_range(key, t, f)).collect();
	target_vals.sort_unstable();

	let mut reader = BitReader::new(filter);
	let mut filter_val = 0u64;
	let mut target_idx = 0usize;

	for _ in 0..n {
		let Some(delta) = reader.read_golomb_rice() else {
			return false;
		};
		filter_val += delta;
		while target_idx < target_vals.len() && target_vals[target_idx] < filter_val {
			target_idx += 1;
		}
		if target_idx >= target_vals.len() {
			return false;
		}
		if target_vals[target_idx] == filter_val {
			return true;
		}
	}
	false
}

/// Computes the filter commitment for a V2 block header
///
/// `BLAKE3(N as u32 LE || raw_filter_bytes)`.
/// Returns `Hash256::ZERO` for empty filters (n == 0)
pub fn filter_hash(n: u32, filter: &[u8]) -> Hash256 {
	if n == 0 {
		return Hash256::ZERO;
	}
	let mut hasher = blake3::Hasher::new();
	hasher.update(&n.to_le_bytes());
	hasher.update(filter);
	Hash256::from_bytes(*hasher.finalize().as_bytes())
}

/// Returns true if a scriptPubKey should be excluded from the filter
///
/// Matches the same `is_unspendable` logic in chainstate:
/// `OP_RETURN` (0x6a prefix), `OP_FALSE` `OP_RETURN` (0x00 0x6a prefix),
/// and scripts exceeding 10KB
const fn is_excluded(script: &[u8]) -> bool {
	if script.is_empty() {
		return true;
	}
	if script.len() > 10_000 {
		return true;
	}
	matches!(
		script,
		[0x6a, ..]         // OP_RETURN
		| [0x00, 0x6a, ..] // OP_FALSE OP_RETURN
	)
}

/// Derives the `SipHash` key from a block's `prev_hash`
///
/// Returns `(k0, k1)` from the first 16 bytes of `prev_hash`.
/// Uses `prev_hash` instead of the block's own hash to avoid
/// circular dependency (filter root is embedded in the header)
pub const fn siphash_key_from_prev_hash(prev_hash: &Hash256) -> (u64, u64) {
	let b = prev_hash.as_bytes();
	let k0 = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
	let k1 = u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
	(k0, k1)
}

/// Collects filter elements from a block and its spent outputs
///
/// Returns `(elements, n)` where `elements` is the deduplicated set
/// and `n` is the element count. Includes:
/// - Output scriptPubKeys (excluding unspendable/empty)
/// - Spent input scriptPubKeys
/// - Transaction IDs
pub fn block_filter_elements(block: &Block, spent_scripts: &[Vec<u8>]) -> (BTreeSet<Vec<u8>>, u32) {
	let mut elements = BTreeSet::new();

	for tx in &block.transactions {
		// Add txid
		elements.insert(tx.txid().as_bytes().to_vec());

		// Add non-excluded output scriptPubKeys
		for out in tx.vout() {
			if !is_excluded(&out.script_pubkey) {
				elements.insert(out.script_pubkey.clone());
			}
		}
	}

	// Add spent scriptPubKeys (already filtered by caller -- only
	// non-coinbase inputs' previous outputs)
	for script in spent_scripts {
		if !is_excluded(script) {
			elements.insert(script.clone());
		}
	}

	#[allow(clippy::cast_possible_truncation)] // element count bounded by block size, never exceeds u32
	let n = elements.len() as u32;
	(elements, n)
}
