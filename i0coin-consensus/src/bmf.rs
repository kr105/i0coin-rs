// SPDX-License-Identifier: Apache-2.0

//! Balanced Merkle Forest (BMF) header accumulator
//!
//! A BMF is an append-only accumulator over a sequence of leaves. It maintains
//! a forest of perfect binary trees whose sizes correspond to the set bits in
//! `leaf_count`. The root is computed by "bagging" peaks right-to-left with
//! BLAKE3 hashes.
//!
//! Properties:
//! - Append-only: leaves are added one at a time
//! - Deterministic: same sequence of leaves => same root
//! - Order-dependent: different insertion order => different root
//! - Compact: only `popcount(leaf_count)` peaks are stored

use std::fmt;

use crate::types::hash::Hash256;

/// Error returned when `Bmf::extend` is called at `u32::MAX` leaves
#[derive(Debug, Clone, Copy)]
pub struct BmfOverflow;

impl fmt::Display for BmfOverflow {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		f.write_str("BMF leaf_count overflow (u32::MAX)")
	}
}

impl std::error::Error for BmfOverflow {}

/// Returns the number of internal nodes for `n` leaves
///
/// Each internal node merges two children, so the total count is
/// `n - popcount(n)` (Zeckendorf reduction)
#[allow(clippy::arithmetic_side_effects)] // n.count_ones() <= n, subtraction cannot underflow
pub const fn node_count(n: u32) -> u32 {
	n - n.count_ones()
}

/// Returns the number of peaks (roots of perfect subtrees) for `n` leaves
///
/// Each set bit in `n` corresponds to one perfect binary subtree
pub const fn peak_count(n: u32) -> u32 {
	n.count_ones()
}

/// Domain-separated leaf hash: `BLAKE3(0x00 || data)`
///
/// Leaves and internal nodes use distinct single-byte prefixes so that
/// a crafted leaf can never collide with an internal node hash (and
/// vice-versa). This prevents second-preimage attacks on the tree
/// structure, which is critical for future membership proofs
fn hash_leaf(data: Hash256) -> Hash256 {
	let mut buf = [0u8; 33];
	buf[0] = 0x00;
	buf[1..].copy_from_slice(data.as_bytes());
	Hash256::from_bytes(*blake3::hash(&buf).as_bytes())
}

/// Domain-separated internal node hash: `BLAKE3(0x01 || left || right)`
fn hash_pair(left: Hash256, right: Hash256) -> Hash256 {
	let mut buf = [0u8; 65];
	buf[0] = 0x01;
	buf[1..33].copy_from_slice(left.as_bytes());
	buf[33..].copy_from_slice(right.as_bytes());
	Hash256::from_bytes(*blake3::hash(&buf).as_bytes())
}

/// Balanced Merkle Forest accumulator
///
/// Maintains a compact representation of an append-only leaf sequence.
/// The number of stored peaks equals `popcount(leaf_count)`
pub struct Bmf {
	/// Number of leaves appended so far
	leaf_count: u32,
	/// Peak hashes, one per set bit in `leaf_count` (lowest-order bit first)
	peaks: Vec<Hash256>,
}

impl Default for Bmf {
	fn default() -> Self {
		Self::new()
	}
}

impl Bmf {
	/// Creates an empty accumulator
	pub const fn new() -> Self {
		Self {
			leaf_count: 0,
			peaks: Vec::new(),
		}
	}

	/// Reconstructs an accumulator from persisted state
	///
	/// Returns `None` if `peaks.len() != popcount(leaf_count)`
	pub fn from_state(leaf_count: u32, peaks: Vec<Hash256>) -> Option<Self> {
		if peaks.len() != peak_count(leaf_count) as usize {
			return None;
		}
		Some(Self { leaf_count, peaks })
	}

	/// Returns the number of leaves in the accumulator
	pub const fn leaf_count(&self) -> u32 {
		self.leaf_count
	}

	/// Returns the peak hashes
	///
	/// The slice length equals `popcount(leaf_count)`
	pub fn peaks(&self) -> &[Hash256] {
		&self.peaks
	}

	/// Appends a leaf to the accumulator
	///
	/// The number of merge operations equals `leaf_count.trailing_ones()` before
	/// the increment. Each merge pops the top peak, hashes it with the current
	/// node, and pushes the result.
	///
	/// Returns an error if `leaf_count` would overflow `u32::MAX`.
	/// The merge loop cannot fail: `trailing_ones()` is bounded by
	/// `popcount(leaf_count)`, and each merge pops a peak that was pushed
	/// by an earlier extend call
	// Bounded arithmetic: trailing_ones() <= 32
	#[allow(clippy::arithmetic_side_effects)]
	#[allow(clippy::missing_panics_doc)] // expect is on an internal invariant that cannot fire
	pub fn extend(&mut self, leaf: Hash256) -> Result<(), BmfOverflow> {
		let new_count = self.leaf_count.checked_add(1).ok_or(BmfOverflow)?;
		let merges = self.leaf_count.trailing_ones() as usize;
		let mut current = hash_leaf(leaf);
		for _ in 0..merges {
			// merges <= peak_count(leaf_count) == peaks.len(), so pop always succeeds
			#[allow(clippy::expect_used)]
			let left = self
				.peaks
				.pop()
				.expect("invariant: peaks.len() == peak_count(leaf_count)");
			current = hash_pair(left, current);
		}
		self.peaks.push(current);
		self.leaf_count = new_count;
		Ok(())
	}

	/// Computes the single root hash by bagging peaks right-to-left
	///
	/// - Empty accumulator returns `Hash256::ZERO`
	/// - Single peak returns that peak
	/// - Multiple peaks are folded from the right: `hash(peaks[n-2], hash(peaks[n-1], ...))`
	///
	/// # Panics
	///
	/// Cannot panic: all indexing and slicing is bounded by `peaks.len()`
	// Indexing and arithmetic are bounded by peaks.len() which is checked via match arm
	#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
	pub fn root(&self) -> Hash256 {
		match self.peaks.as_slice() {
			[] => Hash256::ZERO,
			[single] => *single,
			peaks => {
				// Fold right-to-left starting from the last (rightmost) peak.
				// peaks.len() >= 2 here (the single-element arm is matched above),
				// so last() always returns Some and the slice subtraction never underflows
				#[allow(clippy::expect_used)]
				let mut acc = *peaks.last().expect("non-empty branch");
				for peak in peaks[..peaks.len() - 1].iter().rev() {
					acc = hash_pair(*peak, acc);
				}
				acc
			}
		}
	}

	/// Serializes to bytes: 4-byte LE `leaf_count` followed by 32 bytes per peak
	// Arithmetic is bounded: peaks.len() <= 32 (popcount of u32), so capacity and
	// byte offsets fit comfortably in usize on any supported platform
	#[allow(clippy::arithmetic_side_effects)]
	pub fn to_bytes(&self) -> Vec<u8> {
		let mut out = Vec::with_capacity(4 + 32 * self.peaks.len());
		out.extend_from_slice(&self.leaf_count.to_le_bytes());
		for peak in &self.peaks {
			out.extend_from_slice(peak.as_bytes());
		}
		out
	}

	/// Deserializes from bytes produced by `to_bytes`
	///
	/// Returns `None` if the byte slice length does not match
	/// `4 + 32 * popcount(leaf_count)`
	// Arithmetic and indexing are bounded: expected_peaks <= 32, all offsets computed
	// from validated expected_len which equals bytes.len()
	#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
	pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
		if bytes.len() < 4 {
			return None;
		}
		let leaf_count = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
		let expected_peaks = peak_count(leaf_count) as usize;
		let expected_len = 4 + 32 * expected_peaks;
		if bytes.len() != expected_len {
			return None;
		}
		let mut peaks = Vec::with_capacity(expected_peaks);
		for i in 0..expected_peaks {
			let start = 4 + i * 32;
			let mut arr = [0u8; 32];
			arr.copy_from_slice(&bytes[start..start + 32]);
			peaks.push(Hash256::from_bytes(arr));
		}
		Some(Self { leaf_count, peaks })
	}
}
