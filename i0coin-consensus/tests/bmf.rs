// SPDX-License-Identifier: Apache-2.0

//! Tests for Balanced Merkle Forest accumulator

#![allow(
	clippy::unwrap_used,
	clippy::indexing_slicing,
	clippy::arithmetic_side_effects,
	clippy::cast_possible_truncation
)]

use i0coin_consensus::bmf::{Bmf, node_count, peak_count};
use i0coin_consensus::types::hash::Hash256;

// ---------------------------------------------------------------------------
// Helper functions
// ---------------------------------------------------------------------------

#[test]
fn node_count_zero_leaves() {
	assert_eq!(node_count(0), 0);
}

#[test]
fn node_count_one_leaf() {
	// 1 leaf, 0 internal nodes
	assert_eq!(node_count(1), 0);
}

#[test]
fn node_count_two_leaves() {
	// 2 leaves, 1 internal node
	assert_eq!(node_count(2), 1);
}

#[test]
fn node_count_three_leaves() {
	// 3 = 0b11, popcount=2, so 3-2=1 internal nodes
	assert_eq!(node_count(3), 1);
}

#[test]
fn node_count_four_leaves() {
	// 4 = 0b100, popcount=1, so 4-1=3 internal nodes
	assert_eq!(node_count(4), 3);
}

#[test]
fn node_count_seven_leaves() {
	// 7 = 0b111, popcount=3, so 7-3=4 internal nodes
	assert_eq!(node_count(7), 4);
}

#[test]
fn node_count_eight_leaves() {
	// 8 = 0b1000, popcount=1, so 8-1=7 internal nodes
	assert_eq!(node_count(8), 7);
}

#[test]
fn peak_count_zero_leaves() {
	assert_eq!(peak_count(0), 0);
}

#[test]
fn peak_count_one_leaf() {
	assert_eq!(peak_count(1), 1);
}

#[test]
fn peak_count_two_leaves() {
	assert_eq!(peak_count(2), 1);
}

#[test]
fn peak_count_three_leaves() {
	// 3 = 0b11, popcount=2
	assert_eq!(peak_count(3), 2);
}

#[test]
fn peak_count_four_leaves() {
	// 4 = 0b100, popcount=1
	assert_eq!(peak_count(4), 1);
}

#[test]
fn peak_count_five_leaves() {
	// 5 = 0b101, popcount=2
	assert_eq!(peak_count(5), 2);
}

// ---------------------------------------------------------------------------
// Bmf::new / empty state
// ---------------------------------------------------------------------------

#[test]
fn empty_bmf_leaf_count_is_zero() {
	let bmf = Bmf::new();
	assert_eq!(bmf.leaf_count(), 0);
}

#[test]
fn empty_bmf_peaks_is_empty() {
	let bmf = Bmf::new();
	assert!(bmf.peaks().is_empty());
}

#[test]
fn empty_bmf_root_is_zero() {
	let bmf = Bmf::new();
	assert_eq!(bmf.root(), Hash256::ZERO);
}

// ---------------------------------------------------------------------------
// Single leaf
// ---------------------------------------------------------------------------

#[test]
fn single_leaf_root_is_domain_separated() {
	let mut bmf = Bmf::new();
	let leaf = Hash256::from_bytes([1u8; 32]);
	bmf.extend(leaf).unwrap();
	// With domain separation, root != raw leaf value
	assert_ne!(bmf.root(), leaf);
	assert_ne!(bmf.root(), Hash256::ZERO);
}

#[test]
fn single_leaf_peak_count_is_one() {
	let mut bmf = Bmf::new();
	bmf.extend(Hash256::from_bytes([1u8; 32])).unwrap();
	assert_eq!(bmf.peaks().len(), 1);
	assert_eq!(bmf.leaf_count(), 1);
}

// ---------------------------------------------------------------------------
// Two leaves
// ---------------------------------------------------------------------------

#[test]
fn two_leaves_peak_count_is_one() {
	let mut bmf = Bmf::new();
	bmf.extend(Hash256::from_bytes([1u8; 32])).unwrap();
	bmf.extend(Hash256::from_bytes([2u8; 32])).unwrap();
	assert_eq!(bmf.peaks().len(), 1);
	assert_eq!(bmf.leaf_count(), 2);
}

#[test]
fn two_leaves_root_differs_from_either_leaf() {
	let mut bmf = Bmf::new();
	let a = Hash256::from_bytes([1u8; 32]);
	let b = Hash256::from_bytes([2u8; 32]);
	bmf.extend(a).unwrap();
	bmf.extend(b).unwrap();
	let root = bmf.root();
	assert_ne!(root, a);
	assert_ne!(root, b);
	assert_ne!(root, Hash256::ZERO);
}

// ---------------------------------------------------------------------------
// Three leaves
// ---------------------------------------------------------------------------

#[test]
fn three_leaves_peak_count_is_two() {
	let mut bmf = Bmf::new();
	for i in 1u8..=3 {
		bmf.extend(Hash256::from_bytes([i; 32])).unwrap();
	}
	assert_eq!(bmf.peaks().len(), 2);
	assert_eq!(bmf.leaf_count(), 3);
}

#[test]
fn three_leaves_root_is_nonzero() {
	let mut bmf = Bmf::new();
	for i in 1u8..=3 {
		bmf.extend(Hash256::from_bytes([i; 32])).unwrap();
	}
	assert_ne!(bmf.root(), Hash256::ZERO);
}

// ---------------------------------------------------------------------------
// Four leaves
// ---------------------------------------------------------------------------

#[test]
fn four_leaves_peak_count_is_one() {
	let mut bmf = Bmf::new();
	for i in 1u8..=4 {
		bmf.extend(Hash256::from_bytes([i; 32])).unwrap();
	}
	assert_eq!(bmf.peaks().len(), 1);
	assert_eq!(bmf.leaf_count(), 4);
}

// ---------------------------------------------------------------------------
// peak_count matches peaks().len() at each step
// ---------------------------------------------------------------------------

#[test]
fn peak_count_matches_peaks_len_incremental() {
	let mut bmf = Bmf::new();
	for i in 0u32..16 {
		assert_eq!(
			bmf.peaks().len() as u32,
			peak_count(i),
			"peak count mismatch at leaf_count={i}"
		);
		bmf.extend(Hash256::from_bytes([i as u8; 32])).unwrap();
	}
	assert_eq!(bmf.peaks().len() as u32, peak_count(16));
}

// ---------------------------------------------------------------------------
// Root changes with each new leaf
// ---------------------------------------------------------------------------

#[test]
fn root_changes_each_extend() {
	let mut bmf = Bmf::new();
	let mut prev = bmf.root();
	for i in 1u8..=8 {
		bmf.extend(Hash256::from_bytes([i; 32])).unwrap();
		let curr = bmf.root();
		assert_ne!(curr, prev, "root must change after extending leaf {i}");
		prev = curr;
	}
}

// ---------------------------------------------------------------------------
// Deterministic: same leaves => same root
// ---------------------------------------------------------------------------

#[test]
fn deterministic_same_leaves_same_root() {
	let leaves: Vec<Hash256> = (1u8..=5).map(|i| Hash256::from_bytes([i; 32])).collect();

	let mut bmf1 = Bmf::new();
	let mut bmf2 = Bmf::new();
	for &leaf in &leaves {
		bmf1.extend(leaf).unwrap();
		bmf2.extend(leaf).unwrap();
	}
	assert_eq!(bmf1.root(), bmf2.root());
}

#[test]
fn different_leaf_order_different_root() {
	// BMF is order-dependent (append-only log), so different orders give different roots
	let mut bmf1 = Bmf::new();
	bmf1.extend(Hash256::from_bytes([1u8; 32])).unwrap();
	bmf1.extend(Hash256::from_bytes([2u8; 32])).unwrap();

	let mut bmf2 = Bmf::new();
	bmf2.extend(Hash256::from_bytes([2u8; 32])).unwrap();
	bmf2.extend(Hash256::from_bytes([1u8; 32])).unwrap();

	assert_ne!(bmf1.root(), bmf2.root());
}

// ---------------------------------------------------------------------------
// Serialization
// ---------------------------------------------------------------------------

#[test]
fn serialization_roundtrip_empty() {
	let bmf = Bmf::new();
	let bytes = bmf.to_bytes();
	assert_eq!(bytes.len(), 4);
	let recovered = Bmf::from_bytes(&bytes).unwrap();
	assert_eq!(recovered.leaf_count(), 0);
	assert!(recovered.peaks().is_empty());
	assert_eq!(recovered.root(), bmf.root());
}

#[test]
fn serialization_roundtrip_nonempty() {
	let mut bmf = Bmf::new();
	for i in 1u8..=5 {
		bmf.extend(Hash256::from_bytes([i; 32])).unwrap();
	}
	let bytes = bmf.to_bytes();
	// 5 = 0b101, popcount=2, so 2 peaks => 4 + 64 = 68 bytes
	assert_eq!(bytes.len(), 4 + 32 * 2);
	let recovered = Bmf::from_bytes(&bytes).unwrap();
	assert_eq!(recovered.leaf_count(), bmf.leaf_count());
	assert_eq!(recovered.peaks(), bmf.peaks());
	assert_eq!(recovered.root(), bmf.root());
}

#[test]
fn serialization_leaf_count_le() {
	let mut bmf = Bmf::new();
	for i in 0u8..3 {
		bmf.extend(Hash256::from_bytes([i; 32])).unwrap();
	}
	let bytes = bmf.to_bytes();
	let lc = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
	assert_eq!(lc, 3);
}

#[test]
fn deserialization_invalid_length_returns_none() {
	// leaf_count=1 (1 peak) needs 4 + 32 = 36 bytes; give only 35
	let mut bad = vec![0u8; 35];
	bad[0] = 1; // leaf_count=1
	assert!(Bmf::from_bytes(&bad).is_none());
}

#[test]
fn deserialization_extra_bytes_returns_none() {
	// leaf_count=1 needs exactly 36 bytes; give 37
	let mut bad = vec![0u8; 37];
	bad[0] = 1;
	assert!(Bmf::from_bytes(&bad).is_none());
}

#[test]
fn deserialization_too_short_for_header_returns_none() {
	let bad = vec![0u8; 3];
	assert!(Bmf::from_bytes(&bad).is_none());
}

// ---------------------------------------------------------------------------
// Rebuild matches incremental
// ---------------------------------------------------------------------------

#[test]
fn rebuild_from_state_matches_incremental() {
	let mut bmf = Bmf::new();
	for i in 1u8..=7 {
		bmf.extend(Hash256::from_bytes([i; 32])).unwrap();
	}

	let lc = bmf.leaf_count();
	let peaks = bmf.peaks().to_vec();
	let rebuilt = Bmf::from_state(lc, peaks).unwrap();

	assert_eq!(rebuilt.root(), bmf.root());
	assert_eq!(rebuilt.leaf_count(), bmf.leaf_count());
	assert_eq!(rebuilt.peaks(), bmf.peaks());
}

#[test]
fn from_state_rejects_mismatched_peaks() {
	// leaf_count=3 (0b11) needs 2 peaks, give 1
	let peaks = vec![Hash256::from_bytes([1u8; 32])];
	assert!(Bmf::from_state(3, peaks).is_none());

	// leaf_count=4 (0b100) needs 1 peak, give 2
	let peaks = vec![Hash256::from_bytes([1u8; 32]), Hash256::from_bytes([2u8; 32])];
	assert!(Bmf::from_state(4, peaks).is_none());
}

// ---------------------------------------------------------------------------
// Default impl
// ---------------------------------------------------------------------------

#[test]
fn default_equals_new() {
	let a = Bmf::new();
	let b = Bmf::default();
	assert_eq!(a.leaf_count(), b.leaf_count());
	assert_eq!(a.peaks(), b.peaks());
	assert_eq!(a.root(), b.root());
}
