// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::unwrap_used)]

use i0coin_consensus::consensus::compact::{bits_u256, compact_to_target, target_to_compact};
use i0coin_consensus::consensus::U256;

#[test]
fn genesis_bits_roundtrip() {
	let (target, neg, ovf) = compact_to_target(0x1e0f_fff0);
	assert!(!neg);
	assert!(!ovf);
	assert!(target > U256::zero());

	let compact = target_to_compact(target);
	assert_eq!(compact, 0x1e0f_fff0);
}

#[test]
fn hardcoded_difficulty_16_roundtrip() {
	let (target, neg, ovf) = compact_to_target(0x1c0f_fff0);
	assert!(!neg);
	assert!(!ovf);

	let compact = target_to_compact(target);
	assert_eq!(compact, 0x1c0f_fff0);
}

#[test]
fn zero_target() {
	let (target, _, _) = compact_to_target(0);
	assert_eq!(target, U256::zero());
	assert_eq!(target_to_compact(U256::zero()), 0);
}

#[test]
fn small_exponent() {
	let (target, neg, ovf) = compact_to_target(0x0300_0001);
	assert!(!neg);
	assert!(!ovf);
	assert_eq!(target, U256::from(1));
}

#[test]
fn negative_flag() {
	let compact = 0x0380_0001;
	let (_, neg, _) = compact_to_target(compact);
	assert!(neg);
}

#[test]
fn overflow_detection() {
	let compact = 0x2300_0001;
	let (_, _, ovf) = compact_to_target(compact);
	assert!(ovf);
}

#[test]
fn bits_u256_zero() {
	assert_eq!(bits_u256(U256::zero()), 0);
}

#[test]
fn bits_u256_one() {
	assert_eq!(bits_u256(U256::from(1)), 1);
}

#[test]
fn bits_u256_powers_of_two() {
	assert_eq!(bits_u256(U256::from(128)), 8);
	assert_eq!(bits_u256(U256::from(256)), 9);
	assert_eq!(bits_u256(U256::from(0xffff_u64)), 16);
}
