// SPDX-License-Identifier: Apache-2.0

// Tests use unwrap/indexing for brevity since panics are the intended failure mode
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use i0coin_consensus::consensus::SubsidyPolicy;
use i0coin_consensus::consensus::v1::subsidy::COIN;
use i0coin_consensus::consensus::v2::subsidy::{TAIL_EMISSION, V2Subsidy};

#[test]
fn tail_emission_constant_is_5_coins() {
	assert_eq!(TAIL_EMISSION, 5 * COIN);
}

#[test]
fn subsidy_at_any_height_is_constant() {
	let policy = V2Subsidy;
	assert_eq!(policy.block_subsidy(0), TAIL_EMISSION);
	assert_eq!(policy.block_subsidy(1), TAIL_EMISSION);
	assert_eq!(policy.block_subsidy(1_000_000), TAIL_EMISSION);
	assert_eq!(policy.block_subsidy(100_000_000), TAIL_EMISSION);
	assert_eq!(policy.block_subsidy(u32::MAX), TAIL_EMISSION);
}

#[test]
fn no_halving_ever() {
	let policy = V2Subsidy;
	// Check around what would be v1 halving boundaries
	assert_eq!(policy.block_subsidy(218_749), TAIL_EMISSION);
	assert_eq!(policy.block_subsidy(218_750), TAIL_EMISSION);
	assert_eq!(policy.block_subsidy(437_500), TAIL_EMISSION);
}

#[test]
fn max_money_bounded_by_max_output_value() {
	let policy = V2Subsidy;
	// No supply cap, but bounded by MAX_OUTPUT_VALUE for sanity
	assert_eq!(
		policy.max_money(),
		i0coin_consensus::consensus::v2::block_rules::MAX_OUTPUT_VALUE
	);
}

#[test]
fn subsidy_never_zero() {
	let policy = V2Subsidy;
	// Unlike v1, subsidy never drops to zero
	assert_ne!(policy.block_subsidy(14_000_000), 0);
	assert_ne!(policy.block_subsidy(u32::MAX), 0);
}
