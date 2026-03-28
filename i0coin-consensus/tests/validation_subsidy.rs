// SPDX-License-Identifier: Apache-2.0

// Tests use unwrap/indexing for brevity since panics are the intended failure mode
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use i0coin_consensus::consensus::v1::subsidy::{COIN, HALVING_INTERVAL, INITIAL_SUBSIDY, MAX_MONEY, get_block_subsidy};

#[test]
fn constants_are_correct() {
	assert_eq!(COIN, 100_000_000);
	assert_eq!(MAX_MONEY, 2_100_000_000_000_000);
	assert_eq!(HALVING_INTERVAL, 218_750);
	assert_eq!(INITIAL_SUBSIDY, 4_800_000_000); // 48 I0C
}

#[test]
fn subsidy_at_genesis() {
	assert_eq!(get_block_subsidy(0), 48 * COIN);
}

#[test]
fn subsidy_before_first_halving() {
	assert_eq!(get_block_subsidy(218_749), 48 * COIN);
}

#[test]
fn subsidy_at_first_halving() {
	assert_eq!(get_block_subsidy(218_750), 24 * COIN);
}

#[test]
fn subsidy_at_second_halving() {
	assert_eq!(get_block_subsidy(437_500), 12 * COIN);
}

#[test]
fn subsidy_at_third_halving() {
	assert_eq!(get_block_subsidy(656_250), 6 * COIN);
}

#[test]
fn subsidy_zero_after_64_halvings() {
	// 64 * 218_750 = 14_000_000
	assert_eq!(get_block_subsidy(14_000_000), 0);
	assert_eq!(get_block_subsidy(u32::MAX), 0);
}

#[test]
fn total_supply_does_not_exceed_max_money() {
	// Integer truncation during halvings means the actual mined total is
	// slightly less than MAX_MONEY (same behavior as Bitcoin)
	let mut total: i64 = 0;
	let mut height: u32 = 0;
	loop {
		let subsidy = get_block_subsidy(height);
		if subsidy == 0 {
			break;
		}
		// Each halving period has HALVING_INTERVAL blocks at this subsidy
		total += subsidy * i64::from(HALVING_INTERVAL);
		height += HALVING_INTERVAL;
	}
	assert!(total <= MAX_MONEY);
}
