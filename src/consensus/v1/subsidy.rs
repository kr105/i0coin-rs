// SPDX-License-Identifier: Apache-2.0

//! V1 block subsidy (reward) calculation and monetary constants

use crate::consensus::SubsidyPolicy;

/// Number of base units per coin (10^8)
pub const COIN: i64 = 100_000_000;

/// Maximum total supply in base units
///
/// 48 * 218750 * 2 = 21,000,000 (geometric series sum with halving)
#[allow(clippy::arithmetic_side_effects)] // constant multiplication of known values
pub const MAX_MONEY: i64 = 21_000_000 * COIN;

/// Number of blocks between subsidy halvings
pub const HALVING_INTERVAL: u32 = 218_750;

/// Initial block reward in base units (48 coins)
#[allow(clippy::arithmetic_side_effects)] // constant multiplication of known values
pub const INITIAL_SUBSIDY: i64 = 48 * COIN;

/// V1 subsidy policy implementation
pub struct V1Subsidy;

impl SubsidyPolicy for V1Subsidy {
	fn block_subsidy(&self, height: u32) -> i64 {
		get_block_subsidy(height)
	}

	fn max_money(&self) -> i64 {
		MAX_MONEY
	}
}

/// Returns the block reward in base units for a given chain height
///
/// The subsidy starts at 48 I0C and halves every 218,750 blocks.
/// Returns 0 when the number of halvings reaches 64 (prevents
/// shift overflow on the i64)
pub const fn get_block_subsidy(height: u32) -> i64 {
	#[allow(clippy::arithmetic_side_effects)] // height / constant, no overflow possible
	let halvings = height / HALVING_INTERVAL;

	if halvings >= 64 {
		return 0;
	}

	// halvings < 64, so right-shift is safe and won't lose the sign bit
	#[allow(clippy::arithmetic_side_effects)]
	let subsidy = INITIAL_SUBSIDY >> halvings;
	subsidy
}
