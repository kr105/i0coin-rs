// SPDX-License-Identifier: Apache-2.0

//! V2 block subsidy: perpetual tail emission
//!
//! Every block after the v2 fork receives a fixed 5 I0C reward with no
//! halving schedule

use crate::consensus::SubsidyPolicy;
use crate::consensus::v1::subsidy::COIN;

/// Perpetual block reward in base units (5 I0C)
#[allow(clippy::arithmetic_side_effects)] // constant multiplication of known values
pub const TAIL_EMISSION: i64 = 5 * COIN;

/// V2 subsidy policy: constant tail emission, no supply cap
pub struct V2Subsidy;

impl SubsidyPolicy for V2Subsidy {
	fn block_subsidy(&self, _height: u32) -> i64 {
		TAIL_EMISSION
	}

	fn max_money(&self) -> i64 {
		// No supply cap, but bounded by MAX_OUTPUT_VALUE for sanity
		super::block_rules::MAX_OUTPUT_VALUE
	}
}
