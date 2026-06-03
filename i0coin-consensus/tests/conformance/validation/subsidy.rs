// SPDX-License-Identifier: Apache-2.0

use i0coin_consensus::consensus::ConsensusProfile;
use i0coin_consensus::consensus::params::ConsensusParams;
use i0coin_consensus::consensus::v1::subsidy::{COIN, HALVING_INTERVAL, INITIAL_SUBSIDY};
use i0coin_consensus::consensus::v2::subsidy::TAIL_EMISSION;

#[test]
fn v1_initial_subsidy_is_48_coins() {
	let profile = ConsensusProfile::v1();
	assert_eq!(profile.subsidy.block_subsidy(1), INITIAL_SUBSIDY);
	assert_eq!(INITIAL_SUBSIDY, 48 * COIN);
}

#[test]
fn v1_subsidy_halves_at_interval() {
	let profile = ConsensusProfile::v1();
	assert_eq!(profile.subsidy.block_subsidy(HALVING_INTERVAL), INITIAL_SUBSIDY / 2);
}

#[test]
fn v1_subsidy_halves_again() {
	let profile = ConsensusProfile::v1();
	assert_eq!(profile.subsidy.block_subsidy(2 * HALVING_INTERVAL), INITIAL_SUBSIDY / 4);
}

#[test]
fn v1_subsidy_reaches_zero() {
	let profile = ConsensusProfile::v1();
	assert_eq!(profile.subsidy.block_subsidy(64 * HALVING_INTERVAL), 0);
}

#[test]
fn v2_subsidy_is_tail_emission() {
	let profile = ConsensusProfile::v2();
	assert_eq!(profile.subsidy.block_subsidy(1), TAIL_EMISSION);
	assert_eq!(profile.subsidy.block_subsidy(1_000_000), TAIL_EMISSION);
}

#[test]
fn v2_tail_emission_value() {
	assert_eq!(TAIL_EMISSION, 5 * COIN);
}

#[test]
fn fork_aware_subsidy_transitions() {
	let params = ConsensusParams {
		v2_fork_height: 100,
		..ConsensusParams::testing()
	};
	let profile = ConsensusProfile::fork(&params);

	// Height 99 is pre-fork: should return v1 initial subsidy (height < first halving)
	assert_eq!(profile.subsidy.block_subsidy(99), INITIAL_SUBSIDY);

	// Height 100 is at the fork: should return v2 tail emission
	assert_eq!(profile.subsidy.block_subsidy(100), TAIL_EMISSION);
}
