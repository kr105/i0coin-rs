// SPDX-License-Identifier: Apache-2.0

//! AuxPoW conformance tests
//!
//! Building valid AuxPoW proofs requires constructing parent block coinbases
//! with embedded merkle commitments. The existing tests/auxpow.rs covers these
//! cases. These stubs verify the conformance framework is wired up for future
//! AuxPoW builder-based tests

use i0coin_consensus::consensus::params::{AUXPOW_CHAIN_ID, ConsensusParams};

#[test]
fn auxpow_chain_id_is_configured() {
	assert_eq!(AUXPOW_CHAIN_ID, 0x0002);
}

#[test]
fn auxpow_activation_height_in_testing_params() {
	let params = ConsensusParams::testing();
	// testing() disables AuxPoW by setting start height to u32::MAX
	assert_eq!(params.auxpow_start_height, u32::MAX);
}

#[test]
fn auxpow_activation_height_in_mainnet_params() {
	let params = ConsensusParams::mainnet();
	assert_eq!(params.auxpow_start_height, 160_000);
}
