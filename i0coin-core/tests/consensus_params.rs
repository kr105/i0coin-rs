// SPDX-License-Identifier: Apache-2.0

use i0coin_core::consensus::ConsensusParams;

#[test]
fn mainnet_fork_height() {
	let params = ConsensusParams::mainnet();
	assert_eq!(params.v2_fork_height, 4_695_000);
}

#[test]
fn testing_params_have_fork_height() {
	let params = ConsensusParams::testing();
	assert_eq!(params.v2_fork_height, 4_695_000);
}
