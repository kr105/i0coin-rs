// SPDX-License-Identifier: Apache-2.0

use i0coin_consensus::consensus::fee::BaseFees;
use i0coin_consensus::consensus::params::genesis_block;
use i0coin_consensus::consensus::v1::block_rules::MAX_FUTURE_BLOCK_TIME as V1_MAX_FUTURE;
use i0coin_consensus::consensus::v2::difficulty::MAX_FUTURE_BLOCK_TIME as V2_MAX_FUTURE;
use i0coin_consensus::consensus::{ConsensusParams, ConsensusProfile, U256, V2_BLOCK_VERSION, encode_block_version};
use i0coin_consensus::types::block::BlockHeader;
use i0coin_consensus::types::hash::Hash256;
use i0coin_test_support::conformance::synthetic_chain::*;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Builds a V1 chain with at least 11 headers so MTP is well-defined
fn v1_chain_with_history() -> SyntheticChain {
	let mut chain = SyntheticChain::new(SyntheticChainParams::v1_only());
	chain.extend_headers(11);
	chain
}

/// Builds a V2 chain with at least 11 headers
fn v2_chain_with_history() -> SyntheticChain {
	let mut chain = SyntheticChain::new(SyntheticChainParams::v2_only());
	chain.extend_headers(11);
	chain
}

// ---------------------------------------------------------------------------
// Timestamp future limit tests
// ---------------------------------------------------------------------------

#[test]
fn v1_timestamp_beyond_future_offset_rejected() {
	let chain = v1_chain_with_history();
	let params = chain.consensus().clone();
	let height = chain.height() + 1;
	let mtp = chain.median_time();
	let adjusted = chain.adjusted_time();

	// One second past the allowed window
	let bad_ts = adjusted + V1_MAX_FUTURE + 1;
	let header = BlockHeader::v1(1, chain.tip().block_hash(), Hash256::ZERO, bad_ts, 0x1d00_ffff, 0);

	let result = chain
		.profile()
		.block_rules
		.check_header_context(&header, height, mtp, adjusted, &params);
	assert!(
		result.is_err(),
		"expected rejection for timestamp beyond V1 future offset"
	);
}

#[test]
fn v2_timestamp_beyond_future_offset_rejected() {
	let chain = v2_chain_with_history();
	let params = chain.consensus().clone();
	let height = chain.height() + 1;
	let mtp = chain.median_time();
	let adjusted = chain.adjusted_time();

	let bad_ts = adjusted + V2_MAX_FUTURE + 1;
	let header = BlockHeader::v2(
		V2_BLOCK_VERSION,
		chain.tip().block_hash(),
		Hash256::ZERO,
		bad_ts,
		0x207f_ffff,
		0,
		height,
		Hash256::ZERO,
		Hash256::ZERO,
		Hash256::ZERO,
		0,
	);

	let result = chain
		.profile()
		.block_rules
		.check_header_context(&header, height, mtp, adjusted, &params);
	assert!(
		result.is_err(),
		"expected rejection for timestamp beyond V2 future offset"
	);
}

// ---------------------------------------------------------------------------
// MTP timestamp tests
// ---------------------------------------------------------------------------

#[test]
fn v1_timestamp_at_or_before_mtp_rejected() {
	let chain = v1_chain_with_history();
	let params = chain.consensus().clone();
	let height = chain.height() + 1;
	let mtp = chain.median_time();
	let adjusted = chain.adjusted_time();

	// Timestamp exactly equal to MTP must be rejected (must be strictly greater)
	let header = BlockHeader::v1(1, chain.tip().block_hash(), Hash256::ZERO, mtp, 0x1d00_ffff, 0);

	let result = chain
		.profile()
		.block_rules
		.check_header_context(&header, height, mtp, adjusted, &params);
	assert!(result.is_err(), "expected rejection for timestamp equal to MTP");
}

#[test]
fn v2_timestamp_at_or_before_mtp_rejected() {
	let chain = v2_chain_with_history();
	let params = chain.consensus().clone();
	let height = chain.height() + 1;
	let mtp = chain.median_time();
	let adjusted = chain.adjusted_time();

	let header = BlockHeader::v2(
		V2_BLOCK_VERSION,
		chain.tip().block_hash(),
		Hash256::ZERO,
		mtp,
		0x207f_ffff,
		0,
		height,
		Hash256::ZERO,
		Hash256::ZERO,
		Hash256::ZERO,
		0,
	);

	let result = chain
		.profile()
		.block_rules
		.check_header_context(&header, height, mtp, adjusted, &params);
	assert!(result.is_err(), "expected rejection for timestamp equal to MTP in V2");
}

// ---------------------------------------------------------------------------
// AuxPoW and chain ID tests
// ---------------------------------------------------------------------------

#[test]
fn v1_legacy_header_after_auxpow_start_rejected() {
	let params = ConsensusParams {
		auxpow_start_height: 5,
		..ConsensusParams::mainnet()
	};
	let chain_params = SyntheticChainParams {
		genesis_block: genesis_block(),
		consensus: params.clone(),
		profile: ConsensusProfile::fork(&params),
		initial_base_fees: BaseFees::initial(),
		synthetic_pow_limit: U256::MAX,
		synthetic_time_step: 60,
	};

	// Build past the auxpow_start_height -- fork_height is mainnet (4_703_000),
	// so all these headers are v1
	let chain = SyntheticChain::new_at_height(chain_params, 10);
	let height = chain.height() + 1;
	let mtp = chain.median_time();
	let adjusted = chain.adjusted_time();

	// Legacy header: version == 1 (no chain ID, no AuxPoW flag) -- rejected after auxpow_start_height
	let legacy_header = BlockHeader::v1(1, chain.tip().block_hash(), Hash256::ZERO, adjusted, 0x1d00_ffff, 0);

	let result = chain
		.profile()
		.block_rules
		.check_header_context(&legacy_header, height, mtp, adjusted, &params);
	assert!(
		result.is_err(),
		"expected rejection for legacy V1 header after auxpow_start_height"
	);
}

#[test]
fn wrong_chain_id_rejected() {
	let params = ConsensusParams {
		auxpow_start_height: 5,
		strict_chain_id: true,
		..ConsensusParams::mainnet()
	};
	let chain_params = SyntheticChainParams {
		genesis_block: genesis_block(),
		consensus: params.clone(),
		profile: ConsensusProfile::fork(&params),
		initial_base_fees: BaseFees::initial(),
		synthetic_pow_limit: U256::MAX,
		synthetic_time_step: 60,
	};

	let chain = SyntheticChain::new_at_height(chain_params, 10);
	let height = chain.height() + 1;
	let mtp = chain.median_time();
	let adjusted = chain.adjusted_time();

	// Version with wrong chain_id (0x9999 != AUXPOW_CHAIN_ID)
	let wrong_version = encode_block_version(1, 0x9999);
	let bad_header = BlockHeader::v1(
		wrong_version,
		chain.tip().block_hash(),
		Hash256::ZERO,
		adjusted,
		0x1d00_ffff,
		0,
	);

	let result = chain
		.profile()
		.block_rules
		.check_header_context(&bad_header, height, mtp, adjusted, &params);
	assert!(result.is_err(), "expected rejection for header with wrong chain ID");
}

// ---------------------------------------------------------------------------
// V2 height mismatch test
// ---------------------------------------------------------------------------

#[test]
fn v2_header_height_mismatch_rejected() {
	let chain = v2_chain_with_history();
	let params = chain.consensus().clone();
	let height = chain.height() + 1;
	let mtp = chain.median_time();
	let adjusted = chain.adjusted_time();

	// Header claims a height that doesn't match the expected chain height
	let wrong_height = height + 100;
	let header = BlockHeader::v2(
		V2_BLOCK_VERSION,
		chain.tip().block_hash(),
		Hash256::ZERO,
		adjusted,
		0x207f_ffff,
		0,
		wrong_height,
		Hash256::ZERO,
		Hash256::ZERO,
		Hash256::ZERO,
		0,
	);

	let result = chain
		.profile()
		.block_rules
		.check_header_context(&header, height, mtp, adjusted, &params);
	assert!(
		result.is_err(),
		"expected rejection for V2 header with mismatched height"
	);
}
