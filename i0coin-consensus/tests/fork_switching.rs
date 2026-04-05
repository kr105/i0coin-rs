// SPDX-License-Identifier: Apache-2.0

//! Fork switching tests
//!
//! Validates that fork-aware consensus types correctly dispatch between
//! v1 and v2 rules based on height, header variant, and transaction variant

// Tests use unwrap/indexing/arithmetic/truncation for brevity since panics are the intended failure mode
#![allow(
	clippy::unwrap_used,
	clippy::indexing_slicing,
	clippy::arithmetic_side_effects,
	clippy::cast_possible_truncation
)]

mod common;

use common::{make_v1_block, make_v2_block, v1_coinbase, v2_coinbase};
use i0coin_consensus::consensus::v1::subsidy::{self, INITIAL_SUBSIDY};
use i0coin_consensus::consensus::v2::subsidy::TAIL_EMISSION;
use i0coin_consensus::consensus::{ConsensusParams, ConsensusProfile, V2_BLOCK_VERSION};
use i0coin_consensus::types::block::BlockHeader;
use i0coin_consensus::types::hash::Hash256;
use i0coin_consensus::types::transaction::{OutPoint, Transaction, TxIn, TxOut, V2Transaction};

const FORK_HEIGHT: u32 = 10;

fn test_params() -> ConsensusParams {
	ConsensusParams {
		v2_fork_height: FORK_HEIGHT,
		// Skip PoW checks for synthetic headers
		checkpoints: &[(u32::MAX, [0u8; 32])],
		auxpow_start_height: u32::MAX,
		..ConsensusParams::mainnet()
	}
}

fn fork_profile() -> ConsensusProfile {
	ConsensusProfile::fork(&test_params())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn v1_block_below_fork_passes_v1_rules() {
	let profile = fork_profile();
	let height = FORK_HEIGHT - 1;
	let block = make_v1_block(height, 2000);

	profile.block_rules.check_block(&block).unwrap();
	profile
		.block_rules
		.check_block_context(&block, height, 1000, 2100)
		.unwrap();
}

#[test]
fn v2_block_at_fork_passes_v2_rules() {
	let profile = fork_profile();
	let height = FORK_HEIGHT;
	let block = make_v2_block(height, 1_700_000_100);

	profile.block_rules.check_block(&block).unwrap();
	profile
		.block_rules
		.check_block_context(&block, height, 1_700_000_000, 1_700_000_200)
		.unwrap();
}

#[test]
fn v1_block_at_fork_rejected() {
	let profile = fork_profile();
	let height = FORK_HEIGHT;
	let block = make_v1_block(height, 2000);

	let err = profile
		.block_rules
		.check_block_context(&block, height, 1000, 2100)
		.unwrap_err();
	assert!(err.to_string().contains("v1 header"), "{err}");
}

#[test]
fn v2_block_below_fork_rejected() {
	let profile = fork_profile();
	let height = FORK_HEIGHT - 1;
	let block = make_v2_block(height, 2000);

	let err = profile
		.block_rules
		.check_block_context(&block, height, 1000, 2100)
		.unwrap_err();
	assert!(err.to_string().contains("v2 header"), "{err}");
}

#[test]
fn subsidy_switches_at_fork_height() {
	let profile = fork_profile();

	// Pre-fork: v1 halving subsidy
	let pre_fork_subsidy = profile.subsidy.block_subsidy(0);
	assert_eq!(pre_fork_subsidy, INITIAL_SUBSIDY);

	let pre_fork_subsidy = profile.subsidy.block_subsidy(FORK_HEIGHT - 1);
	assert_eq!(pre_fork_subsidy, subsidy::get_block_subsidy(FORK_HEIGHT - 1));

	// At fork: v2 tail emission
	let at_fork_subsidy = profile.subsidy.block_subsidy(FORK_HEIGHT);
	assert_eq!(at_fork_subsidy, TAIL_EMISSION);

	// After fork: still tail emission
	let post_fork_subsidy = profile.subsidy.block_subsidy(FORK_HEIGHT + 1000);
	assert_eq!(post_fork_subsidy, TAIL_EMISSION);

	// max_money bounded by MAX_OUTPUT_VALUE for sanity
	assert_eq!(
		profile.subsidy.max_money(),
		i0coin_consensus::consensus::v2::block_rules::MAX_OUTPUT_VALUE
	);
}

#[test]
fn difficulty_dispatches_by_height() {
	let profile = fork_profile();

	// Pre-fork: v1 algorithm names
	let algo = profile.difficulty.active_algorithm(0);
	assert_eq!(algo, "Bitcoin/2016-block");

	let algo = profile.difficulty.active_algorithm(FORK_HEIGHT - 1);
	// Height 9 is still in "Bitcoin/2016-block" range
	assert_eq!(algo, "Bitcoin/2016-block");

	// At and after fork: ASERT
	let algo = profile.difficulty.active_algorithm(FORK_HEIGHT);
	assert_eq!(algo, "ASERT");

	let algo = profile.difficulty.active_algorithm(FORK_HEIGHT + 100);
	assert_eq!(algo, "ASERT");
}

#[test]
fn pow_dispatches_by_header_variant() {
	let profile = fork_profile();

	// V1 header with easy target passes v1 PoW
	let v1_header = BlockHeader::v1(1, Hash256::ZERO, Hash256::ZERO, 0, 0x2100_ffff, 0);
	profile.pow.check_proof_of_work(&v1_header).unwrap();

	// V2 header with easy target passes v2 PoW
	let v2_header = BlockHeader::v2(
		V2_BLOCK_VERSION,
		Hash256::ZERO,
		Hash256::ZERO,
		0,
		0x2100_ffff,
		0,
		0,
		Hash256::ZERO,
		Hash256::ZERO,
		Hash256::ZERO,
		0,
	);
	profile.pow.check_proof_of_work(&v2_header).unwrap();

	// V1 header with impossible target fails
	let hard_v1 = BlockHeader::v1(1, Hash256::ZERO, Hash256::ZERO, 0, 0x0100_0001, 0);
	assert!(profile.pow.check_proof_of_work(&hard_v1).is_err());
}

#[test]
fn script_config_dispatches_by_height() {
	let profile = fork_profile();

	// Both v1 and v2 should be callable without panicking
	// We can't easily construct a valid script execution, but we can verify
	// the dispatch doesn't panic and returns an error for empty scripts
	let tx = Transaction::v1(
		1,
		vec![TxIn {
			prev_output: OutPoint {
				txid: Hash256::from_bytes([0xaa; 32]),
				index: 0,
			},
			script_sig: vec![],
			sequence: 0,
		}],
		vec![TxOut {
			value: 100,
			output_type: 0,
			script_pubkey: vec![0x51],
		}],
		0,
	);

	let spent_outputs = vec![TxOut {
		value: 100,
		output_type: 0,
		script_pubkey: vec![0x51],
	}];

	// Pre-fork: uses v1 rules
	let result = profile
		.script_config
		.verify_script(&[], &[0x51], &tx, 0, &spent_outputs, FORK_HEIGHT - 1);
	// OP_1 with empty scriptSig succeeds (P2SH not triggered)
	assert!(result.is_ok());

	// Post-fork: V2ScriptConfig rejects V1 transactions
	let result = profile
		.script_config
		.verify_script(&[], &[0x51], &tx, 0, &spent_outputs, FORK_HEIGHT);
	assert!(result.is_err(), "V1 tx should be rejected post-fork");
}

#[test]
fn check_transaction_v1_variant() {
	let profile = fork_profile();

	// ForkAwareBlockRules::check_transaction() has no height parameter, so it
	// can only do structural validation for the transaction variant itself.
	let tx = v1_coinbase(5, subsidy::get_block_subsidy(5));
	profile.block_rules.check_transaction(&tx).unwrap();

	// Invalid v1 transaction (no outputs)
	let bad_tx = Transaction::v1(
		1,
		vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig: vec![0x01, 0x05],
			sequence: 0xFFFF_FFFF,
		}],
		vec![],
		0,
	);
	assert!(profile.block_rules.check_transaction(&bad_tx).is_err());
}

#[test]
fn check_transaction_v2_variant() {
	let profile = fork_profile();

	// Valid v2 transaction
	let tx = v2_coinbase(FORK_HEIGHT);
	profile.block_rules.check_transaction(&tx).unwrap();

	// Invalid v2 transaction (negative output)
	let bad_tx = Transaction::V2(V2Transaction {
		version: 2,
		max_fee_cpu: 0,
		max_fee_storage: 0,
		max_fee_bandwidth: 0,
		priority_fee_rate: 0,
		vin: vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig: vec![0x01, 0x00],
			sequence: 0,
		}],
		vout: vec![TxOut {
			value: -1,
			output_type: 0,
			script_pubkey: vec![0x51],
		}],
		data_inputs: vec![],
		locktime: 0,
	});
	assert!(profile.block_rules.check_transaction(&bad_tx).is_err());
}

// ---------------------------------------------------------------------------
// H1 fix: reject V1 transactions in post-fork V2 blocks
// ---------------------------------------------------------------------------

#[test]
fn v2_block_with_all_v2_txs_passes_check_block() {
	let profile = fork_profile();
	let height = FORK_HEIGHT;
	let block = make_v2_block(height, 1_700_000_100);
	profile.block_rules.check_block(&block).unwrap();
}

#[test]
fn v2_block_with_v1_tx_rejected_by_check_block() {
	use i0coin_consensus::consensus::v2::hash::V2Hasher;
	use i0coin_consensus::types::block::{Block, compute_merkle_root};

	let profile = fork_profile();
	let height = FORK_HEIGHT;

	// Build a v2 block but sneak a v1 transaction in
	let coinbase = v2_coinbase(height);
	let v1_tx = Transaction::v1(
		1,
		vec![TxIn {
			prev_output: OutPoint {
				txid: Hash256::from_bytes([0xbb; 32]),
				index: 0,
			},
			script_sig: vec![0x00],
			sequence: 0xFFFF_FFFF,
		}],
		vec![TxOut {
			value: 100,
			output_type: 0,
			script_pubkey: vec![0x51],
		}],
		0,
	);

	let txids = vec![coinbase.txid(), v1_tx.txid()];
	let (merkle_root, _) = compute_merkle_root(&V2Hasher, &txids);

	let block = Block {
		header: BlockHeader::v2(
			V2_BLOCK_VERSION,
			Hash256::ZERO,
			merkle_root,
			1_700_000_100,
			0x2100_ffff,
			0,
			height,
			Hash256::ZERO,
			Hash256::ZERO,
			Hash256::ZERO,
			0,
		),
		transactions: vec![coinbase, v1_tx],
	};

	let err = profile.block_rules.check_block(&block).unwrap_err();
	assert!(
		err.to_string().contains("v1 transaction"),
		"expected v1 tx rejection, got: {err}"
	);
}

#[test]
fn v1_block_with_v1_txs_passes_check_block() {
	let profile = fork_profile();
	let height = FORK_HEIGHT - 1;
	let block = make_v1_block(height, 2000);
	profile.block_rules.check_block(&block).unwrap();
}
