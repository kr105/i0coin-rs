// SPDX-License-Identifier: Apache-2.0

//! Tests for the miner module: block assembly, nonce grinding, and validation

#![allow(
	clippy::unwrap_used,
	clippy::indexing_slicing,
	clippy::arithmetic_side_effects,
	clippy::panic
)]

use std::sync::atomic::AtomicBool;

use i0coin::consensus::U256;
use i0coin::consensus::v2::block_rules::check_block;
use i0coin::consensus::v2::subsidy::TAIL_EMISSION;
use i0coin::miner::{GrindResult, assemble_v2_block, grind_nonce};
use i0coin::types::block::BlockHeader;
use i0coin::types::hash::Hash256;

#[test]
fn grind_nonce_finds_valid_nonce_easy_target() {
	// Use a very easy target (most of the 256-bit range)
	let target = U256::MAX >> 1;
	let mut block = assemble_v2_block(1, Hash256::ZERO, 1_700_000_000, 0x2100_ffff);
	let BlockHeader::V2(ref mut header) = block.header else {
		panic!("expected V2");
	};
	let cancel = AtomicBool::new(false);
	let result = grind_nonce(header, &target, &cancel);
	assert_eq!(result, GrindResult::Found);
}

#[test]
fn grind_nonce_respects_cancel_flag() {
	// Impossible target
	let target = U256::one();
	let mut block = assemble_v2_block(1, Hash256::ZERO, 1_700_000_000, 0x0100_0001);
	let BlockHeader::V2(ref mut header) = block.header else {
		panic!("expected V2");
	};
	// Set cancel before starting -- should return Cancelled immediately
	let cancel = AtomicBool::new(true);
	let result = grind_nonce(header, &target, &cancel);
	assert_eq!(result, GrindResult::Cancelled);
}

#[test]
fn grind_nonce_produces_valid_pow_hash() {
	// Use a very easy target so this completes quickly in debug builds
	let target = U256::MAX >> 1;
	let mut block = assemble_v2_block(42, Hash256::from_bytes([0xab; 32]), 1_700_000_000, 0x2100_ffff);
	let BlockHeader::V2(ref mut header) = block.header else {
		panic!("expected V2");
	};
	let cancel = AtomicBool::new(false);
	let result = grind_nonce(header, &target, &cancel);
	assert_eq!(result, GrindResult::Found);

	// Verify the resulting hash is actually below the target
	let wrapped = BlockHeader::V2(header.clone());
	let header_bytes = wrapped.to_bytes();
	let pow_hash = blake3::derive_key("i0coin-pow-v1", &header_bytes);
	let hash_value = U256::from_little_endian(&pow_hash);
	assert!(hash_value <= target);
}

#[test]
fn assemble_v2_block_valid() {
	let block = assemble_v2_block(100, Hash256::from_bytes([0x11; 32]), 1_700_000_000, 0x2100_ffff);
	assert!(check_block(&block).is_ok());
}

#[test]
fn assemble_v2_block_correct_height() {
	let block = assemble_v2_block(500, Hash256::ZERO, 1_700_000_000, 0x2100_ffff);
	assert_eq!(block.header.height(), Some(500));
}

#[test]
fn assemble_v2_block_correct_subsidy() {
	let block = assemble_v2_block(1, Hash256::ZERO, 1_700_000_000, 0x2100_ffff);
	assert_eq!(block.transactions[0].vout()[0].value, TAIL_EMISSION);
}

#[test]
fn assemble_v2_block_has_coinbase() {
	let block = assemble_v2_block(1, Hash256::ZERO, 1_700_000_000, 0x2100_ffff);
	assert_eq!(block.transactions.len(), 1);
	assert!(block.transactions[0].is_coinbase());
}

#[test]
fn assemble_v2_block_merkle_root_matches() {
	use i0coin::consensus::v2::hash::V2Hasher;
	use i0coin::types::block::compute_merkle_root;
	use i0coin::types::transaction::Transaction;

	let block = assemble_v2_block(10, Hash256::ZERO, 1_700_000_000, 0x2100_ffff);
	let txids: Vec<Hash256> = block.transactions.iter().map(Transaction::txid).collect();
	let (computed, mutated) = compute_merkle_root(&V2Hasher, &txids);
	assert!(!mutated);
	assert_eq!(computed, block.header.merkle_root());
}

#[test]
fn assemble_v2_block_prev_hash_preserved() {
	let prev = Hash256::from_bytes([0xde; 32]);
	let block = assemble_v2_block(1, prev, 1_700_000_000, 0x2100_ffff);
	assert_eq!(block.header.prev_hash(), prev);
}

#[test]
fn assemble_v2_block_bits_preserved() {
	let block = assemble_v2_block(1, Hash256::ZERO, 1_700_000_000, 0x1e0f_ffff);
	assert_eq!(block.header.bits(), 0x1e0f_ffff);
}
