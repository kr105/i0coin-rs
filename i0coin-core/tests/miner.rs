// SPDX-License-Identifier: Apache-2.0

//! Tests for the miner module: block assembly, nonce grinding, and validation

#![allow(
	clippy::unwrap_used,
	clippy::indexing_slicing,
	clippy::arithmetic_side_effects,
	clippy::panic,
	clippy::significant_drop_tightening, // mutex guard patterns trigger false positives
	clippy::match_wildcard_for_single_variants // test panics use _ for brevity
)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use i0coin_core::address::Address;
use i0coin_core::consensus::v2::block_rules::check_block;
use i0coin_core::consensus::v2::subsidy::TAIL_EMISSION;
use i0coin_core::consensus::{U256, V2_BLOCK_VERSION};
use i0coin_core::miner::{
	GrindResult, LastMinedBlock, MinerHandle, MinerStats, assemble_v2_block, format_hashrate, format_u64, grind_nonce,
	should_mine_at_tip,
};
use i0coin_core::script::engine::OutputType;
use i0coin_core::types::block::{Block, BlockHeader};
use i0coin_core::types::hash::Hash256;
use i0coin_core::types::transaction::Transaction;
use i0coin_core::wallet::keys::{WalletPublicKey, generate_keypair};

/// Generates a random coinbase script and output type for tests
fn test_coinbase_script() -> (Vec<u8>, u8) {
	let (_, pubkey, _) = generate_keypair(OutputType::Schnorr).unwrap();
	let pk_bytes = match &pubkey {
		WalletPublicKey::Schnorr(pk) => pk.as_slice(),
		_ => panic!("expected Schnorr"),
	};
	let addr = Address::from_pubkey(pk_bytes, OutputType::Schnorr);
	let (script, ot) = addr.to_script_pubkey().unwrap();
	(script, ot.as_u8())
}

#[test]
fn grind_nonce_finds_valid_nonce_easy_target() {
	// Use a very easy target (most of the 256-bit range)
	let target = U256::MAX >> 1;
	let (cs, cot) = test_coinbase_script();
	let mut block = assemble_v2_block(
		1,
		Hash256::ZERO,
		1_700_000_000,
		0x2100_ffff,
		&cs,
		cot,
		Hash256::ZERO,
		Hash256::ZERO,
		Hash256::ZERO, // filter_root
	);
	let BlockHeader::V2(ref mut header) = block.header else {
		panic!("expected V2");
	};
	let keep_running = Arc::new(AtomicBool::new(true));
	let cancel = Arc::new(AtomicBool::new(false));
	let total_hashes = Arc::new(AtomicU64::new(0));
	let result = grind_nonce(header, &target, &keep_running, &cancel, &total_hashes, 4);
	assert_eq!(result, GrindResult::Found);
}

#[test]
fn grind_nonce_respects_cancel_flag() {
	// Impossible target
	let target = U256::one();
	let (cs, cot) = test_coinbase_script();
	let mut block = assemble_v2_block(
		1,
		Hash256::ZERO,
		1_700_000_000,
		0x0100_0001,
		&cs,
		cot,
		Hash256::ZERO,
		Hash256::ZERO,
		Hash256::ZERO, // filter_root
	);
	let BlockHeader::V2(ref mut header) = block.header else {
		panic!("expected V2");
	};
	// Set cancel before starting -- should return Cancelled immediately
	let keep_running = Arc::new(AtomicBool::new(true));
	let cancel = Arc::new(AtomicBool::new(true));
	let total_hashes = Arc::new(AtomicU64::new(0));
	let result = grind_nonce(header, &target, &keep_running, &cancel, &total_hashes, 4);
	assert_eq!(result, GrindResult::Cancelled);
}

#[test]
fn grind_nonce_produces_valid_pow_hash() {
	// Use a very easy target so this completes quickly in debug builds
	let target = U256::MAX >> 1;
	let (cs, cot) = test_coinbase_script();
	let mut block = assemble_v2_block(
		42,
		Hash256::from_bytes([0xab; 32]),
		1_700_000_000,
		0x2100_ffff,
		&cs,
		cot,
		Hash256::ZERO,
		Hash256::ZERO,
		Hash256::ZERO, // filter_root
	);
	let BlockHeader::V2(ref mut header) = block.header else {
		panic!("expected V2");
	};
	let keep_running = Arc::new(AtomicBool::new(true));
	let cancel = Arc::new(AtomicBool::new(false));
	let total_hashes = Arc::new(AtomicU64::new(0));
	let result = grind_nonce(header, &target, &keep_running, &cancel, &total_hashes, 4);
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
	let (cs, cot) = test_coinbase_script();
	let block = assemble_v2_block(
		100,
		Hash256::from_bytes([0x11; 32]),
		1_700_000_000,
		0x2100_ffff,
		&cs,
		cot,
		Hash256::ZERO,
		Hash256::ZERO,
		Hash256::ZERO, // filter_root
	);
	assert!(check_block(&block).is_ok());
}

#[test]
fn assemble_v2_block_correct_height() {
	let (cs, cot) = test_coinbase_script();
	let block = assemble_v2_block(
		500,
		Hash256::ZERO,
		1_700_000_000,
		0x2100_ffff,
		&cs,
		cot,
		Hash256::ZERO,
		Hash256::ZERO,
		Hash256::ZERO, // filter_root
	);
	assert_eq!(block.header.height(), Some(500));
}

#[test]
fn assemble_v2_block_sets_i0coin_chain_id() {
	let (cs, cot) = test_coinbase_script();
	let block = assemble_v2_block(
		1,
		Hash256::ZERO,
		1_700_000_000,
		0x2100_ffff,
		&cs,
		cot,
		Hash256::ZERO,
		Hash256::ZERO,
		Hash256::ZERO, // filter_root
	);
	assert_eq!(block.header.chain_id(), 0x0002);
	assert_eq!(block.header.version(), V2_BLOCK_VERSION);
}

#[test]
fn assemble_v2_block_correct_subsidy() {
	let (cs, cot) = test_coinbase_script();
	let block = assemble_v2_block(
		1,
		Hash256::ZERO,
		1_700_000_000,
		0x2100_ffff,
		&cs,
		cot,
		Hash256::ZERO,
		Hash256::ZERO,
		Hash256::ZERO, // filter_root
	);
	assert_eq!(block.transactions[0].vout()[0].value, TAIL_EMISSION);
}

#[test]
fn assemble_v2_block_has_coinbase() {
	let (cs, cot) = test_coinbase_script();
	let block = assemble_v2_block(
		1,
		Hash256::ZERO,
		1_700_000_000,
		0x2100_ffff,
		&cs,
		cot,
		Hash256::ZERO,
		Hash256::ZERO,
		Hash256::ZERO, // filter_root
	);
	assert_eq!(block.transactions.len(), 1);
	assert!(block.transactions[0].is_coinbase());
}

#[test]
fn assemble_v2_block_merkle_root_matches() {
	use i0coin_core::consensus::v2::hash::V2Hasher;
	use i0coin_core::types::block::compute_merkle_root;

	let (cs, cot) = test_coinbase_script();
	let block = assemble_v2_block(
		10,
		Hash256::ZERO,
		1_700_000_000,
		0x2100_ffff,
		&cs,
		cot,
		Hash256::ZERO,
		Hash256::ZERO,
		Hash256::ZERO, // filter_root
	);
	let txids: Vec<Hash256> = block.transactions.iter().map(Transaction::txid).collect();
	let (computed, mutated) = compute_merkle_root(&V2Hasher, &txids);
	assert!(!mutated);
	assert_eq!(computed, block.header.merkle_root());
}

#[test]
fn assemble_v2_block_prev_hash_preserved() {
	let prev = Hash256::from_bytes([0xde; 32]);
	let (cs, cot) = test_coinbase_script();
	let block = assemble_v2_block(
		1,
		prev,
		1_700_000_000,
		0x2100_ffff,
		&cs,
		cot,
		Hash256::ZERO,
		Hash256::ZERO,
		Hash256::ZERO, // filter_root
	);
	assert_eq!(block.header.prev_hash(), prev);
}

#[test]
fn assemble_v2_block_bits_preserved() {
	let (cs, cot) = test_coinbase_script();
	let block = assemble_v2_block(
		1,
		Hash256::ZERO,
		1_700_000_000,
		0x1e0f_ffff,
		&cs,
		cot,
		Hash256::ZERO,
		Hash256::ZERO,
		Hash256::ZERO, // filter_root
	);
	assert_eq!(block.header.bits(), 0x1e0f_ffff);
}

// ---------------------------------------------------------------------------
// Coinbase script tests
// ---------------------------------------------------------------------------

#[test]
fn assemble_v2_block_with_mining_address() {
	let (_, pubkey, _) = generate_keypair(OutputType::Schnorr).unwrap();
	let pk_bytes = match &pubkey {
		WalletPublicKey::Schnorr(pk) => pk.as_slice(),
		_ => panic!("expected Schnorr"),
	};
	let addr = Address::from_pubkey(pk_bytes, OutputType::Schnorr);
	let (script, ot) = addr.to_script_pubkey().unwrap();
	let block = assemble_v2_block(
		1,
		Hash256::ZERO,
		1_700_000_000,
		0x2100_ffff,
		&script,
		ot.as_u8(),
		Hash256::ZERO,
		Hash256::ZERO,
		Hash256::ZERO, // filter_root
	);
	let vout = match &block.transactions[0] {
		Transaction::V2(v2) => &v2.vout,
		_ => panic!("expected V2"),
	};
	assert_eq!(vout[0].output_type, 1);
	assert_eq!(vout[0].script_pubkey.len(), 37);
	assert_ne!(vout[0].script_pubkey, vec![0x51]);
}

#[test]
fn assemble_v2_block_with_ecdsa_address() {
	let (_, pubkey, _) = generate_keypair(OutputType::Ecdsa).unwrap();
	let pk_bytes = match &pubkey {
		WalletPublicKey::Ecdsa(pk) => pk.as_slice(),
		_ => panic!("expected ECDSA"),
	};
	let addr = Address::from_pubkey(pk_bytes, OutputType::Ecdsa);
	let (script, ot) = addr.to_script_pubkey().unwrap();
	let block = assemble_v2_block(
		1,
		Hash256::ZERO,
		1_700_000_000,
		0x2100_ffff,
		&script,
		ot.as_u8(),
		Hash256::ZERO,
		Hash256::ZERO,
		Hash256::ZERO, // filter_root
	);
	let vout = match &block.transactions[0] {
		Transaction::V2(v2) => &v2.vout,
		_ => panic!("expected V2"),
	};
	assert_eq!(vout[0].output_type, 0);
	assert_eq!(vout[0].script_pubkey.len(), 37);
}

// ---------------------------------------------------------------------------
// Miner activation condition tests
// ---------------------------------------------------------------------------

#[test]
fn should_mine_at_fork_height_minus_one() {
	// When tip is fork_height - 1, the next block is at fork_height (v2)
	assert!(should_mine_at_tip(99, 100));
}

#[test]
fn should_not_mine_below_fork_height_minus_one() {
	// When tip is fork_height - 2, still one v1 block to go
	assert!(!should_mine_at_tip(98, 100));
}

#[test]
fn should_mine_at_fork_height() {
	// When tip is already at fork_height, mine the next v2 block
	assert!(should_mine_at_tip(100, 100));
}

#[test]
fn should_mine_well_past_fork() {
	assert!(should_mine_at_tip(200, 100));
}

#[test]
fn should_mine_when_fork_is_zero() {
	// fork_height 0 means all blocks are v2
	assert!(should_mine_at_tip(0, 0));
}

// ---------------------------------------------------------------------------
// V2 block serialization round-trip (miner stores blocks as bytes)
// ---------------------------------------------------------------------------

#[test]
fn assembled_v2_block_survives_roundtrip() {
	let (cs, cot) = test_coinbase_script();
	let block = assemble_v2_block(
		100,
		Hash256::from_bytes([0x11; 32]),
		1_700_000_000,
		0x2100_ffff,
		&cs,
		cot,
		Hash256::ZERO,
		Hash256::ZERO,
		Hash256::ZERO, // filter_root
	);
	let bytes = block.to_bytes();
	let parsed = Block::from_v2_bytes_and_validate(&bytes).unwrap();
	assert_eq!(parsed.header.block_hash(), block.header.block_hash());
	assert_eq!(parsed.transactions.len(), block.transactions.len());
	assert_eq!(parsed.transactions[0].txid(), block.transactions[0].txid());
}

// ---------------------------------------------------------------------------
// MinerStats tests
// ---------------------------------------------------------------------------

#[test]
fn miner_stats_new_defaults() {
	let stats = MinerStats::new();
	assert!(!stats.is_grinding.load(Ordering::Relaxed));
	assert_eq!(stats.mining_height.load(Ordering::Relaxed), 0);
	assert_eq!(stats.difficulty_bits.load(Ordering::Relaxed), 0);
	assert_eq!(stats.grind_start_ms.load(Ordering::Relaxed), 0);
	assert_eq!(stats.thread_count.load(Ordering::Relaxed), 0);
	assert_eq!(stats.current_hashes.load(Ordering::Relaxed), 0);
	assert_eq!(stats.blocks_mined.load(Ordering::Relaxed), 0);
	assert_eq!(*stats.current_prev_hash.lock().unwrap(), Hash256::ZERO);
	assert!(stats.last_mined.lock().unwrap().is_empty());
}

#[test]
fn miner_stats_atomic_updates() {
	let stats = MinerStats::new();
	stats.is_grinding.store(true, Ordering::Relaxed);
	stats.mining_height.store(42, Ordering::Relaxed);
	stats.difficulty_bits.store(0x1d00_ffff, Ordering::Relaxed);
	stats.grind_start_ms.store(1_700_000_000_000, Ordering::Relaxed);
	stats.thread_count.store(8, Ordering::Relaxed);
	stats.current_hashes.store(999_999, Ordering::Relaxed);
	stats.blocks_mined.store(3, Ordering::Relaxed);

	assert!(stats.is_grinding.load(Ordering::Relaxed));
	assert_eq!(stats.mining_height.load(Ordering::Relaxed), 42);
	assert_eq!(stats.difficulty_bits.load(Ordering::Relaxed), 0x1d00_ffff);
	assert_eq!(stats.grind_start_ms.load(Ordering::Relaxed), 1_700_000_000_000);
	assert_eq!(stats.thread_count.load(Ordering::Relaxed), 8);
	assert_eq!(stats.current_hashes.load(Ordering::Relaxed), 999_999);
	assert_eq!(stats.blocks_mined.load(Ordering::Relaxed), 3);
}

#[test]
fn miner_stats_last_mined_update() {
	let stats = MinerStats::new();
	let hash = Hash256::from_bytes([0xab; 32]);
	stats.last_mined.lock().unwrap().push_front(LastMinedBlock {
		height: 100,
		hash,
		nonce: 42,
		elapsed_secs: 1.5,
	});
	let guard = stats.last_mined.lock().unwrap();
	let last = guard.front().unwrap();
	assert_eq!(last.height, 100);
	assert_eq!(last.hash, hash);
	assert_eq!(last.nonce, 42);
	assert!((last.elapsed_secs - 1.5).abs() < f64::EPSILON);
}

// ---------------------------------------------------------------------------
// Formatting function tests
// ---------------------------------------------------------------------------

#[test]
fn format_hashrate_zero() {
	assert_eq!(format_hashrate(0.0), "0.00 H/s");
}

#[test]
fn format_hashrate_units() {
	assert_eq!(format_hashrate(999.0), "999.00 H/s");
	assert_eq!(format_hashrate(1_000.0), "1.00 KH/s");
	assert_eq!(format_hashrate(1_500.0), "1.50 KH/s");
	assert_eq!(format_hashrate(1_000_000.0), "1.00 MH/s");
	assert_eq!(format_hashrate(1_000_000_000.0), "1.00 GH/s");
}

#[test]
fn format_u64_thousands() {
	assert_eq!(format_u64(0), "0");
	assert_eq!(format_u64(999), "999");
	assert_eq!(format_u64(1_000), "1,000");
	assert_eq!(format_u64(1_234_567), "1,234,567");
	assert_eq!(format_u64(1_234_567_890), "1,234,567,890");
}

// ---------------------------------------------------------------------------
// MinerHandle tests
// ---------------------------------------------------------------------------

#[test]
fn miner_handle_start_stop() {
	let handle = MinerHandle::new(false);
	assert!(!handle.is_running());
	handle.start();
	assert!(handle.is_running());
	handle.stop();
	assert!(!handle.is_running());
}

#[test]
fn miner_handle_toggle() {
	let handle = MinerHandle::new(false);
	let state = handle.toggle();
	assert!(state);
	assert!(handle.is_running());
}

#[test]
fn miner_handle_toggle_twice() {
	let handle = MinerHandle::new(true);
	handle.toggle();
	assert!(!handle.is_running());
	handle.toggle();
	assert!(handle.is_running());
}

#[test]
fn miner_handle_stats_access() {
	let handle = MinerHandle::new(false);
	handle.stats().mining_height.store(42, Ordering::Relaxed);
	assert_eq!(handle.stats().mining_height.load(Ordering::Relaxed), 42);
}

#[test]
fn miner_handle_clone_shares_state() {
	let handle = MinerHandle::new(false);
	let clone = handle.clone();
	handle.start();
	assert!(clone.is_running());
}

#[test]
fn grind_nonce_updates_external_hashes() {
	// Easy target so grind finds a nonce quickly
	let target = U256::MAX >> 1;
	let (cs, cot) = test_coinbase_script();
	let mut block = assemble_v2_block(
		1,
		Hash256::ZERO,
		1_700_000_000,
		0x2100_ffff,
		&cs,
		cot,
		Hash256::ZERO,
		Hash256::ZERO,
		Hash256::ZERO, // filter_root
	);
	let BlockHeader::V2(ref mut header) = block.header else {
		panic!("expected V2");
	};
	let keep_running = Arc::new(AtomicBool::new(true));
	let cancel = Arc::new(AtomicBool::new(false));
	let total_hashes = Arc::new(AtomicU64::new(0));
	let result = grind_nonce(header, &target, &keep_running, &cancel, &total_hashes, 4);
	assert_eq!(result, GrindResult::Found);
	assert!(total_hashes.load(Ordering::Relaxed) > 0);
}

#[test]
fn grind_nonce_resets_work_on_cancel() {
	// Impossible target + cancel already set
	let target = U256::one();
	let (cs, cot) = test_coinbase_script();
	let mut block = assemble_v2_block(
		1,
		Hash256::ZERO,
		1_700_000_000,
		0x0100_0001,
		&cs,
		cot,
		Hash256::ZERO,
		Hash256::ZERO,
		Hash256::ZERO, // filter_root
	);
	let BlockHeader::V2(ref mut header) = block.header else {
		panic!("expected V2");
	};
	let keep_running = Arc::new(AtomicBool::new(true));
	let cancel = Arc::new(AtomicBool::new(true));
	let total_hashes = Arc::new(AtomicU64::new(0));
	let result = grind_nonce(header, &target, &keep_running, &cancel, &total_hashes, 4);
	assert_eq!(result, GrindResult::Cancelled);
	assert_eq!(total_hashes.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn miner_handle_toggle_wakes_loop() {
	let handle = MinerHandle::new(false);
	// Toggle enables the miner and should fire the wake notify
	handle.toggle();
	// The notification should be available
	let result = tokio::time::timeout(std::time::Duration::from_millis(100), handle.wake_notified()).await;
	assert!(result.is_ok(), "wake notification should be available after toggle");
}
