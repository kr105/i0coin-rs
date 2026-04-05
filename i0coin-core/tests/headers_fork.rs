// SPDX-License-Identifier: Apache-2.0

// Tests use unwrap/indexing for brevity since panics are the intended failure mode
#![allow(
	clippy::unwrap_used,
	clippy::indexing_slicing,
	clippy::cast_possible_truncation,
	clippy::arithmetic_side_effects,
	clippy::similar_names
)]

use std::sync::Arc;

use i0coin_core::{
	consensus::{ConsensusParams, ConsensusProfile},
	headers::{AcceptResult, HeaderStore},
	types::{block::BlockHeader, hash::Hash256},
};

/// Test genesis block header
const GENESIS_HEADER: BlockHeader = BlockHeader::v1(1, Hash256::ZERO, Hash256::ZERO, 1_313_457_620, 0x1d00_ffff, 42);

/// Builds a fake block header whose `prev_hash` is the given hash
const fn make_header(prev_hash: Hash256, nonce: u32) -> BlockHeader {
	BlockHeader::v1(1, prev_hash, Hash256::ZERO, 1_313_458_000 + nonce, 0x1d00_ffff, nonce)
}

fn genesis_hash() -> Hash256 {
	GENESIS_HEADER.block_hash()
}

/// Builds a linear chain of `count` headers on top of genesis
fn build_chain(store: &mut HeaderStore, count: u32) -> Vec<(Hash256, BlockHeader)> {
	let mut chain = Vec::new();
	let mut prev = genesis_hash();
	for i in 1..=count {
		let h = make_header(prev, i * 100);
		let hash = h.block_hash();
		store.add_header(&h).unwrap();
		chain.push((hash, h));
		prev = hash;
	}
	chain
}

// -- accept_header tests --

#[test]
fn accept_header_extends_active_chain() {
	let mut store = HeaderStore::new(
		GENESIS_HEADER,
		ConsensusParams::testing(),
		Arc::new(ConsensusProfile::v1()),
	);
	let chain = build_chain(&mut store, 3);
	let prev = chain[2].0;

	// Header extending active tip should be accepted directly
	let h4 = make_header(prev, 400);
	let result = store.accept_header(h4).unwrap();
	assert!(matches!(result, AcceptResult::Accepted));
	assert_eq!(store.height(), 4);
}

#[test]
fn accept_header_already_known() {
	let mut store = HeaderStore::new(
		GENESIS_HEADER,
		ConsensusParams::testing(),
		Arc::new(ConsensusProfile::v1()),
	);
	let chain = build_chain(&mut store, 3);

	let result = store.accept_header(chain[0].1.clone()).unwrap();
	assert!(matches!(result, AcceptResult::AlreadyKnown));
}

#[test]
fn accept_header_creates_fork() {
	let mut store = HeaderStore::new(
		GENESIS_HEADER,
		ConsensusParams::testing(),
		Arc::new(ConsensusProfile::v1()),
	);
	let chain = build_chain(&mut store, 3);

	// Fork off block 1 (height 1) with a different nonce
	let fork_header = make_header(chain[0].0, 999);
	let _fork_hash = fork_header.block_hash();
	let result = store.accept_header(fork_header).unwrap();
	// Fork has less work (2 blocks vs 3), so just Accepted
	assert!(matches!(result, AcceptResult::Accepted));
}

#[test]
fn accept_header_fork_with_more_work_triggers_need_reorg() {
	let mut store = HeaderStore::new(
		GENESIS_HEADER,
		ConsensusParams::testing(),
		Arc::new(ConsensusProfile::v1()),
	);
	let _chain = build_chain(&mut store, 2);

	// Fork off genesis with 3 blocks (more work than 2-block active chain)
	let f1 = make_header(genesis_hash(), 1001);
	let f1_hash = f1.block_hash();
	store.accept_header(f1).unwrap();
	let f2 = make_header(f1_hash, 1002);
	let f2_hash = f2.block_hash();
	store.accept_header(f2).unwrap();
	let f3 = make_header(f2_hash, 1003);
	let result = store.accept_header(f3).unwrap();
	assert!(matches!(result, AcceptResult::NeedReorg));
}

#[test]
fn accept_header_rejects_orphan() {
	let mut store = HeaderStore::new(
		GENESIS_HEADER,
		ConsensusParams::testing(),
		Arc::new(ConsensusProfile::v1()),
	);
	build_chain(&mut store, 2);

	let orphan = make_header(Hash256::from_bytes([0xAB; 32]), 999);
	assert!(store.accept_header(orphan).is_err());
}

#[test]
fn add_headers_rejects_wrong_chain_id_post_auxpow() {
	let params = ConsensusParams {
		auxpow_start_height: 1,
		..ConsensusParams::testing()
	};
	let mut store = HeaderStore::new(GENESIS_HEADER, params, Arc::new(ConsensusProfile::v1()));

	let wrong_chain_id = BlockHeader::v1(
		0x0003_0002,
		genesis_hash(),
		Hash256::ZERO,
		1_400_000_000,
		0x1d00_ffff,
		100,
	);

	let err = store.add_headers(&[wrong_chain_id]).unwrap_err();
	let msg = format!("{err:#}");
	assert!(msg.contains("wrong chain ID"), "{msg}");
}

#[test]
fn accept_header_rejects_wrong_chain_id_on_fork() {
	let params = ConsensusParams {
		auxpow_start_height: 1,
		..ConsensusParams::testing()
	};
	let mut store = HeaderStore::new(GENESIS_HEADER, params, Arc::new(ConsensusProfile::v1()));

	// Extend the active chain by one block so genesis becomes a fork point
	let active = BlockHeader::v1(
		0x0002_0102,
		genesis_hash(),
		Hash256::ZERO,
		1_313_458_001,
		0x1d00_ffff,
		50,
	);
	store.add_headers(&[active]).unwrap();

	// Fork from genesis with wrong chain ID
	let wrong_chain_id = BlockHeader::v1(
		0x0003_0002,
		genesis_hash(),
		Hash256::ZERO,
		1_400_000_000,
		0x1d00_ffff,
		200,
	);

	let err = store.accept_header(wrong_chain_id).unwrap_err();
	let msg = format!("{err:#}");
	assert!(msg.contains("wrong chain ID"), "{msg}");
}

#[test]
fn accept_header_uses_fork_mtp_not_active_chain_mtp() {
	let mut store = HeaderStore::new(
		GENESIS_HEADER,
		ConsensusParams::testing(),
		Arc::new(ConsensusProfile::v1()),
	);
	let adjusted_time = 2_000_000_000;

	let mut active_prev = genesis_hash();
	for i in 1..=11 {
		let header = BlockHeader::v1(1, active_prev, Hash256::ZERO, 1_313_458_000 + i, 0x1d00_ffff, i * 100);
		active_prev = header.block_hash();
		store.add_header_with_time(&header, adjusted_time).unwrap();
	}

	let mut fork_prev = genesis_hash();
	for i in 1..=11 {
		let header = BlockHeader::v1(
			1,
			fork_prev,
			Hash256::ZERO,
			1_313_459_000 + i,
			0x1d00_ffff,
			10_000 + i * 100,
		);
		fork_prev = header.block_hash();
		store.accept_header_with_time(header, adjusted_time).unwrap();
	}

	let stale_on_fork = BlockHeader::v1(1, fork_prev, Hash256::ZERO, 1_313_459_005, 0x1d00_ffff, 99_999);
	let err = store.accept_header_with_time(stale_on_fork, adjusted_time).unwrap_err();
	let msg = format!("{err:#}");
	assert!(msg.contains("time-too-old"), "{msg}");
}

// -- find_fork_point tests --

#[test]
fn find_fork_point_same_hash() {
	let mut store = HeaderStore::new(
		GENESIS_HEADER,
		ConsensusParams::testing(),
		Arc::new(ConsensusProfile::v1()),
	);
	let chain = build_chain(&mut store, 3);

	let fp = store.find_fork_point(chain[2].0, chain[2].0).unwrap();
	assert_eq!(fp, chain[2].0);
}

#[test]
fn find_fork_point_two_branches_from_same_parent() {
	let mut store = HeaderStore::new(
		GENESIS_HEADER,
		ConsensusParams::testing(),
		Arc::new(ConsensusProfile::v1()),
	);
	let chain = build_chain(&mut store, 3);

	// Fork off block 1 (chain[0])
	let fork = make_header(chain[0].0, 777);
	let fork_hash = fork.block_hash();
	store.accept_header(fork).unwrap();

	let fp = store.find_fork_point(chain[2].0, fork_hash).unwrap();
	assert_eq!(fp, chain[0].0);
}

#[test]
fn find_fork_point_different_depths() {
	let mut store = HeaderStore::new(
		GENESIS_HEADER,
		ConsensusParams::testing(),
		Arc::new(ConsensusProfile::v1()),
	);
	let chain = build_chain(&mut store, 5);

	// Fork at genesis
	let fork = make_header(genesis_hash(), 888);
	let fork_hash = fork.block_hash();
	store.accept_header(fork).unwrap();

	let fp = store.find_fork_point(chain[4].0, fork_hash).unwrap();
	assert_eq!(fp, genesis_hash());
}

// -- get_path tests --

#[test]
fn get_path_returns_hashes_from_fork_to_tip() {
	let mut store = HeaderStore::new(
		GENESIS_HEADER,
		ConsensusParams::testing(),
		Arc::new(ConsensusProfile::v1()),
	);
	let chain = build_chain(&mut store, 5);

	let path = store.get_path(chain[1].0, chain[4].0).unwrap();
	assert_eq!(path.len(), 3);
	assert_eq!(path[0], (chain[2].0, 3));
	assert_eq!(path[1], (chain[3].0, 4));
	assert_eq!(path[2], (chain[4].0, 5));
}

#[test]
fn get_path_empty_when_same() {
	let mut store = HeaderStore::new(
		GENESIS_HEADER,
		ConsensusParams::testing(),
		Arc::new(ConsensusProfile::v1()),
	);
	let chain = build_chain(&mut store, 3);

	let path = store.get_path(chain[2].0, chain[2].0).unwrap();
	assert!(path.is_empty());
}

// -- switch_active_chain tests --

#[test]
fn switch_active_chain_updates_active_chain() {
	let mut store = HeaderStore::new(
		GENESIS_HEADER,
		ConsensusParams::testing(),
		Arc::new(ConsensusProfile::v1()),
	);
	let _chain = build_chain(&mut store, 3);

	// Create a fork off genesis with 4 blocks
	let f1 = make_header(genesis_hash(), 2001);
	let f1_hash = f1.block_hash();
	store.accept_header(f1).unwrap();
	let f2 = make_header(f1_hash, 2002);
	let f2_hash = f2.block_hash();
	store.accept_header(f2).unwrap();
	let f3 = make_header(f2_hash, 2003);
	let f3_hash = f3.block_hash();
	store.accept_header(f3).unwrap();
	let f4 = make_header(f3_hash, 2004);
	let f4_hash = f4.block_hash();
	store.accept_header(f4).unwrap();

	// Switch to the fork tip
	store.switch_active_chain(f4_hash).unwrap();

	// Active chain should now be: genesis, f1, f2, f3, f4
	assert_eq!(store.height(), 4);
	assert_eq!(store.tip().0, f4_hash);
	assert_eq!(store.hash_at_height(1).unwrap(), f1_hash);
	assert_eq!(store.hash_at_height(2).unwrap(), f2_hash);

	// Old tip should now be in tips set (as a fork tip)
	let (best_hash, _, _) = store.best_tip();
	// f4 has more work, so it should be the best
	assert_eq!(best_hash, f4_hash);
}

// -- mark_invalid tests --

#[test]
fn mark_invalid_removes_from_tips() {
	let mut store = HeaderStore::new(
		GENESIS_HEADER,
		ConsensusParams::testing(),
		Arc::new(ConsensusProfile::v1()),
	);
	let chain = build_chain(&mut store, 3);

	// Create a fork
	let fork = make_header(chain[0].0, 3001);
	let fork_hash = fork.block_hash();
	store.accept_header(fork).unwrap();

	// Mark the fork as invalid
	store.mark_invalid(fork_hash);

	// best_tip should not be the invalid one
	let (best_hash, _, _) = store.best_tip();
	assert_ne!(best_hash, fork_hash);
}

// -- best_tip tests --

#[test]
fn best_tip_returns_cached_best() {
	let mut store = HeaderStore::new(
		GENESIS_HEADER,
		ConsensusParams::testing(),
		Arc::new(ConsensusProfile::v1()),
	);
	let chain = build_chain(&mut store, 3);

	let (hash, height, chainwork) = store.best_tip();
	assert_eq!(hash, chain[2].0);
	assert_eq!(height, 3);
	assert!(chainwork > i0coin_core::consensus::U256::zero());
}

// -- purge_stale_forks tests --

#[test]
fn purge_stale_forks_removes_old_tips() {
	let mut store = HeaderStore::new(
		GENESIS_HEADER,
		ConsensusParams::testing(),
		Arc::new(ConsensusProfile::v1()),
	);
	let _chain = build_chain(&mut store, 3);

	// Fork off genesis with 1 header (height 1)
	let fork = make_header(genesis_hash(), 5001);
	let fork_hash = fork.block_hash();
	store.accept_header(fork).unwrap();

	// Fork tip is at height 1, call purge with height 1002 so it's 1001 behind
	store.purge_stale_forks(1002);

	// Fork tip should have been removed
	assert!(store.get(&fork_hash).is_none());
}

#[test]
fn purge_stale_forks_preserves_active_chain() {
	let mut store = HeaderStore::new(
		GENESIS_HEADER,
		ConsensusParams::testing(),
		Arc::new(ConsensusProfile::v1()),
	);
	let chain = build_chain(&mut store, 3);

	// Fork off genesis with 1 header (height 1)
	let fork = make_header(genesis_hash(), 5001);
	store.accept_header(fork).unwrap();

	// Purge with a height that makes the fork stale
	store.purge_stale_forks(1002);

	// Active chain headers must still be present
	assert!(store.get(&genesis_hash()).is_some());
	for (hash, _) in &chain {
		assert!(store.get(hash).is_some());
	}
	assert_eq!(store.height(), 3);
}

#[test]
fn purge_stale_forks_recomputes_best_tip() {
	let mut store = HeaderStore::new(
		GENESIS_HEADER,
		ConsensusParams::testing(),
		Arc::new(ConsensusProfile::v1()),
	);
	let chain = build_chain(&mut store, 2);

	// Fork off genesis with 3 blocks (more work, triggers NeedReorg)
	let f1 = make_header(genesis_hash(), 6001);
	let f1_hash = f1.block_hash();
	store.accept_header(f1).unwrap();
	let f2 = make_header(f1_hash, 6002);
	let f2_hash = f2.block_hash();
	store.accept_header(f2).unwrap();
	let f3 = make_header(f2_hash, 6003);
	let _f3_hash = f3.block_hash();
	let result = store.accept_header(f3).unwrap();
	assert!(matches!(result, AcceptResult::NeedReorg));

	// Purge the fork (height 3 vs claimed tip 1004 => 1001 behind)
	store.purge_stale_forks(1004);

	// best_tip should now be the active chain tip, not the purged fork
	let (best_hash, _, _) = store.best_tip();
	assert_eq!(best_hash, chain[1].0);
}

// -- remove_fork shared ancestor tests --

#[test]
fn remove_fork_shared_ancestor() {
	let mut store = HeaderStore::new(
		GENESIS_HEADER,
		ConsensusParams::testing(),
		Arc::new(ConsensusProfile::v1()),
	);
	let _chain = build_chain(&mut store, 3);

	// Create a non-active-chain parent off genesis
	let shared = make_header(genesis_hash(), 7001);
	let shared_hash = shared.block_hash();
	store.accept_header(shared).unwrap();

	// Two forks off the shared parent
	let fork_a = make_header(shared_hash, 7002);
	let fork_a_hash = fork_a.block_hash();
	store.accept_header(fork_a).unwrap();

	let fork_b = make_header(shared_hash, 7003);
	let fork_b_hash = fork_b.block_hash();
	store.accept_header(fork_b).unwrap();

	// Extend fork_b so its tip is at height 3 (not stale at purge height 1003)
	let fork_b2 = make_header(fork_b_hash, 7004);
	let fork_b2_hash = fork_b2.block_hash();
	store.accept_header(fork_b2).unwrap();

	// Purge: fork_a tip is at height 2 (1003 - 2 = 1001 > 1000, stale)
	// fork_b2 tip is at height 3 (1003 - 3 = 1000, NOT stale)
	store.purge_stale_forks(1003);

	// fork_a should be gone
	assert!(store.get(&fork_a_hash).is_none());

	// Shared ancestor must still exist (fork_b depends on it)
	assert!(store.get(&shared_hash).is_some());

	// fork_b chain must still be intact
	assert!(store.get(&fork_b_hash).is_some());
	assert!(store.get(&fork_b2_hash).is_some());
}

// -- find_fork_point bounded convergence --

#[test]
fn find_fork_point_bounded_convergence() {
	let mut store = HeaderStore::new(
		GENESIS_HEADER,
		ConsensusParams::testing(),
		Arc::new(ConsensusProfile::v1()),
	);
	let chain = build_chain(&mut store, 5);

	// Two forks off chain[2] (height 3)
	let fork_a = make_header(chain[2].0, 8001);
	let fork_a_hash = fork_a.block_hash();
	store.accept_header(fork_a).unwrap();

	let fork_b = make_header(chain[2].0, 8002);
	let fork_b_hash = fork_b.block_hash();
	store.accept_header(fork_b).unwrap();

	// Fork point should be chain[2] (their common parent)
	let fp = store.find_fork_point(fork_a_hash, fork_b_hash).unwrap();
	assert_eq!(fp, chain[2].0);
}

// -- accept_header rejects extending invalid --

#[test]
fn accept_header_rejects_extending_invalid() {
	let mut store = HeaderStore::new(
		GENESIS_HEADER,
		ConsensusParams::testing(),
		Arc::new(ConsensusProfile::v1()),
	);
	let chain = build_chain(&mut store, 3);

	// Create a fork and mark it invalid
	let fork = make_header(chain[1].0, 9001);
	let fork_hash = fork.block_hash();
	store.accept_header(fork).unwrap();
	store.mark_invalid(fork_hash);

	// Try to extend the invalid tip
	let child = make_header(fork_hash, 9002);
	let result = store.accept_header(child);
	assert!(result.is_err());
}

// -- chainwork hysteresis tests (C1 fix) --

#[test]
fn reorg_hysteresis_fork_exceeding_threshold_triggers_need_reorg() {
	// With uniform difficulty (0x1d00_ffff), each block adds the same chainwork.
	// A fork with 1+ extra blocks exceeds the 10% hysteresis easily since
	// 100% of a block's work >> 10%. Verify NeedReorg still fires
	let mut store = HeaderStore::new(
		GENESIS_HEADER,
		ConsensusParams::testing(),
		Arc::new(ConsensusProfile::v1()),
	);
	let _chain = build_chain(&mut store, 3);

	// Fork from genesis with 4 blocks (1 more than active chain)
	let f1 = make_header(genesis_hash(), 4001);
	let f1_hash = f1.block_hash();
	store.accept_header(f1).unwrap();
	let f2 = make_header(f1_hash, 4002);
	let f2_hash = f2.block_hash();
	store.accept_header(f2).unwrap();
	let f3 = make_header(f2_hash, 4003);
	let f3_hash = f3.block_hash();
	store.accept_header(f3).unwrap();
	let f4 = make_header(f3_hash, 4004);
	let result = store.accept_header(f4).unwrap();
	assert!(
		matches!(result, AcceptResult::NeedReorg),
		"fork with 1 full block of extra work should exceed 10% hysteresis"
	);
}

#[test]
fn reorg_hysteresis_fork_with_equal_chainwork_does_not_trigger() {
	// A fork with the same total chainwork as the active chain should NOT
	// trigger NeedReorg -- the `chainwork > best_known_tip` check fails
	let mut store = HeaderStore::new(
		GENESIS_HEADER,
		ConsensusParams::testing(),
		Arc::new(ConsensusProfile::v1()),
	);
	let _chain = build_chain(&mut store, 3);

	// Fork from genesis with exactly 3 blocks (same chainwork as active)
	let f1 = make_header(genesis_hash(), 5001);
	let f1_hash = f1.block_hash();
	let r1 = store.accept_header(f1).unwrap();
	assert!(matches!(r1, AcceptResult::Accepted));

	let f2 = make_header(f1_hash, 5002);
	let f2_hash = f2.block_hash();
	let r2 = store.accept_header(f2).unwrap();
	assert!(matches!(r2, AcceptResult::Accepted));

	let f3 = make_header(f2_hash, 5003);
	let r3 = store.accept_header(f3).unwrap();
	// Equal chainwork, not greater -- should be Accepted, not NeedReorg
	assert!(
		matches!(r3, AcceptResult::Accepted),
		"fork with equal chainwork should not trigger reorg"
	);
}

#[test]
fn direct_chain_extension_not_affected_by_hysteresis() {
	// Extending the active chain tip directly should always work regardless
	// of hysteresis (the check only applies to fork tips)
	let mut store = HeaderStore::new(
		GENESIS_HEADER,
		ConsensusParams::testing(),
		Arc::new(ConsensusProfile::v1()),
	);
	let chain = build_chain(&mut store, 3);

	let h4 = make_header(chain[2].0, 6001);
	let result = store.accept_header(h4).unwrap();
	assert!(
		matches!(result, AcceptResult::Accepted),
		"direct extension should always be Accepted"
	);
	assert_eq!(store.height(), 4);
}

// -- switch_active_chain updates active set --

#[test]
fn switch_active_chain_updates_active_set() {
	let mut store = HeaderStore::new(
		GENESIS_HEADER,
		ConsensusParams::testing(),
		Arc::new(ConsensusProfile::v1()),
	);
	let chain = build_chain(&mut store, 4);

	// Fork off chain[1] (height 2) with 4 blocks to have more work
	let f1 = make_header(chain[1].0, 10_001);
	let f1_hash = f1.block_hash();
	store.accept_header(f1).unwrap();
	let f2 = make_header(f1_hash, 10_002);
	let f2_hash = f2.block_hash();
	store.accept_header(f2).unwrap();
	let f3 = make_header(f2_hash, 10_003);
	let f3_hash = f3.block_hash();
	store.accept_header(f3).unwrap();
	let f4 = make_header(f3_hash, 10_004);
	let f4_hash = f4.block_hash();
	store.accept_header(f4).unwrap();

	// Switch to the fork
	store.switch_active_chain(f4_hash).unwrap();

	// Old chain headers above the fork point (height 2) should NOT be in active chain
	// chain[1] is at height 2 (fork point), chain[2] is height 3, chain[3] is height 4
	// hash_at_height(3) should now return f1_hash, not chain[2]
	assert_eq!(store.hash_at_height(3).unwrap(), f1_hash);
	assert_eq!(store.hash_at_height(4).unwrap(), f2_hash);
	assert_eq!(store.hash_at_height(5).unwrap(), f3_hash);
	assert_eq!(store.hash_at_height(6).unwrap(), f4_hash);

	// Old active chain blocks should NOT appear at their old heights
	assert_ne!(store.hash_at_height(3).unwrap(), chain[2].0);
	assert_ne!(store.hash_at_height(4).unwrap(), chain[3].0);
}
