// SPDX-License-Identifier: Apache-2.0

// Tests use unwrap/indexing for brevity since panics are the intended failure mode
#![allow(
	clippy::unwrap_used,
	clippy::indexing_slicing,
	clippy::type_complexity,
	clippy::unchecked_duration_subtraction
)]

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use i0coin_core::chainstate::ChainState;
use i0coin_core::consensus::{ConsensusParams, ConsensusProfile};
use i0coin_core::nodes::NodeManager;
use i0coin_core::nodes::block_download::BlockDownloadManager;
use i0coin_core::storage::block_store::BlockStore;
use i0coin_core::types::block::BlockHeader;
use i0coin_core::types::hash::Hash256;

/// Dummy genesis header for tests
const fn test_genesis() -> BlockHeader {
	BlockHeader::v1(1, Hash256::ZERO, Hash256::ZERO, 0, 0, 0)
}

fn setup() -> (
	Arc<NodeManager>,
	Arc<BlockStore>,
	tokio::sync::mpsc::Receiver<(Hash256, Vec<u8>)>,
	tokio::sync::mpsc::Receiver<i0coin_core::miner::MinedBlock>,
	tokio::sync::mpsc::UnboundedReceiver<std::net::IpAddr>,
	tokio::sync::mpsc::UnboundedReceiver<u32>,
	Arc<ChainState>,
	Arc<tokio::sync::RwLock<i0coin_core::mempool::Mempool>>,
	tokio::sync::broadcast::Sender<Hash256>,
	tokio::sync::watch::Sender<u32>,
	tempfile::TempDir,
) {
	let profile = Arc::new(ConsensusProfile::v1());
	let nm = Arc::new(NodeManager::new(
		test_genesis(),
		ConsensusParams::mainnet(),
		Arc::clone(&profile),
	));
	let dir = tempfile::tempdir().unwrap();
	let bs = Arc::new(BlockStore::open(dir.path()).unwrap());
	let cs = Arc::new(ChainState::open(dir.path(), u32::MAX, Arc::clone(&profile)).unwrap());
	let (_tx, rx) = tokio::sync::mpsc::channel(32);
	let (_mtx, mrx) = tokio::sync::mpsc::channel(4);
	let (_dtx, drx) = tokio::sync::mpsc::unbounded_channel();
	let (_rtx, rrx) = tokio::sync::mpsc::unbounded_channel();
	let mempool = Arc::new(tokio::sync::RwLock::new(i0coin_core::mempool::Mempool::new(
		Arc::clone(&profile),
	)));
	let (announce_tx, _) = tokio::sync::broadcast::channel::<Hash256>(16);
	let (tip_watch_tx, _tip_watch_rx) = tokio::sync::watch::channel(0u32);
	nm.set_mempool(Arc::clone(&mempool));
	nm.set_chainstate(Arc::clone(&cs));
	(nm, bs, rx, mrx, drx, rrx, cs, mempool, announce_tx, tip_watch_tx, dir)
}

#[tokio::test]
async fn manager_starts_at_height_one() {
	let (nm, bs, rx, mrx, drx, rrx, cs, mp, atx, twtx, _dir) = setup();
	let mgr = BlockDownloadManager::new(
		nm,
		bs,
		rx,
		mrx,
		drx,
		rrx,
		cs,
		mp,
		atx,
		twtx,
		Arc::new(ConsensusProfile::v1()),
		None,
		0,
		Arc::new(AtomicBool::new(false)),
	);
	// With no headers beyond genesis and no in-flight, it should be caught up
	// chain_height is 0 (genesis only), next_height is 1, so 1 > 0 = true
	assert!(mgr.is_caught_up());
}

#[tokio::test]
async fn timeout_scan_removes_stale_entries() {
	let (nm, bs, rx, mrx, drx, rrx, cs, mp, atx, twtx, _dir) = setup();
	let mut mgr = BlockDownloadManager::new(
		nm,
		bs,
		rx,
		mrx,
		drx,
		rrx,
		cs,
		mp,
		atx,
		twtx,
		Arc::new(ConsensusProfile::v1()),
		None,
		0,
		Arc::new(AtomicBool::new(false)),
	);

	// Manually inject an in-flight entry with an old timestamp
	let hash = Hash256::from_bytes([0xAA; 32]);
	let fake_ip: std::net::IpAddr = "1.2.3.4".parse().unwrap();
	let old_time = Instant::now() - Duration::from_secs(120);

	mgr.in_flight.insert(
		hash,
		i0coin_core::nodes::block_download::InFlightEntry {
			peer: fake_ip,
			requested_at: old_time,
			height: 5,
		},
	);
	mgr.next_height = 100;

	mgr.handle_timeout_scan();

	// Entry should be removed
	assert!(mgr.in_flight.is_empty());
	// next_height should be reset to the stale height
	assert_eq!(mgr.next_height, 5);
}

#[tokio::test]
async fn timeout_scan_resets_to_min_stale_height() {
	let (nm, bs, rx, mrx, drx, rrx, cs, mp, atx, twtx, _dir) = setup();
	let mut mgr = BlockDownloadManager::new(
		nm,
		bs,
		rx,
		mrx,
		drx,
		rrx,
		cs,
		mp,
		atx,
		twtx,
		Arc::new(ConsensusProfile::v1()),
		None,
		0,
		Arc::new(AtomicBool::new(false)),
	);

	let fake_ip: std::net::IpAddr = "1.2.3.4".parse().unwrap();
	let old_time = Instant::now() - Duration::from_secs(120);

	// Two stale entries at different heights
	let hash_a = Hash256::from_bytes([0xAA; 32]);
	let hash_b = Hash256::from_bytes([0xBB; 32]);

	mgr.in_flight.insert(
		hash_a,
		i0coin_core::nodes::block_download::InFlightEntry {
			peer: fake_ip,
			requested_at: old_time,
			height: 10,
		},
	);
	mgr.in_flight.insert(
		hash_b,
		i0coin_core::nodes::block_download::InFlightEntry {
			peer: fake_ip,
			requested_at: old_time,
			height: 3,
		},
	);
	mgr.next_height = 50;

	mgr.handle_timeout_scan();

	assert!(mgr.in_flight.is_empty());
	// Should reset to the minimum stale height
	assert_eq!(mgr.next_height, 3);
}

#[tokio::test]
async fn timeout_scan_ignores_fresh_entries() {
	let (nm, bs, rx, mrx, drx, rrx, cs, mp, atx, twtx, _dir) = setup();
	let mut mgr = BlockDownloadManager::new(
		nm,
		bs,
		rx,
		mrx,
		drx,
		rrx,
		cs,
		mp,
		atx,
		twtx,
		Arc::new(ConsensusProfile::v1()),
		None,
		0,
		Arc::new(AtomicBool::new(false)),
	);

	let fake_ip: std::net::IpAddr = "1.2.3.4".parse().unwrap();
	let hash = Hash256::from_bytes([0xCC; 32]);

	mgr.in_flight.insert(
		hash,
		i0coin_core::nodes::block_download::InFlightEntry {
			peer: fake_ip,
			requested_at: Instant::now(), // fresh
			height: 7,
		},
	);
	mgr.next_height = 20;

	mgr.handle_timeout_scan();

	// Should not be removed
	assert_eq!(mgr.in_flight.len(), 1);
	assert_eq!(mgr.next_height, 20);
}

#[tokio::test]
async fn is_caught_up_false_with_in_flight() {
	let (nm, bs, rx, mrx, drx, rrx, cs, mp, atx, twtx, _dir) = setup();
	let mut mgr = BlockDownloadManager::new(
		nm,
		bs,
		rx,
		mrx,
		drx,
		rrx,
		cs,
		mp,
		atx,
		twtx,
		Arc::new(ConsensusProfile::v1()),
		None,
		0,
		Arc::new(AtomicBool::new(false)),
	);

	let hash = Hash256::from_bytes([0xDD; 32]);
	let fake_ip: std::net::IpAddr = "1.2.3.4".parse().unwrap();

	mgr.in_flight.insert(
		hash,
		i0coin_core::nodes::block_download::InFlightEntry {
			peer: fake_ip,
			requested_at: Instant::now(),
			height: 1,
		},
	);

	assert!(!mgr.is_caught_up());
}

#[tokio::test]
async fn peer_disconnect_expires_in_flight_blocks() {
	let (nm, bs, rx, mrx, drx, rrx, cs, mp, atx, twtx, _dir) = setup();
	let mut mgr = BlockDownloadManager::new(
		nm,
		bs,
		rx,
		mrx,
		drx,
		rrx,
		cs,
		mp,
		atx,
		twtx,
		Arc::new(ConsensusProfile::v1()),
		None,
		0,
		Arc::new(AtomicBool::new(false)),
	);

	let peer_a: std::net::IpAddr = "1.2.3.4".parse().unwrap();
	let peer_b: std::net::IpAddr = "5.6.7.8".parse().unwrap();
	let now = Instant::now();

	// Two blocks from peer_a, one from peer_b
	mgr.in_flight.insert(
		Hash256::from_bytes([0xAA; 32]),
		i0coin_core::nodes::block_download::InFlightEntry {
			peer: peer_a,
			requested_at: now,
			height: 10,
		},
	);
	mgr.in_flight.insert(
		Hash256::from_bytes([0xBB; 32]),
		i0coin_core::nodes::block_download::InFlightEntry {
			peer: peer_a,
			requested_at: now,
			height: 5,
		},
	);
	mgr.in_flight.insert(
		Hash256::from_bytes([0xCC; 32]),
		i0coin_core::nodes::block_download::InFlightEntry {
			peer: peer_b,
			requested_at: now,
			height: 20,
		},
	);
	mgr.next_height = 50;

	mgr.handle_peer_disconnect(peer_a);

	// Only peer_b's entry should remain
	assert_eq!(mgr.in_flight.len(), 1);
	assert!(mgr.in_flight.values().all(|e| e.peer == peer_b));
	// next_height should be reset to min of expired heights (5)
	assert_eq!(mgr.next_height, 5);
}

#[tokio::test]
async fn peer_disconnect_no_in_flight_is_noop() {
	let (nm, bs, rx, mrx, drx, rrx, cs, mp, atx, twtx, _dir) = setup();
	let mut mgr = BlockDownloadManager::new(
		nm,
		bs,
		rx,
		mrx,
		drx,
		rrx,
		cs,
		mp,
		atx,
		twtx,
		Arc::new(ConsensusProfile::v1()),
		None,
		0,
		Arc::new(AtomicBool::new(false)),
	);

	let peer: std::net::IpAddr = "1.2.3.4".parse().unwrap();
	mgr.next_height = 50;

	mgr.handle_peer_disconnect(peer);

	assert!(mgr.in_flight.is_empty());
	assert_eq!(mgr.next_height, 50);
}

#[tokio::test]
async fn handle_reorg_resets_download_state() {
	let (nm, bs, rx, mrx, drx, rrx, cs, mp, atx, twtx, _dir) = setup();
	let mut mgr = BlockDownloadManager::new(
		nm,
		bs,
		rx,
		mrx,
		drx,
		rrx,
		cs,
		mp,
		atx,
		twtx,
		Arc::new(ConsensusProfile::v1()),
		None,
		0,
		Arc::new(AtomicBool::new(false)),
	);

	let fake_ip: std::net::IpAddr = "1.2.3.4".parse().unwrap();
	let now = Instant::now();

	// Populate in-flight entries
	mgr.in_flight.insert(
		Hash256::from_bytes([0xAA; 32]),
		i0coin_core::nodes::block_download::InFlightEntry {
			peer: fake_ip,
			requested_at: now,
			height: 100,
		},
	);
	mgr.in_flight.insert(
		Hash256::from_bytes([0xBB; 32]),
		i0coin_core::nodes::block_download::InFlightEntry {
			peer: fake_ip,
			requested_at: now,
			height: 101,
		},
	);
	mgr.next_connect_height = 102;
	mgr.next_height = 200;

	let new_tip_height = 50;
	mgr.handle_reorg(new_tip_height);

	assert!(mgr.in_flight.is_empty());
	assert!(mgr.pending_blocks.is_empty());
	assert_eq!(mgr.next_connect_height, new_tip_height + 1);
	assert_eq!(mgr.next_height, new_tip_height + 1);
}

#[tokio::test]
async fn no_announcement_when_not_caught_up() {
	let (nm, bs, rx, mrx, drx, rrx, cs, mp, atx, twtx, _dir) = setup();
	let mut announce_rx = atx.subscribe();
	let mut mgr = BlockDownloadManager::new(
		nm,
		bs,
		rx,
		mrx,
		drx,
		rrx,
		cs,
		mp,
		atx,
		twtx,
		Arc::new(ConsensusProfile::v1()),
		None,
		0,
		Arc::new(AtomicBool::new(false)),
	);

	// Add an in-flight entry so is_caught_up() returns false
	let hash = Hash256::from_bytes([0xEE; 32]);
	let fake_ip: std::net::IpAddr = "1.2.3.4".parse().unwrap();
	mgr.in_flight.insert(
		hash,
		i0coin_core::nodes::block_download::InFlightEntry {
			peer: fake_ip,
			requested_at: Instant::now(),
			height: 1,
		},
	);

	assert!(!mgr.is_caught_up());

	mgr.try_announce_tip();
	assert!(announce_rx.try_recv().is_err());
}

#[tokio::test]
async fn announcement_when_caught_up() {
	let (nm, bs, rx, mrx, drx, rrx, cs, mp, atx, twtx, _dir) = setup();
	let mut announce_rx = atx.subscribe();
	let genesis_hash = nm.header_store.read().genesis();

	let mut mgr = BlockDownloadManager::new(
		nm,
		bs,
		rx,
		mrx,
		drx,
		rrx,
		cs,
		mp,
		atx,
		twtx,
		Arc::new(ConsensusProfile::v1()),
		None,
		0,
		Arc::new(AtomicBool::new(false)),
	);

	// Manager starts caught up (next_height=1 > chain_height=0)
	assert!(mgr.is_caught_up());

	// Should announce genesis hash (height 0 = next_connect_height - 1)
	mgr.try_announce_tip();

	let announced = announce_rx.try_recv().unwrap();
	assert_eq!(announced, genesis_hash);
}

#[tokio::test]
async fn timeout_scan_uses_gap_timeout_for_gap_block() {
	let (nm, bs, rx, mrx, drx, rrx, cs, mp, atx, twtx, _dir) = setup();
	let mut mgr = BlockDownloadManager::new(
		nm,
		bs,
		rx,
		mrx,
		drx,
		rrx,
		cs,
		mp,
		atx,
		twtx,
		Arc::new(ConsensusProfile::v1()),
		None,
		0,
		Arc::new(AtomicBool::new(false)),
	);

	let fake_ip: std::net::IpAddr = "1.2.3.4".parse().unwrap();

	// Gap block at next_connect_height=1, requested 5s ago (> GAP_TIMEOUT=4s but < REQUEST_TIMEOUT=10s)
	let gap_time = Instant::now() - Duration::from_secs(5);
	mgr.in_flight.insert(
		Hash256::from_bytes([0xAA; 32]),
		i0coin_core::nodes::block_download::InFlightEntry {
			peer: fake_ip,
			requested_at: gap_time,
			height: 1, // == next_connect_height
		},
	);

	// Non-gap block at height 10, also requested 5s ago (< REQUEST_TIMEOUT=10s, should survive)
	mgr.in_flight.insert(
		Hash256::from_bytes([0xBB; 32]),
		i0coin_core::nodes::block_download::InFlightEntry {
			peer: fake_ip,
			requested_at: gap_time,
			height: 10,
		},
	);

	mgr.handle_timeout_scan();

	// Gap block should be expired (5s > 4s GAP_TIMEOUT)
	assert!(!mgr.in_flight.contains_key(&Hash256::from_bytes([0xAA; 32])));
	// Non-gap block should survive (5s < 10s REQUEST_TIMEOUT)
	assert!(mgr.in_flight.contains_key(&Hash256::from_bytes([0xBB; 32])));
}

#[tokio::test]
async fn timeout_scan_sets_last_gap_peer() {
	let (nm, bs, rx, mrx, drx, rrx, cs, mp, atx, twtx, _dir) = setup();
	let mut mgr = BlockDownloadManager::new(
		nm,
		bs,
		rx,
		mrx,
		drx,
		rrx,
		cs,
		mp,
		atx,
		twtx,
		Arc::new(ConsensusProfile::v1()),
		None,
		0,
		Arc::new(AtomicBool::new(false)),
	);

	let slow_peer: std::net::IpAddr = "1.2.3.4".parse().unwrap();
	let old_time = Instant::now() - Duration::from_secs(120);

	// Gap block from slow_peer
	mgr.in_flight.insert(
		Hash256::from_bytes([0xAA; 32]),
		i0coin_core::nodes::block_download::InFlightEntry {
			peer: slow_peer,
			requested_at: old_time,
			height: 1, // == next_connect_height
		},
	);

	mgr.handle_timeout_scan();

	assert_eq!(mgr.last_gap_peer, Some(slow_peer));
}

#[tokio::test]
async fn next_height_capped_relative_to_connect_height() {
	let (nm, bs, rx, mrx, drx, rrx, cs, mp, atx, twtx, _dir) = setup();
	let mut mgr = BlockDownloadManager::new(
		nm,
		bs,
		rx,
		mrx,
		drx,
		rrx,
		cs,
		mp,
		atx,
		twtx,
		Arc::new(ConsensusProfile::v1()),
		None,
		0,
		Arc::new(AtomicBool::new(false)),
	);

	// Manually set next_height far ahead of next_connect_height
	mgr.next_connect_height = 100;
	mgr.next_height = 10_000;

	// fill_window returns immediately (no peers) but the cap should be applied
	mgr.fill_window().await;

	// next_height must not exceed next_connect_height + WINDOW_SIZE (512)
	assert!(
		mgr.next_height <= mgr.next_connect_height + 512,
		"next_height {} should be <= next_connect_height {} + 512",
		mgr.next_height,
		mgr.next_connect_height
	);
}
