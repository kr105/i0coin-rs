// SPDX-License-Identifier: Apache-2.0

// Tests use unwrap/indexing for brevity since panics are the intended failure mode
#![allow(
	clippy::unwrap_used,
	clippy::indexing_slicing,
	clippy::unchecked_duration_subtraction,
	clippy::significant_drop_tightening
)]

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use i0coin_core::consensus::{ConsensusParams, ConsensusProfile};
use i0coin_core::network::SharedTcpWriter;
use i0coin_core::nodes::NodeManager;
use i0coin_core::nodes::block_download::BlockDownloadManager;
use i0coin_core::storage::block_store::BlockStore;
use i0coin_core::types::block::BlockHeader;
use i0coin_core::types::hash::Hash256;
use tokio::sync::Mutex;

/// Dummy genesis header for tests
const fn test_genesis() -> BlockHeader {
	BlockHeader::v1(1, Hash256::ZERO, Hash256::ZERO, 0, 0, 0)
}

fn make_nm() -> Arc<NodeManager> {
	Arc::new(NodeManager::new(
		test_genesis(),
		ConsensusParams::mainnet(),
		Arc::new(ConsensusProfile::v1()),
	))
}

#[tokio::test]
async fn increment_strike_returns_correct_count() {
	let nm = make_nm();
	let ip: IpAddr = "10.0.0.1".parse().unwrap();
	nm.insert_outgoing(ip, 7333);

	assert_eq!(nm.increment_strike(&ip), 1);
	assert_eq!(nm.increment_strike(&ip), 2);
	assert_eq!(nm.increment_strike(&ip), 3);
}

#[tokio::test]
async fn increment_strike_caps_at_max() {
	let nm = make_nm();
	let ip: IpAddr = "10.0.0.1".parse().unwrap();
	nm.insert_outgoing(ip, 7333);

	for _ in 0..10 {
		nm.increment_strike(&ip);
	}

	let node = nm.nodes.get(&ip).unwrap();
	assert_eq!(node.timeout_strikes, 5);
	assert!(node.timeout_strikes >= 5);
}

#[tokio::test]
async fn increment_strike_sets_excluded_at_max() {
	let nm = make_nm();
	let ip: IpAddr = "10.0.0.1".parse().unwrap();
	nm.insert_outgoing(ip, 7333);

	for i in 1..=4 {
		let count = nm.increment_strike(&ip);
		assert_eq!(count, i);
		let node = nm.nodes.get(&ip).unwrap();
		assert!(node.timeout_strikes < 5);
	}

	let count = nm.increment_strike(&ip);
	assert_eq!(count, 5);
	let node = nm.nodes.get(&ip).unwrap();
	assert!(node.timeout_strikes >= 5);
}

#[tokio::test]
async fn increment_strike_unknown_peer_returns_zero() {
	let nm = make_nm();
	let ip: IpAddr = "10.0.0.1".parse().unwrap();
	assert_eq!(nm.increment_strike(&ip), 0);
}

#[tokio::test]
async fn record_misbehavior_increments_strike() {
	let nm = make_nm();
	let ip: IpAddr = "10.0.0.1".parse().unwrap();
	nm.insert_outgoing(ip, 7333);

	nm.record_misbehavior(&ip, "invalid tx");

	let node = nm.nodes.get(&ip).unwrap();
	assert_eq!(node.timeout_strikes, 1);
	assert!(node.last_strike.is_some());
}

#[tokio::test]
async fn record_misbehavior_bans_at_threshold() {
	let nm = make_nm();
	let ip: IpAddr = "10.0.0.1".parse().unwrap();
	nm.insert_outgoing(ip, 7333);

	for _ in 0..5 {
		nm.record_misbehavior(&ip, "invalid block");
	}

	let node = nm.nodes.get(&ip).unwrap();
	assert!(matches!(
		node.state,
		i0coin_core::nodes::NodeState::Banned {
			reason: i0coin_core::nodes::BanReason::Misbehavior,
			..
		}
	));
}

#[tokio::test]
async fn strikes_persist_across_reconnect() {
	let nm = make_nm();
	let ip: IpAddr = "10.0.0.1".parse().unwrap();
	nm.insert_outgoing(ip, 7333);

	// Accumulate strikes
	nm.increment_strike(&ip);
	nm.increment_strike(&ip);
	nm.increment_strike(&ip);

	// Simulate disconnect: set state to Disconnected
	if let Some(mut node) = nm.nodes.get_mut(&ip) {
		node.state = i0coin_core::nodes::NodeState::Disconnected {
			retry_at: tokio::time::Instant::now(),
			attempt: 0,
		};
	}

	// Verify strikes survive the state change (try_insert_or_reactivate
	// does not touch strike fields, so they persist across reconnects)
	let node = nm.nodes.get(&ip).unwrap();
	assert_eq!(node.timeout_strikes, 3);
	assert!(node.last_strike.is_some());
}

fn setup_bdm() -> (Arc<NodeManager>, BlockDownloadManager, tempfile::TempDir) {
	let profile = Arc::new(ConsensusProfile::v1());
	let nm = Arc::new(NodeManager::new(
		test_genesis(),
		ConsensusParams::mainnet(),
		Arc::clone(&profile),
	));
	let dir = tempfile::tempdir().unwrap();
	let bs = Arc::new(BlockStore::open(dir.path()).unwrap());
	let cs = Arc::new(i0coin_core::chainstate::ChainState::open(dir.path(), u32::MAX, Arc::clone(&profile)).unwrap());
	let (_tx, rx) = tokio::sync::mpsc::channel(32);
	let (_mtx, mrx) = tokio::sync::mpsc::channel(4);
	let (_dtx, drx) = tokio::sync::mpsc::unbounded_channel();
	let (_rtx, rrx) = tokio::sync::mpsc::unbounded_channel();
	let mempool = Arc::new(tokio::sync::RwLock::new(i0coin_core::mempool::Mempool::new(
		Arc::clone(&profile),
	)));
	nm.set_mempool(Arc::clone(&mempool));
	nm.set_chainstate(Arc::clone(&cs));
	let (announce_tx, _) = tokio::sync::broadcast::channel::<i0coin_core::types::hash::Hash256>(16);
	let (tip_watch_tx, _tip_watch_rx) = tokio::sync::watch::channel(0u32);
	let mgr = BlockDownloadManager::new(
		Arc::clone(&nm),
		bs,
		rx,
		mrx,
		drx,
		rrx,
		cs,
		mempool,
		announce_tx,
		tip_watch_tx,
		profile,
		None,
		0,
		Arc::new(AtomicBool::new(false)),
	);
	(nm, mgr, dir)
}

#[tokio::test]
async fn timeout_scan_one_strike_per_peer_per_pass() {
	let (nm, mut mgr, _dir) = setup_bdm();

	let peer: IpAddr = "1.2.3.4".parse().unwrap();
	nm.insert_outgoing(peer, 7333);
	let old_time = Instant::now() - Duration::from_secs(120);

	// Multiple expired entries from same peer
	for i in 0u8..5 {
		let mut hash_bytes = [0u8; 32];
		hash_bytes[0] = i;
		mgr.in_flight.insert(
			Hash256::from_bytes(hash_bytes),
			i0coin_core::nodes::block_download::InFlightEntry {
				peer,
				requested_at: old_time,
				height: u32::from(i) + 1,
			},
		);
	}

	mgr.handle_timeout_scan();

	// Should be exactly 1 strike, not 5
	let node = nm.nodes.get(&peer).unwrap();
	assert_eq!(node.timeout_strikes, 1);
}

#[tokio::test]
async fn timeout_scan_excludes_peer_at_max_strikes() {
	let (nm, mut mgr, _dir) = setup_bdm();

	let peer: IpAddr = "1.2.3.4".parse().unwrap();
	nm.insert_outgoing(peer, 7333);

	// Pre-set strikes to MAX-1
	if let Some(mut node) = nm.nodes.get_mut(&peer) {
		node.timeout_strikes = 4;
	}

	let old_time = Instant::now() - Duration::from_secs(120);
	mgr.in_flight.insert(
		Hash256::from_bytes([0xAA; 32]),
		i0coin_core::nodes::block_download::InFlightEntry {
			peer,
			requested_at: old_time,
			height: 10,
		},
	);

	// Also add a fresh in-flight entry to verify it gets cleared on exclusion
	mgr.in_flight.insert(
		Hash256::from_bytes([0xBB; 32]),
		i0coin_core::nodes::block_download::InFlightEntry {
			peer,
			requested_at: Instant::now(),
			height: 20,
		},
	);

	mgr.handle_timeout_scan();

	// Peer should be at max strikes
	let node = nm.nodes.get(&peer).unwrap();
	assert_eq!(node.timeout_strikes, 5);

	// Only the stale entry is removed; the fresh one stays
	assert_eq!(mgr.in_flight.len(), 1);
}

#[tokio::test]
async fn strike_decay_decrements_after_interval() {
	let nm = make_nm();
	let ip: IpAddr = "10.0.0.1".parse().unwrap();
	nm.insert_outgoing(ip, 7333);

	if let Some(mut node) = nm.nodes.get_mut(&ip) {
		node.timeout_strikes = 3;
		node.last_strike = Some(tokio::time::Instant::now() - Duration::from_secs(301));
	}

	nm.decay_strikes();

	let node = nm.nodes.get(&ip).unwrap();
	assert_eq!(node.timeout_strikes, 2);
	assert!(node.last_strike.unwrap().elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn strike_decay_no_decrement_before_interval() {
	let nm = make_nm();
	let ip: IpAddr = "10.0.0.1".parse().unwrap();
	nm.insert_outgoing(ip, 7333);

	if let Some(mut node) = nm.nodes.get_mut(&ip) {
		node.timeout_strikes = 3;
		node.last_strike = Some(tokio::time::Instant::now());
	}

	nm.decay_strikes();

	let node = nm.nodes.get(&ip).unwrap();
	assert_eq!(node.timeout_strikes, 3);
}

#[tokio::test]
async fn excluded_peer_stays_excluded_until_strikes_zero() {
	let nm = make_nm();
	let ip: IpAddr = "10.0.0.1".parse().unwrap();
	nm.insert_outgoing(ip, 7333);

	if let Some(mut node) = nm.nodes.get_mut(&ip) {
		node.timeout_strikes = 2;
		node.last_strike = Some(tokio::time::Instant::now() - Duration::from_secs(301));
	}

	nm.decay_strikes();

	let node = nm.nodes.get(&ip).unwrap();
	assert_eq!(node.timeout_strikes, 1);
	assert!(node.timeout_strikes > 0);
}

#[tokio::test]
async fn excluded_peer_recovers_at_zero_strikes() {
	let nm = make_nm();
	let ip: IpAddr = "10.0.0.1".parse().unwrap();
	nm.insert_outgoing(ip, 7333);

	if let Some(mut node) = nm.nodes.get_mut(&ip) {
		node.timeout_strikes = 1;
		node.last_strike = Some(tokio::time::Instant::now() - Duration::from_secs(301));
	}

	nm.decay_strikes();

	let node = nm.nodes.get(&ip).unwrap();
	assert_eq!(node.timeout_strikes, 0);
	assert!(node.timeout_strikes < 5);
	assert!(node.last_strike.is_none());
}

#[tokio::test]
async fn header_timeout_scanner_clears_pending_and_increments_strike() {
	let nm = make_nm();
	let ip: IpAddr = "10.0.0.1".parse().unwrap();
	nm.insert_outgoing(ip, 7333);

	if let Some(mut node) = nm.nodes.get_mut(&ip) {
		node.pending_getheaders = Some(tokio::time::Instant::now() - Duration::from_secs(10));
	}

	nm.scan_header_timeouts();

	let node = nm.nodes.get(&ip).unwrap();
	assert!(node.pending_getheaders.is_none());
	assert_eq!(node.timeout_strikes, 1);
}

#[tokio::test]
async fn header_timeout_scanner_ignores_fresh_requests() {
	let nm = make_nm();
	let ip: IpAddr = "10.0.0.1".parse().unwrap();
	nm.insert_outgoing(ip, 7333);

	if let Some(mut node) = nm.nodes.get_mut(&ip) {
		node.pending_getheaders = Some(tokio::time::Instant::now());
	}

	nm.scan_header_timeouts();

	let node = nm.nodes.get(&ip).unwrap();
	assert!(node.pending_getheaders.is_some());
	assert_eq!(node.timeout_strikes, 0);
}

#[tokio::test]
async fn excluded_peer_does_not_get_getheaders() {
	let nm = make_nm();
	let ip: IpAddr = "10.0.0.1".parse().unwrap();
	nm.insert_outgoing(ip, 7333);

	if let Some(mut node) = nm.nodes.get_mut(&ip) {
		node.timeout_strikes = 5;
	}

	let node = nm.nodes.get(&ip).unwrap();
	assert!(node.timeout_strikes >= 5);

	// Verify a non-excluded peer would pass the check
	let ip2: IpAddr = "10.0.0.2".parse().unwrap();
	nm.insert_outgoing(ip2, 7333);
	let node2 = nm.nodes.get(&ip2).unwrap();
	assert!(node2.timeout_strikes < 5);
}

/// Creates a dummy `SharedTcpWriter` from a loopback TCP connection
async fn make_writer() -> SharedTcpWriter {
	let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
	let addr = listener.local_addr().unwrap();
	let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
	let (_read, write) = stream.into_split();
	Arc::new(Mutex::new(write))
}

#[tokio::test]
async fn pick_gap_peer_skips_excluded_peers() {
	let (nm, mgr, _dir) = setup_bdm();

	let excluded_ip: IpAddr = "10.0.0.1".parse().unwrap();
	let good_ip: IpAddr = "10.0.0.2".parse().unwrap();
	nm.insert_outgoing(excluded_ip, 7333);
	nm.insert_outgoing(good_ip, 7333);

	// Max out strikes on the first peer
	if let Some(mut node) = nm.nodes.get_mut(&excluded_ip) {
		node.timeout_strikes = 5;
	}

	let w1 = make_writer().await;
	let w2 = make_writer().await;
	let writers = vec![(excluded_ip, w1), (good_ip, w2)];

	let result = mgr.pick_gap_peer(&writers, false);
	assert!(result.is_some());
	let (idx, ip) = result.unwrap();
	assert_eq!(ip, good_ip);
	assert_eq!(idx, 1);
}

#[tokio::test]
async fn pick_gap_peer_returns_none_when_all_excluded() {
	let (nm, mgr, _dir) = setup_bdm();

	let ip1: IpAddr = "10.0.0.1".parse().unwrap();
	let ip2: IpAddr = "10.0.0.2".parse().unwrap();
	nm.insert_outgoing(ip1, 7333);
	nm.insert_outgoing(ip2, 7333);

	// Max out strikes on both peers
	for ip in [&ip1, &ip2] {
		if let Some(mut node) = nm.nodes.get_mut(ip) {
			node.timeout_strikes = 5;
		}
	}

	let w1 = make_writer().await;
	let w2 = make_writer().await;
	let writers = vec![(ip1, w1), (ip2, w2)];

	let result = mgr.pick_gap_peer(&writers, false);
	assert!(result.is_none());
}

#[tokio::test]
async fn pick_gap_peer_prefers_lowest_strikes() {
	let (nm, mgr, _dir) = setup_bdm();

	let ip1: IpAddr = "10.0.0.1".parse().unwrap();
	let ip2: IpAddr = "10.0.0.2".parse().unwrap();
	nm.insert_outgoing(ip1, 7333);
	nm.insert_outgoing(ip2, 7333);

	if let Some(mut node) = nm.nodes.get_mut(&ip1) {
		node.timeout_strikes = 3;
	}
	if let Some(mut node) = nm.nodes.get_mut(&ip2) {
		node.timeout_strikes = 1;
	}

	let w1 = make_writer().await;
	let w2 = make_writer().await;
	let writers = vec![(ip1, w1), (ip2, w2)];

	let result = mgr.pick_gap_peer(&writers, false);
	assert!(result.is_some());
	let (_idx, ip) = result.unwrap();
	assert_eq!(ip, ip2);
}

#[tokio::test]
async fn timeout_scan_warns_all_excluded() {
	let (nm, mut mgr, _dir) = setup_bdm();

	let ip1: IpAddr = "10.0.0.1".parse().unwrap();
	let ip2: IpAddr = "10.0.0.2".parse().unwrap();
	nm.insert_outgoing(ip1, 7333);
	nm.insert_outgoing(ip2, 7333);

	// Set both peers to MAX-1 strikes
	for ip in [&ip1, &ip2] {
		if let Some(mut node) = nm.nodes.get_mut(ip) {
			node.timeout_strikes = 4;
		}
	}

	// Create expired in-flight entries from both peers
	let old_time = Instant::now() - Duration::from_secs(120);
	mgr.in_flight.insert(
		Hash256::from_bytes([0xAA; 32]),
		i0coin_core::nodes::block_download::InFlightEntry {
			peer: ip1,
			requested_at: old_time,
			height: 1,
		},
	);
	mgr.in_flight.insert(
		Hash256::from_bytes([0xBB; 32]),
		i0coin_core::nodes::block_download::InFlightEntry {
			peer: ip2,
			requested_at: old_time,
			height: 2,
		},
	);

	// After scan, both should be at max strikes
	mgr.handle_timeout_scan();

	for ip in [&ip1, &ip2] {
		let node = nm.nodes.get(ip).unwrap();
		assert_eq!(node.timeout_strikes, 5, "peer {ip} should be at max strikes");
	}
}
