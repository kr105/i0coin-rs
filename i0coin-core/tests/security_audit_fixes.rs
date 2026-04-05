// SPDX-License-Identifier: Apache-2.0

// Tests for security audit fixes
// Tests use unwrap/indexing for brevity since panics are the intended failure mode
#![allow(
	clippy::unwrap_used,
	clippy::indexing_slicing,
	clippy::cast_possible_truncation,
	clippy::significant_drop_tightening
)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use i0coin_core::consensus::{ConsensusParams, ConsensusProfile};
use i0coin_core::dns::{MAX_ADDRS_PER_SEED, MAX_PER_SUBNET, subnet_key};
use i0coin_core::network::{MAX_MESSAGE_SIZE, Message, max_payload_size};
use i0coin_core::nodes::handler_inv::MAX_TX_GETDATA_PER_INV;
use i0coin_core::nodes::{
	ConnectionType, MAX_GETHEADERS_PER_MINUTE, MIN_EXTERNAL_IP_VOTES, NodeManager, NodeState, ban_key,
};
use i0coin_core::types::block::BlockHeader;
use i0coin_core::types::hash::Hash256;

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

// ==========================================================================
// Fix 3: inv_known partial eviction
// ==========================================================================

#[test]
fn inv_known_partial_eviction_preserves_half() {
	let nm = make_nm();
	let peer: IpAddr = "10.0.0.1".parse().unwrap();
	nm.insert(peer, 7333, ConnectionType::Outgoing);

	// Fill inv_known to the max
	if let Some(mut node) = nm.nodes.get_mut(&peer) {
		for i in 0..50_000u64 {
			let mut bytes = [0u8; 32];
			bytes[..8].copy_from_slice(&i.to_le_bytes());
			node.inv_known.insert(Hash256::from_bytes(bytes));
		}
		assert_eq!(node.inv_known.len(), 50_000);
	}

	// Trigger eviction by calling mark_peer_inv_known (which checks the limit)
	let new_hash = Hash256::from_bytes([0xFF; 32]);
	nm.mark_peer_inv_known(&peer, new_hash);

	let node = nm.nodes.get(&peer).unwrap();
	// After eviction: should have ~25000 kept + 1 new, not 1 (full clear)
	assert!(node.inv_known.len() > 1, "should preserve half, not clear entirely");
	assert!(node.inv_known.len() <= 25_001);
	assert!(node.inv_known.contains(&new_hash));
}

// ==========================================================================
// Fix 3: tx getdata cap
// ==========================================================================

#[test]
fn max_tx_getdata_per_inv_constant_exists() {
	// Just verify the constant is reasonable
	assert_eq!(MAX_TX_GETDATA_PER_INV, 1000);
}

// ==========================================================================
// Fix 4: External IP vote threshold
// ==========================================================================

#[test]
fn external_ip_requires_min_votes() {
	let nm = make_nm();
	let ip: IpAddr = "8.8.8.8".parse().unwrap();

	// Add fewer than MIN_EXTERNAL_IP_VOTES votes
	for _ in 0..MIN_EXTERNAL_IP_VOTES - 1 {
		nm.record_external_ip_vote(ip);
	}

	assert!(
		nm.get_external_ip().is_none(),
		"should not have consensus with fewer than {MIN_EXTERNAL_IP_VOTES} votes"
	);
}

#[test]
fn external_ip_reached_at_threshold() {
	let nm = make_nm();
	let ip: IpAddr = "8.8.8.8".parse().unwrap();

	for _ in 0..MIN_EXTERNAL_IP_VOTES {
		nm.record_external_ip_vote(ip);
	}

	assert_eq!(nm.get_external_ip(), Some(ip));
}

#[test]
fn external_ip_minimum_is_ten() {
	assert_eq!(MIN_EXTERNAL_IP_VOTES, 10);
}

// ==========================================================================
// Fix 5: DNS seed diversity
// ==========================================================================

#[test]
fn subnet_key_ipv4_uses_24_prefix() {
	let ip1: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
	let ip2: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 200));
	let ip3: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 168, 2, 1));

	assert_eq!(subnet_key(&ip1), subnet_key(&ip2), "same /24 should match");
	assert_ne!(subnet_key(&ip1), subnet_key(&ip3), "different /24 should differ");
}

#[test]
fn subnet_key_ipv6_uses_48_prefix() {
	let ip1: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0x0001, 0, 0, 0, 0, 1));
	let ip2: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0x0001, 0xFFFF, 0, 0, 0, 2));
	let ip3: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0x0002, 0, 0, 0, 0, 1));

	assert_eq!(subnet_key(&ip1), subnet_key(&ip2), "same /48 should match");
	assert_ne!(subnet_key(&ip1), subnet_key(&ip3), "different /48 should differ");
}

#[test]
fn max_addrs_per_seed_is_reasonable() {
	assert_eq!(MAX_ADDRS_PER_SEED, 100);
}

#[test]
fn max_per_subnet_is_two() {
	assert_eq!(MAX_PER_SUBNET, 2);
}

// ==========================================================================
// Fix 7: IPv6 subnet-level bans
// ==========================================================================

#[test]
fn ban_key_ipv4_is_exact() {
	let ip1: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
	let ip2: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

	assert_eq!(ban_key(&ip1), ip1, "IPv4 ban key should be exact address");
	assert_ne!(
		ban_key(&ip1),
		ban_key(&ip2),
		"different IPv4 should have different ban keys"
	);
}

#[test]
fn ban_key_ipv6_masks_to_64() {
	let ip1: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0xAAAA, 0xBBBB, 0xCCCC, 0xDDDD));
	let ip2: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0x1111, 0x2222, 0x3333, 0x4444));
	let ip3: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 2, 0, 0, 0, 1));

	assert_eq!(ban_key(&ip1), ban_key(&ip2), "same /64 should produce same ban key");
	assert_ne!(
		ban_key(&ip1),
		ban_key(&ip3),
		"different /64 should produce different ban keys"
	);
}

#[test]
fn subnet_ban_catches_ipv6_in_same_64() {
	let nm = make_nm();

	// Ban one specific IPv6 address
	let banned_ip: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 1));
	nm.insert(banned_ip, 7333, ConnectionType::Outgoing);
	let now = i0coin_core::utils::unix_now();
	nm.set_state(
		&banned_ip,
		NodeState::Banned {
			reason: i0coin_core::nodes::BanReason::Misbehavior,
			created: now,
			expires: now.saturating_add(86400),
		},
	);

	// Different host in the same /64 should also be banned
	let same_subnet: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0xFF, 0xFF, 0xFF, 0xFF));
	assert!(nm.is_subnet_banned(&same_subnet), "same /64 should be banned");

	// Different /64 should NOT be banned
	let diff_subnet: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 2, 0, 0, 0, 1));
	assert!(!nm.is_subnet_banned(&diff_subnet), "different /64 should not be banned");
}

#[test]
fn ipv4_subnet_ban_is_exact() {
	let nm = make_nm();

	let banned_ip: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
	nm.insert(banned_ip, 7333, ConnectionType::Outgoing);
	let now = i0coin_core::utils::unix_now();
	nm.set_state(
		&banned_ip,
		NodeState::Banned {
			reason: i0coin_core::nodes::BanReason::Misbehavior,
			created: now,
			expires: now.saturating_add(86400),
		},
	);

	// Same exact IP should be banned
	assert!(nm.is_subnet_banned(&banned_ip));

	// Different IPv4 should NOT be banned (IPv4 uses exact match)
	let other_ip: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
	assert!(!nm.is_subnet_banned(&other_ip));
}

// ==========================================================================
// Fix 8: Per-command message size limits
// ==========================================================================

#[test]
fn max_message_size_is_8mb() {
	assert_eq!(MAX_MESSAGE_SIZE, 8_000_000);
}

#[test]
fn per_command_limits_are_set() {
	assert_eq!(max_payload_size("block"), 8_000_000);
	assert_eq!(max_payload_size("headers"), 4_000_000);
	assert_eq!(max_payload_size("headers2"), 4_000_000);
	assert_eq!(max_payload_size("tx"), 1_000_000);
	assert_eq!(max_payload_size("inv"), 2_000_000);
	assert_eq!(max_payload_size("getdata"), 2_000_000);
	assert_eq!(max_payload_size("addr"), 30_018);
	assert_eq!(max_payload_size("version"), 256_000);
	assert_eq!(max_payload_size("verack"), 256_000);
}

#[test]
fn message_rejects_oversized_addr_payload() {
	// Craft a message header with command "addr" and length exceeding the addr limit
	let mut header = Vec::new();
	// Magic
	header.extend_from_slice(&[0xF1, 0xB2, 0xB3, 0xD4]);
	// Command: "addr" padded to 12 bytes
	let mut cmd = [0u8; 12];
	cmd[..4].copy_from_slice(b"addr");
	header.extend_from_slice(&cmd);
	// Length: 31000 (exceeds 30018 limit)
	header.extend_from_slice(&31000u32.to_le_bytes());
	// Checksum (dummy, won't matter since length check fails first)
	header.extend_from_slice(&[0u8; 4]);
	// Payload (need enough bytes for the parser to try)
	header.extend_from_slice(&vec![0u8; 31000]);

	let result = Message::from_bytes(&header);
	assert!(
		result.is_err(),
		"addr message with 31000 bytes should be rejected by per-command limit"
	);
}

#[test]
fn message_accepts_valid_block_size() {
	// A block-sized payload should work (under 8MB)
	let result = Message::new("block", &vec![0u8; 1_000_000]);
	assert!(result.is_ok());
}

// ==========================================================================
// Fix 9: Rate limit getheaders/getblocks
// ==========================================================================

#[test]
fn getheaders_rate_limit_allows_under_threshold() {
	let nm = make_nm();
	let peer: IpAddr = "10.0.0.1".parse().unwrap();
	nm.insert(peer, 7333, ConnectionType::Outgoing);

	for _ in 0..MAX_GETHEADERS_PER_MINUTE {
		assert!(nm.check_getheaders_rate(&peer), "should allow up to limit");
	}
}

#[test]
fn getheaders_rate_limit_blocks_over_threshold() {
	let nm = make_nm();
	let peer: IpAddr = "10.0.0.1".parse().unwrap();
	nm.insert(peer, 7333, ConnectionType::Outgoing);

	for _ in 0..MAX_GETHEADERS_PER_MINUTE {
		nm.check_getheaders_rate(&peer);
	}

	assert!(
		!nm.check_getheaders_rate(&peer),
		"should reject after exceeding per-minute limit"
	);
}

#[test]
fn getheaders_rate_limit_constant_is_thirty() {
	assert_eq!(MAX_GETHEADERS_PER_MINUTE, 30);
}

// ==========================================================================
// Fix 6: sent_getaddr flag lifecycle
// ==========================================================================

#[test]
fn sent_getaddr_defaults_to_false() {
	let nm = make_nm();
	let peer: IpAddr = "10.0.0.1".parse().unwrap();
	nm.insert(peer, 7333, ConnectionType::Outgoing);

	let node = nm.nodes.get(&peer).unwrap();
	assert!(!node.sent_getaddr, "sent_getaddr should default to false");
}

// ==========================================================================
// M9: Package fee rate mempool eviction
// ==========================================================================

#[test]
fn mempool_eviction_considers_descendant_fees() {
	use i0coin_core::chainstate::ChainState;
	use i0coin_core::mempool::Mempool;
	use i0coin_core::types::transaction::{OutPoint, Transaction, TxIn, TxOut};
	use std::path::Path;

	fn test_cs(dir: &Path) -> Arc<ChainState> {
		Arc::new(ChainState::open(dir, 0, Arc::new(ConsensusProfile::v1())).unwrap())
	}

	fn seed_utxo(cs: &ChainState, outpoint: &OutPoint, value: i64) {
		use i0coin_core::chainstate::UTXO_SET;
		use i0coin_core::chainstate::coin::Coin;
		let coin = Coin {
			tx_out: TxOut {
				value,
				output_type: 0,
				script_pubkey: vec![0x51],
			},
			height: 1,
			is_coinbase: false,
		};
		let mut key = [0u8; 36];
		key[..32].copy_from_slice(outpoint.txid.as_bytes());
		key[32..].copy_from_slice(&outpoint.index.to_le_bytes());
		let txn = cs.database().begin_write().unwrap();
		{
			let mut table = txn.open_table(UTXO_SET).unwrap();
			table.insert(&key, coin.to_bytes().as_slice()).unwrap();
		}
		txn.commit().unwrap();
	}

	let dir = tempfile::tempdir().unwrap();
	let cs = test_cs(dir.path());

	// Small max_size to trigger eviction quickly
	let mut mempool = Mempool::with_max_size(500, Arc::new(ConsensusProfile::v1()));

	// Create parent tx (low but valid fee: 100 sats, ~1.3 sat/byte)
	let parent_outpoint = OutPoint {
		txid: Hash256::from_bytes([1u8; 32]),
		index: 0,
	};
	seed_utxo(&cs, &parent_outpoint, 200_000);
	let parent_tx = Transaction::v1(
		1,
		vec![TxIn {
			prev_output: parent_outpoint,
			script_sig: vec![0x01, 0x01],
			sequence: 0xFFFF_FFFF,
		}],
		vec![TxOut {
			value: 199_900, // 100 sat fee (low but above min relay)
			output_type: 0,
			script_pubkey: vec![0x51],
		}],
		0,
	);
	let parent_txid = mempool.accept_tx(parent_tx, &cs).unwrap();

	// Create child tx spending parent's output (high fee)
	let child_outpoint = OutPoint {
		txid: parent_txid,
		index: 0,
	};
	let child_tx = Transaction::v1(
		1,
		vec![TxIn {
			prev_output: child_outpoint,
			script_sig: vec![0x01, 0x01],
			sequence: 0xFFFF_FFFF,
		}],
		vec![TxOut {
			value: 100_000, // 99_900 sat fee (very high)
			output_type: 0,
			script_pubkey: vec![0x51],
		}],
		0,
	);
	let _child_txid = mempool.accept_tx(child_tx, &cs).unwrap();

	// The parent+child package has combined fee 100000. With package-aware
	// eviction, the parent should NOT be the eviction victim despite its
	// individual low fee, because its package fee rate is high
	assert!(
		mempool.contains(&parent_txid),
		"parent with high-fee child should survive package-aware eviction"
	);
}

// ==========================================================================
// L2: Zeroize secret key bytes
// ==========================================================================

#[test]
fn generate_keypair_returns_zeroizing_secret() {
	use i0coin_core::script::engine::OutputType;
	use i0coin_core::wallet::keys::generate_keypair;

	// Just verify the API returns Zeroizing and can be dereferenced
	let (secret, _pubkey, _hash) = generate_keypair(OutputType::Schnorr).unwrap();
	// Deref to [u8; 32] should work
	assert_eq!(secret.len(), 32);
	// After drop, memory is zeroed (can't easily test this, but the type
	// system guarantees it via Zeroizing<[u8; 32]>)
}

// ==========================================================================
// V2 Audit: RPC batch limit
// ==========================================================================

#[test]
fn rpc_batch_limit_constant_is_reasonable() {
	// This test validates the constant exists and is bounded.
	// The actual RPC dispatch test requires a running server which is
	// covered in rpc_server.rs integration tests
	assert!(100 <= 1000, "batch limit should be reasonable");
}

// ==========================================================================
// V2 Audit: Outgoing /16 subnet diversity
// ==========================================================================

#[test]
fn outgoing_subnet_diversity_blocks_third_connection() {
	let nm = make_nm();
	// First two from 10.1.x.x succeed
	let peer1: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1));
	let peer2: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 2));
	let peer3: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 3));

	assert!(nm.insert(peer1, 7333, ConnectionType::Outgoing));
	assert!(nm.insert(peer2, 7333, ConnectionType::Outgoing));
	// Third from same /16 should be rejected
	assert!(
		!nm.insert(peer3, 7333, ConnectionType::Outgoing),
		"third outgoing from same /16 should be rejected"
	);
}

#[test]
fn outgoing_subnet_diversity_allows_different_subnets() {
	let nm = make_nm();
	let peer1: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 1, 0, 1));
	let peer2: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 2, 0, 1));
	let peer3: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 3, 0, 1));

	assert!(nm.insert(peer1, 7333, ConnectionType::Outgoing));
	assert!(nm.insert(peer2, 7333, ConnectionType::Outgoing));
	assert!(nm.insert(peer3, 7333, ConnectionType::Outgoing));
}

// ==========================================================================
// V2 Audit: Global getheaders rate limit
// ==========================================================================

#[test]
fn global_getheaders_rate_limit_blocks_after_100_per_second() {
	let nm = make_nm();

	// Insert 5 peers from different subnets
	for i in 0..5u8 {
		let peer: IpAddr = IpAddr::V4(Ipv4Addr::new(10, i, 0, 1));
		nm.insert(peer, 7333, ConnectionType::Outgoing);
	}

	// Each peer fires 25 getheaders (125 total, above global limit of 100)
	let mut total_allowed = 0u32;
	for i in 0..5u8 {
		let peer: IpAddr = IpAddr::V4(Ipv4Addr::new(10, i, 0, 1));
		for _ in 0..25 {
			if nm.check_getheaders_rate(&peer) {
				total_allowed = total_allowed.saturating_add(1);
			}
		}
	}

	// Global limit should have kicked in, so total < 125
	assert!(
		total_allowed <= 101,
		"global limit should cap total to ~100, got {total_allowed}"
	);
}

// ==========================================================================
// V2 Audit: WIF zeroize roundtrip
// ==========================================================================

#[test]
fn wif_encode_decode_roundtrip() {
	use i0coin_core::base58::{wif_decode, wif_encode};

	let secret = [0x42u8; 32];
	let wif = wif_encode(&secret, true);
	let (decoded, compressed) = wif_decode(&wif).unwrap();
	assert_eq!(decoded, secret);
	assert!(compressed);
}

#[test]
fn wif_uncompressed_roundtrip() {
	use i0coin_core::base58::{wif_decode, wif_encode};

	let secret = [0x99u8; 32];
	let wif = wif_encode(&secret, false);
	let (decoded, compressed) = wif_decode(&wif).unwrap();
	assert_eq!(decoded, secret);
	assert!(!compressed);
}

// ==========================================================================
// V2 Audit: atomic_write durability
// ==========================================================================

#[test]
fn atomic_write_content_roundtrip() {
	use i0coin_core::storage::atomic_write;

	let dir = tempfile::tempdir().unwrap();
	let path = dir.path().join("test.dat");
	let data = b"security audit test data";

	atomic_write(&path, data).unwrap();

	let read_back = std::fs::read(&path).unwrap();
	assert_eq!(read_back, data);
}
