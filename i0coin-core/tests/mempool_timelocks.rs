// SPDX-License-Identifier: Apache-2.0

//! Mempool timelock enforcement tests (nLockTime + sequence locks, V2 only)

#![allow(
	clippy::unwrap_used,
	clippy::indexing_slicing,
	clippy::arithmetic_side_effects,
	clippy::cast_possible_truncation
)]

use std::path::Path;
use std::sync::Arc;

use i0coin_core::chainstate::ChainState;
use i0coin_core::consensus::ConsensusProfile;
use i0coin_core::mempool::Mempool;
use i0coin_core::types::hash::Hash256;
use i0coin_core::types::transaction::{OutPoint, Transaction, TxIn, TxOut, V2Transaction};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn v2_profile() -> Arc<ConsensusProfile> {
	Arc::new(ConsensusProfile::v2())
}

fn open_chainstate(dir: &Path, profile: Arc<ConsensusProfile>) -> Arc<ChainState> {
	Arc::new(ChainState::open(dir, 0, profile).unwrap())
}

/// Sets the chain tip height directly in the META table and reopens
fn set_tip_height(dir: &Path, tip_height: u32, profile: Arc<ConsensusProfile>) -> Arc<ChainState> {
	use redb::TableDefinition;
	const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");

	let cs = open_chainstate(dir, Arc::clone(&profile));
	let txn = cs.database().begin_write().unwrap();
	{
		let mut table = txn.open_table(META).unwrap();
		table.insert("tip_height", tip_height.to_le_bytes().as_slice()).unwrap();
	}
	txn.commit().unwrap();
	drop(cs);
	open_chainstate(dir, profile)
}

/// Seeds a UTXO directly into chainstate for testing
fn seed_utxo(cs: &ChainState, outpoint: &OutPoint, value: i64, height: u32) {
	use i0coin_core::chainstate::UTXO_SET;
	use i0coin_core::chainstate::coin::Coin;
	use i0coin_core::types::transaction::TxOut;

	let coin = Coin {
		tx_out: TxOut {
			value,
			output_type: 0,
			script_pubkey: vec![0x51], // OP_TRUE
		},
		height,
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

/// Seeds the `BLOCK_FEES` table with initial base fees at the given tip height.
/// Required for V2 mempool acceptance (3D fee market validation)
fn seed_block_fees(cs: &ChainState, tip_height: u32) {
	use redb::TableDefinition;
	const BLOCK_FEES: TableDefinition<u32, &[u8]> = TableDefinition::new("block_fees");

	// Initial base fees (all 1) + zero usage = 48 bytes
	let mut data = [0u8; 48];
	data[0..8].copy_from_slice(&1u64.to_le_bytes()); // bandwidth
	data[8..16].copy_from_slice(&1u64.to_le_bytes()); // storage
	data[16..24].copy_from_slice(&1u64.to_le_bytes()); // cpu
	// usage fields are all zero

	let txn = cs.database().begin_write().unwrap();
	{
		let mut table = txn.open_table(BLOCK_FEES).unwrap();
		table.insert(tip_height, data.as_slice()).unwrap();
	}
	txn.commit().unwrap();
}

/// Build a V2 spending tx with custom locktime and sequence
fn make_v2_spend(outpoint: OutPoint, value: i64, locktime: u32, sequence: u32) -> Transaction {
	Transaction::V2(V2Transaction {
		version: 2,
		max_fee_cpu: u32::MAX,
		max_fee_storage: u32::MAX,
		max_fee_bandwidth: u32::MAX,
		priority_fee_rate: 0,
		vin: vec![TxIn {
			prev_output: outpoint,
			script_sig: vec![0x01, 0x01],
			sequence,
		}],
		vout: vec![TxOut {
			value,
			output_type: 0,
			script_pubkey: vec![0x51],
		}],
		data_inputs: vec![],
		locktime,
	})
}

const fn test_outpoint(n: u8) -> OutPoint {
	OutPoint {
		txid: Hash256::from_bytes([n; 32]),
		index: 0,
	}
}

// ---------------------------------------------------------------------------
// nLockTime
// ---------------------------------------------------------------------------

#[test]
fn mempool_locktime_rejected_when_above_next_height() {
	let dir = tempfile::tempdir().unwrap();
	let profile = v2_profile();
	// tip=100, next_height=101
	let cs = set_tip_height(dir.path(), 100, Arc::clone(&profile));
	seed_block_fees(&cs, 100);
	let mut mempool = Mempool::new(profile);

	let outpoint = test_outpoint(1);
	seed_utxo(&cs, &outpoint, 1_000_000, 1);

	// locktime=102 > next_height=101, sequence=0 (locktime active)
	let tx = make_v2_spend(outpoint, 900_000, 102, 0);
	let err = mempool.accept_tx(tx, &cs).unwrap_err();
	assert!(err.to_string().contains("locktime"), "{err}");
}

#[test]
fn mempool_locktime_accepted_when_lte_next_height() {
	let dir = tempfile::tempdir().unwrap();
	let profile = v2_profile();
	let cs = set_tip_height(dir.path(), 100, Arc::clone(&profile));
	seed_block_fees(&cs, 100);
	let mut mempool = Mempool::new(profile);

	let outpoint = test_outpoint(2);
	seed_utxo(&cs, &outpoint, 1_000_000, 1);

	// locktime=101, next_height=101 -> passes
	let tx = make_v2_spend(outpoint, 900_000, 101, 0);
	mempool.accept_tx(tx, &cs).unwrap();
}

#[test]
fn mempool_locktime_disabled_when_all_sequences_max() {
	let dir = tempfile::tempdir().unwrap();
	let profile = v2_profile();
	let cs = set_tip_height(dir.path(), 100, Arc::clone(&profile));
	seed_block_fees(&cs, 100);
	let mut mempool = Mempool::new(profile);

	let outpoint = test_outpoint(3);
	seed_utxo(&cs, &outpoint, 1_000_000, 1);

	// locktime=999 but sequence=0xFFFFFFFF -> locktime disabled, accepted
	let tx = make_v2_spend(outpoint, 900_000, 999, 0xFFFF_FFFF);
	mempool.accept_tx(tx, &cs).unwrap();
}

// ---------------------------------------------------------------------------
// Sequence locks
// ---------------------------------------------------------------------------

#[test]
fn mempool_sequence_lock_rejected_when_depth_insufficient() {
	let dir = tempfile::tempdir().unwrap();
	let profile = v2_profile();
	// tip=100, next_height=101
	let cs = set_tip_height(dir.path(), 100, Arc::clone(&profile));
	seed_block_fees(&cs, 100);
	let mut mempool = Mempool::new(profile);

	let outpoint = test_outpoint(4);
	// UTXO at height 90; depth at next_height = 101 - 90 = 11
	seed_utxo(&cs, &outpoint, 1_000_000, 90);

	// relative lock = 20, depth = 11 -> 11 < 20, rejected
	let tx = make_v2_spend(outpoint, 900_000, 0, 20);
	let err = mempool.accept_tx(tx, &cs).unwrap_err();
	assert!(err.to_string().contains("sequence lock"), "{err}");
}

#[test]
fn mempool_sequence_lock_accepted_when_depth_sufficient() {
	let dir = tempfile::tempdir().unwrap();
	let profile = v2_profile();
	let cs = set_tip_height(dir.path(), 100, Arc::clone(&profile));
	seed_block_fees(&cs, 100);
	let mut mempool = Mempool::new(profile);

	let outpoint = test_outpoint(5);
	// UTXO at height 90; depth at next_height = 101 - 90 = 11
	seed_utxo(&cs, &outpoint, 1_000_000, 90);

	// relative lock = 10, depth = 11 -> 11 >= 10, passes
	let tx = make_v2_spend(outpoint, 900_000, 0, 10);
	mempool.accept_tx(tx, &cs).unwrap();
}

#[test]
fn mempool_sequence_lock_reserved_bits_rejected() {
	let dir = tempfile::tempdir().unwrap();
	let profile = v2_profile();
	let cs = set_tip_height(dir.path(), 100, Arc::clone(&profile));
	seed_block_fees(&cs, 100);
	let mut mempool = Mempool::new(profile);

	let outpoint = test_outpoint(6);
	seed_utxo(&cs, &outpoint, 1_000_000, 1);

	// bit 16 set (reserved), bit 31 clear
	let tx = make_v2_spend(outpoint, 900_000, 0, 0x0001_0000);
	let err = mempool.accept_tx(tx, &cs).unwrap_err();
	assert!(err.to_string().contains("reserved"), "{err}");
}

#[test]
fn mempool_sequence_lock_disabled_bit31() {
	let dir = tempfile::tempdir().unwrap();
	let profile = v2_profile();
	let cs = set_tip_height(dir.path(), 100, Arc::clone(&profile));
	seed_block_fees(&cs, 100);
	let mut mempool = Mempool::new(profile);

	let outpoint = test_outpoint(7);
	seed_utxo(&cs, &outpoint, 1_000_000, 1);

	// bit 31 set -> no relative lock, passes
	let tx = make_v2_spend(outpoint, 900_000, 0, 0x8000_0000);
	mempool.accept_tx(tx, &cs).unwrap();
}

#[test]
fn mempool_chained_tx_with_sequence_lock_rejected() {
	let dir = tempfile::tempdir().unwrap();
	let profile = v2_profile();
	// tip=100, next_height=101
	let cs = set_tip_height(dir.path(), 100, Arc::clone(&profile));
	seed_block_fees(&cs, 100);
	let mut mempool = Mempool::new(profile);

	// Parent UTXO
	let parent_outpoint = test_outpoint(8);
	seed_utxo(&cs, &parent_outpoint, 1_000_000, 1);

	// Parent tx (no locktime, no sequence lock)
	let parent = make_v2_spend(parent_outpoint, 900_000, 0, 0xFFFF_FFFF);
	let parent_txid = mempool.accept_tx(parent, &cs).unwrap();

	// Child spends parent's output with relative lock of 5
	// Parent is unconfirmed and can first appear at next_height=101, so the
	// child sees depth 0 until block 102.
	let child_outpoint = OutPoint {
		txid: parent_txid,
		index: 0,
	};
	let child = make_v2_spend(child_outpoint, 800_000, 0, 5);
	let err = mempool.accept_tx(child, &cs).unwrap_err();
	assert!(err.to_string().contains("sequence lock"), "{err}");
}

#[test]
fn mempool_chained_tx_with_sequence_one_rejected_until_parent_can_confirm() {
	let dir = tempfile::tempdir().unwrap();
	let profile = v2_profile();
	let cs = set_tip_height(dir.path(), 100, Arc::clone(&profile));
	seed_block_fees(&cs, 100);
	let mut mempool = Mempool::new(profile);

	let parent_outpoint = test_outpoint(12);
	seed_utxo(&cs, &parent_outpoint, 1_000_000, 1);

	let parent = make_v2_spend(parent_outpoint, 900_000, 0, 0xFFFF_FFFF);
	let parent_txid = mempool.accept_tx(parent, &cs).unwrap();

	let child_outpoint = OutPoint {
		txid: parent_txid,
		index: 0,
	};
	let child = make_v2_spend(child_outpoint, 800_000, 0, 1);
	let err = mempool.accept_tx(child, &cs).unwrap_err();
	assert!(err.to_string().contains("sequence lock"), "{err}");
}

// ---------------------------------------------------------------------------
// Locktime zero and time-based rejection
// ---------------------------------------------------------------------------

#[test]
fn mempool_locktime_zero_accepted() {
	let dir = tempfile::tempdir().unwrap();
	let profile = v2_profile();
	let cs = set_tip_height(dir.path(), 100, Arc::clone(&profile));
	seed_block_fees(&cs, 100);
	let mut mempool = Mempool::new(profile);

	let outpoint = test_outpoint(9);
	seed_utxo(&cs, &outpoint, 1_000_000, 1);

	// locktime=0, sequence=0 (locktime active but 0 always satisfied)
	let tx = make_v2_spend(outpoint, 900_000, 0, 0);
	mempool.accept_tx(tx, &cs).unwrap();
}

#[test]
fn mempool_time_based_locktime_rejected() {
	let dir = tempfile::tempdir().unwrap();
	let profile = v2_profile();
	let cs = set_tip_height(dir.path(), 100, Arc::clone(&profile));
	seed_block_fees(&cs, 100);
	let mut mempool = Mempool::new(profile);

	let outpoint = test_outpoint(10);
	seed_utxo(&cs, &outpoint, 1_000_000, 1);

	// locktime=500_000_000 (time-based) -> rejected even with disabled sequences
	let tx = make_v2_spend(outpoint, 900_000, 500_000_000, 0xFFFF_FFFF);
	let err = mempool.accept_tx(tx, &cs).unwrap_err();
	assert!(err.to_string().contains("time-based locktime"), "{err}");
}

#[test]
fn mempool_time_based_locktime_rejected_high_value() {
	let dir = tempfile::tempdir().unwrap();
	let profile = v2_profile();
	let cs = set_tip_height(dir.path(), 100, Arc::clone(&profile));
	seed_block_fees(&cs, 100);
	let mut mempool = Mempool::new(profile);

	let outpoint = test_outpoint(11);
	seed_utxo(&cs, &outpoint, 1_000_000, 1);

	// locktime=u32::MAX (clearly time-based) -> rejected
	let tx = make_v2_spend(outpoint, 900_000, u32::MAX, 0xFFFF_FFFF);
	let err = mempool.accept_tx(tx, &cs).unwrap_err();
	assert!(err.to_string().contains("time-based locktime"), "{err}");
}
