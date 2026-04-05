// SPDX-License-Identifier: Apache-2.0

// Tests use unwrap/indexing for brevity since panics are the intended failure mode
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::path::Path;
use std::sync::Arc;

use i0coin_core::chainstate::ChainState;
use i0coin_core::consensus::ConsensusProfile;
use i0coin_core::mempool::Mempool;
use i0coin_core::types::block::{Block, BlockHeader};
use i0coin_core::types::hash::Hash256;
use i0coin_core::types::transaction::{OutPoint, Transaction, TxIn, TxOut, V2Transaction};

/// Creates a temporary chainstate for testing
fn test_chainstate(dir: &Path) -> Arc<ChainState> {
	Arc::new(ChainState::open(dir, 0, Arc::new(ConsensusProfile::v1())).unwrap())
}

/// Creates a temporary chainstate with the provided consensus profile
fn test_chainstate_with_profile(dir: &Path, profile: Arc<ConsensusProfile>) -> Arc<ChainState> {
	Arc::new(ChainState::open(dir, 0, profile).unwrap())
}

/// Creates a simple transaction spending the given outpoint
fn make_tx(inputs: Vec<OutPoint>, outputs: Vec<i64>) -> Transaction {
	Transaction::v1(
		1,
		inputs
			.into_iter()
			.map(|prev_output| TxIn {
				prev_output,
				script_sig: vec![0x01, 0x01], // minimal valid scriptsig
				sequence: 0xFFFF_FFFF,
			})
			.collect(),
		outputs
			.into_iter()
			.map(|value| TxOut {
				value,
				output_type: 0,
				script_pubkey: vec![0x51], // OP_TRUE for testing
			})
			.collect(),
		0,
	)
}

const fn dummy_block_header() -> BlockHeader {
	BlockHeader::v1(1, Hash256::ZERO, Hash256::ZERO, 0, 0, 0)
}

/// Helper: inserts a UTXO directly into the chainstate database for testing
fn seed_utxo_with_meta(cs: &ChainState, outpoint: &OutPoint, value: i64, height: u32, is_coinbase: bool) {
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
		is_coinbase,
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

fn seed_utxo(cs: &ChainState, outpoint: &OutPoint, value: i64) {
	seed_utxo_with_meta(cs, outpoint, value, 1, false);
}

/// Sets the chain tip height by writing to the META table then reopening
fn test_chainstate_with_tip(dir: &Path, tip_height: u32) -> Arc<ChainState> {
	use redb::TableDefinition;
	const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");
	// Open once to create tables
	let cs = test_chainstate(dir);
	let txn = cs.database().begin_write().unwrap();
	{
		let mut table = txn.open_table(META).unwrap();
		table.insert("tip_height", tip_height.to_le_bytes().as_slice()).unwrap();
	}
	txn.commit().unwrap();
	drop(cs);
	// Reopen so the in-memory tip picks up the new height
	test_chainstate(dir)
}

/// Seeds the `BLOCK_FEES` table with initial base fees at the given tip height.
/// Required for V2 mempool acceptance (3D fee market validation)
fn seed_block_fees(cs: &ChainState, tip_height: u32) {
	use redb::TableDefinition;
	const BLOCK_FEES: TableDefinition<u32, &[u8]> = TableDefinition::new("block_fees");

	// Initial base fees (all 1) + zero usage = 48 bytes
	let mut data = [0u8; 48];
	data[0..8].copy_from_slice(&1u64.to_le_bytes());
	data[8..16].copy_from_slice(&1u64.to_le_bytes());
	data[16..24].copy_from_slice(&1u64.to_le_bytes());

	let txn = cs.database().begin_write().unwrap();
	{
		let mut table = txn.open_table(BLOCK_FEES).unwrap();
		table.insert(tip_height, data.as_slice()).unwrap();
	}
	txn.commit().unwrap();
}

/// Creates a chainstate with v2 profile and a given tip height, with base fees seeded
fn test_v2_chainstate_at_height(dir: &Path, tip_height: u32) -> Arc<ChainState> {
	use redb::TableDefinition;
	const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");

	let profile = Arc::new(ConsensusProfile::v2());
	let cs = test_chainstate_with_profile(dir, profile);
	let txn = cs.database().begin_write().unwrap();
	{
		let mut table = txn.open_table(META).unwrap();
		table.insert("tip_height", tip_height.to_le_bytes().as_slice()).unwrap();
	}
	txn.commit().unwrap();
	drop(cs);

	let profile = Arc::new(ConsensusProfile::v2());
	let cs = test_chainstate_with_profile(dir, profile);
	seed_block_fees(&cs, tip_height);
	cs
}

#[test]
fn accept_rejects_coinbase() {
	let dir = tempfile::tempdir().unwrap();
	let cs = test_chainstate(dir.path());
	let mut mempool = Mempool::new(Arc::new(ConsensusProfile::v1()));

	let coinbase = Transaction::v1(
		1,
		vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig: vec![0x04, 0x00, 0x00, 0x00],
			sequence: 0xFFFF_FFFF,
		}],
		vec![TxOut {
			value: 50_0000_0000,
			output_type: 0,
			script_pubkey: vec![0x51],
		}],
		0,
	);

	let result = mempool.accept_tx(coinbase, &cs);
	assert!(result.is_err(), "coinbase should be rejected");
}

#[test]
fn accept_rejects_v1_transaction_post_fork() {
	let dir = tempfile::tempdir().unwrap();
	let profile = Arc::new(ConsensusProfile::v2());
	let cs = test_chainstate_with_profile(dir.path(), Arc::clone(&profile));
	let mut mempool = Mempool::new(profile);

	let tx = make_tx(
		vec![OutPoint {
			txid: Hash256::from_bytes([1u8; 32]),
			index: 0,
		}],
		vec![90_000],
	);

	let err = mempool.accept_tx(tx, &cs).unwrap_err();
	assert!(err.to_string().contains("requires v2"), "{err}");
}

#[test]
fn accept_rejects_duplicate() {
	let dir = tempfile::tempdir().unwrap();
	let cs = test_chainstate(dir.path());
	let mut mempool = Mempool::new(Arc::new(ConsensusProfile::v1()));

	let outpoint = OutPoint {
		txid: Hash256::from_bytes([1u8; 32]),
		index: 0,
	};

	seed_utxo(&cs, &outpoint, 100_000);

	let tx = make_tx(vec![outpoint], vec![90_000]);
	mempool.accept_tx(tx.clone(), &cs).unwrap();

	let result = mempool.accept_tx(tx, &cs);
	assert!(result.is_err(), "duplicate tx should be rejected");
}

#[test]
fn accept_rejects_missing_inputs() {
	let dir = tempfile::tempdir().unwrap();
	let cs = test_chainstate(dir.path());
	let mut mempool = Mempool::new(Arc::new(ConsensusProfile::v1()));

	let tx = make_tx(
		vec![OutPoint {
			txid: Hash256::from_bytes([99u8; 32]),
			index: 0,
		}],
		vec![50_000],
	);

	let result = mempool.accept_tx(tx, &cs);
	assert!(result.is_err(), "tx with missing inputs should be rejected");
}

#[test]
fn accept_rejects_immature_coinbase() {
	let dir = tempfile::tempdir().unwrap();
	let cs = test_chainstate(dir.path());
	let mut mempool = Mempool::new(Arc::new(ConsensusProfile::v1()));

	let outpoint = OutPoint {
		txid: Hash256::from_bytes([42u8; 32]),
		index: 0,
	};
	seed_utxo_with_meta(&cs, &outpoint, 100_000, 0, true);

	let tx = make_tx(vec![outpoint], vec![90_000]);
	let err = mempool.accept_tx(tx, &cs).unwrap_err();
	assert!(err.to_string().contains("not mature"), "{err}");
}

#[test]
fn accept_allows_mature_coinbase() {
	let dir = tempfile::tempdir().unwrap();
	// tip_height = 100 so coinbase at height 1 has exactly
	// COINBASE_MATURITY confirmations: (100 + 1) - 1 = 100
	let cs = test_chainstate_with_tip(dir.path(), 100);
	let mut mempool = Mempool::new(Arc::new(ConsensusProfile::v1()));

	let outpoint = OutPoint {
		txid: Hash256::from_bytes([43u8; 32]),
		index: 0,
	};
	seed_utxo_with_meta(&cs, &outpoint, 100_000, 1, true);

	let tx = make_tx(vec![outpoint], vec![90_000]);
	let result = mempool.accept_tx(tx, &cs);
	assert!(
		result.is_ok(),
		"mature coinbase should be accepted: {}",
		result.unwrap_err()
	);
}

#[test]
fn accept_valid_tx() {
	let dir = tempfile::tempdir().unwrap();
	let cs = test_chainstate(dir.path());
	let mut mempool = Mempool::new(Arc::new(ConsensusProfile::v1()));

	let outpoint = OutPoint {
		txid: Hash256::from_bytes([2u8; 32]),
		index: 0,
	};
	seed_utxo(&cs, &outpoint, 100_000);

	let tx = make_tx(vec![outpoint], vec![90_000]);
	mempool.accept_tx(tx, &cs).unwrap();

	let stats = mempool.get_stats();
	assert_eq!(stats.count, 1);
	assert!(stats.total_size > 0);
}

#[test]
fn accept_rejects_double_spend_in_mempool() {
	let dir = tempfile::tempdir().unwrap();
	let cs = test_chainstate(dir.path());
	let mut mempool = Mempool::new(Arc::new(ConsensusProfile::v1()));

	let outpoint = OutPoint {
		txid: Hash256::from_bytes([3u8; 32]),
		index: 0,
	};
	seed_utxo(&cs, &outpoint, 100_000);

	let tx1 = make_tx(vec![outpoint.clone()], vec![90_000]);
	mempool.accept_tx(tx1, &cs).unwrap();

	let tx2 = make_tx(vec![outpoint], vec![80_000]);
	let result = mempool.accept_tx(tx2, &cs);
	assert!(result.is_err(), "double-spend should be rejected");
}

#[test]
fn accept_tx_chain_parent_in_mempool() {
	let dir = tempfile::tempdir().unwrap();
	let cs = test_chainstate(dir.path());
	let mut mempool = Mempool::new(Arc::new(ConsensusProfile::v1()));

	let outpoint = OutPoint {
		txid: Hash256::from_bytes([4u8; 32]),
		index: 0,
	};
	seed_utxo(&cs, &outpoint, 200_000);

	let parent = make_tx(vec![outpoint], vec![190_000]);
	let parent_txid = mempool.accept_tx(parent, &cs).unwrap();

	let child_outpoint = OutPoint {
		txid: parent_txid,
		index: 0,
	};
	let child = make_tx(vec![child_outpoint], vec![180_000]);
	let result = mempool.accept_tx(child, &cs);
	assert!(result.is_ok(), "child spending mempool parent should be accepted");

	let stats = mempool.get_stats();
	assert_eq!(stats.count, 2);
}

#[test]
fn evict_removes_lowest_fee_rate() {
	let dir = tempfile::tempdir().unwrap();
	let cs = test_chainstate(dir.path());
	let mut mempool = Mempool::with_max_size(100, Arc::new(ConsensusProfile::v1()));

	let outpoint1 = OutPoint {
		txid: Hash256::from_bytes([10u8; 32]),
		index: 0,
	};
	let outpoint2 = OutPoint {
		txid: Hash256::from_bytes([11u8; 32]),
		index: 0,
	};
	seed_utxo(&cs, &outpoint1, 100_000);
	seed_utxo(&cs, &outpoint2, 200_000);

	let tx1 = make_tx(vec![outpoint1], vec![99_900]);
	let txid1 = mempool.accept_tx(tx1, &cs).unwrap();

	let tx2 = make_tx(vec![outpoint2], vec![190_000]);
	let txid2 = mempool.accept_tx(tx2, &cs).unwrap();

	assert!(!mempool.contains(&txid1), "low fee tx should be evicted");
	assert!(mempool.contains(&txid2), "high fee tx should remain");
}

#[test]
fn evict_cascades_to_descendants() {
	let dir = tempfile::tempdir().unwrap();
	let cs = test_chainstate(dir.path());
	let mut mempool = Mempool::new(Arc::new(ConsensusProfile::v1()));

	let outpoint = OutPoint {
		txid: Hash256::from_bytes([20u8; 32]),
		index: 0,
	};
	seed_utxo(&cs, &outpoint, 300_000);

	let parent = make_tx(vec![outpoint], vec![290_000]);
	let parent_txid = mempool.accept_tx(parent, &cs).unwrap();

	let child = make_tx(
		vec![OutPoint {
			txid: parent_txid,
			index: 0,
		}],
		vec![280_000],
	);
	let child_txid = mempool.accept_tx(child, &cs).unwrap();

	assert_eq!(mempool.len(), 2);

	mempool.remove_with_descendants(parent_txid);

	assert_eq!(mempool.len(), 0, "child should be removed when parent is removed");
	assert!(!mempool.contains(&parent_txid));
	assert!(!mempool.contains(&child_txid));
}

#[test]
fn remove_block_txs_removes_confirmed() {
	let dir = tempfile::tempdir().unwrap();
	let cs = test_chainstate(dir.path());
	let mut mempool = Mempool::new(Arc::new(ConsensusProfile::v1()));

	let outpoint = OutPoint {
		txid: Hash256::from_bytes([30u8; 32]),
		index: 0,
	};
	seed_utxo(&cs, &outpoint, 100_000);

	let tx = make_tx(vec![outpoint], vec![90_000]);
	let _txid = mempool.accept_tx(tx.clone(), &cs).unwrap();
	assert_eq!(mempool.len(), 1);

	let block = Block {
		header: dummy_block_header(),
		transactions: vec![tx],
	};

	mempool.remove_block_txs(&block);
	assert_eq!(mempool.len(), 0);
}

#[test]
fn remove_block_txs_cascades_conflicts() {
	let dir = tempfile::tempdir().unwrap();
	let cs = test_chainstate(dir.path());
	let mut mempool = Mempool::new(Arc::new(ConsensusProfile::v1()));

	let outpoint = OutPoint {
		txid: Hash256::from_bytes([31u8; 32]),
		index: 0,
	};
	seed_utxo(&cs, &outpoint, 100_000);

	let mempool_tx = make_tx(vec![outpoint.clone()], vec![90_000]);
	let mempool_txid = mempool.accept_tx(mempool_tx, &cs).unwrap();

	let child = make_tx(
		vec![OutPoint {
			txid: mempool_txid,
			index: 0,
		}],
		vec![80_000],
	);
	let child_txid = mempool.accept_tx(child, &cs).unwrap();
	assert_eq!(mempool.len(), 2);

	let block_tx = make_tx(vec![outpoint], vec![95_000]);
	let block = Block {
		header: dummy_block_header(),
		transactions: vec![block_tx],
	};

	mempool.remove_block_txs(&block);

	assert_eq!(mempool.len(), 0);
	assert!(!mempool.contains(&mempool_txid));
	assert!(!mempool.contains(&child_txid));
}

#[test]
fn update_count_increments_on_accept() {
	let dir = tempfile::tempdir().unwrap();
	let cs = test_chainstate(dir.path());
	let mut mempool = Mempool::new(Arc::new(ConsensusProfile::v1()));

	assert_eq!(mempool.update_count(), 0);

	let outpoint = OutPoint {
		txid: Hash256::from_bytes([40u8; 32]),
		index: 0,
	};
	seed_utxo(&cs, &outpoint, 100_000);

	let tx = make_tx(vec![outpoint], vec![90_000]);
	mempool.accept_tx(tx, &cs).unwrap();

	assert_eq!(mempool.update_count(), 1);
}

#[test]
fn update_count_increments_on_remove_block_txs() {
	let dir = tempfile::tempdir().unwrap();
	let cs = test_chainstate(dir.path());
	let mut mempool = Mempool::new(Arc::new(ConsensusProfile::v1()));

	let outpoint = OutPoint {
		txid: Hash256::from_bytes([41u8; 32]),
		index: 0,
	};
	seed_utxo(&cs, &outpoint, 100_000);

	let tx = make_tx(vec![outpoint], vec![90_000]);
	mempool.accept_tx(tx.clone(), &cs).unwrap();
	assert_eq!(mempool.update_count(), 1);

	let block = Block {
		header: dummy_block_header(),
		transactions: vec![tx],
	};
	mempool.remove_block_txs(&block);

	assert_eq!(mempool.update_count(), 2);
}

#[test]
fn select_transactions_sorts_by_fee_rate() {
	let dir = tempfile::tempdir().unwrap();
	let cs = test_chainstate(dir.path());
	let mut mempool = Mempool::new(Arc::new(ConsensusProfile::v1()));

	// Create three UTXOs with same value
	let outpoint_low = OutPoint {
		txid: Hash256::from_bytes([50u8; 32]),
		index: 0,
	};
	let outpoint_mid = OutPoint {
		txid: Hash256::from_bytes([51u8; 32]),
		index: 0,
	};
	let outpoint_high = OutPoint {
		txid: Hash256::from_bytes([52u8; 32]),
		index: 0,
	};
	seed_utxo(&cs, &outpoint_low, 100_000);
	seed_utxo(&cs, &outpoint_mid, 100_000);
	seed_utxo(&cs, &outpoint_high, 100_000);

	// Different output values = different fees (same size txs)
	// Lower output = higher fee = higher fee rate
	let tx_low_fee = make_tx(vec![outpoint_low], vec![99_000]); // fee = 1000
	let tx_mid_fee = make_tx(vec![outpoint_mid], vec![95_000]); // fee = 5000
	let tx_high_fee = make_tx(vec![outpoint_high], vec![90_000]); // fee = 10000

	mempool.accept_tx(tx_low_fee, &cs).unwrap();
	mempool.accept_tx(tx_mid_fee, &cs).unwrap();
	mempool.accept_tx(tx_high_fee, &cs).unwrap();

	// Select with unlimited size -- should return all, sorted by fee rate descending
	let selected = mempool.select_transactions(usize::MAX);
	assert_eq!(selected.len(), 3);
	assert!(selected[0].entry.fee_rate > selected[1].entry.fee_rate);
	assert!(selected[1].entry.fee_rate > selected[2].entry.fee_rate);
	// Independent txs should have no dependencies
	assert!(selected[0].depends.is_empty());
	assert!(selected[1].depends.is_empty());
	assert!(selected[2].depends.is_empty());

	// Select with a size limit that fits only one tx
	let one_tx_size = selected[0].entry.size;
	let selected_limited = mempool.select_transactions(one_tx_size);
	assert_eq!(selected_limited.len(), 1);
	// Should be the highest fee rate tx
	assert_eq!(selected_limited[0].entry.fee, 10_000);
}

#[test]
fn select_transactions_includes_child_after_lower_fee_rate_parent() {
	let dir = tempfile::tempdir().unwrap();
	let cs = test_chainstate(dir.path());
	let mut mempool = Mempool::new(Arc::new(ConsensusProfile::v1()));

	// Parent has low fee rate, child has high fee rate. The child should
	// still be selected after the parent is picked up in a later pass
	let parent_outpoint = OutPoint {
		txid: Hash256::from_bytes([60u8; 32]),
		index: 0,
	};
	seed_utxo(&cs, &parent_outpoint, 100_000);

	let parent_tx = make_tx(vec![parent_outpoint], vec![99_000]); // fee = 1000 (low)
	let parent_txid = mempool.accept_tx(parent_tx, &cs).unwrap();

	let child_outpoint = OutPoint {
		txid: parent_txid,
		index: 0,
	};
	let child_tx = make_tx(vec![child_outpoint], vec![89_000]); // fee = 10000 (high)
	let child_txid = mempool.accept_tx(child_tx, &cs).unwrap();

	let selected = mempool.select_transactions(usize::MAX);
	assert_eq!(selected.len(), 2);

	// Parent must come before child in the result (topological order)
	let parent_pos = selected.iter().position(|s| s.entry.tx.txid() == parent_txid).unwrap();
	let child_pos = selected.iter().position(|s| s.entry.tx.txid() == child_txid).unwrap();
	assert!(parent_pos < child_pos, "parent must appear before child");

	// Child should have a dependency on the parent
	assert!(!selected[child_pos].depends.is_empty());
	// Dependency index should be the parent's 1-based position
	assert_eq!(selected[child_pos].depends[0], parent_pos + 1);
}

#[test]
fn data_input_missing_utxo_rejected() {
	// H2 fix: data_inputs must reference existing UTXOs
	let dir = tempfile::tempdir().unwrap();
	let profile = Arc::new(ConsensusProfile::v2());
	let cs = test_chainstate_with_profile(dir.path(), Arc::clone(&profile));
	let mut mempool = Mempool::new(profile);

	// Seed the real input UTXO
	let real_outpoint = OutPoint {
		txid: Hash256::from_bytes([90u8; 32]),
		index: 0,
	};
	seed_utxo(&cs, &real_outpoint, 100_000);

	// Build a V2 transaction with a data_input referencing a non-existent UTXO
	let missing_outpoint = OutPoint {
		txid: Hash256::from_bytes([0xDE; 32]),
		index: 0,
	};
	let tx = Transaction::V2(V2Transaction {
		version: 2,
		max_fee_cpu: u32::MAX,
		max_fee_storage: u32::MAX,
		max_fee_bandwidth: u32::MAX,
		priority_fee_rate: 0,
		vin: vec![TxIn {
			prev_output: real_outpoint,
			script_sig: vec![0x01, 0x01],
			sequence: 0xFFFF_FFFF,
		}],
		vout: vec![TxOut {
			value: 90_000,
			output_type: 0,
			script_pubkey: vec![0x51],
		}],
		data_inputs: vec![missing_outpoint],
		locktime: 0,
	});

	let result = mempool.accept_tx(tx, &cs);
	assert!(result.is_err(), "tx with missing data_input UTXO should be rejected");
	let msg = result.unwrap_err().to_string();
	assert!(
		msg.contains("data input") && msg.contains("not found"),
		"expected data input not found error, got: {msg}"
	);
}

#[test]
fn data_input_existing_utxo_accepted() {
	// Verify that a V2 transaction with valid data_inputs passes
	let dir = tempfile::tempdir().unwrap();
	let cs = test_v2_chainstate_at_height(dir.path(), 100);
	let mut mempool = Mempool::new(Arc::new(ConsensusProfile::v2()));

	// Seed the real input UTXO
	let real_outpoint = OutPoint {
		txid: Hash256::from_bytes([91u8; 32]),
		index: 0,
	};
	seed_utxo(&cs, &real_outpoint, 100_000);

	// Seed the data input UTXO (exists in chainstate)
	let data_outpoint = OutPoint {
		txid: Hash256::from_bytes([92u8; 32]),
		index: 0,
	};
	seed_utxo(&cs, &data_outpoint, 50_000);

	let tx = Transaction::V2(V2Transaction {
		version: 2,
		max_fee_cpu: u32::MAX,
		max_fee_storage: u32::MAX,
		max_fee_bandwidth: u32::MAX,
		priority_fee_rate: 0,
		vin: vec![TxIn {
			prev_output: real_outpoint,
			script_sig: vec![0x01, 0x01],
			sequence: 0xFFFF_FFFF,
		}],
		vout: vec![TxOut {
			value: 90_000,
			output_type: 0,
			script_pubkey: vec![0x51],
		}],
		data_inputs: vec![data_outpoint],
		locktime: 0,
	});

	let result = mempool.accept_tx(tx, &cs);
	assert!(
		result.is_ok(),
		"V2 tx with existing data_input should be accepted: {}",
		result.unwrap_err()
	);
}

#[test]
fn package_fee_rate_protects_parent_with_high_fee_child() {
	// M9 fix: eviction uses package fee rate (total descendant fees / total
	// descendant size) instead of individual fee. A parent with low fee but a
	// high-fee child should NOT be evicted because the package fee rate
	// (parent + child combined) is high
	let dir = tempfile::tempdir().unwrap();
	let cs = test_chainstate(dir.path());
	// Holds parent+child but triggers eviction when competitor is added.
	// V1 txs with 1 input + 1 output are ~75 bytes each.
	// 150 = room for 2, eviction fires on the 3rd
	let mut mempool = Mempool::with_max_size(150, Arc::new(ConsensusProfile::v1()));

	// Seed 3 UTXOs
	let outpoint_parent = OutPoint {
		txid: Hash256::from_bytes([80u8; 32]),
		index: 0,
	};
	let outpoint_competitor = OutPoint {
		txid: Hash256::from_bytes([81u8; 32]),
		index: 0,
	};
	seed_utxo(&cs, &outpoint_parent, 200_000);
	seed_utxo(&cs, &outpoint_competitor, 200_000);

	// Parent with very low fee (fee = 100)
	let parent = make_tx(vec![outpoint_parent], vec![199_900]);
	let parent_txid = mempool.accept_tx(parent, &cs).unwrap();

	// Child with high fee (fee = 99_900), spending parent's output
	let child = make_tx(
		vec![OutPoint {
			txid: parent_txid,
			index: 0,
		}],
		vec![100_000],
	);
	let child_txid = mempool.accept_tx(child, &cs).unwrap();

	// Competitor tx with medium fee (fee = 5_000)
	// This has a higher individual fee than the parent but lower package
	// fee rate than parent+child combined
	let competitor = make_tx(vec![outpoint_competitor], vec![195_000]);
	let competitor_txid = mempool.accept_tx(competitor, &cs).unwrap();

	// If eviction used individual fee rates, the parent (fee=100) would be
	// evicted. With package fee rates, the parent's effective rate includes
	// the child's high fee, so the competitor should be evicted instead
	if mempool.contains(&parent_txid) && mempool.contains(&child_txid) {
		// Package was preserved -- the competitor was evicted or we had room
		// Either way, the parent survived eviction
		assert!(
			mempool.contains(&parent_txid),
			"parent should survive eviction due to high package fee rate"
		);
		assert!(
			mempool.contains(&child_txid),
			"child should survive with parent"
		);
	} else if !mempool.contains(&parent_txid) {
		// If parent was evicted, child should also be gone (cascade)
		// This would indicate the fix is NOT working -- fail the test
		panic!("parent was evicted despite high package fee rate (M9 fix not working)");
	}

	// Verify the competitor was evicted (lowest package fee rate)
	assert!(
		!mempool.contains(&competitor_txid),
		"competitor with lower package fee rate should be evicted"
	);
}

#[test]
fn select_transactions_skips_individually_oversized() {
	let dir = tempfile::tempdir().unwrap();
	let cs = test_chainstate(dir.path());
	let mut mempool = Mempool::new(Arc::new(ConsensusProfile::v1()));

	let outpoint = OutPoint {
		txid: Hash256::from_bytes([70u8; 32]),
		index: 0,
	};
	seed_utxo(&cs, &outpoint, 100_000);

	let tx = make_tx(vec![outpoint], vec![90_000]);
	mempool.accept_tx(tx, &cs).unwrap();

	// max_size smaller than a single tx -- nothing should be selected
	let selected = mempool.select_transactions(1);
	assert!(selected.is_empty(), "tx larger than max_size should be skipped");
}
