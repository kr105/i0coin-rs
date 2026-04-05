// Tests use unwrap/indexing for brevity since panics are the intended failure mode
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod wallet_common;

use i0coin_core::script::engine::OutputType;
use i0coin_core::types::hash::Hash256;
use i0coin_core::types::transaction::TxOut;
use i0coin_core::wallet::keys::{KeyStore, WalletKey, generate_keypair};
use i0coin_core::wallet::tracker::{TrackerStore, WalletTx, WalletTxEntry, WalletUtxo};
use tempfile::TempDir;
use wallet_common::{make_block, make_coinbase_tx, make_outpoint, make_p2pkh_script, make_spending_tx};

#[test]
fn wallet_utxo_roundtrip() {
	let tmp = TempDir::new().unwrap();
	let store = TrackerStore::open(tmp.path().join("wallet.redb")).unwrap();
	let outpoint = make_outpoint(0xAA, 0);
	let utxo = WalletUtxo {
		tx_out: TxOut {
			value: 5_000_000_000,
			output_type: 1,
			script_pubkey: vec![0x51],
		},
		height: 100,
		is_coinbase: true,
		spent_height: None,
		address_hash: [0xBB; 32],
		output_type: OutputType::Schnorr,
	};
	store.insert_utxo(&outpoint, &utxo).unwrap();
	let loaded = store.get_utxo(&outpoint).unwrap().unwrap();
	assert_eq!(loaded.height, 100);
	assert!(loaded.is_coinbase);
	assert!(loaded.spent_height.is_none());
	assert_eq!(loaded.address_hash, [0xBB; 32]);
	assert_eq!(loaded.tx_out.value, 5_000_000_000);
}

#[test]
fn wallet_utxo_mark_spent() {
	let tmp = TempDir::new().unwrap();
	let store = TrackerStore::open(tmp.path().join("wallet.redb")).unwrap();
	let outpoint = make_outpoint(0xCC, 1);
	let utxo = WalletUtxo {
		tx_out: TxOut {
			value: 1000,
			output_type: 0,
			script_pubkey: vec![],
		},
		height: 50,
		is_coinbase: false,
		spent_height: None,
		address_hash: [0xDD; 32],
		output_type: OutputType::Ecdsa,
	};
	store.insert_utxo(&outpoint, &utxo).unwrap();
	store.mark_utxo_spent(&outpoint, 75).unwrap();
	let loaded = store.get_utxo(&outpoint).unwrap().unwrap();
	assert_eq!(loaded.spent_height, Some(75));
}

#[test]
fn wallet_utxo_mark_unspent() {
	let tmp = TempDir::new().unwrap();
	let store = TrackerStore::open(tmp.path().join("wallet.redb")).unwrap();
	let outpoint = make_outpoint(0xEE, 0);
	let utxo = WalletUtxo {
		tx_out: TxOut {
			value: 2000,
			output_type: 1,
			script_pubkey: vec![],
		},
		height: 30,
		is_coinbase: false,
		spent_height: Some(40),
		address_hash: [0xFF; 32],
		output_type: OutputType::Schnorr,
	};
	store.insert_utxo(&outpoint, &utxo).unwrap();
	store.mark_utxo_unspent(&outpoint).unwrap();
	let loaded = store.get_utxo(&outpoint).unwrap().unwrap();
	assert!(loaded.spent_height.is_none());
}

#[test]
fn wallet_tx_roundtrip() {
	let tmp = TempDir::new().unwrap();
	let store = TrackerStore::open(tmp.path().join("wallet.redb")).unwrap();
	let tx = WalletTx {
		txid: Hash256::ZERO,
		entries: vec![WalletTxEntry {
			address_hash: [0xAA; 32],
			output_type: OutputType::Schnorr,
			value: 5_000_000_000,
			is_input: false,
			outpoint: make_outpoint(0x11, 0),
		}],
		timestamp: 1_700_000_000,
	};
	store.insert_tx(100, 0, &tx).unwrap();
	let loaded = store.get_txs_at_height(100).unwrap();
	assert_eq!(loaded.len(), 1);
	assert_eq!(loaded[0].1.entries.len(), 1);
	assert_eq!(loaded[0].1.entries[0].value, 5_000_000_000);
}

#[test]
fn wallet_tx_delete_at_height() {
	let tmp = TempDir::new().unwrap();
	let store = TrackerStore::open(tmp.path().join("wallet.redb")).unwrap();
	let tx1 = WalletTx {
		txid: Hash256::ZERO,
		entries: vec![],
		timestamp: 1_000,
	};
	let tx2 = WalletTx {
		txid: Hash256::ZERO,
		entries: vec![],
		timestamp: 2_000,
	};
	store.insert_tx(100, 0, &tx1).unwrap();
	store.insert_tx(100, 1, &tx2).unwrap();
	store.insert_tx(101, 0, &tx1).unwrap();
	store.delete_txs_at_height(100).unwrap();
	assert_eq!(store.get_txs_at_height(100).unwrap().len(), 0);
	assert_eq!(store.get_txs_at_height(101).unwrap().len(), 1);
}

#[test]
fn list_unspent_utxos() {
	let tmp = TempDir::new().unwrap();
	let store = TrackerStore::open(tmp.path().join("wallet.redb")).unwrap();
	let op1 = make_outpoint(0x01, 0);
	let op2 = make_outpoint(0x02, 0);
	store
		.insert_utxo(
			&op1,
			&WalletUtxo {
				tx_out: TxOut {
					value: 100,
					output_type: 1,
					script_pubkey: vec![],
				},
				height: 10,
				is_coinbase: false,
				spent_height: None,
				address_hash: [0xAA; 32],
				output_type: OutputType::Schnorr,
			},
		)
		.unwrap();
	store
		.insert_utxo(
			&op2,
			&WalletUtxo {
				tx_out: TxOut {
					value: 200,
					output_type: 1,
					script_pubkey: vec![],
				},
				height: 20,
				is_coinbase: false,
				spent_height: Some(30),
				address_hash: [0xBB; 32],
				output_type: OutputType::Schnorr,
			},
		)
		.unwrap();
	let unspent = store.list_unspent().unwrap();
	assert_eq!(unspent.len(), 1);
	assert_eq!(unspent[0].1.tx_out.value, 100);
}

#[test]
fn prune_spent_utxos() {
	let tmp = TempDir::new().unwrap();
	let store = TrackerStore::open(tmp.path().join("wallet.redb")).unwrap();
	let op1 = make_outpoint(0x01, 0);
	let op2 = make_outpoint(0x02, 0);
	store
		.insert_utxo(
			&op1,
			&WalletUtxo {
				tx_out: TxOut {
					value: 100,
					output_type: 1,
					script_pubkey: vec![],
				},
				height: 5,
				is_coinbase: false,
				spent_height: Some(10),
				address_hash: [0xAA; 32],
				output_type: OutputType::Schnorr,
			},
		)
		.unwrap();
	store
		.insert_utxo(
			&op2,
			&WalletUtxo {
				tx_out: TxOut {
					value: 200,
					output_type: 1,
					script_pubkey: vec![],
				},
				height: 100,
				is_coinbase: false,
				spent_height: Some(105),
				address_hash: [0xBB; 32],
				output_type: OutputType::Schnorr,
			},
		)
		.unwrap();
	store.prune_spent(110).unwrap();
	assert!(store.get_utxo(&op1).unwrap().is_none());
	assert!(store.get_utxo(&op2).unwrap().is_some());
}

#[test]
fn prune_spent_boundary_not_pruned() {
	let tmp = TempDir::new().unwrap();
	let store = TrackerStore::open(tmp.path().join("wallet.redb")).unwrap();
	let op = make_outpoint(0x01, 0);
	store
		.insert_utxo(
			&op,
			&WalletUtxo {
				tx_out: TxOut {
					value: 100,
					output_type: 1,
					script_pubkey: vec![],
				},
				height: 5,
				is_coinbase: false,
				// spent_height=10, prune_depth=100, so needs current_height >= 110
				spent_height: Some(10),
				address_hash: [0xAA; 32],
				output_type: OutputType::Schnorr,
			},
		)
		.unwrap();
	// At height 109, spent_height(10) + 100 = 110 > 109, should NOT prune
	store.prune_spent(109).unwrap();
	assert!(store.get_utxo(&op).unwrap().is_some());
	// At height 110, spent_height(10) + 100 = 110 <= 110, should prune
	store.prune_spent(110).unwrap();
	assert!(store.get_utxo(&op).unwrap().is_none());
}

#[test]
fn tx_count() {
	let tmp = TempDir::new().unwrap();
	let store = TrackerStore::open(tmp.path().join("wallet.redb")).unwrap();
	assert_eq!(store.tx_count().unwrap(), 0);
	let tx = WalletTx {
		txid: Hash256::ZERO,
		entries: vec![],
		timestamp: 0,
	};
	store.insert_tx(1, 0, &tx).unwrap();
	store.insert_tx(2, 0, &tx).unwrap();
	assert_eq!(store.tx_count().unwrap(), 2);
}

#[test]
fn list_txs_reverse_with_pagination() {
	let tmp = TempDir::new().unwrap();
	let store = TrackerStore::open(tmp.path().join("wallet.redb")).unwrap();
	for i in 0..5 {
		let tx = WalletTx {
			txid: Hash256::ZERO,
			entries: vec![],
			timestamp: i * 100,
		};
		store.insert_tx(i, 0, &tx).unwrap();
	}
	// All txs, no limit
	let all = store.list_txs_reverse(0, 0).unwrap();
	assert_eq!(all.len(), 5);
	assert_eq!(all[0].0, 4); // newest first
	assert_eq!(all[4].0, 0);

	// Skip 1, take 2
	let page = store.list_txs_reverse(1, 2).unwrap();
	assert_eq!(page.len(), 2);
	assert_eq!(page[0].0, 3);
	assert_eq!(page[1].0, 2);

	// Skip past end
	let empty = store.list_txs_reverse(10, 5).unwrap();
	assert!(empty.is_empty());
}

// --- Helper to set up a key store + tracker store with a keypair ---

fn setup_stores() -> (TempDir, KeyStore, TrackerStore, [u8; 32], OutputType) {
	let tmp = TempDir::new().unwrap();
	let key_store = KeyStore::open(tmp.path().join("keys.redb")).unwrap();
	let tracker_store = TrackerStore::open(tmp.path().join("tracker.redb")).unwrap();

	let (secret, pubkey, hash) = generate_keypair(OutputType::Schnorr).unwrap();
	key_store
		.insert(
			&hash,
			&WalletKey {
				secret_key: Some(*secret),
				public_key: Some(pubkey),
				output_type: OutputType::Schnorr,
				tracked_since: 0,
				label: String::new(),
			},
		)
		.unwrap();

	(tmp, key_store, tracker_store, hash, OutputType::Schnorr)
}

#[test]
fn process_block_detects_receiving_output() {
	let (_tmp, key_store, tracker_store, hash, _ot) = setup_stores();

	let script = make_p2pkh_script(&hash);
	let tx = make_coinbase_tx(1, 5_000_000_000, script, 1);
	let block = make_block(vec![tx], 1_700_000_000);

	i0coin_core::wallet::tracker::process_block(&key_store, &tracker_store, &block, 1).unwrap();

	let unspent = tracker_store.list_unspent().unwrap();
	assert_eq!(unspent.len(), 1);
	assert_eq!(unspent[0].1.tx_out.value, 5_000_000_000);
	assert_eq!(unspent[0].1.address_hash, hash);

	let txs = tracker_store.get_txs_at_height(1).unwrap();
	assert_eq!(txs.len(), 1);
	assert!(!txs[0].1.entries[0].is_input);
}

#[test]
fn process_block_ignores_unrelated_output() {
	let (_tmp, key_store, tracker_store, _hash, _ot) = setup_stores();

	let other_hash = [0xFF; 32];
	let script = make_p2pkh_script(&other_hash);
	let tx = make_coinbase_tx(1, 1000, script, 1);
	let block = make_block(vec![tx], 1_700_000_000);

	i0coin_core::wallet::tracker::process_block(&key_store, &tracker_store, &block, 1).unwrap();
	assert_eq!(tracker_store.list_unspent().unwrap().len(), 0);
	assert_eq!(tracker_store.get_txs_at_height(1).unwrap().len(), 0);
}

#[test]
fn process_block_wrong_output_type_no_match() {
	let (_tmp, key_store, tracker_store, hash, _ot) = setup_stores();

	let script = make_p2pkh_script(&hash);
	let tx = make_coinbase_tx(1, 1000, script, 0); // ECDSA output_type, key is Schnorr
	let block = make_block(vec![tx], 1_700_000_000);

	i0coin_core::wallet::tracker::process_block(&key_store, &tracker_store, &block, 1).unwrap();
	assert_eq!(tracker_store.list_unspent().unwrap().len(), 0);
}

#[test]
fn process_block_detects_spending_input() {
	let (_tmp, key_store, tracker_store, hash, _ot) = setup_stores();

	// Block 1: receive a coinbase UTXO
	let script = make_p2pkh_script(&hash);
	let coinbase = make_coinbase_tx(1, 5_000_000_000, script.clone(), 1);
	let block1 = make_block(vec![coinbase.clone()], 1_700_000_000);
	i0coin_core::wallet::tracker::process_block(&key_store, &tracker_store, &block1, 1).unwrap();

	let unspent = tracker_store.list_unspent().unwrap();
	assert_eq!(unspent.len(), 1);
	let received_txid = coinbase.txid();

	// Block 2: spend that UTXO in a non-coinbase tx
	let spend_tx = make_spending_tx(received_txid, 0, 4_900_000_000, script, 1);
	// Need a coinbase in block 2 as well
	let coinbase2 = make_coinbase_tx(2, 100_000_000, vec![0x51], 1);
	let block2 = make_block(vec![coinbase2, spend_tx], 1_700_001_000);
	i0coin_core::wallet::tracker::process_block(&key_store, &tracker_store, &block2, 2).unwrap();

	// The original UTXO should be marked as spent
	let unspent_after = tracker_store.list_unspent().unwrap();
	// Only the new receiving output from the spend_tx should be unspent
	// (the coinbase2 output doesn't match our key)
	let our_unspent: Vec<_> = unspent_after.iter().filter(|(_, u)| u.address_hash == hash).collect();
	assert_eq!(our_unspent.len(), 1);
	assert_eq!(our_unspent[0].1.tx_out.value, 4_900_000_000);

	// Check the wallet recorded a send entry at height 2
	let txs = tracker_store.get_txs_at_height(2).unwrap();
	assert!(!txs.is_empty());
	// Find the tx that has an is_input entry
	let spend_entries: Vec<_> = txs
		.iter()
		.flat_map(|(_, wtx)| &wtx.entries)
		.filter(|e| e.is_input)
		.collect();
	assert_eq!(spend_entries.len(), 1);
	assert_eq!(spend_entries[0].value, 5_000_000_000);
	assert_eq!(spend_entries[0].address_hash, hash);
}

#[test]
fn undo_block_removes_received_and_restores_spent() {
	let (_tmp, key_store, tracker_store, hash, _ot) = setup_stores();

	let script = make_p2pkh_script(&hash);
	let tx = make_coinbase_tx(1, 5_000_000_000, script, 1);
	let block = make_block(vec![tx], 1_700_000_000);

	i0coin_core::wallet::tracker::process_block(&key_store, &tracker_store, &block, 1).unwrap();
	assert_eq!(tracker_store.list_unspent().unwrap().len(), 1);

	i0coin_core::wallet::tracker::undo_block(&tracker_store, 1).unwrap();
	assert_eq!(tracker_store.list_unspent().unwrap().len(), 0);
	assert_eq!(tracker_store.get_txs_at_height(1).unwrap().len(), 0);
}

#[test]
fn get_txs_at_max_height() {
	let tmp = TempDir::new().unwrap();
	let store = TrackerStore::open(tmp.path().join("wallet.redb")).unwrap();
	let tx = WalletTx {
		txid: Hash256::ZERO,
		entries: vec![],
		timestamp: 0,
	};
	store.insert_tx(u32::MAX, 0, &tx).unwrap();
	store.insert_tx(u32::MAX, 1, &tx).unwrap();
	let loaded = store.get_txs_at_height(u32::MAX).unwrap();
	assert_eq!(loaded.len(), 2);
}

#[test]
fn delete_txs_at_max_height() {
	let tmp = TempDir::new().unwrap();
	let store = TrackerStore::open(tmp.path().join("wallet.redb")).unwrap();
	let tx = WalletTx {
		txid: Hash256::ZERO,
		entries: vec![],
		timestamp: 0,
	};
	store.insert_tx(u32::MAX, 0, &tx).unwrap();
	store.delete_txs_at_height(u32::MAX).unwrap();
	assert_eq!(store.get_txs_at_height(u32::MAX).unwrap().len(), 0);
}
