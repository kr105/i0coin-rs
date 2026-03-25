mod wallet_common;

use i0coin_core::address::Address;
use i0coin_core::script::engine::OutputType;
use i0coin_core::types::block::Block;
use i0coin_core::types::hash::Hash256;
use i0coin_core::types::transaction::{OutPoint, Transaction, TxIn, TxOut, V2Transaction};
use i0coin_core::wallet::Wallet;
use i0coin_core::wallet::tracker::process_block;
use tempfile::TempDir;
use wallet_common::{make_block, make_coinbase_tx, make_p2pkh_script, make_spending_tx};

#[test]
fn rescan_via_process_block_finds_matching_utxos() {
	let tmp = TempDir::new().unwrap();
	let wallet = Wallet::open(tmp.path()).unwrap();

	let addr_str = wallet.generate_address(None, None, 0).unwrap();
	let addr = Address::decode(&addr_str).unwrap();

	let script = make_p2pkh_script(&addr.hash);
	let tx = make_coinbase_tx(1, 5_000_000_000, script, OutputType::Schnorr.as_u8());
	let block = make_block(vec![tx], 1_700_000_000);

	process_block(&wallet.key_store, &wallet.tracker_store, &block, 1).unwrap();

	let unspent = wallet.tracker_store.list_unspent().unwrap();
	assert_eq!(unspent.len(), 1);
	assert_eq!(unspent[0].1.tx_out.value, 5_000_000_000);
}

#[test]
fn wallet_handle_notification_block_connected() {
	use i0coin_core::wallet::WalletNotification;

	let tmp = TempDir::new().unwrap();
	let wallet = Wallet::open(tmp.path()).unwrap();

	let addr_str = wallet.generate_address(None, None, 0).unwrap();
	let addr = Address::decode(&addr_str).unwrap();

	let script = make_p2pkh_script(&addr.hash);
	let tx = make_coinbase_tx(1, 5_000_000_000, script, OutputType::Schnorr.as_u8());
	let block = make_block(vec![tx], 1_700_000_000);

	wallet
		.handle_notification(WalletNotification::BlockConnected {
			block: Box::new(block),
			height: 1,
		})
		.unwrap();

	assert_eq!(wallet.tracker_store.list_unspent().unwrap().len(), 1);
}

#[test]
fn wallet_handle_notification_block_disconnected() {
	use i0coin_core::wallet::WalletNotification;

	let tmp = TempDir::new().unwrap();
	let wallet = Wallet::open(tmp.path()).unwrap();

	let addr_str = wallet.generate_address(None, None, 0).unwrap();
	let addr = Address::decode(&addr_str).unwrap();

	let script = make_p2pkh_script(&addr.hash);
	let tx = make_coinbase_tx(1, 5_000_000_000, script, OutputType::Schnorr.as_u8());
	let block = make_block(vec![tx], 1_700_000_000);

	// Connect block
	wallet
		.handle_notification(WalletNotification::BlockConnected {
			block: Box::new(block),
			height: 1,
		})
		.unwrap();
	assert_eq!(wallet.tracker_store.list_unspent().unwrap().len(), 1);

	// Disconnect block
	wallet
		.handle_notification(WalletNotification::BlockDisconnected { height: 1 })
		.unwrap();
	assert_eq!(wallet.tracker_store.list_unspent().unwrap().len(), 0);
}

#[test]
fn wallet_balance_with_spending() {
	let tmp = TempDir::new().unwrap();
	let wallet = Wallet::open(tmp.path()).unwrap();

	let addr_str = wallet.generate_address(None, None, 0).unwrap();
	let addr = Address::decode(&addr_str).unwrap();
	let script = make_p2pkh_script(&addr.hash);

	// Block 1: receive coinbase
	let coinbase = make_coinbase_tx(1, 5_000_000_000, script.clone(), OutputType::Schnorr.as_u8());
	let coinbase_txid = coinbase.txid();
	let block1 = make_block(vec![coinbase], 1_700_000_000);
	process_block(&wallet.key_store, &wallet.tracker_store, &block1, 1).unwrap();

	// Coinbase needs 100 confirmations
	assert_eq!(wallet.get_balance(1, 50).unwrap(), 0);
	assert_eq!(wallet.get_balance(1, 101).unwrap(), 5_000_000_000);

	// Block 2: spend part of it back to ourselves
	let spend = make_spending_tx(coinbase_txid, 0, 4_000_000_000, script, OutputType::Schnorr.as_u8());
	let coinbase2 = make_coinbase_tx(2, 100_000_000, vec![0x51], 1);
	let block2 = make_block(vec![coinbase2, spend], 1_700_001_000);
	process_block(&wallet.key_store, &wallet.tracker_store, &block2, 102).unwrap();

	// Balance should be the new output (4B), needing only 1 conf
	assert_eq!(wallet.get_balance(1, 103).unwrap(), 4_000_000_000);
}
