use std::sync::Arc;

use serde::Serialize;
use tauri::Emitter;

use i0coin_core::address::Address;
use i0coin_core::chainstate::ChainState;
use i0coin_core::wallet::Wallet;

use crate::state::APP_HANDLE;

#[derive(Serialize, Clone)]
struct BalanceChanged {
	confirmed: u64,
	unconfirmed: i64,
	immature: u64,
}

#[derive(Serialize, Clone)]
struct BlockConnectedEvent {
	height: u32,
	hash: String,
}

#[derive(Serialize, Clone)]
struct TxEvent {
	txid: String,
	amount: i64,
	address: String,
}

/// Emits events after a block is connected and wallet has processed it
pub fn emit_block_connected(chainstate: &Arc<ChainState>, wallet: &Arc<Wallet>) {
	let Some(handle) = APP_HANDLE.get() else {
		return;
	};

	let tip = chainstate.tip_height();
	let hash = chainstate.tip();

	// Block connected event
	let _ = handle.emit(
		"block_connected",
		BlockConnectedEvent {
			height: tip,
			hash: hash.to_string(),
		},
	);

	// Balance changed event
	if let Ok(confirmed) = wallet.get_balance(1, tip) {
		let unspent = wallet.tracker_store.list_unspent();
		let mut immature: u64 = 0;
		if let Ok(unspent) = unspent {
			for (_outpoint, utxo) in &unspent {
				if utxo.is_coinbase {
					let confirmations = tip.saturating_sub(utxo.height).saturating_add(1);
					if confirmations < 100 {
						if let Ok(value) = u64::try_from(utxo.tx_out.value) {
							immature = immature.saturating_add(value);
						}
					}
				}
			}
		}

		let _ = handle.emit(
			"wallet_balance_changed",
			BalanceChanged {
				confirmed,
				unconfirmed: 0,
				immature,
			},
		);
	}

	// Check for wallet transactions in the latest block
	if let Ok(txs) = wallet.tracker_store.list_txs_reverse(0, 10) {
		for (height, wallet_tx) in &txs {
			if *height != tip {
				break;
			}
			for entry in &wallet_tx.entries {
				if entry.is_input {
					continue;
				}
				// OutputType only has values 0 and 1, so * 2 can't overflow
				#[allow(clippy::arithmetic_side_effects)]
				let version = entry.output_type.as_u8() * 2;
				let addr = Address {
					version,
					hash: entry.address_hash,
				};
				if let Ok(address) = addr.encode() {
					let _ = handle.emit(
						"wallet_tx_received",
						TxEvent {
							txid: wallet_tx.txid.to_string(),
							amount: entry.value,
							address,
						},
					);
				}
			}
		}
	}

	// Sync progress (tx_confirmed is implicit from block_connected)
	let _ = handle.emit("wallet_tx_confirmed", serde_json::json!({"height": tip}));
}

/// Emits peer connected event
pub fn emit_peer_connected(addr: &str) {
	if let Some(handle) = APP_HANDLE.get() {
		let _ = handle.emit("peer_connected", serde_json::json!({"addr": addr}));
	}
}

/// Emits peer disconnected event
pub fn emit_peer_disconnected(addr: &str) {
	if let Some(handle) = APP_HANDLE.get() {
		let _ = handle.emit("peer_disconnected", serde_json::json!({"addr": addr}));
	}
}

/// Emits mining status change event
pub fn emit_mining_status(active: bool, address: &str, threads: u32) {
	if let Some(handle) = APP_HANDLE.get() {
		let _ = handle.emit(
			"mining_status",
			serde_json::json!({"active": active, "address": address, "threads": threads}),
		);
	}
}

