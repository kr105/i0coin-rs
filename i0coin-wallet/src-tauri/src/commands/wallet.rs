use tauri::State;

use i0coin_core::address::Address;
use i0coin_core::wallet::WalletPublicKey;

use crate::state::{AddressInfo, AddressValidation, AppState, Balance, SendPreview, Utxo, WalletInfo, WalletTx};

/// Get the current wallet balance
// Tauri commands require owned State from IPC
#[allow(clippy::needless_pass_by_value)]
#[tauri::command]
pub fn get_balance(state: State<'_, AppState>) -> Result<Balance, String> {
	let tip = state.chainstate.tip_height();

	let confirmed = state
		.wallet
		.get_balance(1, tip)
		.map_err(|e| format!("failed to get balance: {e}"))?;

	// Sum immature coinbase UTXOs (< 100 confirmations)
	let unspent = state
		.wallet
		.tracker_store
		.list_unspent()
		.map_err(|e| format!("failed to list unspent: {e}"))?;

	let mut immature: u64 = 0;
	for (_outpoint, utxo) in &unspent {
		if utxo.is_coinbase {
			let confirmations = tip.saturating_sub(utxo.height).saturating_add(1);
			if confirmations < 100 {
				let value = u64::try_from(utxo.tx_out.value).map_err(|e| format!("negative UTXO value: {e}"))?;
				immature = immature.saturating_add(value);
			}
		}
	}

	Ok(Balance {
		confirmed,
		unconfirmed: 0,
		immature,
	})
}

/// Generate a new receiving address
// Tauri commands receive owned String from IPC deserialization, &str is not applicable
#[allow(clippy::needless_pass_by_value)]
#[tauri::command]
pub fn get_new_address(state: State<'_, AppState>, label: Option<String>) -> Result<AddressInfo, String> {
	let tip = state.chainstate.tip_height();

	let address = state
		.wallet
		.generate_address(None, label.as_deref(), tip)
		.map_err(|e| format!("failed to generate address: {e}"))?;

	Ok(AddressInfo {
		address,
		pubkey: String::new(),
		label: label.unwrap_or_default(),
	})
}

/// List all wallet addresses
// Tauri commands require owned State from IPC
#[allow(clippy::needless_pass_by_value)]
#[tauri::command]
pub fn list_addresses(state: State<'_, AppState>) -> Result<Vec<AddressInfo>, String> {
	let keys = state
		.wallet
		.key_store
		.list_all()
		.map_err(|e| format!("failed to list keys: {e}"))?;

	let mut result = Vec::with_capacity(keys.len());
	for (hash, key) in keys {
		// OutputType only has values 0 and 1, so * 2 can't overflow
		#[allow(clippy::arithmetic_side_effects)]
		let version = key.output_type.as_u8() * 2;
		let addr = Address::new(version, hash);
		let address = addr.encode().map_err(|e| format!("{e:#}"))?;

		let pubkey = match &key.public_key {
			Some(WalletPublicKey::Ecdsa(pk)) => pk.iter().map(|b| format!("{b:02x}")).collect(),
			Some(WalletPublicKey::Schnorr(pk)) => pk.iter().map(|b| format!("{b:02x}")).collect(),
			None => String::new(),
		};

		result.push(AddressInfo {
			address,
			pubkey,
			label: key.label.clone(),
		});
	}

	Ok(result)
}

/// Update the label of an existing address
// Tauri commands receive owned String from IPC deserialization, &str is not applicable
#[allow(clippy::needless_pass_by_value)]
#[tauri::command]
pub fn update_address_label(state: State<'_, AppState>, address: String, label: String) -> Result<(), String> {
	let addr = Address::decode(&address).map_err(|e| format!("invalid address: {e:#}"))?;

	state
		.wallet
		.key_store
		.update_label(&addr.hash, &label)
		.map_err(|e| format!("failed to update label: {e}"))?;

	Ok(())
}

/// List wallet transactions with optional filters
// Tauri commands receive owned Value from IPC deserialization
#[allow(clippy::needless_pass_by_value)]
#[tauri::command]
pub fn list_transactions(
	state: State<'_, AppState>,
	_filters: Option<serde_json::Value>,
) -> Result<Vec<WalletTx>, String> {
	let tip = state.chainstate.tip_height();

	let txs = state
		.wallet
		.tracker_store
		.list_txs_reverse(0, 100)
		.map_err(|e| format!("failed to list transactions: {e}"))?;

	let mut result = Vec::with_capacity(txs.len());
	for (height, wallet_tx) in &txs {
		for entry in &wallet_tx.entries {
			// Address version: Ecdsa -> 0, Schnorr -> 2
			// OutputType only has values 0 and 1, so * 2 can't overflow
			#[allow(clippy::arithmetic_side_effects)]
			let version = entry.output_type.as_u8() * 2;
			let addr = Address {
				version,
				hash: entry.address_hash,
			};
			let address = addr.encode().map_err(|e| format!("{e:#}"))?;

			// Detect coinbase: no entries are inputs
			let any_input = wallet_tx.entries.iter().any(|e| e.is_input);
			let tx_type = if entry.is_input {
				"sent"
			} else if !any_input {
				"mined"
			} else {
				"received"
			};

			let confirmations = tip.saturating_sub(*height).saturating_add(1);

			result.push(WalletTx {
				txid: wallet_tx.txid.to_string(),
				amount: entry.value,
				confirmations,
				date: u64::from(wallet_tx.timestamp),
				label: String::new(),
				tx_type: tx_type.to_string(),
				address,
			});
		}
	}

	Ok(result)
}

/// Preview a send operation without broadcasting
// Tauri commands receive owned String from IPC deserialization, &str is not applicable
#[allow(clippy::needless_pass_by_value)]
#[tauri::command]
pub fn preview_send(_state: State<'_, AppState>, _address: String, _amount: u64) -> Result<SendPreview, String> {
	Err("send not yet implemented".into())
}

/// Broadcast a send transaction
// Tauri commands receive owned String from IPC deserialization, &str is not applicable
#[allow(clippy::needless_pass_by_value)]
#[tauri::command]
pub fn send_coins(
	_state: State<'_, AppState>,
	_address: String,
	_amount: u64,
	_utxo_snapshot_hash: String,
) -> Result<serde_json::Value, String> {
	Err("send not yet implemented".into())
}

/// Validate a destination address
// Tauri commands receive owned String from IPC deserialization, &str is not applicable
#[allow(clippy::needless_pass_by_value)]
#[tauri::command]
pub fn validate_address(state: State<'_, AppState>, address: String) -> AddressValidation {
	// Try v2 (bech32m) first
	if let Ok(validation) = state.wallet.validate_address(&address)
		&& validation.is_valid
	{
		return AddressValidation {
			valid: true,
			is_mine: validation.is_mine,
			label: String::new(),
		};
	}

	// Fall back to v1 base58check
	if Address::decode_v1(&address).is_ok() {
		return AddressValidation {
			valid: true,
			is_mine: false,
			label: String::new(),
		};
	}

	AddressValidation {
		valid: false,
		is_mine: false,
		label: String::new(),
	}
}

/// List all unspent outputs in the wallet
// Tauri commands require owned State from IPC
#[allow(clippy::needless_pass_by_value)]
#[tauri::command]
pub fn list_unspent(state: State<'_, AppState>) -> Result<Vec<Utxo>, String> {
	let tip = state.chainstate.tip_height();

	let unspent = state
		.wallet
		.tracker_store
		.list_unspent()
		.map_err(|e| format!("failed to list unspent: {e}"))?;

	let mut result = Vec::with_capacity(unspent.len());
	for (outpoint, utxo) in &unspent {
		let confirmations = tip.saturating_sub(utxo.height).saturating_add(1);

		// Skip immature coinbase (< 100 confirmations)
		if utxo.is_coinbase && confirmations < 100 {
			continue;
		}

		// Extract txid (first 32 bytes) and vout (next 4 bytes) from outpoint
		let txid_bytes = outpoint.get(..32).ok_or("outpoint too short for txid")?;
		let vout_bytes = outpoint.get(32..36).ok_or("outpoint too short for vout")?;

		// txid is stored as raw bytes, display in reversed hex (block explorer convention)
		let mut txid_str = String::with_capacity(64);
		for byte in txid_bytes.iter().rev() {
			use std::fmt::Write;
			let _ = write!(txid_str, "{byte:02x}");
		}

		let vout = u32::from_le_bytes(vout_bytes.try_into().map_err(|_| "vout bytes not 4 bytes")?);

		let amount = u64::try_from(utxo.tx_out.value).map_err(|e| format!("negative UTXO value: {e}"))?;

		// Build address from the UTXO's address hash and output type
		// OutputType only has values 0 and 1, so * 2 can't overflow
		#[allow(clippy::arithmetic_side_effects)]
		let version = utxo.output_type.as_u8() * 2;
		let addr = Address {
			version,
			hash: utxo.address_hash,
		};
		let address = addr.encode().map_err(|e| format!("{e:#}"))?;

		result.push(Utxo {
			txid: txid_str,
			vout,
			amount,
			address,
			confirmations,
		});
	}

	Ok(result)
}

/// Get general wallet metadata
// Tauri commands require owned State from IPC
#[allow(clippy::needless_pass_by_value)]
#[tauri::command]
pub fn get_wallet_info(state: State<'_, AppState>) -> Result<WalletInfo, String> {
	let tip = state.chainstate.tip_height();

	let info = state
		.wallet
		.get_info(tip)
		.map_err(|e| format!("failed to get wallet info: {e}"))?;

	// total_keys is u64 from core but u32 in the response type
	#[allow(clippy::cast_possible_truncation)] // key count realistically fits u32
	let key_count = info.total_keys as u32;

	Ok(WalletInfo {
		encrypted: false,
		locked: false,
		address_count: key_count,
		key_count,
	})
}
