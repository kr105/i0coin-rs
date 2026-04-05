// SPDX-License-Identifier: Apache-2.0

//! Wallet-related RPC commands

use std::future::Future;
use std::pin::Pin;

use serde_json::{Value, json};

use super::blockchain::hex_encode;
use super::{RpcCommand, satoshi_to_coin, satoshi_to_coin_signed};
use crate::address::Address;
use crate::rpc::RpcState;
use crate::rpc::error::{self, RpcError};
use crate::script::engine::OutputType;
use crate::wallet::Wallet;

/// Extracts the wallet reference from RPC state, returning an error if no wallet is loaded
fn require_wallet(state: &RpcState) -> Result<&Wallet, RpcError> {
	state
		.wallet
		.as_deref()
		.ok_or_else(|| RpcError::new(error::MISC_ERROR, "wallet is not loaded"))
}

/// Returns all wallet RPC commands
pub fn commands() -> Vec<RpcCommand> {
	vec![
		RpcCommand {
			category: "wallet",
			name: "getnewaddress",
			handler: handle_getnewaddress,
			help: "getnewaddress [label] [address_type]\n\nGenerates a new address. Default type is schnorr, use \"ecdsa\" for ECDSA.",
		},
		RpcCommand {
			category: "wallet",
			name: "getbalance",
			handler: handle_getbalance,
			help: "getbalance ( minconf )\n\nReturns the confirmed balance in base units. Default minconf=1.",
		},
		RpcCommand {
			category: "wallet",
			name: "listunspent",
			handler: handle_listunspent,
			help: "listunspent ( minconf maxconf [\"address\",...] )\n\nReturns array of unspent transaction outputs.",
		},
		RpcCommand {
			category: "wallet",
			name: "listtransactions",
			handler: handle_listtransactions,
			help: "listtransactions ( \"label\" count skip )\n\nReturns up to 'count' most recent transactions skipping the first 'skip' transactions.",
		},
		RpcCommand {
			category: "wallet",
			name: "importaddress",
			handler: handle_importaddress,
			help: "importaddress \"address\" ( \"label\" rescan )\n\nImports a watch-only address. rescan parameter accepted but not yet implemented.",
		},
		RpcCommand {
			category: "wallet",
			name: "getwalletinfo",
			handler: handle_getwalletinfo,
			help: "getwalletinfo\n\nReturns an object containing various wallet state info.",
		},
		RpcCommand {
			category: "wallet",
			name: "validateaddress",
			handler: handle_validateaddress,
			help: "validateaddress \"address\"\n\nReturn information about the given address.",
		},
	]
}

/// Handler for `getnewaddress`
fn handle_getnewaddress<'a>(
	state: &'a RpcState,
	params: &'a [Value],
) -> Pin<Box<dyn Future<Output = Result<Value, RpcError>> + Send + 'a>> {
	Box::pin(async move {
		let wallet = require_wallet(state)?;

		let label = params.first().and_then(Value::as_str);
		let address_type = params.get(1).and_then(Value::as_str);
		let tip_height = state.chainstate.tip_height();

		let addr = wallet
			.generate_address(address_type, label, tip_height)
			.map_err(|e| RpcError::new(error::MISC_ERROR, format!("{e:#}")))?;

		Ok(Value::String(addr))
	})
}

/// Handler for `getbalance`
fn handle_getbalance<'a>(
	state: &'a RpcState,
	params: &'a [Value],
) -> Pin<Box<dyn Future<Output = Result<Value, RpcError>> + Send + 'a>> {
	Box::pin(async move {
		let wallet = require_wallet(state)?;

		let minconf = params
			.first()
			.map(|v| {
				v.as_u64()
					.ok_or_else(|| RpcError::new(error::INVALID_PARAMETER, "invalid minconf parameter"))
			})
			.transpose()?
			.unwrap_or(1);

		if minconf > u64::from(u32::MAX) {
			return Err(RpcError::new(error::INVALID_PARAMETER, "minconf out of range"));
		}
		#[allow(clippy::cast_possible_truncation)] // validated above
		let minconf = minconf as u32;

		let tip_height = state.chainstate.tip_height();
		let balance = wallet
			.get_balance(minconf, tip_height)
			.map_err(|e| RpcError::new(error::MISC_ERROR, format!("{e:#}")))?;

		Ok(json!(satoshi_to_coin(balance)))
	})
}

/// Handler for `listunspent`
#[allow(clippy::too_many_lines)] // validation + iteration over UTXOs with address filtering
fn handle_listunspent<'a>(
	state: &'a RpcState,
	params: &'a [Value],
) -> Pin<Box<dyn Future<Output = Result<Value, RpcError>> + Send + 'a>> {
	Box::pin(async move {
		let wallet = require_wallet(state)?;

		let minconf = params
			.first()
			.map(|v| {
				v.as_u64()
					.ok_or_else(|| RpcError::new(error::INVALID_PARAMETER, "invalid minconf parameter"))
			})
			.transpose()?
			.unwrap_or(1);

		let maxconf = params
			.get(1)
			.map(|v| {
				v.as_u64()
					.ok_or_else(|| RpcError::new(error::INVALID_PARAMETER, "invalid maxconf parameter"))
			})
			.transpose()?
			.unwrap_or(9_999_999);

		// Optional address filter -- reject non-string elements loudly
		let filter_addresses: Option<Vec<String>> = params
			.get(2)
			.map(|v| {
				let arr = v
					.as_array()
					.ok_or_else(|| RpcError::new(error::INVALID_PARAMETER, "addresses must be an array"))?;
				arr.iter()
					.map(|elem| {
						elem.as_str().map(String::from).ok_or_else(|| {
							RpcError::new(error::INVALID_PARAMETER, "address array elements must be strings")
						})
					})
					.collect::<Result<Vec<_>, _>>()
			})
			.transpose()?;

		if minconf > u64::from(u32::MAX) || maxconf > u64::from(u32::MAX) {
			return Err(RpcError::new(error::INVALID_PARAMETER, "conf value out of range"));
		}
		#[allow(clippy::cast_possible_truncation)] // validated above
		let minconf = minconf as u32;
		#[allow(clippy::cast_possible_truncation)] // validated above
		let maxconf = maxconf as u32;

		let tip_height = state.chainstate.tip_height();
		let unspent = wallet
			.tracker_store
			.list_unspent()
			.map_err(|e| RpcError::new(error::MISC_ERROR, format!("{e:#}")))?;

		let mut result = Vec::new();
		for (outpoint, utxo) in &unspent {
			// Bitcoin convention: a tx mined in the tip block has 1 confirmation
			let confirmations = tip_height.saturating_sub(utxo.height).saturating_add(1);

			if confirmations < minconf || confirmations > maxconf {
				continue;
			}

			// Coinbase maturity
			if utxo.is_coinbase && confirmations < 100 {
				continue;
			}

			let addr = Address {
				version: match utxo.output_type {
					OutputType::Ecdsa => 0,
					OutputType::Schnorr => 2,
				},
				hash: utxo.address_hash,
			};
			let addr_str = addr
				.encode()
				.map_err(|e| RpcError::new(error::MISC_ERROR, format!("{e:#}")))?;

			// Filter by address if requested
			if let Some(ref addrs) = filter_addresses
				&& !addrs.iter().any(|a| a == &addr_str)
			{
				continue;
			}

			// Extract txid and vout from the 36-byte outpoint
			let mut txid_bytes = [0u8; 32];
			txid_bytes.copy_from_slice(
				outpoint
					.get(..32)
					.ok_or_else(|| RpcError::new(error::MISC_ERROR, "outpoint too short"))?,
			);
			let vout = u32::from_le_bytes(
				outpoint
					.get(32..36)
					.ok_or_else(|| RpcError::new(error::MISC_ERROR, "outpoint too short for vout"))?
					.try_into()
					.map_err(|_| RpcError::new(error::MISC_ERROR, "vout bytes conversion"))?,
			);
			let txid = crate::types::hash::Hash256::from_bytes(txid_bytes);

			let spendable = wallet
				.key_store
				.get(&utxo.address_hash)
				.map_err(|e| RpcError::new(error::MISC_ERROR, format!("{e:#}")))?
				.is_some_and(|k| k.secret_key.is_some());

			// Defense in depth: consensus should prevent negative UTXO values,
			// but validate before displaying to avoid confusing RPC output
			let amount = u64::try_from(utxo.tx_out.value)
				.map_err(|_| RpcError::new(error::MISC_ERROR, "UTXO has negative value"))?;

			result.push(json!({
				"txid": txid.to_string(),
				"vout": vout,
				"address": addr_str,
				"scriptPubKey": hex_encode(&utxo.tx_out.script_pubkey),
				"amount": satoshi_to_coin(amount),
				"confirmations": confirmations,
				"spendable": spendable,
			}));
		}

		Ok(Value::Array(result))
	})
}

/// Handler for `listtransactions`
fn handle_listtransactions<'a>(
	state: &'a RpcState,
	params: &'a [Value],
) -> Pin<Box<dyn Future<Output = Result<Value, RpcError>> + Send + 'a>> {
	Box::pin(async move {
		/// Maximum allowed count for listtransactions to prevent OOM
		const MAX_LIST_COUNT: u64 = 10_000;
		/// Maximum allowed skip for listtransactions to prevent OOM
		const MAX_LIST_SKIP: u64 = 100_000;

		let wallet = require_wallet(state)?;

		// params[0] is label (ignored for now)
		let count = params
			.get(1)
			.map(|v| {
				v.as_u64()
					.ok_or_else(|| RpcError::new(error::INVALID_PARAMETER, "invalid count parameter"))
			})
			.transpose()?
			.unwrap_or(10);

		if count > MAX_LIST_COUNT {
			return Err(RpcError::new(
				error::INVALID_PARAMETER,
				format!("count {count} exceeds maximum {MAX_LIST_COUNT}"),
			));
		}

		let skip = params
			.get(2)
			.map(|v| {
				v.as_u64()
					.ok_or_else(|| RpcError::new(error::INVALID_PARAMETER, "invalid skip parameter"))
			})
			.transpose()?
			.unwrap_or(0);

		if skip > MAX_LIST_SKIP {
			return Err(RpcError::new(
				error::INVALID_PARAMETER,
				format!("skip {skip} exceeds maximum {MAX_LIST_SKIP}"),
			));
		}

		let tip_height = state.chainstate.tip_height();

		if skip > usize::MAX as u64 || count > usize::MAX as u64 {
			return Err(RpcError::new(error::INVALID_PARAMETER, "skip/count value out of range"));
		}
		#[allow(clippy::cast_possible_truncation)] // validated above
		let skip_usize = skip as usize;
		#[allow(clippy::cast_possible_truncation)] // validated above
		let count_usize = count as usize;

		// Fetch transactions then paginate at the flattened entry level.
		// Bitcoin Core applies count/skip to entries (not txs), and each tx
		// can produce multiple entries, so we must flatten before paginating.
		// Over-fetch by 2x to account for multi-entry txs, capped to avoid
		// unbounded memory on large wallets.
		// NOTE: if a transaction has many wallet-relevant outputs (>2 on average),
		// this heuristic may return fewer results than requested. The behavior
		// degrades gracefully (fewer results, not incorrect results)
		let fetch_limit = skip_usize.saturating_add(count_usize).saturating_mul(2);
		let all_txs = wallet
			.tracker_store
			.list_txs_reverse(0, fetch_limit)
			.map_err(|e| RpcError::new(error::MISC_ERROR, format!("{e:#}")))?;

		// Flatten: each WalletTxEntry becomes a separate JSON entry
		let mut entries = Vec::new();
		for (height, wallet_tx) in &all_txs {
			// Bitcoin convention: a tx mined in the tip block has 1 confirmation
			let confirmations = tip_height.saturating_sub(*height).saturating_add(1);

			// Look up block hash for this height
			let blockhash = state
				.node_manager
				.header_store
				.read()
				.hash_at_height(*height)
				.map(|h| h.to_string());

			for entry in &wallet_tx.entries {
				let addr = Address {
					version: match entry.output_type {
						OutputType::Ecdsa => 0,
						OutputType::Schnorr => 2,
					},
					hash: entry.address_hash,
				};
				let addr_str = addr
					.encode()
					.map_err(|e| RpcError::new(error::MISC_ERROR, format!("{e:#}")))?;

				let category = if entry.is_input { "send" } else { "receive" };
				let amount = if entry.is_input {
					entry
						.value
						.checked_neg()
						.ok_or_else(|| RpcError::new(error::MISC_ERROR, "value overflow in negation"))?
				} else {
					entry.value
				};

				// Extract vout index from the 36-byte outpoint (last 4 bytes)
				let vout = entry
					.outpoint
					.get(32..36)
					.and_then(|b| b.try_into().ok())
					.map_or(0, u32::from_le_bytes);

				let mut tx_entry = json!({
					"address": addr_str,
					"category": category,
					"amount": satoshi_to_coin_signed(amount),
					"vout": vout,
					"confirmations": confirmations,
					"txid": wallet_tx.txid.to_string(),
					"time": wallet_tx.timestamp,
					"blocktime": wallet_tx.timestamp,
					"blockheight": height,
				});

				#[allow(clippy::indexing_slicing)] // serde_json string-key indexing auto-inserts
				if let Some(ref bh) = blockhash {
					tx_entry["blockhash"] = Value::String(bh.clone());
				}

				entries.push(tx_entry);
			}
		}

		// Apply skip and count at the flattened entry level
		let paged: Vec<Value> = entries.into_iter().skip(skip_usize).take(count_usize).collect();

		Ok(Value::Array(paged))
	})
}

/// Handler for `importaddress`
fn handle_importaddress<'a>(
	state: &'a RpcState,
	params: &'a [Value],
) -> Pin<Box<dyn Future<Output = Result<Value, RpcError>> + Send + 'a>> {
	Box::pin(async move {
		let wallet = require_wallet(state)?;

		let address = params
			.first()
			.and_then(Value::as_str)
			.ok_or_else(|| RpcError::new(error::INVALID_PARAMETER, "missing address parameter"))?;

		let label = params.get(1).and_then(Value::as_str).unwrap_or("");
		// rescan parameter accepted but ignored for now (Task 9)
		let _rescan = params.get(2).and_then(Value::as_bool).unwrap_or(true);

		let tip_height = state.chainstate.tip_height();

		wallet
			.import_address(address, label, tip_height)
			.map_err(|e| RpcError::new(error::INVALID_ADDRESS_OR_KEY, format!("{e:#}")))?;

		Ok(Value::Null)
	})
}

/// Handler for `getwalletinfo`
fn handle_getwalletinfo<'a>(
	state: &'a RpcState,
	_params: &'a [Value],
) -> Pin<Box<dyn Future<Output = Result<Value, RpcError>> + Send + 'a>> {
	Box::pin(async move {
		let wallet = require_wallet(state)?;
		let tip_height = state.chainstate.tip_height();

		let info = wallet
			.get_info(tip_height)
			.map_err(|e| RpcError::new(error::MISC_ERROR, format!("{e:#}")))?;

		let balance = satoshi_to_coin(info.balance);

		Ok(json!({
			"balance": balance,
			"unconfirmed_balance": satoshi_to_coin(info.unconfirmed_balance),
			"immature_balance": satoshi_to_coin(info.immature_balance),
			"txcount": info.tx_count,
			"keypoolsize": info.total_keys,
			"watchonly_keys": info.watch_only_keys,
			"scanning": info.scanning,
		}))
	})
}

/// Handler for `validateaddress`
fn handle_validateaddress<'a>(
	state: &'a RpcState,
	params: &'a [Value],
) -> Pin<Box<dyn Future<Output = Result<Value, RpcError>> + Send + 'a>> {
	Box::pin(async move {
		let wallet = require_wallet(state)?;

		let address = params
			.first()
			.and_then(Value::as_str)
			.ok_or_else(|| RpcError::new(error::INVALID_PARAMETER, "missing address parameter"))?;

		let validation = wallet
			.validate_address(address)
			.map_err(|e| RpcError::new(error::MISC_ERROR, format!("{e:#}")))?;

		let mut result = json!({
			"isvalid": validation.is_valid,
		});

		// serde_json Value index with string keys auto-inserts, cannot panic
		#[allow(clippy::indexing_slicing)]
		if validation.is_valid {
			result["address"] = Value::String(address.to_string());
			result["ismine"] = json!(validation.is_mine);
			result["iswatchonly"] = json!(validation.is_watch_only);
			result["isscript"] = json!(false);

			// Derive scriptPubKey from the address
			if let Ok(addr) = Address::decode(address)
				&& let Ok((script, _output_type)) = addr.to_script_pubkey()
			{
				result["scriptPubKey"] = Value::String(hex_encode(&script));
			}
		}

		Ok(result)
	})
}
