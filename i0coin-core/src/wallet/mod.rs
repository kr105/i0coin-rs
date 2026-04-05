//! Wallet subsystem for key management, UTXO tracking, and transaction history
//!
//! Keys are stored unencrypted in a redb database. Secret key material is
//! zeroized on drop but not encrypted at rest -- filesystem-level encryption
//! is recommended for production use

pub mod keys;
pub mod rescan;
pub mod tracker;

pub use keys::{KeyStore, WalletKey, WalletPublicKey};
pub use rescan::RescanResult;
pub use tracker::{TrackerStore, WalletTx, WalletTxEntry, WalletUtxo};

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, Result, bail};
use redb::Database;
use tracing::info;

use crate::address::Address;
use crate::script::engine::OutputType;
use crate::types::block::Block;

/// Notification sent to the wallet when the chain tip changes
#[derive(Debug)]
pub enum WalletNotification {
	/// A new block has been connected at the given height
	BlockConnected { block: Box<Block>, height: u32 },
	/// A block has been disconnected (reorg) at the given height
	BlockDisconnected { height: u32 },
}

/// Summary of wallet state
#[derive(Debug)]
pub struct WalletInfo {
	/// Total confirmed balance in base units (always non-negative)
	pub balance: u64,
	/// Unconfirmed balance (0-conf UTXOs) in base units
	pub unconfirmed_balance: u64,
	/// Immature coinbase balance (< 100 confirmations) in base units
	pub immature_balance: u64,
	/// Number of keys with secret material
	pub total_keys: u64,
	/// Number of watch-only keys (address imports without secret)
	pub watch_only_keys: u64,
	/// Number of tracked transactions
	pub tx_count: u64,
	/// Whether the wallet is currently scanning the chain
	pub scanning: bool,
}

/// Result of validating an address against the wallet
#[derive(Debug)]
pub struct AddressValidation {
	/// Whether the address is a valid bech32m i0c address
	pub is_valid: bool,
	/// Whether the wallet holds the key for this address
	pub is_mine: bool,
	/// Whether this is a watch-only import (no secret key)
	pub is_watch_only: bool,
}

/// Coordinates key storage, UTXO tracking, and chain notifications
pub struct Wallet {
	/// Persistent key storage
	pub key_store: KeyStore,
	/// Persistent UTXO and transaction tracker
	pub tracker_store: TrackerStore,
	/// Whether the wallet is currently scanning the chain
	pub scanning: Arc<AtomicBool>,
}

impl Wallet {
	/// Opens or creates a wallet at the given data directory
	///
	/// Creates a single `wallet.redb` database file and shares it
	/// between the key store and tracker store
	pub fn open(datadir: &Path) -> Result<Self> {
		let db_path = datadir.join("wallet.redb");
		let db =
			Database::create(&db_path).with_context(|| format!("opening wallet database at {}", db_path.display()))?;
		let db = Arc::new(db);

		let key_store = KeyStore::new(Arc::clone(&db)).context("initializing key store")?;
		let tracker_store = TrackerStore::new(Arc::clone(&db)).context("initializing tracker store")?;

		Ok(Self {
			key_store,
			tracker_store,
			scanning: Arc::new(AtomicBool::new(false)),
		})
	}

	/// Generates a new keypair and stores it in the wallet
	///
	/// - `scheme`: `None` or `Some("schnorr")` for Schnorr (default), `Some("ecdsa")` for ECDSA
	/// - `label`: optional human-readable label
	/// - `tracked_since`: block height from which to track this key
	///
	/// Returns the bech32m-encoded address string
	pub fn generate_address(&self, scheme: Option<&str>, label: Option<&str>, tracked_since: u32) -> Result<String> {
		let output_type = match scheme {
			Some("ecdsa") => OutputType::Ecdsa,
			Some("schnorr") | None => OutputType::Schnorr,
			Some(other) => bail!("unknown signature scheme: {other}"),
		};

		let (secret_key, public_key, pubkey_hash) =
			keys::generate_keypair(output_type).context("generating keypair")?;

		let pk_bytes = match &public_key {
			WalletPublicKey::Ecdsa(pk) => pk.as_slice(),
			WalletPublicKey::Schnorr(pk) => pk.as_slice(),
		};
		let addr = Address::from_pubkey(pk_bytes, output_type);
		let addr_str = addr.encode().context("encoding address")?;

		let wallet_key = WalletKey {
			secret_key: Some(*secret_key),
			public_key: Some(public_key),
			output_type,
			tracked_since,
			label: label.unwrap_or_default().to_string(),
		};

		self.key_store
			.insert(&pubkey_hash, &wallet_key)
			.context("storing generated key")?;

		info!(address = %addr_str, output_type = ?output_type, "wallet: generated new address");

		Ok(addr_str)
	}

	/// Imports a watch-only address into the wallet
	///
	/// Only the address hash is stored; the wallet cannot sign for this address.
	/// P2SH addresses (odd version) are rejected
	pub fn import_address(&self, address: &str, label: &str, tracked_since: u32) -> Result<()> {
		let addr = Address::decode(address).context("decoding address for import")?;

		if addr.is_p2sh() {
			bail!("P2SH address import is not supported");
		}

		let output_type =
			OutputType::from_byte(addr.output_type()).context("unrecognized output type in address version")?;

		let wallet_key = WalletKey {
			secret_key: None,
			public_key: None,
			output_type,
			tracked_since,
			label: label.to_string(),
		};

		self.key_store
			.insert(&addr.hash, &wallet_key)
			.context("storing imported address")?;

		info!(address = %address, "wallet: imported watch-only address");

		Ok(())
	}

	/// Validates an address and checks whether the wallet holds its key
	pub fn validate_address(&self, address: &str) -> Result<AddressValidation> {
		let Ok(addr) = Address::decode(address) else {
			return Ok(AddressValidation {
				is_valid: false,
				is_mine: false,
				is_watch_only: false,
			});
		};

		let (is_mine, is_watch_only) = self
			.key_store
			.get(&addr.hash)?
			.map_or((false, false), |key| (true, key.secret_key.is_none()));

		Ok(AddressValidation {
			is_valid: true,
			is_mine,
			is_watch_only,
		})
	}

	/// Resolves a mining payout address
	///
	/// If `mine_to` is provided, decodes and validates it.
	/// Otherwise falls back to the first key in the wallet.
	/// Returns `None` if no address is available
	pub fn resolve_mining_address(&self, mine_to: Option<&str>) -> Result<Option<Address>> {
		if let Some(addr_str) = mine_to {
			let addr = Address::decode(addr_str).context("decoding --mine-to address")?;
			// Verify the address is valid for mining (P2PKH only)
			if addr.is_p2sh() {
				bail!("cannot mine to a P2SH address");
			}
			return Ok(Some(addr));
		}

		// Fall back to the first key
		match self.key_store.first_key()? {
			Some((hash, key)) => {
				// OutputType only has values 0 and 1, so * 2 can't overflow
				#[allow(clippy::arithmetic_side_effects)]
				let version = key.output_type.as_u8() * 2;
				let addr = Address::new(version, hash);
				Ok(Some(addr))
			}
			None => Ok(None),
		}
	}

	/// Returns the confirmed balance in base units
	///
	/// Only counts unspent UTXOs with at least `min_conf` confirmations.
	/// Coinbase outputs require at least 100 confirmations to be spendable.
	/// Individual UTXO values come from the wire format as i64 but unspent
	/// output values are always non-negative, so the accumulated balance
	/// is returned as u64
	pub fn get_balance(&self, min_conf: u32, current_height: u32) -> Result<u64> {
		let unspent = self.tracker_store.list_unspent().context("listing unspent UTXOs")?;
		let mut balance: u64 = 0;

		for (_outpoint, utxo) in &unspent {
			// Bitcoin convention: a tx mined in the tip block has 1 confirmation
			let confirmations = current_height.saturating_sub(utxo.height).saturating_add(1);

			// Coinbase maturity requires 100 confirmations
			if utxo.is_coinbase && confirmations < 100 {
				continue;
			}

			if confirmations < min_conf {
				continue;
			}

			// Wire-format values are i64 but unspent outputs are always non-negative
			let value = u64::try_from(utxo.tx_out.value).context("negative UTXO value in wallet")?;
			balance = balance.checked_add(value).context("balance overflow")?;
		}

		Ok(balance)
	}

	/// Returns a summary of the wallet state
	pub fn get_info(&self, current_height: u32) -> Result<WalletInfo> {
		let balance = self.get_balance(1, current_height)?;
		let (unconfirmed_balance, immature_balance) = self.get_extra_balances(current_height)?;
		let total_keys = self.key_store.count()?;
		let watch_only_keys = self.key_store.watch_only_count()?;
		let tx_count = self.tracker_store.tx_count()?;
		let scanning = self.scanning.load(Ordering::Acquire);

		Ok(WalletInfo {
			balance,
			unconfirmed_balance,
			immature_balance,
			total_keys,
			watch_only_keys,
			tx_count,
			scanning,
		})
	}

	/// Computes unconfirmed and immature coinbase balances
	///
	/// Unconfirmed: UTXOs with 0 confirmations (not yet in a block).
	/// Immature: coinbase UTXOs with 1-99 confirmations (not yet mature)
	fn get_extra_balances(&self, current_height: u32) -> Result<(u64, u64)> {
		let unspent = self
			.tracker_store
			.list_unspent()
			.context("listing unspent UTXOs for extra balances")?;
		let mut unconfirmed: u64 = 0;
		let mut immature: u64 = 0;

		for (_outpoint, utxo) in &unspent {
			let confirmations = current_height.saturating_sub(utxo.height).saturating_add(1);
			let value = u64::try_from(utxo.tx_out.value).context("negative UTXO value in wallet")?;

			if confirmations < 1 {
				unconfirmed = unconfirmed.checked_add(value).context("unconfirmed balance overflow")?;
			} else if utxo.is_coinbase && confirmations < 100 {
				immature = immature.checked_add(value).context("immature balance overflow")?;
			}
		}

		Ok((unconfirmed, immature))
	}

	/// Processes a wallet notification (block connected or disconnected)
	pub fn handle_notification(&self, notification: WalletNotification) -> Result<()> {
		match notification {
			WalletNotification::BlockConnected { block, height } => {
				tracker::process_block(&self.key_store, &self.tracker_store, &block, height)
					.with_context(|| format!("processing block at height {height}"))?;
			}
			WalletNotification::BlockDisconnected { height } => {
				tracker::undo_block(&self.tracker_store, height)
					.with_context(|| format!("undoing block at height {height}"))?;
			}
		}
		Ok(())
	}
}
