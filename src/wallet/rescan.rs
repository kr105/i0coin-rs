//! Wallet rescan for discovering UTXOs and transaction history
//!
//! Phase 1 scans the UTXO set for immediate balance
//! Phase 2 scans blocks for transaction history

use anyhow::{Context, Result};
use std::sync::atomic::{AtomicBool, Ordering};
use tracing::{info, warn};

use crate::chainstate::ChainState;
use crate::nodes::NodeManager;
use crate::script::engine::OutputType;
use crate::storage::block_store::BlockStore;
use crate::types::block::Block;
use crate::wallet::keys::KeyStore;
use crate::wallet::tracker::{TrackerStore, WalletUtxo, extract_p2pkh_hash, process_block_with_keys};

/// Result of a block history rescan
#[derive(Debug)]
pub struct RescanResult {
	/// Number of wallet transactions found
	pub tx_count: u64,
	/// Last height successfully scanned
	pub last_height: u32,
	/// Whether the scan completed (reached `to_height`) or stopped early
	pub complete: bool,
}

/// Guard that resets the `scanning` flag to false on drop, regardless of
/// how the scope is exited (normal return, early `?`, or panic)
struct ScanGuard<'a>(&'a AtomicBool);

impl Drop for ScanGuard<'_> {
	fn drop(&mut self) {
		self.0.store(false, Ordering::Release);
	}
}

/// Phase 1: Scans the UTXO set for outputs matching wallet addresses
///
/// Returns the number of matching UTXOs found
pub fn rescan_utxo_set(chainstate: &ChainState, key_store: &KeyStore, tracker_store: &TrackerStore) -> Result<u64> {
	let key_set = key_store.load_key_set()?;
	if key_set.is_empty() {
		return Ok(0);
	}

	let mut found = 0u64;
	chainstate.scan_utxos(|outpoint, coin| {
		if let Some(hash) = extract_p2pkh_hash(&coin.tx_out.script_pubkey) {
			let Some(tx_output_type) = OutputType::from_byte(coin.tx_out.output_type) else {
				return Ok(());
			};
			if key_set.get(&hash) == Some(&tx_output_type) {
				tracker_store.insert_utxo(
					outpoint,
					&WalletUtxo {
						tx_out: coin.tx_out.clone(),
						height: coin.height,
						is_coinbase: coin.is_coinbase,
						spent_height: None,
						address_hash: hash,
						output_type: tx_output_type,
					},
				)?;
				found = found.saturating_add(1);
			}
		}
		Ok(())
	})?;

	info!(found, "UTXO set rescan complete");
	Ok(found)
}

/// Phase 2: Scans blocks from a given height to tip for transaction history
///
/// Runs synchronously. Sets `scanning` to true while running.
/// The scanning flag is reset to false on completion, error, or panic
/// via a drop guard. Acquires the header store lock per-block to avoid
/// blocking writers
pub fn rescan_blocks(
	block_store: &BlockStore,
	node_manager: &NodeManager,
	key_store: &KeyStore,
	tracker_store: &TrackerStore,
	from_height: u32,
	to_height: u32,
	scanning: &AtomicBool,
) -> Result<RescanResult> {
	scanning.store(true, Ordering::Release);
	let _guard = ScanGuard(scanning);

	// Load key set once for the entire rescan instead of per-block
	let key_set = key_store.load_key_set()?;
	if key_set.is_empty() {
		return Ok(RescanResult {
			tx_count: 0,
			last_height: to_height,
			complete: true,
		});
	}

	let mut tx_count = 0u64;
	let mut last_height = from_height.saturating_sub(1);

	for height in from_height..=to_height {
		let Some(hash) = node_manager.header_store.read().hash_at_height(height) else {
			warn!(height, "rescan: no hash at height, stopping");
			return Ok(RescanResult {
				tx_count,
				last_height,
				complete: false,
			});
		};

		let block_bytes = match block_store.load_block(&hash) {
			Ok(bytes) => bytes,
			Err(e) => {
				warn!(height, %hash, error = %e, "rescan: failed to load block, stopping");
				return Ok(RescanResult {
					tx_count,
					last_height,
					complete: false,
				});
			}
		};
		let block = Block::from_bytes(&block_bytes).context("rescan: failed to deserialize block")?;

		process_block_with_keys(&key_set, tracker_store, &block, height)?;

		let txs_at_height = tracker_store.get_txs_at_height(height)?;
		#[allow(clippy::cast_possible_truncation)] // tx count per block bounded by MAX_BLOCK_TXS
		let block_txs = txs_at_height.len() as u64;
		tx_count = tx_count.saturating_add(block_txs);
		last_height = height;
	}

	info!(from_height, to_height, tx_count, "block history rescan complete");
	Ok(RescanResult {
		tx_count,
		last_height,
		complete: true,
	})
}
