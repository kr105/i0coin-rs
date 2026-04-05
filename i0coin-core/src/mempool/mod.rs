// SPDX-License-Identifier: Apache-2.0

//! Transaction mempool for unconfirmed transactions
//!
//! Stores validated unconfirmed transactions and provides relay
//! notification. No time-based expiration -- transactions remain as
//! long as they are valid and space permits. This is an explicit
//! design choice: valid transactions with unspent inputs can still
//! be mined regardless of age

pub mod entry;

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Result, bail};
use tokio::sync::broadcast;
use tracing::{debug, info};

pub use entry::MempoolEntry;

use crate::chainstate::COINBASE_MATURITY;
use crate::chainstate::ChainState;
use crate::consensus::ConsensusProfile;
use crate::consensus::fee::validate_fee_caps;
use crate::types::hash::Hash256;
use crate::types::transaction::{OutPoint, Transaction, TxOut};

/// Resolved input metadata used during mempool admission
struct ResolvedInput {
	tx_out: TxOut,
	height: u32,
	is_coinbase: bool,
}

/// Maximum mempool size in bytes (50 MB)
const MAX_MEMPOOL_SIZE: usize = 50 * 1024 * 1024;

/// Maximum individual transaction size in bytes (100 KB, policy limit)
const MAX_TX_SIZE: usize = 100 * 1024;

/// Minimum relay fee rate in base units per byte
const MIN_RELAY_FEE_RATE: f64 = 1.0;

/// Broadcast channel capacity for new tx notifications
const NOTIFY_CAPACITY: usize = 256;

/// Statistics snapshot for TUI display
#[derive(Debug, Clone, Default)]
pub struct MempoolStats {
	/// Number of transactions in the mempool
	pub count: usize,
	/// Total size in bytes
	pub total_size: usize,
	/// Minimum fee rate (base units/byte), None if empty
	pub min_fee_rate: Option<f64>,
	/// Median fee rate (base units/byte), None if empty
	pub median_fee_rate: Option<f64>,
	/// Maximum fee rate (base units/byte), None if empty
	pub max_fee_rate: Option<f64>,
	/// Total fees in base units
	pub total_fees: u64,
}

/// Transaction mempool
///
/// Accepts, validates, and stores unconfirmed transactions. Provides
/// notifications for relay and statistics for display
pub struct Mempool {
	/// Transactions indexed by txid
	txs: HashMap<Hash256, MempoolEntry>,
	/// Spending index: outpoint -> txid of the mempool tx that spends it
	spends: HashMap<OutPoint, Hash256>,
	/// Total serialized size of all transactions in bytes
	total_size: usize,
	/// Maximum total size in bytes before eviction kicks in
	max_size: usize,
	/// Channel to notify relay task of newly accepted transactions
	tx_notify: broadcast::Sender<Hash256>,
	/// Consensus rules for transaction validation and script verification
	profile: Arc<ConsensusProfile>,
	/// Monotonic counter incremented on every insert/remove, used for RPC longpoll
	update_count: AtomicU64,
}

impl Mempool {
	/// Creates a new empty mempool with the default 50 MB size limit
	pub fn new(profile: Arc<ConsensusProfile>) -> Self {
		Self::with_max_size(MAX_MEMPOOL_SIZE, profile)
	}

	/// Creates a new empty mempool with a custom size limit (for testing)
	pub fn with_max_size(max_size: usize, profile: Arc<ConsensusProfile>) -> Self {
		let (tx_notify, _) = broadcast::channel(NOTIFY_CAPACITY);
		Self {
			txs: HashMap::new(),
			spends: HashMap::new(),
			total_size: 0,
			max_size,
			tx_notify,
			profile,
			update_count: AtomicU64::new(0),
		}
	}

	/// Returns a new broadcast receiver for tx acceptance notifications
	pub fn subscribe(&self) -> broadcast::Receiver<Hash256> {
		self.tx_notify.subscribe()
	}

	/// Returns the current update count for longpoll change detection
	pub fn update_count(&self) -> u64 {
		self.update_count.load(Ordering::Relaxed)
	}

	/// Returns true if the mempool contains a transaction with this txid
	pub fn contains(&self, txid: &Hash256) -> bool {
		self.txs.contains_key(txid)
	}

	/// Returns a reference to a transaction by txid
	pub fn get(&self, txid: &Hash256) -> Option<&MempoolEntry> {
		self.txs.get(txid)
	}

	/// Returns the number of transactions in the mempool
	pub fn len(&self) -> usize {
		self.txs.len()
	}

	/// Returns true if the mempool is empty
	pub fn is_empty(&self) -> bool {
		self.txs.is_empty()
	}

	/// Returns all transaction IDs in the mempool
	pub fn txids(&self) -> Vec<Hash256> {
		self.txs.keys().copied().collect()
	}

	/// Returns the txids of mempool transactions that are parents of the given entry
	///
	/// A parent is any transaction in the mempool whose output is spent by
	/// one of the given transaction's inputs
	pub fn parent_txids(&self, txid: &Hash256) -> Vec<Hash256> {
		let Some(entry) = self.txs.get(txid) else {
			return Vec::new();
		};
		let mut parents = Vec::new();
		for input in entry.tx.vin() {
			if input.prev_output.txid != *txid
				&& self.txs.contains_key(&input.prev_output.txid)
				&& !parents.contains(&input.prev_output.txid)
			{
				parents.push(input.prev_output.txid);
			}
		}
		parents
	}

	/// Validates and accepts a transaction into the mempool
	///
	/// Validates against consensus rules, checks inputs exist in the
	/// chainstate UTXO set or as outputs of other mempool transactions,
	/// checks for double-spends, verifies scripts, verifies fee rate,
	/// and inserts on success. Notifies the relay task via broadcast channel
	#[allow(clippy::too_many_lines)] // admission is a linear security-critical pipeline where splitting would obscure the checks
	pub fn accept_tx(&mut self, tx: Transaction, chainstate: &ChainState) -> Result<Hash256> {
		// Context-free validation
		self.profile.block_rules.check_transaction(&tx)?;

		// Reject coinbase
		if tx.is_coinbase() {
			bail!("coinbase transactions cannot enter the mempool");
		}

		let tx_bytes = tx.to_bytes();
		let size = tx_bytes.len();

		// Policy: max tx size
		if size > MAX_TX_SIZE {
			bail!("transaction size {size} exceeds policy limit {MAX_TX_SIZE}");
		}

		let txid = tx.txid();
		let next_height = chainstate.tip_height().saturating_add(1);

		if next_height >= chainstate.fork_height() && !matches!(tx, Transaction::V2(_)) {
			bail!("post-fork mempool only accepts v2 transactions");
		}

		// Reject duplicates
		if self.txs.contains_key(&txid) {
			bail!("transaction {txid} already in mempool");
		}

		// Resolve inputs: check for double-spends, collect spent TxOuts, calculate fee
		let mut input_sum: i64 = 0;
		let mut spent_tx_outs = Vec::with_capacity(tx.vin().len());
		let mut input_heights = Vec::with_capacity(tx.vin().len());
		for (i, input) in tx.vin().iter().enumerate() {
			// Check for double-spend within mempool
			if self.spends.contains_key(&input.prev_output) {
				bail!(
					"input {}:{} already spent by mempool transaction",
					input.prev_output.txid,
					input.prev_output.index
				);
			}

			// Resolve spent TxOut: first try chainstate, then mempool parents
			let resolved = self.resolve_spent_output(i, &input.prev_output, chainstate)?;
			if resolved.is_coinbase {
				let confirmations = next_height.saturating_sub(resolved.height);
				if confirmations < COINBASE_MATURITY {
					bail!(
						"input {i}: coinbase output not mature: {confirmations} confirmations, need {COINBASE_MATURITY}"
					);
				}
			}
			input_sum = input_sum
				.checked_add(resolved.tx_out.value)
				.ok_or_else(|| anyhow::anyhow!("input value overflow"))?;
			input_heights.push(resolved.height);
			spent_tx_outs.push(resolved.tx_out);
		}

		// Validate data inputs exist in the UTXO set (read-only, not consumed)
		if next_height >= chainstate.fork_height() {
			for (di_idx, di) in tx.data_inputs().iter().enumerate() {
				let resolved = self.resolve_spent_output(di_idx, di, chainstate);
				if resolved.is_err() {
					bail!(
						"data input {di_idx}: {}:{} not found in UTXO set or mempool",
						di.txid,
						di.index
					);
				}
			}
		}

		// V2 timelock enforcement (after input resolution, before fee/script checks)
		if next_height >= chainstate.fork_height() {
			// V2 only supports height-based locks; reject time-based locktimes
			if tx.locktime() >= i0coin_consensus::types::transaction::LOCKTIME_THRESHOLD {
				bail!(
					"transaction {txid} has time-based locktime {} (must be < {})",
					tx.locktime(),
					i0coin_consensus::types::transaction::LOCKTIME_THRESHOLD
				);
			}

			// nLockTime: if any input has sequence != 0xFFFFFFFF, locktime is active
			if tx.is_locktime_active() && next_height < tx.locktime() {
				bail!(
					"transaction {txid} has locktime {} but next block height is {}",
					tx.locktime(),
					next_height
				);
			}

			// Per-input sequence locks
			for (i, input) in tx.vin().iter().enumerate() {
				if input.is_sequence_lock_disabled() {
					continue;
				}
				if input.has_reserved_sequence_bits() {
					bail!(
						"input {i} of tx {txid} has reserved sequence bits set: 0x{:08x}",
						input.sequence
					);
				}
				let required = input.relative_lock_height();
				#[allow(clippy::indexing_slicing)] // input_heights has exactly vin().len() entries
				let depth = next_height.saturating_sub(input_heights[i]);
				if depth < required {
					bail!(
						"sequence lock not satisfied for input {i} of tx {txid}: \
						 depth {depth} < required {required}"
					);
				}
			}
		}

		let output_sum: i64 = tx
			.vout()
			.iter()
			.try_fold(0i64, |acc, o| acc.checked_add(o.value))
			.ok_or_else(|| anyhow::anyhow!("output value overflow in mempool admission"))?;

		if input_sum < output_sum {
			bail!("transaction spends more than its inputs: inputs={input_sum}, outputs={output_sum}");
		}

		#[allow(clippy::cast_sign_loss, clippy::arithmetic_side_effects)]
		// fee is guaranteed non-negative by the input >= output check above
		let fee = (input_sum - output_sum) as u64;

		#[allow(clippy::cast_precision_loss, clippy::float_arithmetic)] // fee and size fit comfortably in f64
		let fee_rate = fee as f64 / size as f64;

		if fee_rate < MIN_RELAY_FEE_RATE {
			bail!("fee rate {fee_rate:.2} base units/B below minimum relay fee {MIN_RELAY_FEE_RATE}");
		}

		// 3D fee market: validate fee caps and compute priority_fee_rate
		let priority_fee_rate: u64 = if let Some(base_fees) = chainstate.current_base_fees()? {
			let pfr = match &tx {
				Transaction::V2(v2) => {
					if !validate_fee_caps(v2.max_fee_bandwidth, v2.max_fee_storage, v2.max_fee_cpu, &base_fees) {
						bail!("tx fee caps below current base fees, not relayable");
					}
					u64::from(v2.priority_fee_rate)
				}
				Transaction::V1(_) => bail!("post-fork V1 transaction reached fee checks"),
			};

			// Dust limit check (v2 only, v1 is a no-op)
			self.profile.block_rules.check_transaction_context(&tx, &base_fees)?;

			pfr
		} else {
			// Pre-fork: derive from fee/size for ordering
			#[allow(clippy::arithmetic_side_effects)] // guarded by size > 0
			if size > 0 { fee / size as u64 } else { 0 }
		};

		// Script verification: execute input scripts against the UTXOs they spend
		let verify_height = chainstate.tip_height().saturating_add(1);
		for (i, input) in tx.vin().iter().enumerate() {
			#[allow(clippy::indexing_slicing)] // spent_tx_outs has exactly vin().len() entries
			self.profile
				.script_config
				.verify_script(
					&input.script_sig,
					&spent_tx_outs[i].script_pubkey,
					&tx,
					i,
					&spent_tx_outs,
					verify_height,
				)
				.map_err(|e| anyhow::anyhow!("script verification failed for input {i}: {e:?}"))?;
		}

		// All checks passed -- insert
		let entry = MempoolEntry {
			tx,
			fee,
			size,
			fee_rate,
			priority_fee_rate,
			added_at: std::time::Instant::now(),
			added_time: crate::utils::unix_now(),
			spent_outputs: spent_tx_outs,
		};

		// Update spends index
		for input in entry.tx.vin() {
			self.spends.insert(input.prev_output.clone(), txid);
		}

		self.total_size = self.total_size.saturating_add(size);
		self.txs.insert(txid, entry);

		// Evict if over size limit
		self.evict_if_needed();

		// Notify relay (ignore error if no receivers)
		let _ = self.tx_notify.send(txid);

		debug!(%txid, fee, fee_rate = format!("{fee_rate:.1}"), "accepted tx to mempool");

		self.update_count.fetch_add(1, Ordering::Relaxed);

		Ok(txid)
	}

	/// Resolves the full [`TxOut`] for a spent outpoint
	///
	/// Checks the chainstate UTXO set first, then falls back to mempool
	/// parent transactions. Used during acceptance to collect spent outputs
	/// for both fee calculation and script verification in a single pass
	fn resolve_spent_output(
		&self,
		input_idx: usize,
		outpoint: &OutPoint,
		chainstate: &ChainState,
	) -> Result<ResolvedInput> {
		// Try chainstate first
		if let Some(coin) = chainstate.get_utxo(outpoint)? {
			return Ok(ResolvedInput {
				tx_out: coin.tx_out,
				height: coin.height,
				is_coinbase: coin.is_coinbase,
			});
		}

		// Try mempool parent
		if let Some(parent) = self.txs.get(&outpoint.txid) {
			if let Some(output) = parent.tx.vout().get(outpoint.index as usize) {
				return Ok(ResolvedInput {
					tx_out: output.clone(),
					// Mempool parents are created in the next block, not at the current
					// tip. Using next_height keeps relative-lock policy aligned with
					// consensus for parent+child packages.
					height: chainstate.tip_height().saturating_add(1),
					is_coinbase: false,
				});
			}
			bail!(
				"mempool parent {} has no output at index {}",
				outpoint.txid,
				outpoint.index
			);
		}

		bail!(
			"input {input_idx}: {}:{} not found in UTXO set or mempool",
			outpoint.txid,
			outpoint.index
		);
	}

	/// Evicts lowest package-fee-rate transactions until under the size limit
	///
	/// Uses package fee rate (ancestor fees / ancestor size) so that a
	/// low-fee parent with a high-fee child is not evicted prematurely.
	/// When evicting, all descendants are removed since their inputs
	/// would become invalid
	fn evict_if_needed(&mut self) {
		while self.total_size > self.max_size {
			// Find the tx with the lowest package fee rate.
			// Package fee rate = (own fee + descendant fees) / (own size + descendant sizes)
			let worst_txid = self
				.txs
				.iter()
				.min_by(|(txid_a, _), (txid_b, _)| {
					let (fee_a, size_a) = self.package_fee_size(txid_a);
					let (fee_b, size_b) = self.package_fee_size(txid_b);
					// Compare fee_a/size_a vs fee_b/size_b without floating point:
					// fee_a * size_b <=> fee_b * size_a
					// saturating_mul prevents overflow for large fee*size products
					fee_a
						.saturating_mul(size_b as u64)
						.cmp(&fee_b.saturating_mul(size_a as u64))
				})
				.map(|(txid, _)| *txid);

			let Some(txid) = worst_txid else {
				break;
			};

			info!(%txid, "evicting tx from mempool (size limit)");
			self.remove_with_descendants(txid);
		}
	}

	/// Computes the total fee and size for a transaction and all its descendants
	fn package_fee_size(&self, txid: &Hash256) -> (u64, usize) {
		let mut total_fee: u64 = 0;
		let mut total_size: usize = 0;
		let mut stack = vec![*txid];
		let mut visited = std::collections::HashSet::new();

		while let Some(current) = stack.pop() {
			if !visited.insert(current) {
				continue;
			}
			if let Some(entry) = self.txs.get(&current) {
				total_fee = total_fee.saturating_add(entry.fee);
				total_size = total_size.saturating_add(entry.size);

				// Find children: any mempool tx spending an output of this tx
				for (idx, _) in entry.tx.vout().iter().enumerate() {
					#[allow(clippy::cast_possible_truncation)] // vout index fits in u32
					let child_outpoint = OutPoint {
						txid: current,
						index: idx as u32,
					};
					if let Some(child_txid) = self.spends.get(&child_outpoint) {
						stack.push(*child_txid);
					}
				}
			}
		}

		(total_fee, total_size)
	}

	/// Removes a transaction and all its descendants from the mempool
	pub fn remove_with_descendants(&mut self, txid: Hash256) {
		let mut to_remove = vec![txid];

		while let Some(current) = to_remove.pop() {
			if let Some(entry) = self.txs.remove(&current) {
				self.total_size = self.total_size.saturating_sub(entry.size);

				// Clean up spends index
				for input in entry.tx.vin() {
					self.spends.remove(&input.prev_output);
				}

				// Find children: any mempool tx spending an output of this tx
				for (idx, _) in entry.tx.vout().iter().enumerate() {
					#[allow(clippy::cast_possible_truncation)] // vout index fits in u32
					let child_outpoint = OutPoint {
						txid: current,
						index: idx as u32,
					};
					if let Some(child_txid) = self.spends.get(&child_outpoint) {
						to_remove.push(*child_txid);
					}
				}
			}
		}
	}

	/// Removes confirmed transactions and conflicting transactions after
	/// a block connects
	///
	/// 1. Remove txs confirmed in the block. Their mempool children are
	///    fine since their inputs now exist in the confirmed UTXO set.
	/// 2. Remove txs whose inputs conflict with block txs (double-spent
	///    by confirmation), along with all their descendants
	pub fn remove_block_txs(&mut self, block: &crate::types::block::Block) {
		let mut conflicting: Vec<Hash256> = Vec::new();

		for tx in &block.transactions {
			let txid = tx.txid();

			// Step 1: Remove confirmed tx from mempool
			if let Some(entry) = self.txs.remove(&txid) {
				self.total_size = self.total_size.saturating_sub(entry.size);
				for input in entry.tx.vin() {
					self.spends.remove(&input.prev_output);
				}
			}

			// Step 2: Find mempool txs spending the same inputs (conflicts)
			if !tx.is_coinbase() {
				for input in tx.vin() {
					if let Some(&conflicting_txid) = self.spends.get(&input.prev_output)
						&& conflicting_txid != txid
					{
						conflicting.push(conflicting_txid);
					}
				}
			}
		}

		// Remove conflicting txs and their descendants
		for txid in conflicting {
			if self.txs.contains_key(&txid) {
				info!(%txid, "removing conflicting tx after block confirmation");
				self.remove_with_descendants(txid);
			}
		}

		self.update_count.fetch_add(1, Ordering::Relaxed);
	}

	/// Re-validates and accepts transactions from disconnected blocks
	///
	/// Filters coinbase transactions, then uses a multi-pass approach to
	/// handle dependency ordering (tx B spends tx A output). Transactions
	/// that are no longer valid against the new chain are silently dropped.
	/// Returns the number of successfully re-added transactions
	pub fn readd_disconnected_txs(&mut self, txs: Vec<Transaction>, chainstate: &ChainState) -> u32 {
		let mut pending: Vec<Transaction> = txs.into_iter().filter(|tx| !tx.is_coinbase()).collect();

		let mut total_added: u32 = 0;
		let mut made_progress = true;

		// Multi-pass: keep trying until no progress (handles dependencies)
		while made_progress && !pending.is_empty() {
			made_progress = false;
			let mut remaining = Vec::new();
			for tx in pending {
				let txid = tx.txid();
				match self.accept_tx(tx.clone(), chainstate) {
					Ok(_) => {
						total_added = total_added.saturating_add(1);
						made_progress = true;
					}
					Err(e) => {
						debug!(
							%txid,
							error = %e,
							"disconnected tx invalid against new chain"
						);
						remaining.push(tx);
					}
				}
			}
			pending = remaining;
		}

		total_added
	}

	/// Selects transactions for a block template, sorted by fee rate (highest first)
	/// with topological ordering enforced (parents before children)
	///
	/// Uses multiple passes so that children whose parents have a lower fee rate
	/// are not permanently skipped: deferred txs are retried until no more can be
	/// added. Returns entries paired with a list of 1-based dependency indices
	/// into the returned vec (for BIP 22 `depends` field). Fits within `max_size`
	/// bytes
	pub fn select_transactions(&self, max_size: usize) -> Vec<SelectedEntry<'_>> {
		let mut candidates: Vec<&MempoolEntry> = self.txs.values().collect();
		candidates.sort_by(|a, b| b.priority_fee_rate.cmp(&a.priority_fee_rate));

		// Track which txids are selected and their 1-based index in the result
		let mut selected_index: HashMap<Hash256, usize> = HashMap::new();
		let mut result: Vec<SelectedEntry<'_>> = Vec::new();
		let mut total = 0usize;

		// Multi-pass: each pass tries to place deferred txs whose parents
		// were selected in a previous pass. Stops when no progress is made
		let mut pending = candidates;
		loop {
			let mut deferred: Vec<&MempoolEntry> = Vec::new();
			let mut made_progress = false;

			for entry in pending {
				// Skip transactions that individually exceed the limit --
				// they can never fit regardless of remaining space
				if entry.size > max_size {
					continue;
				}

				let next = total.saturating_add(entry.size);
				if next > max_size {
					// Doesn't fit now but might after smaller txs are skipped
					deferred.push(entry);
					continue;
				}

				// Check if all mempool parents are already selected
				let mut depends = Vec::new();
				let mut parents_ok = true;
				for input in entry.tx.vin() {
					if let Some(&parent_idx) = selected_index.get(&input.prev_output.txid) {
						depends.push(parent_idx);
					} else if self.txs.contains_key(&input.prev_output.txid) {
						// Parent is in mempool but not yet selected -- defer
						parents_ok = false;
						break;
					}
					// If not in mempool, the input is from confirmed UTXO -- no dependency
				}

				if !parents_ok {
					deferred.push(entry);
					continue;
				}

				total = next;
				let txid = entry.tx.txid();
				// 1-based index per BIP 22
				selected_index.insert(txid, result.len().saturating_add(1));
				result.push(SelectedEntry { entry, depends });
				made_progress = true;
			}

			if !made_progress || deferred.is_empty() {
				break;
			}
			pending = deferred;
		}

		result
	}

	/// Returns a statistics snapshot for TUI display
	pub fn get_stats(&self) -> MempoolStats {
		if self.txs.is_empty() {
			return MempoolStats::default();
		}

		let mut fee_rates: Vec<f64> = self.txs.values().map(|e| e.fee_rate).collect();
		fee_rates.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));

		let total_fees: u64 = self.txs.values().map(|e| e.fee).sum();

		let median_fee_rate = if fee_rates.len().is_multiple_of(2) {
			let mid = fee_rates.len() / 2;
			// mid >= 1 and mid < len because len >= 2 (non-empty by early return) and even
			#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
			Some(f64::midpoint(fee_rates[mid - 1], fee_rates[mid]))
		} else {
			fee_rates.get(fee_rates.len() / 2).copied()
		};

		MempoolStats {
			count: self.txs.len(),
			total_size: self.total_size,
			min_fee_rate: fee_rates.first().copied(),
			median_fee_rate,
			max_fee_rate: fee_rates.last().copied(),
			total_fees,
		}
	}

	/// Returns a snapshot of recent mempool entries for TUI display
	///
	/// Returns up to `limit` entries sorted by most recently added first
	pub fn recent_entries(&self, limit: usize) -> Vec<RecentTxEntry> {
		let mut entries: Vec<_> = self
			.txs
			.iter()
			.map(|(txid, e)| RecentTxEntry {
				txid: *txid,
				size: e.size,
				fee_rate: e.fee_rate,
				num_inputs: e.tx.vin().len(),
				num_outputs: e.tx.vout().len(),
				age: e.added_at.elapsed(),
			})
			.collect();
		entries.sort_by(|a, b| a.age.cmp(&b.age));
		entries.truncate(limit);
		entries
	}
}

/// A transaction selected for a block template, with dependency indices
pub struct SelectedEntry<'a> {
	/// The mempool entry
	pub entry: &'a MempoolEntry,
	/// 1-based indices into the template's transaction list for parent txs
	/// that must appear before this one (BIP 22 `depends` field)
	pub depends: Vec<usize>,
}

/// A snapshot of a mempool entry for TUI display
pub struct RecentTxEntry {
	/// Transaction ID
	pub txid: Hash256,
	/// Serialized size in bytes
	pub size: usize,
	/// Fee rate in base units per byte
	pub fee_rate: f64,
	/// Number of inputs
	pub num_inputs: usize,
	/// Number of outputs
	pub num_outputs: usize,
	/// Time since added to mempool
	pub age: std::time::Duration,
}
