// SPDX-License-Identifier: Apache-2.0

//! UTXO set management and block connection/disconnection

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Context, Result};
use parking_lot::RwLock;
use rayon::prelude::*;
use redb::{Database, Durability, ReadableDatabase, ReadableTable, Table, TableDefinition};
use tracing::{debug, info};

use crate::bmf::Bmf;
use crate::consensus::ConsensusProfile;
use crate::consensus::fee::{
	BaseFees, BlockUsage, DimensionLimits, compute_tx_fees, next_base_fees, validate_fee_caps,
};
use crate::filter::{block_filter_elements, filter_hash, gcs_build, siphash_key_from_prev_hash};
use crate::muhash::MuHash;
use crate::types::block::{Block, BlockHeader};
use crate::types::hash::{HASH_LEN, Hash256};
use crate::types::transaction::{OutPoint, Transaction};
use crate::types::utxo_commitment::serialize_utxo_leaf;

use self::coin::Coin;
use self::undo::{BlockUndo, TxUndo};
use self::undo_store::{UNDO_INDEX, UndoStore};

pub mod coin;
pub mod undo;
pub mod undo_store;

/// UTXO set table: outpoint (txid 32 bytes + index 4 bytes) -> serialized Coin
pub const UTXO_SET: TableDefinition<&[u8; 36], &[u8]> = TableDefinition::new("utxos");

/// Metadata table for chain tip and other state
const META: TableDefinition<&str, &[u8]> = TableDefinition::new("meta");

/// Transaction index: txid (32 bytes) -> block hash (32 bytes) that contains it
pub const TX_INDEX: TableDefinition<&[u8; 32], &[u8; 32]> = TableDefinition::new("tx_index");

/// Per-block fee data: height -> serialized `BaseFees` (24 bytes) + `BlockUsage` (24 bytes)
const BLOCK_FEES: TableDefinition<'static, u32, &[u8]> = TableDefinition::new("block_fees");

/// Number of confirmations required before a coinbase output can be spent
pub const COINBASE_MATURITY: u32 = 100;

/// Key for the chain tip hash in the META table
const TIP_KEY: &str = "tip";

/// Key for the chain tip height in the META table
const TIP_HEIGHT_KEY: &str = "tip_height";

/// Key for the `MuHash` accumulator state in the META table (384 bytes)
const MUHASH_STATE_KEY: &str = "muhash_state";

/// Expected byte length of a serialized `MuHash` state (3072 bits)
const MUHASH_STATE_LEN: usize = 384;

/// Key for the BMF accumulator state in the META table
const BMF_STATE_KEY: &str = "bmf_state";

/// Per-height BMF state snapshots for disconnect support.
/// Hash is one-way so BMF can't be rewound -- snapshots are
/// restored instead
const BMF_SNAPSHOTS: TableDefinition<'static, u32, &[u8]> = TableDefinition::new("bmf_snapshots");

/// Number of BMF snapshots to keep beyond the current height.
/// Must be >= `MAX_REORG_DEPTH` (1000) so snapshots are always
/// available for any valid disconnect sequence
const BMF_SNAPSHOT_RETENTION: u32 = 1_000;

/// Per-block compact filter storage for light client serving
const BLOCK_FILTERS: TableDefinition<'static, u32, &[u8]> = TableDefinition::new("block_filters");
/// Block hash -> height index for filter lookup by hash.
/// The actual filter data lives in `BLOCK_FILTERS` (by height) to avoid duplication
const BLOCK_FILTERS_BY_HASH: TableDefinition<'static, &[u8; 32], u32> = TableDefinition::new("block_filters_by_hash");

/// Deserializes a `MuHash` state from a raw database value, validating length
fn muhash_from_db(value: &[u8]) -> Result<MuHash> {
	anyhow::ensure!(
		value.len() == MUHASH_STATE_LEN,
		"corrupted muhash_state: expected {MUHASH_STATE_LEN} bytes, got {}",
		value.len()
	);
	let mut arr = [0u8; MUHASH_STATE_LEN];
	arr.copy_from_slice(value);
	Ok(MuHash::from_bytes(&arr))
}

/// Deserializes BMF state from a raw database value
fn bmf_from_db(value: &[u8]) -> Result<Bmf> {
	Bmf::from_bytes(value).ok_or_else(|| anyhow::anyhow!("corrupted bmf_state: {} bytes", value.len()))
}

/// Manages the UTXO set and block connection/disconnection
///
/// Owns the redb Database shared between the UTXO set tables and the
/// undo index. Provides `connect_block` and `disconnect_block` for
/// applying and reverting blocks against the UTXO set
pub struct ChainState {
	db: Database,
	undo_store: UndoStore,
	/// Current chain tip hash and height, updated atomically
	tip: RwLock<(Hash256, u32)>,
	/// Blocks at or below this height skip script verification
	script_verify_height: u32,
	/// Consensus rules for subsidy and script verification
	profile: Arc<ConsensusProfile>,
	/// When true, write transactions use `Durability::None` to skip fsync.
	/// Caller must periodically call `flush_db()` for crash safety
	ibd: AtomicBool,
}

/// Formats a base-unit value as a coin string (e.g. 50.00000000)
#[allow(clippy::arithmetic_side_effects)] // modulo by a non-zero constant
fn format_coins(base_units: i64) -> String {
	const COIN: i64 = 100_000_000;
	let whole = base_units / COIN;
	let frac = (base_units % COIN).unsigned_abs();
	format!("{whole}.{frac:08}")
}

/// Converts an outpoint to a 36-byte key for the UTXO table
fn outpoint_to_key(outpoint: &OutPoint) -> [u8; 36] {
	let mut key = [0u8; 36];
	#[allow(clippy::indexing_slicing)] // constant range on fixed-size 36-byte array
	key[..32].copy_from_slice(outpoint.txid.as_bytes());
	#[allow(clippy::indexing_slicing)] // constant range on fixed-size 36-byte array
	key[32..36].copy_from_slice(&outpoint.index.to_le_bytes());
	key
}

/// Returns true if a script is provably unspendable and should not enter the UTXO set
///
/// Excludes:
/// - `OP_RETURN` outputs (0x6a prefix)
/// - `OP_FALSE OP_RETURN` outputs (0x00 0x6a prefix)
/// - Scripts exceeding the 10KB limit
///
/// These are filtered at both insertion and removal time so they never
/// appear in the UTXO table or the UTXO commitment hash.
///
/// Note: other exotic unspendable patterns (e.g. `OP_FALSE` alone) are not
/// filtered here -- only the two standard data-carrier forms above. This is
/// intentional: non-standard scripts that happen to be unspendable are rare,
/// and treating them as spendable is consensus-safe since all nodes agree
const fn is_unspendable(script_pubkey: &[u8]) -> bool {
	if script_pubkey.len() > 10_000 {
		return true;
	}
	matches!(
		script_pubkey,
		[0x6a, ..]          // OP_RETURN ...
		| [0x00, 0x6a, ..] // OP_FALSE OP_RETURN ...
	)
}

/// Inserts transaction outputs into the UTXO table
///
/// Skips provably unspendable outputs (`OP_RETURN`, oversized scripts) so they
/// never enter the UTXO set or the commitment hash
fn insert_outputs(
	utxo_table: &mut Table<&[u8; 36], &[u8]>,
	muhash: &mut MuHash,
	txid: &Hash256,
	outputs: &[crate::types::transaction::TxOut],
	height: u32,
	is_coinbase: bool,
) -> Result<()> {
	for (vout_idx, output) in outputs.iter().enumerate() {
		if is_unspendable(&output.script_pubkey) {
			continue;
		}
		let outpoint = OutPoint {
			txid: *txid,
			#[allow(clippy::cast_possible_truncation)] // vout index fits u32
			index: vout_idx as u32,
		};
		let leaf = serialize_utxo_leaf(
			txid.as_bytes(),
			outpoint.index,
			height,
			is_coinbase,
			output.value,
			&output.script_pubkey,
		);
		muhash.insert(&leaf);
		let coin = Coin {
			tx_out: output.clone(),
			height,
			is_coinbase,
		};
		let key = outpoint_to_key(&outpoint);
		let coin_bytes = coin.to_bytes();
		utxo_table
			.insert(&key, coin_bytes.as_slice())
			.context("failed to insert utxo")?;
	}
	Ok(())
}

/// Serializes base fees and block usage to 48 bytes for storage
#[allow(clippy::indexing_slicing)] // fixed-size array, constant ranges
fn serialize_block_fees(base: &BaseFees, usage: &BlockUsage) -> [u8; 48] {
	let mut buf = [0u8; 48];
	buf[0..8].copy_from_slice(&base.bandwidth.to_le_bytes());
	buf[8..16].copy_from_slice(&base.storage.to_le_bytes());
	buf[16..24].copy_from_slice(&base.cpu.to_le_bytes());
	buf[24..32].copy_from_slice(&usage.bandwidth.to_le_bytes());
	buf[32..40].copy_from_slice(&usage.storage.to_le_bytes());
	buf[40..48].copy_from_slice(&usage.cpu.to_le_bytes());
	buf
}

/// Deserializes base fees and block usage from stored bytes
#[allow(clippy::indexing_slicing)] // length checked, constant ranges
fn deserialize_block_fees(data: &[u8]) -> Result<(BaseFees, BlockUsage)> {
	anyhow::ensure!(
		data.len() == 48,
		"block_fees entry must be 48 bytes, got {}",
		data.len()
	);
	let base = BaseFees {
		bandwidth: u64::from_le_bytes(data[0..8].try_into()?),
		storage: u64::from_le_bytes(data[8..16].try_into()?),
		cpu: u64::from_le_bytes(data[16..24].try_into()?),
	};
	let usage = BlockUsage {
		bandwidth: u64::from_le_bytes(data[24..32].try_into()?),
		storage: u64::from_le_bytes(data[32..40].try_into()?),
		cpu: u64::from_le_bytes(data[40..48].try_into()?),
	};
	Ok((base, usage))
}

impl ChainState {
	/// Opens or creates a chain state database at the given data directory
	///
	/// Creates the redb Database at `datadir/chainstate.redb` with all
	/// required tables (`UTXO_SET`, `META`, `UNDO_INDEX`). Loads the current
	/// tip from the META table. A fresh database is seeded with the genesis
	/// block hash at height 0 so that block 1 can connect via `prev_hash`
	#[allow(clippy::missing_panics_doc)] // unwrap is after a length check, can't panic
	pub fn open(datadir: &Path, script_verify_height: u32, profile: Arc<ConsensusProfile>) -> Result<Self> {
		let db_path = datadir.join("chainstate.redb");
		// 256 MiB cache for the UTXO B-tree
		let db = crate::storage::open_or_recreate_db_with_cache(&db_path, Some(256 * 1024 * 1024))?;

		// Ensure all tables exist
		let txn = db
			.begin_write()
			.context("failed to begin write txn for table creation")?;
		{
			let _t = txn.open_table(UTXO_SET).context("failed to open utxos table")?;
			let _t = txn.open_table(META).context("failed to open meta table")?;
			let _t = txn.open_table(UNDO_INDEX).context("failed to open undo_index table")?;
			let _t = txn.open_table(TX_INDEX).context("failed to open tx_index table")?;
			let _t = txn.open_table(BLOCK_FEES).context("failed to open block_fees table")?;
			let _t = txn
				.open_table(BLOCK_FILTERS)
				.context("failed to open block_filters table")?;
			let _t = txn
				.open_table(BLOCK_FILTERS_BY_HASH)
				.context("failed to open block_filters_by_hash table")?;
		}
		txn.commit().context("failed to commit table creation")?;

		// Load tip and tip_height from META, or seed with genesis if fresh
		let (tip, tip_height) = {
			let txn = db.begin_read().context("failed to begin read txn for tip load")?;
			let table = txn.open_table(META).context("failed to open meta table for tip load")?;

			let stored_tip = table
				.get(TIP_KEY)
				.context("failed to read tip from meta")?;

			if let Some(guard) = stored_tip {
				let bytes = guard.value();
				let arr: [u8; HASH_LEN] = bytes
					.try_into()
					.map_err(|_| anyhow::anyhow!("corrupted tip in meta: expected {HASH_LEN} bytes, got {}", bytes.len()))?;
				let tip = Hash256::from_bytes(arr);

				let tip_height = table
					.get(TIP_HEIGHT_KEY)
					.context("failed to read tip_height from meta")?
					.map_or(0u32, |guard| {
						let bytes = guard.value();
						let Ok(arr): Result<[u8; 4], _> = bytes.try_into() else {
							return 0;
						};
						u32::from_le_bytes(arr)
					});

				(tip, tip_height)
			} else {
				// Fresh database -- seed with genesis block hash so block 1
				// can connect via prev_hash
				drop(table);
				drop(txn);

				let genesis_hash = crate::consensus::params::genesis_block().header.block_hash();
				let wtxn = db.begin_write().context("failed to begin write txn for genesis seed")?;
				{
					let mut meta = wtxn.open_table(META).context("failed to open meta for genesis seed")?;
					meta.insert(TIP_KEY, genesis_hash.as_bytes().as_slice())
						.context("failed to write genesis tip")?;
					meta.insert(TIP_HEIGHT_KEY, 0u32.to_le_bytes().as_slice())
						.context("failed to write genesis tip_height")?;
				}
				wtxn.commit().context("failed to commit genesis seed")?;
				info!(genesis_hash = %genesis_hash, "seeded fresh chainstate with genesis block");

				(genesis_hash, 0)
			}
		};

		let undo_store = UndoStore::open(datadir, &db).context("failed to open undo store")?;

		info!(tip = %tip, tip_height, "chainstate database ready");

		Ok(Self {
			db,
			undo_store,
			tip: RwLock::new((tip, tip_height)),
			script_verify_height,
			profile,
			ibd: AtomicBool::new(false),
		})
	}

	/// Returns the current chain tip hash
	pub fn tip(&self) -> Hash256 {
		self.tip.read().0
	}

	/// Returns the current chain tip height
	pub fn tip_height(&self) -> u32 {
		self.tip.read().1
	}

	/// Returns the height at which post-fork V2 consensus activates
	pub fn fork_height(&self) -> u32 {
		self.profile.fork_height
	}

	/// Fsyncs the undo flat file to ensure data is durable on disk
	pub fn fsync_undo(&self) -> Result<()> {
		self.undo_store.fsync()
	}

	/// Enables or disables IBD (initial block download) mode
	///
	/// When enabled, `connect_block` uses `Durability::None` to skip
	/// per-commit fsync. Caller must call `flush_db()` periodically
	/// to make accumulated writes durable
	pub fn set_ibd(&self, ibd: bool) {
		self.ibd.store(ibd, Ordering::Relaxed);
	}

	/// Returns whether IBD mode is currently active
	pub fn is_ibd(&self) -> bool {
		self.ibd.load(Ordering::Relaxed)
	}

	/// Forces a durable write to the chainstate database
	///
	/// Opens and commits a no-op transaction with `Durability::Immediate`,
	/// which flushes all prior `Durability::None` commits to disk
	pub fn flush_db(&self) -> Result<()> {
		let txn = self.db.begin_write().context("failed to begin durable flush txn")?;
		txn.commit().context("failed to commit durable flush")
	}

	/// Returns the base fees for the next block (tip + 1)
	///
	/// At `fork_height`: returns initial (1,1,1).
	/// Post-fork: derives from the tip block's usage and fees.
	/// Pre-fork: returns None
	pub fn current_base_fees(&self) -> Result<Option<BaseFees>> {
		let height = self.tip_height().saturating_add(1);
		if height < self.profile.fork_height {
			return Ok(None);
		}
		if height == self.profile.fork_height {
			return Ok(Some(BaseFees::initial()));
		}
		// Read parent block's fees and usage
		let read_txn = self.db.begin_read().context("begin read for base fees")?;
		let table = read_txn.open_table(BLOCK_FEES).context("open block_fees table")?;
		let guard = table
			.get(self.tip_height())?
			.ok_or_else(|| anyhow::anyhow!("missing block_fees entry for tip height {}", self.tip_height()))?;
		let (parent_base, parent_usage) = deserialize_block_fees(guard.value())?;
		let limits = DimensionLimits::v2_genesis();
		Ok(Some(next_base_fees(&parent_base, &parent_usage, &limits)))
	}

	/// Returns a reference to the underlying database
	///
	/// Exposed for testing purposes
	pub const fn database(&self) -> &Database {
		&self.db
	}

	/// Connects a block to the chain, updating the UTXO set
	///
	/// For each transaction: spends inputs (removing from UTXO set and
	/// recording undo data), validates coinbase maturity and value bounds,
	/// and adds outputs to the UTXO set. Updates the chain tip on success
	#[allow(clippy::too_many_lines)] // sequential validation steps, splitting would hurt readability
	pub fn connect_block(&self, block: &Block, height: u32, block_hash: &Hash256) -> Result<()> {
		self.connect_blocks(&[(block, height, block_hash)])
	}

	/// Connects a batch of blocks to the chainstate in a single redb transaction
	///
	/// Each block's UTXO changes are visible to subsequent blocks in the
	/// batch (same open table). Undo data is written to flat files per-block
	/// but the undo index and META tip update happen in the shared transaction.
	/// One commit at the end amortizes redb's WAL overhead across the batch
	#[allow(clippy::too_many_lines)] // sequential validation steps, splitting would hurt readability
	pub fn connect_blocks(&self, blocks: &[(&Block, u32, &Hash256)]) -> Result<()> {
		if blocks.is_empty() {
			return Ok(());
		}

		let mut expected_height = self.tip.read().1.saturating_add(1);
		let expected_prev_hash = self.tip.read().0;
		let mut previous_hash = expected_prev_hash;
		for &(block, height, block_hash) in blocks {
			if height != expected_height {
				anyhow::bail!("connect_blocks: expected height {expected_height} but got {height}");
			}
			anyhow::ensure!(
				block.header.prev_hash() == previous_hash,
				"connect_blocks: block at height {height} does not connect to expected prev_hash {previous_hash}"
			);
			let computed_hash = block.header.block_hash();
			anyhow::ensure!(
				computed_hash == *block_hash,
				"connect_blocks: supplied block hash {block_hash} does not match header hash {computed_hash} at height {height}"
			);
			anyhow::ensure!(
				!block.transactions.is_empty(),
				"block at height {height} has no transactions (missing coinbase)"
			);
			expected_height = height.saturating_add(1);
			previous_hash = *block_hash;
		}

		let t_start = std::time::Instant::now();

		let mut txn = self
			.db
			.begin_write()
			.context("failed to begin write txn for connect_blocks")?;
		if self.ibd.load(Ordering::Relaxed) {
			txn.set_durability(Durability::None)
				.context("failed to set durability to None")?;
		}

		let mut last_hash = Hash256::ZERO;
		let mut last_height = 0u32;

		// Tracks (height, block_usage, base_fees) for post-fork blocks
		let mut block_usages: Vec<(u32, BlockUsage, BaseFees)> = Vec::new();

		let mut muhash = {
			let meta_table = txn.open_table(META).context("open META for muhash read")?;
			match meta_table.get(MUHASH_STATE_KEY)? {
				Some(guard) => muhash_from_db(guard.value())?,
				None => MuHash::new(),
			}
		};

		let mut bmf = {
			let meta_table = txn.open_table(META).context("open META for bmf read")?;
			match meta_table.get(BMF_STATE_KEY)? {
				Some(guard) => bmf_from_db(guard.value())?,
				None => Bmf::new(),
			}
		};

		{
			let mut utxo_table = txn.open_table(UTXO_SET).context("failed to open utxos table")?;
			let mut undo_table = txn.open_table(UNDO_INDEX).context("failed to open undo_index table")?;
			let mut tx_idx_table = txn.open_table(TX_INDEX).context("failed to open tx_index table")?;
			let mut fees_table = txn.open_table(BLOCK_FEES).context("open block_fees for read/write")?;
			let mut bmf_table = txn.open_table(BMF_SNAPSHOTS).context("open bmf_snapshots")?;
			let mut filter_table = txn.open_table(BLOCK_FILTERS).context("open block_filters")?;
			let mut filter_hash_table = txn
				.open_table(BLOCK_FILTERS_BY_HASH)
				.context("open block_filters_by_hash")?;

			for &(block, height, block_hash) in blocks {
				// Compute base fees for this block (needed before process_block)
				let base_fees = if height < self.profile.fork_height {
					None
				} else if height == self.profile.fork_height {
					Some(BaseFees::initial())
				} else if let Some(prev) = block_usages.last() {
					// Derive from previous block in this batch
					Some(next_base_fees(&prev.2, &prev.1, &DimensionLimits::v2_genesis()))
				} else {
					// First post-fork block in batch, read parent from table
					let parent_guard = fees_table.get(height.saturating_sub(1))?.ok_or_else(|| {
						anyhow::anyhow!("missing block_fees for parent height {}", height.saturating_sub(1))
					})?;
					let (parent_base, parent_usage) = deserialize_block_fees(parent_guard.value())?;
					drop(parent_guard);
					Some(next_base_fees(
						&parent_base,
						&parent_usage,
						&DimensionLimits::v2_genesis(),
					))
				};

				// V1 blocks are not allowed at or after the fork height
				if height >= self.profile.fork_height {
					anyhow::ensure!(
						matches!(block.header, BlockHeader::V2(_)),
						"V1 block at height {height} is not allowed at or after fork height {}",
						self.profile.fork_height
					);
				}

				// Verify UTXO commitment for V2 blocks (pre-state: before this block's txs)
				if let BlockHeader::V2(ref v2h) = block.header {
					let computed = muhash.commitment();
					anyhow::ensure!(
						computed == v2h.hash_utxo_commitment,
						"UTXO commitment mismatch at height {height}: \
						 header={}, computed={}",
						v2h.hash_utxo_commitment,
						computed
					);
				}

				// Verify history root for V2 blocks (pre-state)
				if let BlockHeader::V2(ref v2h) = block.header {
					let computed_history = bmf.root();
					anyhow::ensure!(
						computed_history == v2h.hash_history_root,
						"history root mismatch at height {height}: \
						 header={}, computed={}",
						v2h.hash_history_root,
						computed_history
					);
				}

				let (block_undo, block_usage) = self.process_block(
					&mut utxo_table,
					&mut undo_table,
					&mut muhash,
					block,
					height,
					block_hash,
					base_fees.as_ref(),
				)?;

				if let Some(bf) = base_fees {
					// Store fee data immediately so subsequent blocks in the batch can read it
					let data = serialize_block_fees(&bf, &block_usage);
					fees_table.insert(height, data.as_slice()).context("store block fees")?;
					block_usages.push((height, block_usage, bf));
				}

				// Index all transactions in this block
				for tx in &block.transactions {
					tx_idx_table
						.insert(tx.txid().as_bytes(), block_hash.as_bytes())
						.context("failed to insert tx_index entry")?;
				}

				// Validate and store compact block filter for V2 blocks.
				// Must happen after process_block because the filter includes
				// spent scriptPubKeys from the undo data.
				// BlockUndo.tx_undos excludes the coinbase (it has no real
				// inputs), so every entry here is a non-coinbase spend
				if let BlockHeader::V2(ref v2h) = block.header {
					debug_assert_eq!(
						block_undo.tx_undos.len(),
						block.transactions.len().saturating_sub(1),
						"tx_undos should have one entry per non-coinbase tx"
					);
					let spent_scripts: Vec<Vec<u8>> = block_undo
						.tx_undos
						.iter()
						.flat_map(|tu| tu.spent_outputs.iter().map(|c| c.tx_out.script_pubkey.clone()))
						.collect();
					let sip_key = siphash_key_from_prev_hash(&block.header.prev_hash());
					let (elements, n) = block_filter_elements(block, &spent_scripts);
					let filter_bytes = gcs_build(&elements, sip_key);
					let computed = filter_hash(n, &filter_bytes);
					anyhow::ensure!(
						computed == v2h.hash_filter_root,
						"filter root mismatch at height {height}: \
						 header={}, computed={}",
						v2h.hash_filter_root,
						computed
					);

					// Store N || filter_bytes for light client serving
					#[allow(clippy::arithmetic_side_effects)] // 4 + filter_bytes.len() cannot overflow usize
					let mut stored = Vec::with_capacity(4 + filter_bytes.len());
					stored.extend_from_slice(&n.to_le_bytes());
					stored.extend_from_slice(&filter_bytes);
					filter_table
						.insert(height, stored.as_slice())
						.context("store block filter")?;
					filter_hash_table
						.insert(block_hash.as_bytes(), height)
						.context("store block filter by hash")?;
				}

				if !block_undo.tx_undos.is_empty() {
					let loc = self
						.undo_store
						.store_undo_to_file(block_hash, &block_undo)
						.context("failed to write block undo data to flat file")?;
					undo_table
						.insert(&loc.hash, (loc.file_number, loc.offset, loc.size))
						.context("failed to insert undo index entry")?;
				}

				// Extend BMF with this block's hash (post-validation).
				// Uses the already-computed block_hash to avoid redundant hashing
				// and ensure the BMF commits to the same hash the rest of the
				// system uses as "the block hash"
				if matches!(block.header, BlockHeader::V2(_)) {
					bmf.extend(*block_hash)?;

					// Defense-in-depth: BMF leaf count must track post-fork block count.
					// If this fires, a V1 block slipped past fork_height enforcement
					#[allow(clippy::arithmetic_side_effects)]
					// height >= fork_height guaranteed by V1 block rejection above
					{
						debug_assert_eq!(
							bmf.leaf_count(),
							height - self.profile.fork_height + 1,
							"BMF leaf count desynced from chain height"
						);
					}

					bmf_table
						.insert(height, bmf.to_bytes().as_slice())
						.context("store BMF snapshot")?;

					// Prune old snapshots beyond the retention window
					if let Some(prune_height) = height.checked_sub(BMF_SNAPSHOT_RETENTION + 1)
						&& prune_height >= self.profile.fork_height
					{
						bmf_table.remove(prune_height).context("prune old BMF snapshot")?;
					}
				}

				last_hash = *block_hash;
				last_height = height;
			}
		}

		// Update tip once for the final block in the batch
		{
			let mut meta_table = txn
				.open_table(META)
				.context("failed to open meta table for tip update")?;
			meta_table
				.insert(TIP_KEY, last_hash.as_bytes().as_slice())
				.context("failed to update chain tip")?;
			meta_table
				.insert(TIP_HEIGHT_KEY, last_height.to_le_bytes().as_slice())
				.context("failed to update chain tip height")?;
			meta_table
				.insert(MUHASH_STATE_KEY, muhash.to_bytes().as_slice())
				.context("failed to update MuHash state")?;
			meta_table
				.insert(BMF_STATE_KEY, bmf.to_bytes().as_slice())
				.context("failed to update BMF state")?;
		}

		let t_pre_commit = t_start.elapsed();
		txn.commit().context("failed to commit connect_blocks")?;
		let t_total = t_start.elapsed();

		*self.tip.write() = (last_hash, last_height);

		if blocks.len() > 1 {
			#[allow(clippy::arithmetic_side_effects)] // monotonic timing
			let commit_us = t_total.as_micros() - t_pre_commit.as_micros();
			debug!(
				count = blocks.len(),
				tip = last_height,
				total_ms = t_total.as_millis(),
				commit_ms = commit_us / 1000,
				"batch connect_blocks"
			);
		}

		Ok(())
	}

	/// Processes a single block's UTXO changes within an open transaction
	///
	/// Spends inputs, inserts outputs, verifies scripts and coinbase value.
	/// Returns the undo data for the block. The caller is responsible for
	/// persisting the undo data and committing the transaction
	#[allow(clippy::too_many_lines)] // sequential validation, splitting obscures the flow
	#[allow(clippy::too_many_arguments)] // muhash threaded through from connect_blocks
	fn process_block(
		&self,
		utxo_table: &mut Table<&[u8; 36], &[u8]>,
		_undo_table: &mut Table<&[u8; HASH_LEN], (u16, u32, u32)>,
		muhash: &mut MuHash,
		block: &Block,
		height: u32,
		block_hash: &Hash256,
		base_fees: Option<&BaseFees>,
	) -> Result<(BlockUndo, BlockUsage)> {
		let mut block_undo = BlockUndo { tx_undos: Vec::new() };
		let mut total_fees: i64 = 0;
		let mut total_inputs: usize = 0;
		let mut total_outputs: usize = 0;
		let mut total_input_value: i64 = 0;
		let mut total_output_value: i64 = 0;
		let mut scripts_verified: usize = 0;
		let mut block_usage = BlockUsage::default();
		let mut total_fee_miner: i64 = 0;
		let is_post_fork = height >= self.profile.fork_height;

		for tx in &block.transactions {
			let txid = tx.txid();

			if is_post_fork && !matches!(tx, Transaction::V2(_)) {
				anyhow::bail!("post-fork block contains non-v2 transaction {txid}");
			}

			if tx.is_coinbase() {
				insert_outputs(utxo_table, muhash, &txid, tx.vout(), height, true)?;
				total_outputs = total_outputs.saturating_add(tx.vout().len());
				for output in tx.vout() {
					total_output_value = total_output_value.saturating_add(output.value);
				}
			} else {
				anyhow::ensure!(!tx.vin().is_empty(), "non-coinbase transaction {txid} has no inputs");

				let mut tx_undo = TxUndo {
					spent_outputs: Vec::with_capacity(tx.vin().len()),
				};
				let mut input_sum: i64 = 0;

				for input in tx.vin() {
					let key = outpoint_to_key(&input.prev_output);
					let coin_guard = utxo_table.get(&key).context("failed to look up utxo")?.ok_or_else(|| {
						anyhow::anyhow!(
							"input references missing utxo: {}:{}",
							input.prev_output.txid,
							input.prev_output.index
						)
					})?;

					let coin = Coin::from_bytes(coin_guard.value()).context("failed to deserialize utxo coin")?;
					drop(coin_guard);

					if coin.is_coinbase {
						let confirmations = height.saturating_sub(coin.height);
						if confirmations < COINBASE_MATURITY {
							anyhow::bail!(
								"coinbase output not mature: {confirmations} confirmations, need {COINBASE_MATURITY}"
							);
						}
					}

					input_sum = input_sum
						.checked_add(coin.tx_out.value)
						.ok_or_else(|| anyhow::anyhow!("input value sum overflow"))?;

					let leaf = serialize_utxo_leaf(
						input.prev_output.txid.as_bytes(),
						input.prev_output.index,
						coin.height,
						coin.is_coinbase,
						coin.tx_out.value,
						&coin.tx_out.script_pubkey,
					);
					muhash.remove(&leaf);
					tx_undo.spent_outputs.push(coin);
					utxo_table.remove(&key).context("failed to remove spent utxo")?;
				}

				// Validate data inputs exist in the UTXO set (read-only, not consumed)
				if is_post_fork {
					for (di_idx, di) in tx.data_inputs().iter().enumerate() {
						let key = outpoint_to_key(di);
						if utxo_table
							.get(&key)
							.context("failed to look up data input utxo")?
							.is_none()
						{
							anyhow::bail!("data input {di_idx} references missing utxo: {}:{}", di.txid, di.index);
						}
					}
				}

				// V2 timelock enforcement (after UTXO lookups, before script verification)
				if is_post_fork {
					// V2 only supports height-based locks; reject time-based locktimes
					if tx.locktime() >= i0coin_consensus::types::transaction::LOCKTIME_THRESHOLD {
						anyhow::bail!(
							"transaction {txid} has time-based locktime {} (must be < {})",
							tx.locktime(),
							i0coin_consensus::types::transaction::LOCKTIME_THRESHOLD
						);
					}

					// nLockTime: if any input has sequence != 0xFFFFFFFF, locktime is active
					if tx.is_locktime_active() && height < tx.locktime() {
						anyhow::bail!(
							"transaction {txid} has locktime {} but block height is {}",
							tx.locktime(),
							height
						);
					}

					// Per-input sequence locks
					for (input_idx, input) in tx.vin().iter().enumerate() {
						if input.is_sequence_lock_disabled() {
							continue;
						}
						if input.has_reserved_sequence_bits() {
							anyhow::bail!(
								"input {input_idx} of tx {txid} has reserved sequence bits set: 0x{:08x}",
								input.sequence
							);
						}
						let required = input.relative_lock_height();
						let coin = tx_undo
							.spent_outputs
							.get(input_idx)
							.context("spent_outputs index out of range in sequence lock check")?;
						let coin_height = coin.height;
						let depth = height.saturating_sub(coin_height);
						if depth < required {
							anyhow::bail!(
								"sequence lock not satisfied for input {input_idx} of tx {txid}: \
								 depth {depth} < required {required}"
							);
						}
					}
				}

				let mut tx_cpu: u64 = 0;
				let scripts_actually_verified = height > self.script_verify_height;

				if scripts_actually_verified {
					let txid_display = txid;
					let spent_tx_outs: Vec<_> = tx_undo.spent_outputs.iter().map(|c| c.tx_out.clone()).collect();
					if is_post_fork {
						// Post-fork: collect CPU costs via verify_script_with_cost
						let input_costs: Vec<u64> = tx_undo
							.spent_outputs
							.par_iter()
							.enumerate()
							.map(|(input_idx, coin)| {
								#[allow(clippy::indexing_slicing)] // spent_outputs has exactly vin().len() entries
								self.profile
									.script_config
									.verify_script_with_cost(
										&tx.vin()[input_idx].script_sig,
										&coin.tx_out.script_pubkey,
										tx,
										input_idx,
										&spent_tx_outs,
										height,
									)
									.map_err(|e| {
										anyhow::anyhow!(
											"script verification failed for input {input_idx} of tx {txid_display}: {e}"
										)
									})
							})
							.collect::<Result<Vec<u64>>>()?;
						tx_cpu = input_costs.iter().sum();
						block_usage.cpu = block_usage.cpu.saturating_add(tx_cpu);
					} else {
						// Pre-fork: original path, no cost tracking
						tx_undo
							.spent_outputs
							.par_iter()
							.enumerate()
							.try_for_each(|(input_idx, coin)| {
								#[allow(clippy::indexing_slicing)] // spent_outputs has exactly vin().len() entries
								self.profile
									.script_config
									.verify_script(
										&tx.vin()[input_idx].script_sig,
										&coin.tx_out.script_pubkey,
										tx,
										input_idx,
										&spent_tx_outs,
										height,
									)
									.map_err(|e| {
										anyhow::anyhow!(
											"script verification failed for input {input_idx} of tx {txid_display}: {e}"
										)
									})
							})?;
					}
					scripts_verified = scripts_verified.saturating_add(tx.vin().len());
				}

				let mut output_sum: i64 = 0;
				for output in tx.vout() {
					output_sum = output_sum
						.checked_add(output.value)
						.ok_or_else(|| anyhow::anyhow!("output value sum overflow"))?;
				}

				total_inputs = total_inputs.saturating_add(tx.vin().len());
				total_outputs = total_outputs.saturating_add(tx.vout().len());
				total_input_value = total_input_value.saturating_add(input_sum);
				total_output_value = total_output_value.saturating_add(output_sum);

				if output_sum > input_sum {
					anyhow::bail!("tx {txid} outputs ({output_sum}) exceed inputs ({input_sum})");
				}

				#[allow(clippy::arithmetic_side_effects)] // verified output_sum <= input_sum
				let fee = input_sum - output_sum;
				total_fees = total_fees
					.checked_add(fee)
					.ok_or_else(|| anyhow::anyhow!("total fee overflow"))?;

				if is_post_fork {
					// Bandwidth: serialized tx size (cached to avoid double serialization)
					let tx_bytes_len = tx.to_bytes().len() as u64;
					block_usage.bandwidth = block_usage.bandwidth.saturating_add(tx_bytes_len);

					// Storage: max(0, outputs_created - inputs_spent)
					let vout_count = tx.vout().len();
					let vin_count = tx.vin().len();
					let storage_delta = vout_count.saturating_sub(vin_count) as u64;
					block_usage.storage = block_usage.storage.saturating_add(storage_delta);

					// Compute fee_miner for post-fork
					if let Some(base) = base_fees {
						let (max_bw, max_st, max_cpu, priority_fee_rate) = match tx {
							Transaction::V2(v2) => (
								v2.max_fee_bandwidth,
								v2.max_fee_storage,
								v2.max_fee_cpu,
								v2.priority_fee_rate,
							),
							Transaction::V1(_) => anyhow::bail!("post-fork V1 transaction reached fee accounting"),
						};

						if !validate_fee_caps(max_bw, max_st, max_cpu, base) {
							anyhow::bail!("tx {txid} fee caps below current base fees");
						}

						let miner_fee = u64::from(priority_fee_rate).saturating_mul(tx_bytes_len);
						let fee_burn =
							compute_tx_fees(tx_bytes_len, storage_delta, tx_cpu, priority_fee_rate, base).fee_burn;
						let fee_total = fee_burn.saturating_add(miner_fee);

						// Bandwidth and storage burns are always deterministic;
						// CPU burn requires script execution so tx_cpu is 0
						// during IBD, which understates fee_total -- acceptable
						// because the PoW already proved the block was valid
						#[allow(clippy::cast_sign_loss)] // fee is non-negative (output_sum <= input_sum)
						if (fee as u64) < fee_total {
							anyhow::bail!(
								"tx {txid} fee {fee} insufficient for 3D fee_total {fee_total} (burn {fee_burn} + miner {miner_fee})"
							);
						}

						#[allow(clippy::cast_possible_wrap)]
						// miner_fee bounded by u32 * tx_size, won't exceed i64::MAX
						let miner_fee_i64 = miner_fee as i64;
						total_fee_miner = total_fee_miner.saturating_add(miner_fee_i64);

						// Dust limit: reject outputs too small to spend
						self.profile
							.block_rules
							.check_transaction_context(tx, base)
							.with_context(|| format!("tx {txid} dust limit check"))?;
					}
				}

				insert_outputs(utxo_table, muhash, &txid, tx.vout(), height, false)?;
				block_undo.tx_undos.push(tx_undo);
			}
		}

		// Validate dimension limits for post-fork blocks
		if is_post_fork {
			let limits = DimensionLimits::v2_genesis();
			if block_usage.bandwidth > limits.bandwidth_max {
				anyhow::bail!(
					"block bandwidth {} exceeds max {}",
					block_usage.bandwidth,
					limits.bandwidth_max
				);
			}
			if block_usage.storage > limits.storage_max {
				anyhow::bail!(
					"block storage {} exceeds max {}",
					block_usage.storage,
					limits.storage_max
				);
			}
			if block_usage.cpu > limits.cpu_max {
				anyhow::bail!("block cpu {} exceeds max {}", block_usage.cpu, limits.cpu_max);
			}
		}

		// Verify coinbase value
		if let Some(coinbase) = block.transactions.first() {
			let mut coinbase_value: i64 = 0;
			for output in coinbase.vout() {
				coinbase_value = coinbase_value
					.checked_add(output.value)
					.ok_or_else(|| anyhow::anyhow!("coinbase value sum overflow"))?;
			}

			let subsidy = self.profile.subsidy.block_subsidy(height);
			// Post-fork: miner gets only priority fees, not the full fee
			let allowed_fees = if is_post_fork { total_fee_miner } else { total_fees };
			let max_coinbase = subsidy
				.checked_add(allowed_fees)
				.ok_or_else(|| anyhow::anyhow!("subsidy + fees overflow"))?;

			if coinbase_value > max_coinbase {
				anyhow::bail!(
					"coinbase value {coinbase_value} exceeds allowed {max_coinbase} (subsidy {subsidy} + fees {allowed_fees})"
				);
			}
		}

		debug!(
			height,
			hash = %block_hash,
			txs = block.transactions.len(),
			inputs = total_inputs,
			outputs = total_outputs,
			input_i0c = %format_coins(total_input_value),
			output_i0c = %format_coins(total_output_value),
			fees_i0c = %format_coins(total_fees),
			scripts_verified,
			"connected block"
		);

		Ok((block_undo, block_usage))
	}

	/// Disconnects a block from the chain, restoring the UTXO set
	///
	/// Reverses the effects of `connect_block`: removes outputs added
	/// by the block's transactions and restores previously spent inputs
	/// using the undo data. Updates the chain tip to the previous block
	#[allow(clippy::too_many_lines)] // sequential reversal steps, splitting would hurt readability
	pub fn disconnect_block(&self, block: &Block, height: u32, block_hash: &Hash256) -> Result<()> {
		if height == 0 {
			anyhow::bail!("cannot disconnect the genesis block");
		}

		let (current_tip, current_height) = *self.tip.read();
		if *block_hash != current_tip || height != current_height {
			anyhow::bail!(
				"disconnect_block: expected tip {current_tip} at height {current_height}, got {block_hash} at {height}"
			);
		}

		// height > 0 is guaranteed by the guard above
		#[allow(clippy::arithmetic_side_effects)]
		let prev_height = height - 1;

		// Load undo data if needed (must happen before the write txn)
		let non_coinbase_count = block.transactions.iter().filter(|tx| !tx.is_coinbase()).count();
		let block_undo = if non_coinbase_count > 0 {
			let undo = self
				.undo_store
				.load_undo(&self.db, block_hash)
				.context("failed to load block undo data")?;
			if undo.tx_undos.len() != non_coinbase_count {
				anyhow::bail!(
					"undo data has {} entries but block has {non_coinbase_count} non-coinbase txs",
					undo.tx_undos.len()
				);
			}
			Some(undo)
		} else {
			None
		};

		let txn = self
			.db
			.begin_write()
			.context("failed to begin write txn for disconnect_block")?;

		let mut muhash = {
			let meta_table = txn.open_table(META).context("open META for muhash in disconnect")?;
			let guard = meta_table
				.get(MUHASH_STATE_KEY)?
				.ok_or_else(|| anyhow::anyhow!("missing muhash_state in META during disconnect"))?;
			muhash_from_db(guard.value())?
		};

		{
			let mut utxo_table = txn
				.open_table(UTXO_SET)
				.context("failed to open utxos table for disconnect_block")?;

			// Process transactions in reverse order
			for (tx_idx, tx) in block.transactions.iter().enumerate().rev() {
				let txid = tx.txid();

				// Remove outputs added by this tx (skip unspendable, mirroring insert_outputs)
				for (vout_idx, output) in tx.vout().iter().enumerate() {
					if is_unspendable(&output.script_pubkey) {
						continue;
					}
					#[allow(clippy::cast_possible_truncation)] // vout index fits u32
					let leaf = serialize_utxo_leaf(
						txid.as_bytes(),
						vout_idx as u32,
						height,
						tx.is_coinbase(),
						output.value,
						&output.script_pubkey,
					);
					muhash.remove(&leaf);
					let outpoint = OutPoint {
						txid,
						#[allow(clippy::cast_possible_truncation)] // vout index fits u32
						index: vout_idx as u32,
					};
					let key = outpoint_to_key(&outpoint);
					utxo_table
						.remove(&key)
						.context("failed to remove utxo during disconnect")?;
				}

				// Restore spent inputs for non-coinbase txs
				if !tx.is_coinbase()
					&& let Some(ref undo) = block_undo
				{
					// Non-coinbase tx at block position i maps to undo index (i-1)
					// since coinbase is at position 0
					#[allow(clippy::arithmetic_side_effects)] // tx_idx > 0 for non-coinbase
					let undo_idx = tx_idx - 1;
					let tx_undo = undo
						.tx_undos
						.get(undo_idx)
						.ok_or_else(|| anyhow::anyhow!("missing tx undo at index {undo_idx}"))?;

					for (input_idx, input) in tx.vin().iter().enumerate() {
						let coin = tx_undo
							.spent_outputs
							.get(input_idx)
							.ok_or_else(|| anyhow::anyhow!("missing spent output at input index {input_idx}"))?;
						let leaf = serialize_utxo_leaf(
							input.prev_output.txid.as_bytes(),
							input.prev_output.index,
							coin.height,
							coin.is_coinbase,
							coin.tx_out.value,
							&coin.tx_out.script_pubkey,
						);
						muhash.insert(&leaf);
						let key = outpoint_to_key(&input.prev_output);
						let coin_bytes = coin.to_bytes();
						utxo_table
							.insert(&key, coin_bytes.as_slice())
							.context("failed to restore utxo during disconnect")?;
					}
				}
			}
		}

		// Remove transactions from the tx index
		{
			let mut tx_idx_table = txn
				.open_table(TX_INDEX)
				.context("failed to open tx_index table for disconnect")?;
			for tx in &block.transactions {
				tx_idx_table
					.remove(tx.txid().as_bytes())
					.context("failed to remove tx_index entry during disconnect")?;
			}
		}

		// Remove block fee data
		if height >= self.profile.fork_height {
			let mut fees_table = txn.open_table(BLOCK_FEES).context("open block_fees for disconnect")?;
			fees_table
				.remove(height)
				.context("remove block fees during disconnect")?;
		}

		// Remove compact block filter for this height
		if height >= self.profile.fork_height {
			let mut filter_table = txn
				.open_table(BLOCK_FILTERS)
				.context("open block_filters for disconnect")?;
			filter_table
				.remove(height)
				.context("remove block filter during disconnect")?;
			let mut filter_hash_table = txn
				.open_table(BLOCK_FILTERS_BY_HASH)
				.context("open block_filters_by_hash for disconnect")?;
			filter_hash_table
				.remove(block_hash.as_bytes())
				.context("remove block filter by hash during disconnect")?;
		}

		// Update tip to previous block
		{
			let mut meta_table = txn
				.open_table(META)
				.context("failed to open meta table for tip update during disconnect")?;
			meta_table
				.insert(TIP_KEY, block.header.prev_hash().as_bytes().as_slice())
				.context("failed to update chain tip during disconnect")?;
			meta_table
				.insert(TIP_HEIGHT_KEY, prev_height.to_le_bytes().as_slice())
				.context("failed to update chain tip height during disconnect")?;
			meta_table
				.insert(MUHASH_STATE_KEY, muhash.to_bytes().as_slice())
				.context("failed to update MuHash state during disconnect")?;

			// Remove this block's BMF snapshot and restore the previous state.
			// At fork_height there is no previous snapshot -- BMF returns to empty.
			// Above fork_height the previous height's snapshot is restored
			if height >= self.profile.fork_height {
				let mut bmf_table = txn
					.open_table(BMF_SNAPSHOTS)
					.context("open bmf_snapshots for disconnect")?;
				bmf_table
					.remove(height)
					.context("remove BMF snapshot during disconnect")?;

				if height > self.profile.fork_height {
					let prev_guard = bmf_table
						.get(prev_height)?
						.ok_or_else(|| anyhow::anyhow!("missing BMF snapshot at height {prev_height}"))?;
					meta_table
						.insert(BMF_STATE_KEY, prev_guard.value())
						.context("restore BMF state during disconnect")?;
				} else {
					meta_table
						.insert(BMF_STATE_KEY, Bmf::new().to_bytes().as_slice())
						.context("reset BMF state during disconnect")?;
				}
			}
		}

		txn.commit().context("failed to commit disconnect_block")?;

		*self.tip.write() = (block.header.prev_hash(), prev_height);

		debug!(
			height,
			hash = %block_hash,
			prev_hash = %block.header.prev_hash(),
			"Disconnected block"
		);

		Ok(())
	}

	/// Iterates all UTXOs in the set, calling the closure for each one
	pub fn scan_utxos<F>(&self, mut f: F) -> Result<()>
	where
		F: FnMut(&[u8; 36], &Coin) -> Result<()>,
	{
		let txn = self
			.db
			.begin_read()
			.context("failed to begin read transaction for UTXO scan")?;
		let table = txn.open_table(UTXO_SET).context("failed to open UTXO set table")?;

		for entry in table.iter()? {
			let (key_guard, val_guard) = entry?;
			let outpoint: &[u8; 36] = key_guard.value();
			let coin = Coin::from_bytes(val_guard.value())?;
			f(outpoint, &coin)?;
		}

		Ok(())
	}

	/// Returns the UTXO set commitment for the current chain tip
	///
	/// Reads the `MuHash` accumulator state from the META table and computes
	/// the 32-byte BLAKE3 commitment. This is the value that goes into
	/// `hash_utxo_commitment` when assembling a new V2 block header.
	///
	/// Note: the read transaction is a snapshot -- concurrent `connect_block`
	/// calls may advance the tip between when the caller checks the height
	/// and when this returns. Callers (miner, RPC) should handle stale
	/// commitments gracefully (the resulting block simply won't connect)
	pub fn utxo_commitment(&self) -> Result<Hash256> {
		let txn = self
			.db
			.begin_read()
			.context("failed to begin read transaction for UTXO commitment")?;
		let table = txn
			.open_table(META)
			.context("failed to open META for UTXO commitment")?;
		match table.get(MUHASH_STATE_KEY)? {
			Some(guard) => Ok(muhash_from_db(guard.value())?.commitment()),
			None => Ok(MuHash::new().commitment()),
		}
	}

	/// Returns the BMF history root for the current chain tip
	///
	/// This is the value that goes into `hash_history_root` when
	/// assembling a new V2 block header
	pub fn history_root(&self) -> Result<Hash256> {
		let txn = self
			.db
			.begin_read()
			.context("failed to begin read txn for history root")?;
		let table = txn.open_table(META).context("failed to open META for history root")?;
		match table.get(BMF_STATE_KEY)? {
			Some(guard) => Ok(bmf_from_db(guard.value())?.root()),
			None => Ok(Hash256::ZERO),
		}
	}

	/// Looks up a single UTXO by outpoint
	///
	/// Returns `None` if the outpoint is not in the UTXO set. Used by
	/// the mempool to validate transaction inputs and calculate fees
	pub fn get_utxo(&self, outpoint: &OutPoint) -> Result<Option<Coin>> {
		let key = outpoint_to_key(outpoint);
		let txn = self.db.begin_read().context("failed to begin read txn for get_utxo")?;
		let table = txn
			.open_table(UTXO_SET)
			.context("failed to open utxos table for get_utxo")?;

		match table.get(&key)? {
			Some(guard) => {
				let coin = Coin::from_bytes(guard.value()).context("failed to deserialize utxo coin")?;
				Ok(Some(coin))
			}
			None => Ok(None),
		}
	}

	/// Returns the stored compact block filter for a height, if present
	pub fn get_block_filter(&self, height: u32) -> Result<Option<(u32, Vec<u8>)>> {
		let txn = self
			.db
			.begin_read()
			.context("failed to begin read txn for block filter lookup")?;
		let table = txn
			.open_table(BLOCK_FILTERS)
			.context("failed to open block_filters table for lookup")?;
		Self::read_filter_entry(&table, height)
	}

	/// Returns the stored compact block filter for an exact block hash, if present.
	/// Resolves hash -> height via the index, then reads the filter by height
	pub fn get_block_filter_by_hash(&self, block_hash: &Hash256) -> Result<Option<(u32, Vec<u8>)>> {
		let txn = self
			.db
			.begin_read()
			.context("failed to begin read txn for block filter-by-hash lookup")?;
		let hash_table = txn
			.open_table(BLOCK_FILTERS_BY_HASH)
			.context("failed to open block_filters_by_hash table for lookup")?;
		let Some(height_guard) = hash_table.get(block_hash.as_bytes())? else {
			return Ok(None);
		};
		let height = height_guard.value();
		drop(height_guard);
		let filter_table = txn
			.open_table(BLOCK_FILTERS)
			.context("failed to open block_filters table for hash lookup")?;
		Self::read_filter_entry(&filter_table, height)
	}

	/// Returns stored compact block filters for a contiguous height range
	///
	/// Uses a single read transaction for snapshot consistency and to avoid
	/// per-height lock/transaction overhead. Returns one `Option` per height
	/// in the range `start..=end`
	#[allow(clippy::type_complexity)] // return type mirrors get_block_filter, wrapping in a type alias would obscure it
	pub fn get_block_filters_batch(&self, start: u32, end: u32) -> Result<Vec<Option<(u32, Vec<u8>)>>> {
		let txn = self
			.db
			.begin_read()
			.context("failed to begin read txn for batch filter lookup")?;
		let table = txn
			.open_table(BLOCK_FILTERS)
			.context("failed to open block_filters table for batch lookup")?;

		let mut results = Vec::with_capacity(end.saturating_sub(start).saturating_add(1) as usize);
		for h in start..=end {
			results.push(Self::read_filter_entry(&table, h)?);
		}
		Ok(results)
	}

	/// Returns stored compact block filters for the given block hashes.
	/// Resolves each hash -> height, then batch-reads filters by height.
	/// Uses a single read transaction for snapshot consistency
	#[allow(clippy::type_complexity)] // return type mirrors get_block_filter, wrapping in a type alias would obscure it
	pub fn get_block_filters_by_hashes(&self, hashes: &[Hash256]) -> Result<Vec<Option<(u32, Vec<u8>)>>> {
		let txn = self
			.db
			.begin_read()
			.context("failed to begin read txn for batch filter-by-hash lookup")?;
		let hash_table = txn
			.open_table(BLOCK_FILTERS_BY_HASH)
			.context("failed to open block_filters_by_hash table for batch lookup")?;
		let filter_table = txn
			.open_table(BLOCK_FILTERS)
			.context("failed to open block_filters table for batch hash lookup")?;

		let mut results = Vec::with_capacity(hashes.len());
		for hash in hashes {
			let entry = match hash_table.get(hash.as_bytes())? {
				Some(height_guard) => {
					let height = height_guard.value();
					drop(height_guard);
					Self::read_filter_entry(&filter_table, height)?
				}
				None => None,
			};
			results.push(entry);
		}
		Ok(results)
	}

	/// Reads and parses a single filter entry from an already-open table
	fn read_filter_entry(table: &redb::ReadOnlyTable<u32, &[u8]>, height: u32) -> Result<Option<(u32, Vec<u8>)>> {
		let Some(guard) = table.get(height)? else {
			return Ok(None);
		};
		let value = guard.value();
		anyhow::ensure!(value.len() >= 4, "corrupted block filter at height {height}: too short");
		// SAFETY of indexing: length >= 4 guaranteed by the ensure! above
		#[allow(clippy::indexing_slicing)]
		let n = u32::from_le_bytes(value[..4].try_into()?);
		#[allow(clippy::indexing_slicing)]
		let filter = value[4..].to_vec();
		Ok(Some((n, filter)))
	}

	/// Looks up which block contains a transaction by its txid
	///
	/// Returns `None` if the txid is not in the index (e.g. mempool-only
	/// or pre-txindex blocks that haven't been reindexed)
	pub fn get_tx_block_hash(&self, txid: &Hash256) -> Result<Option<Hash256>> {
		let txn = self
			.db
			.begin_read()
			.context("failed to begin read txn for tx_index lookup")?;
		let table = txn
			.open_table(TX_INDEX)
			.context("failed to open tx_index table for lookup")?;

		Ok(table
			.get(txid.as_bytes())?
			.map(|guard| Hash256::from_bytes(*guard.value())))
	}
}
