use std::collections::HashMap;
use std::io::Cursor;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use byteorder::{LittleEndian, ReadBytesExt};
use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};
use tracing::debug;

use crate::script::engine::OutputType;
use crate::script::opcodes::Opcode;
use crate::types::block::Block;
use crate::types::hash::Hash256;
use crate::types::transaction::{Transaction, TxOut};
use crate::wallet::keys::KeyStore;

/// Minimum depth (in blocks) before a spent UTXO can be pruned
const PRUNE_DEPTH: u32 = 100;

/// Maximum allowed script length when deserializing from storage (matches `MAX_SCRIPT_SIZE`)
const MAX_STORED_SCRIPT_LEN: u32 = 10_000;

/// Maximum number of entries in a wallet transaction (bounded by tx inputs + outputs)
const MAX_TX_ENTRIES: u32 = 100_000;

const WALLET_UTXOS: TableDefinition<&[u8; 36], &[u8]> = TableDefinition::new("wallet_utxos");
const WALLET_TXS: TableDefinition<&[u8; 8], &[u8]> = TableDefinition::new("wallet_txs");

/// A UTXO tracked by the wallet
#[derive(Debug, Clone)]
pub struct WalletUtxo {
	/// The transaction output
	pub tx_out: TxOut,
	/// Block height where this UTXO was created
	pub height: u32,
	/// Whether this UTXO came from a coinbase transaction
	pub is_coinbase: bool,
	/// Block height where this UTXO was spent, None if unspent
	pub spent_height: Option<u32>,
	/// Blake3 hash of the public key that controls this UTXO
	pub address_hash: [u8; 32],
	/// Signature scheme for this UTXO
	pub output_type: OutputType,
}

/// A single input or output entry in a wallet transaction
#[derive(Debug, Clone)]
pub struct WalletTxEntry {
	/// Blake3 hash of the public key involved
	pub address_hash: [u8; 32],
	/// Signature scheme
	pub output_type: OutputType,
	/// Value in base units
	pub value: i64,
	/// True if this entry represents an input (debit), false for output (credit)
	pub is_input: bool,
	/// The outpoint this entry refers to
	pub outpoint: [u8; 36],
}

/// A transaction relevant to the wallet
#[derive(Debug, Clone)]
pub struct WalletTx {
	/// Transaction ID
	pub txid: Hash256,
	/// Entries (inputs and outputs) relevant to the wallet
	pub entries: Vec<WalletTxEntry>,
	/// Block timestamp
	pub timestamp: u32,
}

impl WalletUtxo {
	/// Serializes to bytes for storage
	///
	/// Format: `[value(8 LE)][output_type_raw(1)][script_len(4 LE)][script][height(4 LE)][is_coinbase(1)][has_spent(1)][spent_height(4 LE)?][address_hash(32)][wallet_output_type(1)]`
	pub fn to_bytes(&self) -> Vec<u8> {
		let mut buf = Vec::new();
		buf.extend_from_slice(&self.tx_out.value.to_le_bytes());
		buf.push(self.tx_out.output_type);
		#[allow(clippy::cast_possible_truncation)] // script length bounded by MAX_SCRIPT_SIZE (10KB)
		let script_len = self.tx_out.script_pubkey.len() as u32;
		buf.extend_from_slice(&script_len.to_le_bytes());
		buf.extend_from_slice(&self.tx_out.script_pubkey);
		buf.extend_from_slice(&self.height.to_le_bytes());
		buf.push(u8::from(self.is_coinbase));
		match self.spent_height {
			Some(h) => {
				buf.push(1);
				buf.extend_from_slice(&h.to_le_bytes());
			}
			None => buf.push(0),
		}
		buf.extend_from_slice(&self.address_hash);
		buf.push(self.output_type.as_u8());
		buf
	}

	/// Deserializes from storage bytes
	pub fn from_bytes(data: &[u8]) -> Result<Self> {
		let mut cursor = Cursor::new(data);

		let value = cursor.read_i64::<LittleEndian>().context("reading utxo value")?;
		let output_type_raw = cursor.read_u8().context("reading utxo output_type")?;
		let script_len = cursor.read_u32::<LittleEndian>().context("reading script length")?;
		if script_len > MAX_STORED_SCRIPT_LEN {
			bail!("script length {script_len} exceeds maximum {MAX_STORED_SCRIPT_LEN}");
		}
		let mut script_pubkey = vec![0u8; script_len as usize];
		std::io::Read::read_exact(&mut cursor, &mut script_pubkey).context("reading script bytes")?;
		let height = cursor.read_u32::<LittleEndian>().context("reading utxo height")?;
		let is_coinbase = cursor.read_u8().context("reading is_coinbase")? != 0;
		let has_spent = cursor.read_u8().context("reading has_spent flag")?;
		let spent_height = match has_spent {
			1 => Some(cursor.read_u32::<LittleEndian>().context("reading spent_height")?),
			0 => None,
			other => bail!("invalid has_spent flag: {other}"),
		};
		let mut address_hash = [0u8; 32];
		std::io::Read::read_exact(&mut cursor, &mut address_hash).context("reading address_hash")?;
		let ot_byte = cursor.read_u8().context("reading wallet output_type")?;
		let wallet_output_type = OutputType::from_byte(ot_byte).context("invalid wallet output type")?;

		Ok(Self {
			tx_out: TxOut {
				value,
				output_type: output_type_raw,
				script_pubkey,
			},
			height,
			is_coinbase,
			spent_height,
			address_hash,
			output_type: wallet_output_type,
		})
	}
}

impl WalletTxEntry {
	/// Serializes to bytes
	///
	/// Format: `[address_hash(32)][output_type(1)][value(8 LE)][is_input(1)][outpoint(36)]`
	pub fn to_bytes(&self) -> Vec<u8> {
		let mut buf = Vec::with_capacity(78);
		buf.extend_from_slice(&self.address_hash);
		buf.push(self.output_type.as_u8());
		buf.extend_from_slice(&self.value.to_le_bytes());
		buf.push(u8::from(self.is_input));
		buf.extend_from_slice(&self.outpoint);
		buf
	}

	/// Deserializes from bytes
	pub fn from_bytes(data: &[u8]) -> Result<Self> {
		if data.len() != 78 {
			bail!("WalletTxEntry expected 78 bytes, got {}", data.len());
		}
		let mut address_hash = [0u8; 32];
		address_hash.copy_from_slice(data.get(..32).context("reading address_hash")?);
		let ot_byte = *data.get(32).context("reading output_type byte")?;
		let output_type = OutputType::from_byte(ot_byte).context("invalid output type in tx entry")?;
		let value = i64::from_le_bytes(
			data.get(33..41)
				.context("reading value bytes")?
				.try_into()
				.context("value bytes not 8")?,
		);
		let is_input = *data.get(41).context("reading is_input byte")? != 0;
		let mut outpoint = [0u8; 36];
		outpoint.copy_from_slice(data.get(42..78).context("reading outpoint bytes")?);

		Ok(Self {
			address_hash,
			output_type,
			value,
			is_input,
			outpoint,
		})
	}
}

impl WalletTx {
	/// Serializes to bytes
	///
	/// Format: `[txid(32)][timestamp(4 LE)][entry_count(4 LE)][entries...]`
	pub fn to_bytes(&self) -> Vec<u8> {
		let mut buf = Vec::new();
		buf.extend_from_slice(self.txid.as_bytes());
		buf.extend_from_slice(&self.timestamp.to_le_bytes());
		#[allow(clippy::cast_possible_truncation)] // entry count bounded by tx inputs+outputs
		let entry_count = self.entries.len() as u32;
		buf.extend_from_slice(&entry_count.to_le_bytes());
		for entry in &self.entries {
			buf.extend_from_slice(&entry.to_bytes());
		}
		buf
	}

	/// Deserializes from bytes
	pub fn from_bytes(data: &[u8]) -> Result<Self> {
		let mut cursor = Cursor::new(data);

		let mut txid_bytes = [0u8; 32];
		std::io::Read::read_exact(&mut cursor, &mut txid_bytes).context("reading txid")?;
		let txid = Hash256::from_bytes(txid_bytes);
		let timestamp = cursor.read_u32::<LittleEndian>().context("reading timestamp")?;
		let entry_count = cursor.read_u32::<LittleEndian>().context("reading entry count")?;
		if entry_count > MAX_TX_ENTRIES {
			bail!("tx entry count {entry_count} exceeds maximum {MAX_TX_ENTRIES}");
		}

		let mut entries = Vec::with_capacity(entry_count as usize);
		for _ in 0..entry_count {
			let mut entry_buf = [0u8; 78];
			std::io::Read::read_exact(&mut cursor, &mut entry_buf).context("reading tx entry")?;
			entries.push(WalletTxEntry::from_bytes(&entry_buf)?);
		}

		Ok(Self {
			txid,
			entries,
			timestamp,
		})
	}
}

/// Persistent storage for wallet UTXOs and transaction history
pub struct TrackerStore {
	/// Database handle, shared with other wallet stores
	pub db: Arc<Database>,
}

impl TrackerStore {
	/// Creates a `TrackerStore` from a shared database handle
	///
	/// Creates the `wallet_utxos` and `wallet_txs` tables if they do not exist
	pub fn new(db: Arc<Database>) -> Result<Self> {
		let txn = db.begin_write().context("begin write for tracker table init")?;
		{
			txn.open_table(WALLET_UTXOS).context("creating wallet_utxos table")?;
			txn.open_table(WALLET_TXS).context("creating wallet_txs table")?;
		}
		txn.commit().context("committing tracker table init")?;
		Ok(Self { db })
	}

	/// Opens a standalone database at the given path (mainly for tests)
	pub fn open(path: impl AsRef<Path>) -> Result<Self> {
		let db = Database::create(path.as_ref()).context("creating tracker database")?;
		Self::new(Arc::new(db))
	}

	/// Inserts a UTXO into the store
	pub fn insert_utxo(&self, outpoint: &[u8; 36], utxo: &WalletUtxo) -> Result<()> {
		let bytes = utxo.to_bytes();
		let txn = self.db.begin_write().context("begin write for insert_utxo")?;
		{
			let mut table = txn.open_table(WALLET_UTXOS).context("opening wallet_utxos")?;
			table.insert(outpoint, bytes.as_slice()).context("inserting utxo")?;
		}
		txn.commit().context("committing insert_utxo")?;
		Ok(())
	}

	/// Retrieves a UTXO by outpoint, returns None if not found
	pub fn get_utxo(&self, outpoint: &[u8; 36]) -> Result<Option<WalletUtxo>> {
		let txn = self.db.begin_read().context("begin read for get_utxo")?;
		let table = txn.open_table(WALLET_UTXOS).context("opening wallet_utxos")?;
		match table.get(outpoint).context("reading utxo")? {
			Some(guard) => Ok(Some(WalletUtxo::from_bytes(guard.value())?)),
			None => Ok(None),
		}
	}

	/// Deletes a UTXO by outpoint
	pub fn delete_utxo(&self, outpoint: &[u8; 36]) -> Result<()> {
		let txn = self.db.begin_write().context("begin write for delete_utxo")?;
		{
			let mut table = txn.open_table(WALLET_UTXOS).context("opening wallet_utxos")?;
			table.remove(outpoint).context("removing utxo")?;
		}
		txn.commit().context("committing delete_utxo")?;
		Ok(())
	}

	/// Marks a UTXO as spent at the given height
	pub fn mark_utxo_spent(&self, outpoint: &[u8; 36], height: u32) -> Result<()> {
		let txn = self.db.begin_write().context("begin write for mark_utxo_spent")?;
		{
			let mut table = txn.open_table(WALLET_UTXOS).context("opening wallet_utxos")?;
			let mut utxo = {
				let guard = table.get(outpoint).context("reading utxo for mark_spent")?;
				match guard {
					Some(g) => WalletUtxo::from_bytes(g.value())?,
					None => bail!("utxo not found for mark_spent"),
				}
			};
			utxo.spent_height = Some(height);
			let bytes = utxo.to_bytes();
			table
				.insert(outpoint, bytes.as_slice())
				.context("updating spent utxo")?;
		}
		txn.commit().context("committing mark_utxo_spent")?;
		Ok(())
	}

	/// Marks a UTXO as unspent (clears `spent_height`)
	pub fn mark_utxo_unspent(&self, outpoint: &[u8; 36]) -> Result<()> {
		let txn = self.db.begin_write().context("begin write for mark_utxo_unspent")?;
		{
			let mut table = txn.open_table(WALLET_UTXOS).context("opening wallet_utxos")?;
			let mut utxo = {
				let guard = table.get(outpoint).context("reading utxo for mark_unspent")?;
				match guard {
					Some(g) => WalletUtxo::from_bytes(g.value())?,
					None => bail!("utxo not found for mark_unspent"),
				}
			};
			utxo.spent_height = None;
			let bytes = utxo.to_bytes();
			table
				.insert(outpoint, bytes.as_slice())
				.context("updating unspent utxo")?;
		}
		txn.commit().context("committing mark_utxo_unspent")?;
		Ok(())
	}

	/// Returns all unspent UTXOs as (outpoint, utxo) pairs
	pub fn list_unspent(&self) -> Result<Vec<([u8; 36], WalletUtxo)>> {
		let txn = self.db.begin_read().context("begin read for list_unspent")?;
		let table = txn.open_table(WALLET_UTXOS).context("opening wallet_utxos")?;
		let mut result = Vec::new();
		for entry in table.iter().context("iterating utxos")? {
			let (key_guard, val_guard) = entry.context("reading utxo entry")?;
			let utxo = WalletUtxo::from_bytes(val_guard.value())?;
			if utxo.spent_height.is_none() {
				let outpoint: [u8; 36] = *key_guard.value();
				result.push((outpoint, utxo));
			}
		}
		Ok(result)
	}

	/// Prunes spent UTXOs that have been spent for at least `PRUNE_DEPTH` blocks
	///
	/// Removes any UTXO where `spent_height + 100 <= current_height`
	pub fn prune_spent(&self, current_height: u32) -> Result<()> {
		let txn = self.db.begin_write().context("begin write for prune_spent")?;
		{
			let mut table = txn.open_table(WALLET_UTXOS).context("opening wallet_utxos")?;
			// Collect outpoints to remove first to avoid borrowing issues
			let mut to_remove = Vec::new();
			for entry in table.iter().context("iterating utxos for pruning")? {
				let (key_guard, val_guard) = entry.context("reading utxo for pruning")?;
				let utxo = WalletUtxo::from_bytes(val_guard.value())?;
				if utxo
					.spent_height
					.is_some_and(|h| h.saturating_add(PRUNE_DEPTH) <= current_height)
				{
					to_remove.push(*key_guard.value());
				}
			}
			for outpoint in &to_remove {
				table.remove(outpoint).context("removing pruned utxo")?;
			}
		}
		txn.commit().context("committing prune_spent")?;
		Ok(())
	}

	/// Inserts a wallet transaction at the given block height and index
	pub fn insert_tx(&self, height: u32, tx_index: u32, tx: &WalletTx) -> Result<()> {
		let key = make_tx_key(height, tx_index);
		let bytes = tx.to_bytes();
		let txn = self.db.begin_write().context("begin write for insert_tx")?;
		{
			let mut table = txn.open_table(WALLET_TXS).context("opening wallet_txs")?;
			table.insert(&key, bytes.as_slice()).context("inserting wallet tx")?;
		}
		txn.commit().context("committing insert_tx")?;
		Ok(())
	}

	/// Returns all transactions at the given block height as (`tx_index`, tx) pairs
	pub fn get_txs_at_height(&self, height: u32) -> Result<Vec<(u32, WalletTx)>> {
		let txn = self.db.begin_read().context("begin read for get_txs_at_height")?;
		let table = txn.open_table(WALLET_TXS).context("opening wallet_txs")?;

		let start = make_tx_key(height, 0);
		let end = make_tx_key(height, u32::MAX);

		let mut result = Vec::new();
		// Use inclusive end to handle height == u32::MAX correctly
		for entry in table.range::<&[u8; 8]>(&start..=&end).context("ranging wallet_txs")? {
			let (key_guard, val_guard) = entry.context("reading wallet tx entry")?;
			let key_bytes = key_guard.value();
			let tx_index = u32::from_le_bytes(key_bytes[4..8].try_into().context("tx_index bytes")?);
			let tx = WalletTx::from_bytes(val_guard.value())?;
			result.push((tx_index, tx));
		}
		Ok(result)
	}

	/// Deletes all transactions at the given block height
	pub fn delete_txs_at_height(&self, height: u32) -> Result<()> {
		let txn = self.db.begin_write().context("begin write for delete_txs_at_height")?;
		{
			let mut table = txn.open_table(WALLET_TXS).context("opening wallet_txs")?;

			let start = make_tx_key(height, 0);
			let end = make_tx_key(height, u32::MAX);

			// Collect keys to remove
			let keys: Vec<[u8; 8]> = table
				.range::<&[u8; 8]>(&start..=&end)
				.context("ranging wallet_txs for delete")?
				.map(|entry| {
					let (key_guard, _) = entry.context("reading tx key for delete")?;
					Ok(*key_guard.value())
				})
				.collect::<Result<Vec<_>>>()?;

			for key in &keys {
				table.remove(key).context("removing wallet tx")?;
			}
		}
		txn.commit().context("committing delete_txs_at_height")?;
		Ok(())
	}

	/// Returns wallet transactions in reverse order (newest first)
	///
	/// Uses reverse iteration so only the requested window is loaded.
	/// `limit` of 0 means return all transactions
	pub fn list_txs_reverse(&self, skip: usize, limit: usize) -> Result<Vec<(u32, WalletTx)>> {
		let txn = self.db.begin_read().context("begin read for list_txs_reverse")?;
		let table = txn.open_table(WALLET_TXS).context("opening wallet_txs")?;
		let mut result = Vec::new();
		let mut skipped = 0usize;
		for entry in table.iter().context("iterating wallet_txs")?.rev() {
			let (key_guard, val_guard) = entry.context("reading wallet tx entry")?;
			if skipped < skip {
				skipped = skipped.saturating_add(1);
				continue;
			}
			let key_bytes = key_guard.value();
			let height = u32::from_le_bytes(key_bytes[..4].try_into().context("height bytes in tx key")?);
			let tx = WalletTx::from_bytes(val_guard.value())?;
			result.push((height, tx));
			if limit > 0 && result.len() >= limit {
				break;
			}
		}
		Ok(result)
	}

	/// Returns the total number of wallet transactions
	pub fn tx_count(&self) -> Result<u64> {
		let txn = self.db.begin_read().context("begin read for tx_count")?;
		let table = txn.open_table(WALLET_TXS).context("opening wallet_txs")?;
		table.len().context("counting wallet txs")
	}
}

/// Builds the 8-byte key for the `wallet_txs` table: `height(4 LE) + tx_index(4 LE)`
fn make_tx_key(height: u32, tx_index: u32) -> [u8; 8] {
	let mut key = [0u8; 8];
	key[..4].copy_from_slice(&height.to_le_bytes());
	key[4..].copy_from_slice(&tx_index.to_le_bytes());
	key
}

/// P2PKH script length: `OP_DUP`(1) + `OP_BLAKE3`(1) + `PUSH32`(1) + hash(32) + `OP_EQUALVERIFY`(1) + `OP_CHECKSIG`(1)
const P2PKH_SCRIPT_LEN: usize = 37;

/// Extracts the 32-byte pubkey hash from a P2PKH script
///
/// Matches the pattern: `OP_DUP OP_BLAKE3 PUSH32 <32 bytes> OP_EQUALVERIFY OP_CHECKSIG`
///
/// Returns `None` if the script does not match the expected pattern
pub fn extract_p2pkh_hash(script: &[u8]) -> Option<[u8; 32]> {
	if script.len() != P2PKH_SCRIPT_LEN {
		return None;
	}
	// Length check above guarantees all indices are in bounds
	#[allow(clippy::indexing_slicing)]
	if script[0] != Opcode::OP_DUP
		|| script[1] != Opcode::OP_BLAKE3
		|| script[2] != Opcode::PUSH32
		|| script[35] != Opcode::OP_EQUALVERIFY
		|| script[36] != Opcode::OP_CHECKSIG
	{
		return None;
	}
	let mut hash = [0u8; 32];
	#[allow(clippy::indexing_slicing)] // length validated above
	hash.copy_from_slice(&script[3..35]);
	Some(hash)
}

/// Builds a 36-byte outpoint key from a txid and output index
fn make_outpoint_bytes(txid: &Hash256, index: u32) -> [u8; 36] {
	let mut op = [0u8; 36];
	op[..32].copy_from_slice(txid.as_bytes());
	op[32..36].copy_from_slice(&index.to_le_bytes());
	op
}

/// Processes a block against wallet keys, storing any relevant UTXOs and transactions
///
/// All writes for the block are batched into a single database transaction
/// for atomicity (no partial state on crash) and performance (one disk flush).
///
/// For each V2 transaction in the block:
/// - Checks outputs against the wallet key set (script hash + output type match)
/// - Checks inputs against existing wallet UTXOs (marks them spent)
/// - Records a `WalletTx` if any entries are relevant
///
/// Prunes spent UTXOs older than 100 blocks after processing
#[allow(clippy::too_many_lines)] // block processing with batched writes has inherent sequential steps
pub fn process_block(key_store: &KeyStore, tracker_store: &TrackerStore, block: &Block, height: u32) -> Result<()> {
	let key_set: HashMap<[u8; 32], OutputType> = key_store.load_key_set()?;
	process_block_with_keys(&key_set, tracker_store, block, height)
}

/// Processes a block against a pre-loaded key set
///
/// Same as `process_block` but accepts an already-loaded key set to avoid
/// redundant DB reads when scanning many blocks (e.g. during rescan)
#[allow(clippy::too_many_lines)] // block processing with batched writes has inherent sequential steps
#[allow(clippy::implicit_hasher)] // concrete HashMap is fine, no need for generic hasher
pub fn process_block_with_keys(
	key_set: &HashMap<[u8; 32], OutputType>,
	tracker_store: &TrackerStore,
	block: &Block,
	height: u32,
) -> Result<()> {
	if key_set.is_empty() {
		return Ok(());
	}

	let timestamp = block.header.timestamp();

	// Single write transaction for the entire block -- atomicity + one flush
	let txn = tracker_store
		.db
		.begin_write()
		.context("begin write for process_block")?;
	{
		let mut utxo_table = txn.open_table(WALLET_UTXOS).context("opening wallet_utxos")?;
		let mut tx_table = txn.open_table(WALLET_TXS).context("opening wallet_txs")?;

		for (tx_index, tx) in block.transactions.iter().enumerate() {
			let Transaction::V2(v2_tx) = tx else {
				continue;
			};

			let txid = v2_tx.txid();
			let is_coinbase = v2_tx.is_coinbase();
			let mut entries = Vec::new();

			// Check outputs for receiving
			for (vout_idx, output) in v2_tx.vout.iter().enumerate() {
				let Some(pubkey_hash) = extract_p2pkh_hash(&output.script_pubkey) else {
					continue;
				};

				let Some(&expected_type) = key_set.get(&pubkey_hash) else {
					continue;
				};

				let Some(output_type) = OutputType::from_byte(output.output_type) else {
					continue;
				};
				if output_type != expected_type {
					continue;
				}

				#[allow(clippy::cast_possible_truncation)] // vout index bounded by MAX_TX_IN_OUT
				let outpoint = make_outpoint_bytes(&txid, vout_idx as u32);

				let utxo = WalletUtxo {
					tx_out: output.clone(),
					height,
					is_coinbase,
					spent_height: None,
					address_hash: pubkey_hash,
					output_type,
				};
				utxo_table
					.insert(&outpoint, utxo.to_bytes().as_slice())
					.context("inserting utxo")?;

				entries.push(WalletTxEntry {
					address_hash: pubkey_hash,
					output_type,
					value: output.value,
					is_input: false,
					outpoint,
				});
			}

			// Check inputs for spending (skip coinbase, it has no real inputs)
			if !is_coinbase {
				for input in &v2_tx.vin {
					let input_outpoint = make_outpoint_bytes(&input.prev_output.txid, input.prev_output.index);
					// Read and parse in a separate scope so the table borrow is released
					// before the mutable insert below
					let maybe_utxo = {
						let existing = utxo_table
							.get(&input_outpoint)
							.context("reading utxo for spend check")?;
						existing.map(|g| WalletUtxo::from_bytes(g.value())).transpose()?
					};
					if let Some(mut utxo) = maybe_utxo {
						utxo.spent_height = Some(height);
						utxo_table
							.insert(&input_outpoint, utxo.to_bytes().as_slice())
							.context("marking utxo spent")?;

						entries.push(WalletTxEntry {
							address_hash: utxo.address_hash,
							output_type: utxo.output_type,
							value: utxo.tx_out.value,
							is_input: true,
							outpoint: input_outpoint,
						});
					}
				}
			}

			if !entries.is_empty() {
				let wallet_tx = WalletTx {
					txid,
					entries,
					timestamp,
				};
				#[allow(clippy::cast_possible_truncation)] // tx_index bounded by MAX_BLOCK_TXS
				let key = make_tx_key(height, tx_index as u32);
				tx_table
					.insert(&key, wallet_tx.to_bytes().as_slice())
					.context("inserting wallet tx")?;
				debug!(height, %txid, "wallet: recorded transaction");
			}
		}

		// Prune spent UTXOs past the safe depth
		let mut to_prune = Vec::new();
		for entry in utxo_table.iter().context("iterating utxos for pruning")? {
			let (key_guard, val_guard) = entry.context("reading utxo for pruning")?;
			let utxo = WalletUtxo::from_bytes(val_guard.value())?;
			if utxo
				.spent_height
				.is_some_and(|h| h.saturating_add(PRUNE_DEPTH) <= height)
			{
				to_prune.push(*key_guard.value());
			}
		}
		for outpoint in &to_prune {
			utxo_table.remove(outpoint).context("removing pruned utxo")?;
		}
	}
	txn.commit().context("committing process_block")?;

	Ok(())
}

/// Undoes a block's effects on the wallet, restoring previous state
///
/// All writes are batched into a single database transaction for atomicity
/// (no partial state on crash), mirroring `process_block`.
///
/// For each wallet transaction at the given height:
/// - Input entries: marks the referenced UTXO as unspent
/// - Output entries: deletes the UTXO that was created
///
/// Deletes all wallet transactions at the height
pub fn undo_block(tracker_store: &TrackerStore, height: u32) -> Result<()> {
	// Read wallet transactions at this height first (read-only)
	let txs = tracker_store.get_txs_at_height(height)?;
	if txs.is_empty() {
		return Ok(());
	}

	// Single write transaction for the entire undo -- atomicity + one flush
	let txn = tracker_store.db.begin_write().context("begin write for undo_block")?;
	{
		let mut utxo_table = txn.open_table(WALLET_UTXOS).context("opening wallet_utxos")?;
		let mut tx_table = txn.open_table(WALLET_TXS).context("opening wallet_txs")?;

		for (_tx_index, wallet_tx) in &txs {
			for entry in &wallet_tx.entries {
				if entry.is_input {
					// Mark UTXO as unspent (restore it).
					// Read and parse in a separate scope so the table borrow
					// is released before the mutable insert below
					let maybe_utxo = {
						let guard = utxo_table
							.get(&entry.outpoint)
							.context("reading utxo for undo unspent")?;
						guard.map(|g| WalletUtxo::from_bytes(g.value())).transpose()?
					};
					let Some(mut utxo) = maybe_utxo else {
						// UTXO may have been pruned if the spend was > PRUNE_DEPTH blocks ago.
						// This should only happen in extraordinary reorgs past the prune depth
						tracing::warn!(
							height,
							"wallet undo: utxo not found (possibly pruned), skipping unspent restore"
						);
						continue;
					};
					utxo.spent_height = None;
					utxo_table
						.insert(&entry.outpoint, utxo.to_bytes().as_slice())
						.context("restoring unspent utxo")?;
				} else {
					// Delete UTXO that was created by this block
					utxo_table.remove(&entry.outpoint).context("removing created utxo")?;
				}
			}
		}

		// Delete all wallet transactions at this height
		let start = make_tx_key(height, 0);
		let end = make_tx_key(height, u32::MAX);
		let keys: Vec<[u8; 8]> = tx_table
			.range::<&[u8; 8]>(&start..=&end)
			.context("ranging wallet_txs for undo delete")?
			.map(|entry| {
				let (key_guard, _) = entry.context("reading tx key for undo delete")?;
				Ok(*key_guard.value())
			})
			.collect::<Result<Vec<_>>>()?;

		for key in &keys {
			tx_table.remove(key).context("removing wallet tx")?;
		}
	}
	txn.commit().context("committing undo_block")?;

	debug!(height, "wallet: undid block");
	Ok(())
}
