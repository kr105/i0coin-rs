// SPDX-License-Identifier: Apache-2.0

use std::path::Path;

use anyhow::{Context, Result, bail};
use redb::{Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, TableDefinition};
use tracing::error;

use crate::consensus::U256;
use crate::types::block::{BlockHeader, HEADER_SIZE, V2_HEADER_SIZE};
use crate::types::hash::Hash256;

use super::header_store_backend::HeaderStoreBackend;

/// Entry size for V1 headers: 80 (header) + 4 (height) + 32 (chainwork)
const V1_ENTRY_SIZE: usize = HEADER_SIZE + 4 + 32;

/// Entry size for V2 headers: 256 (header) + 4 (height) + 32 (chainwork)
const V2_ENTRY_SIZE: usize = V2_HEADER_SIZE + 4 + 32;

/// Table mapping block hash (32 bytes) to serialized header data
///
/// Value layout: `[header][height 4 LE][chainwork 32 LE]`
///
/// Header size depends on version (80 bytes V1, 256 bytes V2).
/// `AuxPoW` data is NOT stored here -- it lives in the block flat files.
/// When serving headers to peers, `AuxPoW` is loaded from the block store
/// on demand. Variable-length values are used to support both header sizes
/// without migration
const HEADERS: TableDefinition<&[u8; 32], &[u8]> = TableDefinition::new("headers");

/// Table storing invalid tip hashes (hash -> empty value)
const INVALID_TIPS: TableDefinition<&[u8; 32], ()> = TableDefinition::new("invalid_tips");

/// Table mapping height (u32) to block hash on the active chain
///
/// Used to reconstruct the active chain without loading all headers into RAM.
/// Only active-chain entries are stored; fork headers are not indexed by height
const ACTIVE_CHAIN: TableDefinition<u32, &[u8; 32]> = TableDefinition::new("active_chain");

/// Sanity cap for header count to prevent memory exhaustion from corrupted databases
const MAX_LOADABLE_HEADERS: u64 = 10_000_000;

/// redb-backed persistent storage for block headers
///
/// Uses a table keyed by block hash. Each value encodes the header
/// (80 bytes V1 / 256 bytes V2), 4-byte LE height, and 32-byte LE chainwork
pub struct RedbHeaderStore {
	db: Database,
}

impl RedbHeaderStore {
	/// Opens (or creates) a header database at the given path
	pub fn open(path: &Path) -> Result<Self> {
		let db = super::open_or_recreate_db_with_cache(path, Some(128 * 1024 * 1024))?;

		{
			let txn = db.begin_write().context("failed to begin write txn for schema check")?;
			{
				let _t = txn.open_table(HEADERS).context("failed to open headers table")?;
				let _t = txn
					.open_table(INVALID_TIPS)
					.context("failed to open invalid_tips table")?;
				let _t = txn
					.open_table(ACTIVE_CHAIN)
					.context("failed to open active_chain table")?;
			}
			txn.commit().context("failed to commit table creation")?;
		}

		Ok(Self { db })
	}
}

/// Encodes a header entry (without `AuxPoW`) into bytes
fn encode_entry(header: &BlockHeader, height: u32, chainwork: U256) -> Vec<u8> {
	let capacity = match header {
		BlockHeader::V1(_) => V1_ENTRY_SIZE,
		BlockHeader::V2(_) => V2_ENTRY_SIZE,
	};
	let mut buf = Vec::with_capacity(capacity);
	buf.extend_from_slice(&header.to_bytes());
	buf.extend_from_slice(&height.to_le_bytes());
	let cw_bytes = chainwork.to_little_endian();
	buf.extend_from_slice(&cw_bytes);
	buf
}

/// Decodes a header entry from a byte slice
///
/// Distinguishes V1 (116 bytes) from V2 (292 bytes) entries by length
pub fn decode_entry(hash_bytes: &[u8; 32], buf: &[u8]) -> Result<(Hash256, BlockHeader, u32, U256)> {
	let hash = Hash256::from_bytes(*hash_bytes);

	// V2 entries are 292 bytes, V1 entries are 116 bytes
	// Check V2 first since V1 would also match a longer buffer
	let (header, header_size) = if buf.len() >= V2_ENTRY_SIZE {
		#[allow(clippy::indexing_slicing)] // buf.len() >= V2_ENTRY_SIZE checked above
		let h = BlockHeader::from_v2_bytes(&buf[..V2_HEADER_SIZE]).context("failed to decode v2 header from entry")?;
		(h, V2_HEADER_SIZE)
	} else if buf.len() >= V1_ENTRY_SIZE {
		#[allow(clippy::indexing_slicing)] // buf.len() >= V1_ENTRY_SIZE checked above
		let h = BlockHeader::from_bytes(&buf[..HEADER_SIZE]).context("failed to decode header from entry")?;
		(h, HEADER_SIZE)
	} else {
		bail!(
			"entry too short: {} bytes, minimum {} (v1) or {} (v2)",
			buf.len(),
			V1_ENTRY_SIZE,
			V2_ENTRY_SIZE
		);
	};

	// header_size is 80 or 256, additions cannot overflow usize.
	// Slicing is safe: buf.len() >= V1_ENTRY_SIZE (116) or V2_ENTRY_SIZE (292)
	// guarantees header_size + 4 + 32 <= buf.len()
	#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
	let height = u32::from_le_bytes(
		buf[header_size..header_size + 4]
			.try_into()
			.context("failed to decode height")?,
	);

	#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
	let cw_bytes: [u8; 32] = buf[header_size + 4..header_size + 4 + 32]
		.try_into()
		.context("failed to decode chainwork bytes")?;
	let chainwork = U256::from_little_endian(&cw_bytes);

	Ok((hash, header, height, chainwork))
}

impl HeaderStoreBackend for RedbHeaderStore {
	fn persist_header(&self, hash: &Hash256, header: &BlockHeader, height: u32, chainwork: U256) -> Result<()> {
		let entry = encode_entry(header, height, chainwork);

		let txn = self.db.begin_write().context("failed to begin write txn")?;
		{
			let mut table = txn.open_table(HEADERS).context("failed to open headers table")?;
			table
				.insert(hash.as_bytes(), entry.as_slice())
				.context("failed to insert header")?;
		}
		txn.commit().context("failed to commit header persist")?;
		Ok(())
	}

	fn persist_headers(&self, headers: &[(Hash256, BlockHeader, u32, U256)]) -> Result<()> {
		if headers.is_empty() {
			return Ok(());
		}

		let txn = self.db.begin_write().context("failed to begin write txn for batch")?;
		{
			let mut table = txn.open_table(HEADERS).context("failed to open headers table")?;
			for (hash, header, height, chainwork) in headers {
				let entry = encode_entry(header, *height, *chainwork);
				table
					.insert(hash.as_bytes(), entry.as_slice())
					.context("failed to insert header in batch")?;
			}
		}
		txn.commit().context("failed to commit batch persist")?;
		Ok(())
	}

	fn load_all(&self) -> Result<Vec<(Hash256, BlockHeader, u32, U256)>> {
		let txn = self.db.begin_read().context("failed to begin read txn")?;
		let table = txn.open_table(HEADERS).context("failed to open headers table")?;

		let len = table.len().context("failed to get table length")?;

		if len > MAX_LOADABLE_HEADERS {
			error!(
				count = len,
				max = MAX_LOADABLE_HEADERS,
				"header database has unreasonable entry count"
			);
			bail!("header database has {len} entries, exceeds safety limit of {MAX_LOADABLE_HEADERS}");
		}

		#[allow(clippy::cast_possible_truncation)] // capped by MAX_LOADABLE_HEADERS which fits in usize
		let mut result = Vec::with_capacity(len as usize);

		for entry in table.iter().context("failed to iterate headers table")? {
			let (key_guard, value_guard) = entry.context("failed to read header entry")?;
			let hash_bytes: &[u8; 32] = key_guard.value();
			let buf: &[u8] = value_guard.value();
			result.push(decode_entry(hash_bytes, buf)?);
		}

		Ok(result)
	}

	fn persist_invalid_tip(&self, hash: &Hash256) -> Result<()> {
		let txn = self
			.db
			.begin_write()
			.context("failed to begin write txn for invalid tip")?;
		{
			let mut table = txn
				.open_table(INVALID_TIPS)
				.context("failed to open invalid_tips table")?;
			table
				.insert(hash.as_bytes(), ())
				.context("failed to insert invalid tip")?;
		}
		txn.commit().context("failed to commit invalid tip persist")?;
		Ok(())
	}

	fn load_invalid_tips(&self) -> Result<Vec<Hash256>> {
		let txn = self
			.db
			.begin_read()
			.context("failed to begin read txn for invalid tips")?;
		let table = txn
			.open_table(INVALID_TIPS)
			.context("failed to open invalid_tips table")?;

		let mut result = Vec::new();
		for entry in table.iter().context("failed to iterate invalid_tips table")? {
			let (key_guard, _) = entry.context("failed to read invalid tip entry")?;
			let hash_bytes: &[u8; 32] = key_guard.value();
			result.push(Hash256::from_bytes(*hash_bytes));
		}

		Ok(result)
	}

	fn count(&self) -> Result<u64> {
		let txn = self.db.begin_read().context("failed to begin read txn for count")?;
		let table = txn
			.open_table(HEADERS)
			.context("failed to open headers table for count")?;
		table.len().context("failed to get table length")
	}

	fn clear(&self) -> Result<()> {
		let txn = self.db.begin_write().context("failed to begin write txn for clear")?;
		if let Err(e) = txn.delete_table(HEADERS) {
			tracing::warn!(error = %e, "failed to delete headers table during clear (may not exist)");
		}
		if let Err(e) = txn.delete_table(INVALID_TIPS) {
			tracing::warn!(error = %e, "failed to delete invalid_tips table during clear (may not exist)");
		}
		if let Err(e) = txn.delete_table(ACTIVE_CHAIN) {
			tracing::warn!(error = %e, "failed to delete active_chain table during clear (may not exist)");
		}
		txn.open_table(HEADERS)
			.context("failed to recreate headers table after clear")?;
		txn.open_table(INVALID_TIPS)
			.context("failed to recreate invalid_tips table after clear")?;
		txn.open_table(ACTIVE_CHAIN)
			.context("failed to recreate active_chain table after clear")?;
		txn.commit().context("failed to commit clear")?;
		Ok(())
	}

	fn load_one(&self, hash: &Hash256) -> Result<Option<(BlockHeader, u32, U256)>> {
		let txn = self.db.begin_read().context("failed to begin read txn for load_one")?;
		let table = txn.open_table(HEADERS).context("failed to open headers table")?;
		let guard = table.get(hash.as_bytes()).context("failed to get header by hash")?;
		match guard {
			Some(value) => {
				let buf: &[u8] = value.value();
				let (_hash, header, height, chainwork) = decode_entry(hash.as_bytes(), buf)?;
				Ok(Some((header, height, chainwork)))
			}
			None => Ok(None),
		}
	}

	fn load_active_hash(&self, height: u32) -> Result<Option<Hash256>> {
		let txn = self
			.db
			.begin_read()
			.context("failed to begin read txn for load_active_hash")?;
		let table = txn
			.open_table(ACTIVE_CHAIN)
			.context("failed to open active_chain table")?;
		let guard = table.get(height).context("failed to get active chain hash")?;
		Ok(guard.map(|v| Hash256::from_bytes(*v.value())))
	}

	fn load_active_hashes_range(&self, start: u32, end: u32) -> Result<Vec<(u32, Hash256)>> {
		let txn = self
			.db
			.begin_read()
			.context("failed to begin read txn for load_active_hashes_range")?;
		let table = txn
			.open_table(ACTIVE_CHAIN)
			.context("failed to open active_chain table")?;
		let iter = table.range(start..end).context("failed to range scan active_chain")?;
		let mut result = Vec::new();
		for entry in iter {
			let (key, value) = entry.context("failed to read active_chain entry")?;
			result.push((key.value(), Hash256::from_bytes(*value.value())));
		}
		Ok(result)
	}

	fn set_active_hash(&self, height: u32, hash: &Hash256) -> Result<()> {
		let txn = self
			.db
			.begin_write()
			.context("failed to begin write txn for set_active_hash")?;
		{
			let mut table = txn
				.open_table(ACTIVE_CHAIN)
				.context("failed to open active_chain table")?;
			table
				.insert(height, hash.as_bytes())
				.context("failed to insert active chain hash")?;
		}
		txn.commit().context("failed to commit set_active_hash")?;
		Ok(())
	}

	fn set_active_hashes(&self, entries: &[(u32, Hash256)]) -> Result<()> {
		if entries.is_empty() {
			return Ok(());
		}
		let txn = self
			.db
			.begin_write()
			.context("failed to begin write txn for set_active_hashes")?;
		{
			let mut table = txn
				.open_table(ACTIVE_CHAIN)
				.context("failed to open active_chain table")?;
			for (height, hash) in entries {
				table
					.insert(*height, hash.as_bytes())
					.context("failed to insert active chain hash in batch")?;
			}
		}
		txn.commit().context("failed to commit set_active_hashes")?;
		Ok(())
	}

	fn persist_and_activate(
		&self,
		headers: &[(Hash256, BlockHeader, u32, U256)],
		active: &[(u32, Hash256)],
	) -> Result<()> {
		if headers.is_empty() && active.is_empty() {
			return Ok(());
		}

		let txn = self
			.db
			.begin_write()
			.context("failed to begin write txn for persist_and_activate")?;
		{
			let mut header_table = txn.open_table(HEADERS).context("failed to open headers table")?;
			for (hash, header, height, chainwork) in headers {
				let entry = encode_entry(header, *height, *chainwork);
				header_table
					.insert(hash.as_bytes(), entry.as_slice())
					.context("failed to insert header")?;
			}

			let mut active_table = txn
				.open_table(ACTIVE_CHAIN)
				.context("failed to open active_chain table")?;
			for (height, hash) in active {
				active_table
					.insert(*height, hash.as_bytes())
					.context("failed to insert active chain hash")?;
			}
		}
		txn.commit().context("failed to commit persist_and_activate")?;
		Ok(())
	}

	fn truncate_active_chain(&self, new_len: u32) -> Result<()> {
		let txn = self
			.db
			.begin_write()
			.context("failed to begin write txn for truncate_active_chain")?;
		{
			let mut table = txn
				.open_table(ACTIVE_CHAIN)
				.context("failed to open active_chain table")?;
			// Collect keys to remove first, then remove them
			let keys: Vec<u32> = table
				.range(new_len..)
				.context("failed to range scan for truncation")?
				.map(|entry| entry.map(|(k, _)| k.value()))
				.collect::<std::result::Result<Vec<_>, _>>()
				.context("failed to read entries during truncation")?;
			for key in keys {
				table
					.remove(key)
					.context("failed to remove active chain entry during truncation")?;
			}
		}
		txn.commit().context("failed to commit truncate_active_chain")?;
		Ok(())
	}

	fn active_chain_len(&self) -> Result<u32> {
		let txn = self
			.db
			.begin_read()
			.context("failed to begin read txn for active_chain_len")?;
		let table = txn
			.open_table(ACTIVE_CHAIN)
			.context("failed to open active_chain table")?;
		let len = table.len().context("failed to get active_chain length")?;
		#[allow(clippy::cast_possible_truncation)] // active chain length will never exceed u32::MAX
		Ok(len as u32)
	}
}
