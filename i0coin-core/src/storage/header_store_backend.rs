// SPDX-License-Identifier: Apache-2.0

use anyhow::Result;

use crate::consensus::U256;
use crate::types::{block::BlockHeader, hash::Hash256};

/// Persistence backend for block headers
///
/// Implementations handle durable storage of headers so the chain survives
/// restarts. The in-memory `HeaderStore` remains the hot path for reads;
/// backends are write-through only
pub trait HeaderStoreBackend: Send + Sync {
	/// Persists a single header keyed by its hash
	fn persist_header(&self, hash: &Hash256, header: &BlockHeader, height: u32, chainwork: U256) -> Result<()>;

	/// Persists a batch of headers in a single transaction
	fn persist_headers(&self, headers: &[(Hash256, BlockHeader, u32, U256)]) -> Result<()>;

	/// Loads all stored headers. Returns (hash, header, height, chainwork) tuples
	fn load_all(&self) -> Result<Vec<(Hash256, BlockHeader, u32, U256)>>;

	/// Persists an invalid tip hash
	fn persist_invalid_tip(&self, hash: &Hash256) -> Result<()>;

	/// Loads all invalid tip hashes
	fn load_invalid_tips(&self) -> Result<Vec<Hash256>>;

	/// Returns the number of stored headers (diagnostics)
	fn count(&self) -> Result<u64>;

	/// Removes all stored headers and invalid tips (used on genesis mismatch)
	fn clear(&self) -> Result<()>;

	/// Loads a single header by hash
	fn load_one(&self, hash: &Hash256) -> Result<Option<(BlockHeader, u32, U256)>>;

	/// Returns the hash at the given height on the active chain
	fn load_active_hash(&self, height: u32) -> Result<Option<Hash256>>;

	/// Returns (height, hash) pairs for a range of heights on the active chain
	fn load_active_hashes_range(&self, start: u32, end: u32) -> Result<Vec<(u32, Hash256)>>;

	/// Sets the active chain hash at a given height
	fn set_active_hash(&self, height: u32, hash: &Hash256) -> Result<()>;

	/// Sets active chain hashes for a batch of heights in a single transaction
	fn set_active_hashes(&self, entries: &[(u32, Hash256)]) -> Result<()>;

	/// Persists headers and activates them atomically in a single transaction.
	/// If the process dies mid-write, either both or neither are visible on reload
	fn persist_and_activate(
		&self,
		headers: &[(Hash256, BlockHeader, u32, U256)],
		active: &[(u32, Hash256)],
	) -> Result<()>;

	/// Removes all active chain entries at height >= `new_len`
	fn truncate_active_chain(&self, new_len: u32) -> Result<()>;

	/// Returns the number of entries in the active chain table
	fn active_chain_len(&self) -> Result<u32>;

	/// One-time migration: populates the active chain table from existing headers.
	/// Default implementation does nothing (for backends that don't need migration)
	fn migrate_active_chain_if_needed(&self) -> Result<bool> {
		Ok(false)
	}
}
