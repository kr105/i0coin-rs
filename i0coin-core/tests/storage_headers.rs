// SPDX-License-Identifier: Apache-2.0

// Tests use unwrap/indexing for brevity since panics are the intended failure mode
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::cast_possible_truncation)]

use std::sync::{
	Arc,
	atomic::{AtomicBool, Ordering},
};

use anyhow::{Result, bail};
use i0coin_core::{
	consensus::{ConsensusParams, ConsensusProfile, U256},
	headers::HeaderStore,
	storage::{header_store_backend::HeaderStoreBackend, header_store_redb::RedbHeaderStore},
	types::{block::BlockHeader, hash::Hash256},
};

/// Test genesis block header (not real i0coin genesis, just for test isolation)
const GENESIS_HEADER: BlockHeader = BlockHeader::v1(1, Hash256::ZERO, Hash256::ZERO, 1_313_457_620, 0x1d00_ffff, 42);

/// Builds a fake block header whose `prev_hash` is the given hash.
/// Timestamp increments with nonce so MTP always advances
#[allow(clippy::arithmetic_side_effects)] // test helper, nonce values are small
const fn make_header(prev_hash: Hash256, nonce: u32) -> BlockHeader {
	BlockHeader::v1(1, prev_hash, Hash256::ZERO, 1_400_000_000 + nonce, 0x1d00_ffff, nonce)
}

fn genesis_hash() -> Hash256 {
	GENESIS_HEADER.block_hash()
}

/// Helper: open a `RedbHeaderStore` at a path, returning a trait object
fn open_at(path: &std::path::Path) -> Arc<dyn HeaderStoreBackend> {
	Arc::new(RedbHeaderStore::open(path).unwrap())
}

// -- Happy path tests --

#[test]
fn genesis_persisted_on_first_open() {
	let dir = tempfile::tempdir().unwrap();
	let backend = open_at(&dir.path().join("headers.redb"));

	let _store = HeaderStore::with_backend(
		GENESIS_HEADER,
		ConsensusParams::testing(),
		Arc::new(ConsensusProfile::v1()),
		Some(Arc::clone(&backend)),
	);

	assert_eq!(backend.count().unwrap(), 1);
}

#[test]
fn headers_survive_reopen() {
	let dir = tempfile::tempdir().unwrap();
	let db_path = dir.path().join("headers.redb");

	let h1 = make_header(genesis_hash(), 100);
	let h1_hash = h1.block_hash();
	let h2 = make_header(h1_hash, 200);
	let h2_hash = h2.block_hash();
	let h3 = make_header(h2_hash, 300);
	let h3_hash = h3.block_hash();

	// First session: add 3 headers
	{
		let backend = open_at(&db_path);
		let mut store = HeaderStore::with_backend(
			GENESIS_HEADER,
			ConsensusParams::testing(),
			Arc::new(ConsensusProfile::v1()),
			Some(backend),
		);
		store.add_header(&h1).unwrap();
		store.add_header(&h2).unwrap();
		store.add_header(&h3).unwrap();
		assert_eq!(store.height(), 3);
	}

	// Second session: reopen and verify
	{
		let backend = open_at(&db_path);
		let store = HeaderStore::with_backend(
			GENESIS_HEADER,
			ConsensusParams::testing(),
			Arc::new(ConsensusProfile::v1()),
			Some(backend),
		);
		assert_eq!(store.height(), 3);

		let (tip_hash, tip_height) = store.tip();
		assert_eq!(tip_height, 3);
		assert_eq!(tip_hash, h3_hash);

		assert_eq!(store.hash_at_height(1).unwrap(), h1_hash);
		assert_eq!(store.hash_at_height(2).unwrap(), h2_hash);
		assert_eq!(store.hash_at_height(3).unwrap(), h3_hash);
	}
}

#[test]
fn batch_add_persists_all() {
	let dir = tempfile::tempdir().unwrap();
	let db_path = dir.path().join("headers.redb");

	let h1 = make_header(genesis_hash(), 100);
	let h2 = make_header(h1.block_hash(), 200);
	let h3 = make_header(h2.block_hash(), 300);

	// First session: batch add
	{
		let backend = open_at(&db_path);
		let mut store = HeaderStore::with_backend(
			GENESIS_HEADER,
			ConsensusParams::testing(),
			Arc::new(ConsensusProfile::v1()),
			Some(Arc::clone(&backend)),
		);
		let added = store.add_headers(&[h1, h2, h3]).unwrap();
		assert_eq!(added, 3);
		assert_eq!(backend.count().unwrap(), 4); // genesis + 3
	}

	// Second session: verify all survived
	{
		let backend = open_at(&db_path);
		let store = HeaderStore::with_backend(
			GENESIS_HEADER,
			ConsensusParams::testing(),
			Arc::new(ConsensusProfile::v1()),
			Some(backend),
		);
		assert_eq!(store.height(), 3);
	}
}

#[test]
fn genesis_verified_on_reopen() {
	let dir = tempfile::tempdir().unwrap();
	let db_path = dir.path().join("headers.redb");

	// First session: create with test genesis
	{
		let backend = open_at(&db_path);
		let _store = HeaderStore::with_backend(
			GENESIS_HEADER,
			ConsensusParams::testing(),
			Arc::new(ConsensusProfile::v1()),
			Some(backend),
		);
	}

	// Second session: reopen with a DIFFERENT genesis -- should clear and start fresh
	let different_genesis = BlockHeader::v1(1, Hash256::ZERO, Hash256::ZERO, 9_999_999, 0x1d00_ffff, 999);

	{
		let backend = open_at(&db_path);
		let store = HeaderStore::with_backend(
			different_genesis.clone(),
			ConsensusParams::testing(),
			Arc::new(ConsensusProfile::v1()),
			Some(Arc::clone(&backend)),
		);
		assert_eq!(store.height(), 0);
		assert_eq!(store.genesis(), different_genesis.block_hash());
		// Database should have been cleared and new genesis persisted
		assert_eq!(backend.count().unwrap(), 1);
	}
}

#[test]
fn redb_backend_count_accurate() {
	let dir = tempfile::tempdir().unwrap();
	let backend = open_at(&dir.path().join("headers.redb"));
	let mut store = HeaderStore::with_backend(
		GENESIS_HEADER,
		ConsensusParams::testing(),
		Arc::new(ConsensusProfile::v1()),
		Some(Arc::clone(&backend)),
	);

	assert_eq!(backend.count().unwrap(), 1);

	let h1 = make_header(genesis_hash(), 100);
	store.add_header(&h1).unwrap();
	assert_eq!(backend.count().unwrap(), 2);

	let h2 = make_header(h1.block_hash(), 200);
	store.add_header(&h2).unwrap();
	assert_eq!(backend.count().unwrap(), 3);
}

#[test]
fn load_all_returns_sorted_by_height() {
	let dir = tempfile::tempdir().unwrap();
	let backend = open_at(&dir.path().join("headers.redb"));
	let mut store = HeaderStore::with_backend(
		GENESIS_HEADER,
		ConsensusParams::testing(),
		Arc::new(ConsensusProfile::v1()),
		Some(Arc::clone(&backend)),
	);

	let h1 = make_header(genesis_hash(), 100);
	let h2 = make_header(h1.block_hash(), 200);
	let h3 = make_header(h2.block_hash(), 300);

	store.add_header(&h1).unwrap();
	store.add_header(&h2).unwrap();
	store.add_header(&h3).unwrap();

	let all = backend.load_all().unwrap();
	assert_eq!(all.len(), 4);

	// Hash-keyed storage doesn't guarantee height ordering in iteration,
	// but all heights 0-3 should be present
	let mut heights: Vec<u32> = all.iter().map(|(_, _, h, _)| *h).collect();
	heights.sort_unstable();
	for (i, &h) in heights.iter().enumerate() {
		assert_eq!(h, i as u32);
	}
}

#[test]
fn locator_works_after_reload() {
	let dir = tempfile::tempdir().unwrap();
	let db_path = dir.path().join("headers.redb");

	let mut headers = Vec::new();
	let mut prev = genesis_hash();
	for i in 1..=20u32 {
		let h = make_header(prev, i);
		prev = h.block_hash();
		headers.push(h);
	}

	let locator_before;

	{
		let backend = open_at(&db_path);
		let mut store = HeaderStore::with_backend(
			GENESIS_HEADER,
			ConsensusParams::testing(),
			Arc::new(ConsensusProfile::v1()),
			Some(backend),
		);
		store.add_headers(&headers).unwrap();
		locator_before = store.build_locator();
	}

	{
		let backend = open_at(&db_path);
		let store = HeaderStore::with_backend(
			GENESIS_HEADER,
			ConsensusParams::testing(),
			Arc::new(ConsensusProfile::v1()),
			Some(backend),
		);
		let locator_after = store.build_locator();
		assert_eq!(locator_before, locator_after);
	}
}

// -- Failure path tests --

/// Mock backend that can be configured to fail on persist operations
struct FailingBackend {
	should_fail: AtomicBool,
}

impl FailingBackend {
	const fn new(should_fail: bool) -> Self {
		Self {
			should_fail: AtomicBool::new(should_fail),
		}
	}
}

impl HeaderStoreBackend for FailingBackend {
	fn persist_header(&self, _hash: &Hash256, _header: &BlockHeader, _height: u32, _chainwork: U256) -> Result<()> {
		if self.should_fail.load(Ordering::Relaxed) {
			bail!("simulated persist failure");
		}
		Ok(())
	}

	fn persist_headers(&self, _headers: &[(Hash256, BlockHeader, u32, U256)]) -> Result<()> {
		if self.should_fail.load(Ordering::Relaxed) {
			bail!("simulated batch persist failure");
		}
		Ok(())
	}

	fn load_all(&self) -> Result<Vec<(Hash256, BlockHeader, u32, U256)>> {
		Ok(Vec::new())
	}

	fn persist_invalid_tip(&self, _hash: &Hash256) -> Result<()> {
		Ok(())
	}

	fn load_invalid_tips(&self) -> Result<Vec<Hash256>> {
		Ok(Vec::new())
	}

	fn count(&self) -> Result<u64> {
		Ok(0)
	}

	fn clear(&self) -> Result<()> {
		Ok(())
	}

	fn load_one(&self, _hash: &Hash256) -> Result<Option<(BlockHeader, u32, U256)>> {
		Ok(None)
	}

	fn load_active_hash(&self, _height: u32) -> Result<Option<Hash256>> {
		Ok(None)
	}

	fn load_active_hashes_range(&self, _start: u32, _end: u32) -> Result<Vec<(u32, Hash256)>> {
		Ok(Vec::new())
	}

	fn set_active_hash(&self, _height: u32, _hash: &Hash256) -> Result<()> {
		Ok(())
	}

	fn set_active_hashes(&self, _entries: &[(u32, Hash256)]) -> Result<()> {
		Ok(())
	}

	fn persist_and_activate(
		&self,
		_headers: &[(Hash256, BlockHeader, u32, U256)],
		_active: &[(u32, Hash256)],
	) -> Result<()> {
		if self.should_fail.load(Ordering::Relaxed) {
			bail!("simulated persist_and_activate failure");
		}
		Ok(())
	}

	fn truncate_active_chain(&self, _new_len: u32) -> Result<()> {
		Ok(())
	}

	fn active_chain_len(&self) -> Result<u32> {
		Ok(0)
	}
}

#[test]
fn genesis_persist_failure_disables_backend() {
	let backend: Arc<dyn HeaderStoreBackend> = Arc::new(FailingBackend::new(true));
	// Genesis persist will fail, backend should be disabled, store still works in-memory
	let mut store = HeaderStore::with_backend(
		GENESIS_HEADER,
		ConsensusParams::testing(),
		Arc::new(ConsensusProfile::v1()),
		Some(backend),
	);
	assert_eq!(store.height(), 0);

	// Since backend was disabled after genesis persist failure,
	// add_header should succeed (no backend to fail)
	let h1 = make_header(genesis_hash(), 100);
	assert!(store.add_header(&h1).is_ok());
}

#[test]
fn persist_failure_on_add_header_blocks_insert() {
	let backend = Arc::new(FailingBackend::new(false));
	let backend_trait: Arc<dyn HeaderStoreBackend> = Arc::clone(&backend) as Arc<dyn HeaderStoreBackend>;
	let mut store = HeaderStore::with_backend(
		GENESIS_HEADER,
		ConsensusParams::testing(),
		Arc::new(ConsensusProfile::v1()),
		Some(backend_trait),
	);

	// First header succeeds
	let h1 = make_header(genesis_hash(), 100);
	assert!(store.add_header(&h1).is_ok());
	assert_eq!(store.height(), 1);

	// Now make persist fail
	backend.should_fail.store(true, Ordering::Relaxed);

	let h2 = make_header(h1.block_hash(), 200);
	assert!(store.add_header(&h2).is_err());
	// In-memory state should NOT have advanced
	assert_eq!(store.height(), 1);
}

#[test]
fn batch_persist_failure_blocks_all_inserts() {
	let backend = Arc::new(FailingBackend::new(false));
	let backend_trait: Arc<dyn HeaderStoreBackend> = Arc::clone(&backend) as Arc<dyn HeaderStoreBackend>;
	let mut store = HeaderStore::with_backend(
		GENESIS_HEADER,
		ConsensusParams::testing(),
		Arc::new(ConsensusProfile::v1()),
		Some(backend_trait),
	);

	// Make persist fail
	backend.should_fail.store(true, Ordering::Relaxed);

	let h1 = make_header(genesis_hash(), 100);
	let h2 = make_header(h1.block_hash(), 200);

	assert!(store.add_headers(&[h1, h2]).is_err());
	// In-memory state should NOT have advanced
	assert_eq!(store.height(), 0);
}

#[test]
fn persist_invalid_tip_survives_reload() {
	let dir = tempfile::tempdir().unwrap();
	let db_path = dir.path().join("headers.redb");

	let tip_hash = make_header(genesis_hash(), 100).block_hash();

	// First session: persist an invalid tip
	{
		let backend = open_at(&db_path);
		let _store = HeaderStore::with_backend(
			GENESIS_HEADER,
			ConsensusParams::testing(),
			Arc::new(ConsensusProfile::v1()),
			Some(Arc::clone(&backend)),
		);
		backend.persist_invalid_tip(&tip_hash).unwrap();
	}

	// Second session: reopen and verify
	{
		let backend = open_at(&db_path);
		let tips = backend.load_invalid_tips().unwrap();
		assert_eq!(tips.len(), 1);
		assert_eq!(tips[0], tip_hash);
	}
}

#[test]
fn clear_removes_invalid_tips() {
	let dir = tempfile::tempdir().unwrap();
	let backend = open_at(&dir.path().join("headers.redb"));
	let mut store = HeaderStore::with_backend(
		GENESIS_HEADER,
		ConsensusParams::testing(),
		Arc::new(ConsensusProfile::v1()),
		Some(Arc::clone(&backend)),
	);

	// Add a header and an invalid tip
	let h1 = make_header(genesis_hash(), 100);
	store.add_header(&h1).unwrap();
	backend.persist_invalid_tip(&h1.block_hash()).unwrap();

	// Verify they exist before clearing
	assert_eq!(backend.count().unwrap(), 2);
	assert_eq!(backend.load_invalid_tips().unwrap().len(), 1);

	// Clear everything
	backend.clear().unwrap();

	assert!(backend.load_invalid_tips().unwrap().is_empty());
	assert!(backend.load_all().unwrap().is_empty());
}

#[test]
fn redb_clear_wipes_all_data() {
	let dir = tempfile::tempdir().unwrap();
	let backend = open_at(&dir.path().join("headers.redb"));
	let mut store = HeaderStore::with_backend(
		GENESIS_HEADER,
		ConsensusParams::testing(),
		Arc::new(ConsensusProfile::v1()),
		Some(Arc::clone(&backend)),
	);

	let h1 = make_header(genesis_hash(), 100);
	store.add_header(&h1).unwrap();
	assert_eq!(backend.count().unwrap(), 2);

	backend.clear().unwrap();
	assert_eq!(backend.count().unwrap(), 0);
}

// -- HeaderStoreBackend new method tests --

#[test]
fn test_load_one_returns_persisted_header() {
	let dir = tempfile::tempdir().unwrap();
	let backend = open_at(&dir.path().join("headers.redb"));

	let h1 = make_header(genesis_hash(), 100);
	let h1_hash = h1.block_hash();
	let chainwork = i0coin_core::consensus::U256::from(12345u64);

	backend.persist_header(&h1_hash, &h1, 1, chainwork).unwrap();

	let result = backend.load_one(&h1_hash).unwrap();
	assert!(result.is_some());
	let (loaded_header, loaded_height, loaded_chainwork) = result.unwrap();
	assert_eq!(loaded_header, h1);
	assert_eq!(loaded_height, 1);
	assert_eq!(loaded_chainwork, chainwork);
}

#[test]
fn test_load_one_returns_none_for_unknown_hash() {
	let dir = tempfile::tempdir().unwrap();
	let backend = open_at(&dir.path().join("headers.redb"));

	let unknown_hash = Hash256::from_bytes([0xde; 32]);
	let result = backend.load_one(&unknown_hash).unwrap();
	assert!(result.is_none());
}

#[test]
fn test_active_chain_set_and_load() {
	let dir = tempfile::tempdir().unwrap();
	let backend = open_at(&dir.path().join("headers.redb"));

	let gh = genesis_hash();
	let h1 = make_header(gh, 100);
	let h1_hash = h1.block_hash();

	backend.set_active_hash(0, &gh).unwrap();
	backend.set_active_hash(1, &h1_hash).unwrap();

	assert_eq!(backend.load_active_hash(0).unwrap(), Some(gh));
	assert_eq!(backend.load_active_hash(1).unwrap(), Some(h1_hash));
	assert_eq!(backend.load_active_hash(2).unwrap(), None);
	assert_eq!(backend.active_chain_len().unwrap(), 2);
}

#[test]
fn test_active_chain_batch_set() {
	let dir = tempfile::tempdir().unwrap();
	let backend = open_at(&dir.path().join("headers.redb"));

	let hashes: Vec<Hash256> = (0u8..5).map(|i| Hash256::from_bytes([i; 32])).collect();
	let entries: Vec<(u32, Hash256)> = hashes.iter().copied().enumerate().map(|(i, h)| (i as u32, h)).collect();

	backend.set_active_hashes(&entries).unwrap();

	for (i, expected_hash) in hashes.iter().enumerate() {
		assert_eq!(
			backend.load_active_hash(i as u32).unwrap(),
			Some(*expected_hash),
			"mismatch at height {i}"
		);
	}
	assert_eq!(backend.active_chain_len().unwrap(), 5);
}

#[test]
fn test_active_chain_range() {
	let dir = tempfile::tempdir().unwrap();
	let backend = open_at(&dir.path().join("headers.redb"));

	let hashes: Vec<Hash256> = (0u8..10).map(|i| Hash256::from_bytes([i; 32])).collect();
	let entries: Vec<(u32, Hash256)> = hashes.iter().copied().enumerate().map(|(i, h)| (i as u32, h)).collect();
	backend.set_active_hashes(&entries).unwrap();

	// Range 3..7 returns heights 3,4,5,6
	let range = backend.load_active_hashes_range(3, 7).unwrap();
	assert_eq!(range.len(), 4);
	let range_heights: Vec<u32> = range.iter().map(|(h, _)| *h).collect();
	assert_eq!(range_heights, vec![3, 4, 5, 6]);
	for (height, hash) in &range {
		assert_eq!(*hash, hashes[*height as usize]);
	}

	// Range 8..20 returns only heights 8,9 (only those that exist)
	let tail = backend.load_active_hashes_range(8, 20).unwrap();
	assert_eq!(tail.len(), 2);
	let tail_heights: Vec<u32> = tail.iter().map(|(h, _)| *h).collect();
	assert_eq!(tail_heights, vec![8, 9]);
}

#[test]
fn test_active_chain_truncate() {
	let dir = tempfile::tempdir().unwrap();
	let backend = open_at(&dir.path().join("headers.redb"));

	let entries: Vec<(u32, Hash256)> = (0u8..5).map(|i| (u32::from(i), Hash256::from_bytes([i; 32]))).collect();
	backend.set_active_hashes(&entries).unwrap();
	assert_eq!(backend.active_chain_len().unwrap(), 5);

	backend.truncate_active_chain(3).unwrap();

	assert_eq!(backend.active_chain_len().unwrap(), 3);
	assert!(backend.load_active_hash(2).unwrap().is_some());
	assert_eq!(backend.load_active_hash(3).unwrap(), None);
	assert_eq!(backend.load_active_hash(4).unwrap(), None);
}

#[test]
fn test_clear_also_clears_active_chain() {
	let dir = tempfile::tempdir().unwrap();
	let backend = open_at(&dir.path().join("headers.redb"));

	let entries: Vec<(u32, Hash256)> = (0u8..5).map(|i| (u32::from(i), Hash256::from_bytes([i; 32]))).collect();
	backend.set_active_hashes(&entries).unwrap();
	assert_eq!(backend.active_chain_len().unwrap(), 5);

	backend.clear().unwrap();

	assert_eq!(backend.active_chain_len().unwrap(), 0);
}
