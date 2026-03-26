// SPDX-License-Identifier: Apache-2.0

// Tests use unwrap/indexing for brevity since panics are the intended failure mode
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use i0coin_core::consensus::U256;
use i0coin_core::storage::header_store_backend::HeaderStoreBackend;
use i0coin_core::storage::header_store_redb::RedbHeaderStore;
use i0coin_core::types::block::BlockHeader;
use i0coin_core::types::hash::Hash256;

#[test]
fn roundtrip_v1_header_without_auxpow() {
	let dir = tempfile::tempdir().unwrap();
	let db_path = dir.path().join("headers.redb");
	let store = RedbHeaderStore::open(&db_path).unwrap();

	let header = BlockHeader::v1(1, Hash256::ZERO, Hash256::ZERO, 1_600_000_000, 0x1d00_ffff, 42);
	let hash = header.block_hash();
	let chainwork = U256::from(5678u64);

	store.persist_header(&hash, &header, 100, chainwork).unwrap();

	let loaded = store.load_all().unwrap();
	assert_eq!(loaded.len(), 1);
	let (_, loaded_header, loaded_height, _) = &loaded[0];
	assert_eq!(*loaded_height, 100);
	assert!(loaded_header.auxpow().is_none());
}

#[test]
fn batch_persist_roundtrip() {
	let dir = tempfile::tempdir().unwrap();
	let db_path = dir.path().join("headers.redb");
	let store = RedbHeaderStore::open(&db_path).unwrap();

	let h1 = BlockHeader::v1(1, Hash256::ZERO, Hash256::ZERO, 1_000, 0x1d00_ffff, 1);
	let h2 = BlockHeader::v1(1, h1.block_hash(), Hash256::ZERO, 2_000, 0x1d00_ffff, 2);

	let batch = vec![
		(h1.block_hash(), h1, 0u32, U256::from(1u64)),
		(h2.block_hash(), h2, 1u32, U256::from(2u64)),
	];
	store.persist_headers(&batch).unwrap();

	let loaded = store.load_all().unwrap();
	assert_eq!(loaded.len(), 2);
}
