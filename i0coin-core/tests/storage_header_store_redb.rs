// Tests use unwrap/indexing for brevity since panics are the intended failure mode
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use i0coin_core::consensus::U256;
use i0coin_core::storage::header_store_backend::HeaderStoreBackend;
use i0coin_core::storage::header_store_redb::{RedbHeaderStore, decode_entry};
use i0coin_core::types::block::{BlockHeader, HEADER_SIZE, V2_HEADER_SIZE};
use i0coin_core::types::hash::Hash256;

const fn test_v1_header() -> BlockHeader {
	BlockHeader::v1(1, Hash256::ZERO, Hash256::ZERO, 0, 0x1d00_ffff, 0)
}

const fn test_v2_header() -> BlockHeader {
	BlockHeader::v2(
		1,
		Hash256::ZERO,
		Hash256::ZERO,
		0,
		0x1d00_ffff,
		0,
		100,
		Hash256::ZERO,
		Hash256::ZERO,
		Hash256::ZERO,
		0,
	)
}

#[test]
fn persist_and_load_v1_header() {
	let dir = tempfile::tempdir().unwrap();
	let store = RedbHeaderStore::open(dir.path().join("headers.redb").as_path()).unwrap();
	let header = test_v1_header();
	let hash = header.block_hash();
	let chainwork = U256::from(42u64);
	store.persist_header(&hash, &header, 0, chainwork).unwrap();
	let loaded = store.load_all().unwrap();
	assert_eq!(loaded.len(), 1);
	let (h, hdr, height, cw) = &loaded[0];
	assert_eq!(*h, hash);
	assert_eq!(*height, 0);
	assert_eq!(*cw, chainwork);
	assert!(matches!(hdr, BlockHeader::V1(_)));
	assert_eq!(hdr.to_bytes().len(), HEADER_SIZE);
}

#[test]
fn persist_and_load_v2_header() {
	let dir = tempfile::tempdir().unwrap();
	let store = RedbHeaderStore::open(dir.path().join("headers.redb").as_path()).unwrap();
	let header = test_v2_header();
	let hash = header.block_hash();
	let chainwork = U256::from(100u64);
	store.persist_header(&hash, &header, 100, chainwork).unwrap();
	let loaded = store.load_all().unwrap();
	assert_eq!(loaded.len(), 1);
	let (h, hdr, height, cw) = &loaded[0];
	assert_eq!(*h, hash);
	assert_eq!(*height, 100);
	assert_eq!(*cw, chainwork);
	assert!(matches!(hdr, BlockHeader::V2(_)));
	assert_eq!(hdr.to_bytes().len(), V2_HEADER_SIZE);
}

#[test]
fn load_mixed_v1_and_v2_headers() {
	let dir = tempfile::tempdir().unwrap();
	let store = RedbHeaderStore::open(dir.path().join("headers.redb").as_path()).unwrap();
	let v1 = test_v1_header();
	let v1_hash = v1.block_hash();
	store.persist_header(&v1_hash, &v1, 0, U256::from(1u64)).unwrap();
	let v2 = test_v2_header();
	let v2_hash = v2.block_hash();
	store.persist_header(&v2_hash, &v2, 100, U256::from(2u64)).unwrap();
	let loaded = store.load_all().unwrap();
	assert_eq!(loaded.len(), 2);
	let v1_count = loaded
		.iter()
		.filter(|(_, h, _, _)| matches!(h, BlockHeader::V1(_)))
		.count();
	let v2_count = loaded
		.iter()
		.filter(|(_, h, _, _)| matches!(h, BlockHeader::V2(_)))
		.count();
	assert_eq!(v1_count, 1);
	assert_eq!(v2_count, 1);
}

#[test]
fn batch_persist_mixed_v1_v2() {
	let dir = tempfile::tempdir().unwrap();
	let store = RedbHeaderStore::open(dir.path().join("headers.redb").as_path()).unwrap();

	let v1 = test_v1_header();
	let v1_hash = v1.block_hash();
	let v2 = test_v2_header();
	let v2_hash = v2.block_hash();

	let batch = vec![
		(v1_hash, v1, 0u32, U256::from(1u64)),
		(v2_hash, v2, 100u32, U256::from(2u64)),
	];
	store.persist_headers(&batch).unwrap();

	let loaded = store.load_all().unwrap();
	assert_eq!(loaded.len(), 2);

	let v1_entry = loaded.iter().find(|(h, _, _, _)| *h == v1_hash).unwrap();
	assert!(matches!(v1_entry.1, BlockHeader::V1(_)));
	assert_eq!(v1_entry.2, 0);

	let v2_entry = loaded.iter().find(|(h, _, _, _)| *h == v2_hash).unwrap();
	assert!(matches!(v2_entry.1, BlockHeader::V2(_)));
	assert_eq!(v2_entry.2, 100);
}

#[test]
fn decode_entry_rejects_undersized_buffer() {
	let hash = [0u8; 32];

	// Empty buffer
	let result = decode_entry(&hash, &[]);
	assert!(result.is_err());
	assert!(result.unwrap_err().to_string().contains("entry too short"));

	// Too short for V1 (needs 116)
	let result = decode_entry(&hash, &[0u8; 115]);
	assert!(result.is_err());
	assert!(result.unwrap_err().to_string().contains("entry too short"));

	// Exactly V1 size works
	let v1 = test_v1_header();
	let v1_bytes = v1.to_bytes();
	let mut entry = Vec::new();
	entry.extend_from_slice(&v1_bytes);
	entry.extend_from_slice(&0u32.to_le_bytes());
	entry.extend_from_slice(&[0u8; 32]);
	assert_eq!(entry.len(), 116);
	let result = decode_entry(&hash, &entry);
	assert!(result.is_ok());
}
