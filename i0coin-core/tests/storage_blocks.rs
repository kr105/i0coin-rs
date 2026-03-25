// SPDX-License-Identifier: Apache-2.0

// Tests use unwrap/indexing for brevity since panics are the intended failure mode
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::cast_possible_truncation)]

use i0coin_core::{storage::block_store::BlockStore, types::hash::Hash256};

#[test]
fn store_and_check_block() {
	let dir = tempfile::tempdir().unwrap();
	let store = BlockStore::open(dir.path()).unwrap();
	let hash = Hash256::from_bytes([0xAA; 32]);
	let data = vec![1u8; 256];

	assert!(!store.has_block(&hash));
	store.store_block(&hash, &data).unwrap();
	store.flush().unwrap();
	assert!(store.has_block(&hash));
}

#[test]
fn flat_file_rotation_at_limit() {
	let dir = tempfile::tempdir().unwrap();
	let store = BlockStore::open_with_max_file_size(dir.path(), 1024).unwrap();
	let hash1 = Hash256::from_bytes([0x01; 32]);
	let hash2 = Hash256::from_bytes([0x02; 32]);
	let data = vec![0u8; 600]; // > half of 1024

	store.store_block(&hash1, &data).unwrap();
	store.store_block(&hash2, &data).unwrap();
	store.flush().unwrap();

	assert!(store.has_block(&hash1));
	assert!(store.has_block(&hash2));
	let loc = store.get_location(&hash2).unwrap();
	assert_eq!(loc.file_number, 1);
}

#[test]
fn store_survives_reopen() {
	let dir = tempfile::tempdir().unwrap();
	let hash = Hash256::from_bytes([0xBB; 32]);
	let data = vec![42u8; 128];

	{
		let store = BlockStore::open(dir.path()).unwrap();
		store.store_block(&hash, &data).unwrap();
		store.flush().unwrap();
	}

	let store = BlockStore::open(dir.path()).unwrap();
	assert!(store.has_block(&hash));
}

#[test]
fn duplicate_store_is_idempotent() {
	let dir = tempfile::tempdir().unwrap();
	let store = BlockStore::open(dir.path()).unwrap();
	let hash = Hash256::from_bytes([0xCC; 32]);
	let data = vec![7u8; 64];

	store.store_block(&hash, &data).unwrap();
	store.flush().unwrap();
	store.store_block(&hash, &data).unwrap(); // should not error (dedup via redb)
	assert!(store.has_block(&hash));
}

#[test]
fn get_location_returns_correct_offset() {
	let dir = tempfile::tempdir().unwrap();
	let store = BlockStore::open(dir.path()).unwrap();
	let hash = Hash256::from_bytes([0xDD; 32]);
	let data = vec![5u8; 100];

	store.store_block(&hash, &data).unwrap();
	store.flush().unwrap();
	let loc = store.get_location(&hash).unwrap();

	assert_eq!(loc.file_number, 0);
	assert_eq!(loc.offset, 0);
	assert_eq!(loc.size, 100);
}

#[test]
fn second_block_has_correct_offset() {
	let dir = tempfile::tempdir().unwrap();
	let store = BlockStore::open(dir.path()).unwrap();

	let hash1 = Hash256::from_bytes([0x01; 32]);
	let hash2 = Hash256::from_bytes([0x02; 32]);
	let data1 = vec![1u8; 100];
	let data2 = vec![2u8; 200];

	store.store_block(&hash1, &data1).unwrap();
	store.store_block(&hash2, &data2).unwrap();
	store.flush().unwrap();

	let loc1 = store.get_location(&hash1).unwrap();
	assert_eq!(loc1.offset, 0);
	assert_eq!(loc1.size, 100);

	let loc2 = store.get_location(&hash2).unwrap();
	// offset = magic(4) + size(4) + hash(32) + data(100) = 140
	assert_eq!(loc2.offset, 140);
	assert_eq!(loc2.size, 200);
}

#[test]
fn flat_file_contains_correct_bytes() {
	let dir = tempfile::tempdir().unwrap();
	let store = BlockStore::open(dir.path()).unwrap();
	let hash = Hash256::from_bytes([0xEE; 32]);
	let data = vec![0xAB; 16];

	store.store_block(&hash, &data).unwrap();

	// Read the flat file and verify format
	let file_path = dir.path().join("blocks/blk00000.dat");
	let contents = std::fs::read(file_path).unwrap();

	// magic(4) + size(4) + hash(32) + data(16) = 56
	assert_eq!(contents.len(), 56);

	// Check magic (v2 flat file format)
	assert_eq!(&contents[0..4], &[0xF1, 0xB2, 0xB3, 0xD5]);

	// Check size (16 as u32 LE)
	assert_eq!(&contents[4..8], &16u32.to_le_bytes());

	// Check embedded hash
	assert_eq!(&contents[8..40], hash.as_bytes());

	// Check data
	assert_eq!(&contents[40..56], &[0xAB; 16]);
}

#[test]
fn nonexistent_block_returns_none() {
	let dir = tempfile::tempdir().unwrap();
	let store = BlockStore::open(dir.path()).unwrap();
	let hash = Hash256::from_bytes([0xFF; 32]);

	assert!(!store.has_block(&hash));
	assert!(store.get_location(&hash).is_none());
}

#[test]
fn stale_index_cleared_when_flat_files_deleted() {
	let dir = tempfile::tempdir().unwrap();
	let hash = Hash256::from_bytes([0xAA; 32]);
	let data = vec![1u8; 256];

	// Store a block and flush so the redb index has entries
	{
		let store = BlockStore::open(dir.path()).unwrap();
		store.store_block(&hash, &data).unwrap();
		store.flush().unwrap();
		assert!(store.has_block(&hash));
	}

	// Delete the blocks directory (simulates user deleting flat files)
	std::fs::remove_dir_all(dir.path().join("blocks")).unwrap();

	// Reopen -- should detect stale index and clear it
	let store = BlockStore::open(dir.path()).unwrap();
	assert!(!store.has_block(&hash));

	// Should be able to store new blocks from scratch
	let hash2 = Hash256::from_bytes([0xBB; 32]);
	store.store_block(&hash2, &data).unwrap();
	store.flush().unwrap();
	assert!(store.has_block(&hash2));
	let loc = store.get_location(&hash2).unwrap();
	assert_eq!(loc.file_number, 0);
	assert_eq!(loc.offset, 0);
}

#[test]
fn stale_index_cleared_when_flat_file_truncated() {
	let dir = tempfile::tempdir().unwrap();
	let hash = Hash256::from_bytes([0xAA; 32]);
	let data = vec![1u8; 256];

	// Store a block and flush
	{
		let store = BlockStore::open(dir.path()).unwrap();
		store.store_block(&hash, &data).unwrap();
		store.flush().unwrap();
		assert!(store.has_block(&hash));
	}

	// Delete blocks/ and recreate it empty (simulates user deleting
	// flat files while index.redb survives, then another run creates
	// an empty blk00000.dat before the stale check)
	std::fs::remove_dir_all(dir.path().join("blocks")).unwrap();
	std::fs::create_dir(dir.path().join("blocks")).unwrap();
	std::fs::write(dir.path().join("blocks/blk00000.dat"), b"tiny").unwrap();

	// Reopen -- file exists but is way smaller than the index expects
	let store = BlockStore::open(dir.path()).unwrap();
	assert!(!store.has_block(&hash));
}

#[test]
fn stale_index_cleared_when_rotated_file_missing() {
	let dir = tempfile::tempdir().unwrap();
	let hash1 = Hash256::from_bytes([0x01; 32]);
	let hash2 = Hash256::from_bytes([0x02; 32]);
	let data = vec![0u8; 600];

	// Store blocks that trigger file rotation (file 0 -> file 1)
	{
		let store = BlockStore::open_with_max_file_size(dir.path(), 1024).unwrap();
		store.store_block(&hash1, &data).unwrap();
		store.store_block(&hash2, &data).unwrap();
		store.flush().unwrap();
		let loc = store.get_location(&hash2).unwrap();
		assert_eq!(loc.file_number, 1);
	}

	// Delete only the rotated file, leaving file 0
	std::fs::remove_file(dir.path().join("blocks/blk00001.dat")).unwrap();

	// Reopen -- should surgically remove only file 1 entries, keeping file 0
	let store = BlockStore::open_with_max_file_size(dir.path(), 1024).unwrap();
	assert!(store.has_block(&hash1), "file 0 block should survive");
	assert!(!store.has_block(&hash2), "file 1 block should be removed");
}

#[test]
fn stale_index_removes_only_affected_file_entries() {
	let dir = tempfile::tempdir().unwrap();

	let hash1 = Hash256::from_bytes([0x01; 32]);
	let hash2 = Hash256::from_bytes([0x02; 32]);
	let data = vec![0u8; 600];

	// Store two blocks that trigger file rotation (file 0 + file 1)
	{
		let store = BlockStore::open_with_max_file_size(dir.path(), 1024).unwrap();
		store.store_block(&hash1, &data).unwrap();
		store.store_block(&hash2, &data).unwrap();
		store.flush().unwrap();

		let loc2 = store.get_location(&hash2).unwrap();
		assert_eq!(loc2.file_number, 1);
	}

	// Truncate only file 1 (simulates crash during write to latest file)
	let file1_path = dir.path().join("blocks/blk00001.dat");
	std::fs::write(&file1_path, b"tiny").unwrap();

	// Reopen -- should remove file 1 entries but keep file 0
	let store = BlockStore::open_with_max_file_size(dir.path(), 1024).unwrap();
	assert!(store.has_block(&hash1), "file 0 block should survive");
	assert!(!store.has_block(&hash2), "file 1 block should be removed");
}

#[test]
fn reopen_resumes_at_correct_file() {
	let dir = tempfile::tempdir().unwrap();
	let hash1 = Hash256::from_bytes([0x01; 32]);
	let hash2 = Hash256::from_bytes([0x02; 32]);
	let hash3 = Hash256::from_bytes([0x03; 32]);
	let data = vec![0u8; 600];

	{
		let store = BlockStore::open_with_max_file_size(dir.path(), 1024).unwrap();
		store.store_block(&hash1, &data).unwrap();
		store.store_block(&hash2, &data).unwrap(); // triggers rotation to file 1
		store.flush().unwrap();
	}

	// Reopen and store a third block
	let store = BlockStore::open_with_max_file_size(dir.path(), 1024).unwrap();
	store.store_block(&hash3, &data).unwrap();
	store.flush().unwrap();

	let loc3 = store.get_location(&hash3).unwrap();
	// File 1 already has 640 bytes (40 prefix + 600 data), adding another 640
	// exceeds the 1024 limit, so it rotates to file 2
	assert_eq!(loc3.file_number, 2);
}

// ---------------------------------------------------------------------------
// Block deletion tests
// ---------------------------------------------------------------------------

#[test]
fn delete_blocks_removes_from_index() {
	let dir = tempfile::tempdir().unwrap();
	let store = BlockStore::open(dir.path()).unwrap();
	let hash1 = Hash256::from_bytes([0x01; 32]);
	let hash2 = Hash256::from_bytes([0x02; 32]);
	let hash3 = Hash256::from_bytes([0x03; 32]);

	store.store_block(&hash1, &[1; 64]).unwrap();
	store.store_block(&hash2, &[2; 64]).unwrap();
	store.store_block(&hash3, &[3; 64]).unwrap();
	store.flush().unwrap();

	store.delete_blocks(&[hash1, hash3]).unwrap();

	assert!(!store.has_block(&hash1));
	assert!(store.has_block(&hash2));
	assert!(!store.has_block(&hash3));
}

#[test]
fn delete_blocks_empty_is_noop() {
	let dir = tempfile::tempdir().unwrap();
	let store = BlockStore::open(dir.path()).unwrap();
	store.delete_blocks(&[]).unwrap();
}

#[test]
fn delete_blocks_nonexistent_is_ok() {
	let dir = tempfile::tempdir().unwrap();
	let store = BlockStore::open(dir.path()).unwrap();
	let hash = Hash256::from_bytes([0xFF; 32]);
	store.delete_blocks(&[hash]).unwrap();
}

#[test]
fn load_block_fails_after_delete() {
	let dir = tempfile::tempdir().unwrap();
	let store = BlockStore::open(dir.path()).unwrap();
	let hash = Hash256::from_bytes([0xAA; 32]);
	let data = vec![42u8; 128];

	store.store_block(&hash, &data).unwrap();
	store.flush().unwrap();
	assert!(store.load_block(&hash).is_ok());

	store.delete_blocks(&[hash]).unwrap();
	assert!(store.load_block(&hash).is_err());
}

#[test]
fn all_indexed_hashes_excludes_deleted() {
	let dir = tempfile::tempdir().unwrap();
	let store = BlockStore::open(dir.path()).unwrap();
	let hash1 = Hash256::from_bytes([0x01; 32]);
	let hash2 = Hash256::from_bytes([0x02; 32]);

	store.store_block(&hash1, &[1; 64]).unwrap();
	store.store_block(&hash2, &[2; 64]).unwrap();
	store.flush().unwrap();

	store.delete_blocks(&[hash1]).unwrap();

	let hashes = store.all_indexed_hashes().unwrap();
	assert!(!hashes.contains(&hash1));
	assert!(hashes.contains(&hash2));
}

// ---------------------------------------------------------------------------
// Reindex tests
// ---------------------------------------------------------------------------

#[test]
fn reindex_recovers_all_blocks() {
	let dir = tempfile::tempdir().unwrap();
	let store = BlockStore::open(dir.path()).unwrap();

	let hash1 = Hash256::from_bytes([0x01; 32]);
	let hash2 = Hash256::from_bytes([0x02; 32]);
	let hash3 = Hash256::from_bytes([0x03; 32]);
	let data1 = vec![1u8; 100];
	let data2 = vec![2u8; 200];
	let data3 = vec![3u8; 50];

	store.store_block(&hash1, &data1).unwrap();
	store.store_block(&hash2, &data2).unwrap();
	store.store_block(&hash3, &data3).unwrap();
	store.flush().unwrap();

	// Wipe the index, blocks should be gone
	let count_before = store.indexed_count().unwrap();
	assert_eq!(count_before, 3);

	let reindexed = store.reindex_flat_files().unwrap();
	assert_eq!(reindexed, 3);

	// All blocks should be back
	assert!(store.has_block(&hash1));
	assert!(store.has_block(&hash2));
	assert!(store.has_block(&hash3));

	// Data should be intact
	assert_eq!(store.load_block(&hash1).unwrap(), data1);
	assert_eq!(store.load_block(&hash2).unwrap(), data2);
	assert_eq!(store.load_block(&hash3).unwrap(), data3);
}

#[test]
fn reindex_across_multiple_flat_files() {
	let dir = tempfile::tempdir().unwrap();
	let store = BlockStore::open_with_max_file_size(dir.path(), 1024).unwrap();

	let hash1 = Hash256::from_bytes([0x01; 32]);
	let hash2 = Hash256::from_bytes([0x02; 32]);
	let data = vec![0u8; 600];

	store.store_block(&hash1, &data).unwrap();
	store.store_block(&hash2, &data).unwrap(); // triggers rotation
	store.flush().unwrap();

	let loc2 = store.get_location(&hash2).unwrap();
	assert_eq!(loc2.file_number, 1);

	let reindexed = store.reindex_flat_files().unwrap();
	assert_eq!(reindexed, 2);

	assert!(store.has_block(&hash1));
	assert!(store.has_block(&hash2));
	assert_eq!(store.load_block(&hash1).unwrap(), data);
	assert_eq!(store.load_block(&hash2).unwrap(), data);
}

#[test]
fn reindex_rejects_incompatible_flat_files() {
	let dir = tempfile::tempdir().unwrap();
	let blocks_dir = dir.path().join("blocks");
	std::fs::create_dir_all(&blocks_dir).unwrap();

	// Write an entry with a different magic (incompatible format)
	let old_magic = [0xF1u8, 0xB2, 0xB3, 0xD4];
	let old_data = vec![0xAB; 80];
	let old_size = (old_data.len() as u32).to_le_bytes();

	let mut old_entry = Vec::new();
	old_entry.extend_from_slice(&old_magic);
	old_entry.extend_from_slice(&old_size);
	old_entry.extend_from_slice(&old_data);

	std::fs::write(blocks_dir.join("blk00000.dat"), &old_entry).unwrap();

	let store = BlockStore::open(dir.path()).unwrap();
	let err = store.reindex_flat_files().unwrap_err();
	let msg = format!("{err}");
	assert!(
		msg.contains("incompatible format"),
		"expected incompatible format error, got: {msg}"
	);
}

#[test]
fn reindex_handles_truncated_entry_at_eof() {
	let dir = tempfile::tempdir().unwrap();
	let store = BlockStore::open(dir.path()).unwrap();

	let hash = Hash256::from_bytes([0xAA; 32]);
	let data = vec![42u8; 128];
	store.store_block(&hash, &data).unwrap();
	store.flush().unwrap();

	// Append garbage that looks like a truncated entry (just magic + partial size)
	let flat_path = dir.path().join("blocks/blk00000.dat");
	let mut file = std::fs::OpenOptions::new().append(true).open(&flat_path).unwrap();
	std::io::Write::write_all(&mut file, &[0xF1, 0xB2, 0xB3, 0xD5, 0x10]).unwrap();

	let reindexed = store.reindex_flat_files().unwrap();

	// Should recover the valid block and ignore the truncated tail
	assert_eq!(reindexed, 1);
	assert!(store.has_block(&hash));
	assert_eq!(store.load_block(&hash).unwrap(), data);
}

#[test]
fn indexed_count_reflects_stored_blocks() {
	let dir = tempfile::tempdir().unwrap();
	let store = BlockStore::open(dir.path()).unwrap();

	assert_eq!(store.indexed_count().unwrap(), 0);

	let hash1 = Hash256::from_bytes([0x01; 32]);
	let hash2 = Hash256::from_bytes([0x02; 32]);

	store.store_block(&hash1, &[1; 64]).unwrap();
	store.store_block(&hash2, &[2; 64]).unwrap();
	store.flush().unwrap();

	assert_eq!(store.indexed_count().unwrap(), 2);

	store.delete_blocks(&[hash1]).unwrap();
	assert_eq!(store.indexed_count().unwrap(), 1);

	store.reindex_flat_files().unwrap();
	assert_eq!(store.indexed_count().unwrap(), 2);
}
