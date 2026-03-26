// SPDX-License-Identifier: Apache-2.0

// Tests use unwrap/indexing for brevity since panics are the intended failure mode
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use i0coin_core::auxpow::AuxPow;
use i0coin_core::nodes::restore_auxpow_from_blocks;
use i0coin_core::storage::block_store::BlockStore;
use i0coin_core::types::block::{BlockHeader, V1Header, V2Header, HeaderCore};
use i0coin_core::types::hash::Hash256;
use i0coin_core::types::transaction::{OutPoint, Transaction, TxIn, TxOut};

fn make_test_auxpow() -> AuxPow {
	let coinbase_tx = Transaction::v1(
		1,
		vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig: vec![0x04, 0xff, 0xff, 0x00, 0x1d],
			sequence: 0xFFFF_FFFF,
		}],
		vec![TxOut {
			value: 5_000_000_000i64,
			output_type: 0,
			script_pubkey: vec![0x41; 25],
		}],
		0,
	);
	let parent_header = BlockHeader::v1(1, Hash256::ZERO, Hash256::ZERO, 1_600_000_000, 0x1d00_ffff, 42);
	AuxPow {
		coinbase_tx,
		parent_block_hash: Hash256::ZERO,
		coinbase_branch: vec![Hash256::ZERO; 3],
		coinbase_index: 0,
		chain_branch: vec![Hash256::ZERO; 2],
		chain_index: 0,
		parent_header,
	}
}

/// Builds a raw block from a header core + auxpow + a dummy tx count varint
fn make_raw_block(core: &HeaderCore, auxpow: &AuxPow) -> Vec<u8> {
	let mut raw = core.to_bytes();
	raw.extend_from_slice(&auxpow.to_bytes());
	raw.push(0x00); // tx_count = 0
	raw
}

const fn make_auxpow_header() -> BlockHeader {
	// Version with AuxPow flag (bit 8) and chain ID in upper bits
	BlockHeader::V1(V1Header {
		core: HeaderCore {
			version: 0x0062_0102,
			prev_hash: Hash256::ZERO,
			merkle_root: Hash256::ZERO,
			timestamp: 1_600_000_000,
			bits: 0x1d00_ffff,
			nonce: 42,
		},
		auxpow: None,
	})
}

#[test]
fn restores_auxpow_from_block_store() {
	let dir = tempfile::tempdir().unwrap();
	let store = BlockStore::open(dir.path()).unwrap();

	let auxpow = make_test_auxpow();
	let mut header = make_auxpow_header();
	let hash = header.block_hash();

	let raw = make_raw_block(header.core(), &auxpow);
	store.store_block(&hash, &raw).unwrap();

	// Strip auxpow (simulating in-memory state)
	header.strip_auxpow();
	assert!(header.auxpow().is_none());

	let mut headers = vec![header];
	restore_auxpow_from_blocks(&store, &mut headers);

	assert!(headers[0].auxpow().is_some());
}

#[test]
fn skips_non_auxpow_headers() {
	let dir = tempfile::tempdir().unwrap();
	let store = BlockStore::open(dir.path()).unwrap();

	let mut headers = vec![
		BlockHeader::v1(1, Hash256::ZERO, Hash256::ZERO, 1_000, 0x1d00_ffff, 1),
	];
	restore_auxpow_from_blocks(&store, &mut headers);

	assert!(headers[0].auxpow().is_none());
}

#[test]
fn skips_v2_headers() {
	let dir = tempfile::tempdir().unwrap();
	let store = BlockStore::open(dir.path()).unwrap();

	let mut headers = vec![BlockHeader::V2(V2Header {
		core: HeaderCore {
			version: 2,
			prev_hash: Hash256::ZERO,
			merkle_root: Hash256::ZERO,
			timestamp: 1_600_000_000,
			bits: 0x1d00_ffff,
			nonce: 42,
		},
		height: 100,
		hash_history_root: Hash256::ZERO,
		hash_utxo_commitment: Hash256::ZERO,
		hash_filter_root: Hash256::ZERO,
		signal_bits: 0,
		reserved: [0u8; 72],
	})];
	restore_auxpow_from_blocks(&store, &mut headers);

	assert!(headers[0].auxpow().is_none());
}

#[test]
fn skips_when_block_not_downloaded() {
	let dir = tempfile::tempdir().unwrap();
	let store = BlockStore::open(dir.path()).unwrap();

	// Header with auxpow flag but no block in store
	let mut headers = vec![make_auxpow_header()];
	restore_auxpow_from_blocks(&store, &mut headers);

	assert!(headers[0].auxpow().is_none());
}

#[test]
fn skips_already_restored_headers() {
	let dir = tempfile::tempdir().unwrap();
	let store = BlockStore::open(dir.path()).unwrap();

	let auxpow = make_test_auxpow();
	let header = BlockHeader::V1(V1Header {
		core: HeaderCore {
			version: 0x0062_0102,
			prev_hash: Hash256::ZERO,
			merkle_root: Hash256::ZERO,
			timestamp: 1_600_000_000,
			bits: 0x1d00_ffff,
			nonce: 42,
		},
		auxpow: Some(Box::new(auxpow)),
	});

	// Already has auxpow -- should not touch the block store
	let mut headers = vec![header];
	restore_auxpow_from_blocks(&store, &mut headers);

	assert!(headers[0].auxpow().is_some());
}
