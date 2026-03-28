// SPDX-License-Identifier: Apache-2.0

// Tests use unwrap/indexing for brevity since panics are the intended failure mode
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use i0coin_consensus::auxpow::AuxPow;
use i0coin_consensus::types::block::{BlockHeader, HeaderCore, V1Header, V2Header};
use i0coin_consensus::types::hash::Hash256;
use i0coin_consensus::types::transaction::{OutPoint, Transaction, TxIn, TxOut};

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

#[test]
fn strip_auxpow_removes_auxpow_from_v1() {
	let mut header = BlockHeader::V1(V1Header {
		core: HeaderCore {
			version: 0x0062_0102,
			prev_hash: Hash256::ZERO,
			merkle_root: Hash256::ZERO,
			timestamp: 1_600_000_000,
			bits: 0x1d00_ffff,
			nonce: 42,
		},
		auxpow: Some(Box::new(make_test_auxpow())),
	});

	assert!(header.auxpow().is_some());
	header.strip_auxpow();
	assert!(header.auxpow().is_none());
	assert_eq!(header.timestamp(), 1_600_000_000);
	assert_eq!(header.nonce(), 42);
}

#[test]
fn strip_auxpow_noop_on_v1_without_auxpow() {
	let mut header = BlockHeader::v1(1, Hash256::ZERO, Hash256::ZERO, 1_600_000_000, 0x1d00_ffff, 42);
	header.strip_auxpow();
	assert!(header.auxpow().is_none());
}

#[test]
fn strip_auxpow_noop_on_v2() {
	let mut header = BlockHeader::V2(V2Header {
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
	});
	header.strip_auxpow();
	assert!(header.auxpow().is_none());
}
