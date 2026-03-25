// SPDX-License-Identifier: Apache-2.0
#![allow(
	clippy::unwrap_used,
	clippy::indexing_slicing,
	clippy::cast_possible_truncation,
	clippy::missing_const_for_fn
)]

use i0coin_core::auxpow::AuxPow;
use i0coin_core::network::message_headers::{MAX_HEADERS_PER_MSG, MessageHeaders};
use i0coin_core::types::block::{BlockHeader, HeaderCore, V1Header};
use i0coin_core::types::hash::Hash256;
use i0coin_core::types::transaction::{OutPoint, Transaction, TxIn, TxOut};

fn make_header(nonce: u32) -> BlockHeader {
	BlockHeader::v1(1, Hash256::ZERO, Hash256::ZERO, 1_313_457_620, 0x1d00_ffff, nonce)
}

#[test]
fn roundtrip_single_header() {
	let headers = vec![make_header(42)];
	let msg = MessageHeaders::new(headers.clone());
	let bytes = msg.to_bytes();
	let decoded = MessageHeaders::from_bytes(&bytes).unwrap();
	assert_eq!(decoded.headers(), headers.as_slice());
}

#[test]
fn roundtrip_multiple_headers() {
	let headers = vec![make_header(1), make_header(2), make_header(3)];
	let msg = MessageHeaders::new(headers.clone());
	let bytes = msg.to_bytes();
	let decoded = MessageHeaders::from_bytes(&bytes).unwrap();
	assert_eq!(decoded.headers(), headers.as_slice());
}

#[test]
fn roundtrip_empty() {
	let msg = MessageHeaders::new(vec![]);
	let bytes = msg.to_bytes();
	assert_eq!(bytes, [0x00]);
	let decoded = MessageHeaders::from_bytes(&bytes).unwrap();
	assert_eq!(decoded.headers().len(), 0);
}

#[test]
fn each_header_has_zero_txcount() {
	// 1-byte count varint + 80-byte header + 1-byte tx_count = 82
	let msg = MessageHeaders::new(vec![make_header(7)]);
	let bytes = msg.to_bytes();
	assert_eq!(bytes.len(), 82);
	assert_eq!(bytes[81], 0x00);
}

#[test]
fn rejects_count_over_2000() {
	// Encode a varint of 2001 as the count, no actual headers follow
	let mut bytes: Vec<u8> = Vec::new();
	// 2001 requires 0xfd prefix (3-byte encoding)
	bytes.push(0xfd);
	let n: u16 = (MAX_HEADERS_PER_MSG + 1) as u16;
	bytes.extend_from_slice(&n.to_le_bytes());

	let result = MessageHeaders::from_bytes(&bytes);
	assert!(result.is_err());
}

#[test]
fn consumes_headers() {
	let headers = vec![make_header(99)];
	let msg = MessageHeaders::new(headers.clone());
	let owned = msg.into_headers();
	assert_eq!(owned, headers);
}

fn make_auxpow_header(nonce: u32) -> BlockHeader {
	let coinbase_tx = Transaction::v1(
		1,
		vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig: vec![0x04, 0xff, 0xff, 0x00, 0x1d],
			sequence: 0xFFFF_FFFF,
		}],
		vec![TxOut {
			value: 5_000_000_000,
			output_type: 0,
			script_pubkey: vec![0x76, 0xa9],
		}],
		0,
	);

	let parent_header = BlockHeader::v1(1, Hash256::ZERO, Hash256::ZERO, 1_600_000_000, 0x1d00_ffff, 99);

	let auxpow = AuxPow {
		coinbase_tx,
		parent_block_hash: Hash256::ZERO,
		coinbase_branch: vec![],
		coinbase_index: 0,
		chain_branch: vec![],
		chain_index: 0,
		parent_header,
	};

	BlockHeader::V1(V1Header {
		core: HeaderCore {
			version: 0x0002_0100, // chain ID 2, auxpow flag set, base version 0
			prev_hash: Hash256::ZERO,
			merkle_root: Hash256::ZERO,
			timestamp: 1_600_000_000,
			bits: 0x1d00_ffff,
			nonce,
		},
		auxpow: Some(Box::new(auxpow)),
	})
}

#[test]
fn roundtrip_auxpow_header() {
	let headers = vec![make_auxpow_header(42)];
	let msg = MessageHeaders::new(headers);
	let bytes = msg.to_bytes();
	let decoded = MessageHeaders::from_bytes(&bytes).unwrap();
	let decoded_headers = decoded.headers();
	assert_eq!(decoded_headers.len(), 1);
	assert_eq!(decoded_headers[0].version(), 0x0002_0100);
	assert!(decoded_headers[0].auxpow().is_some());
	assert_eq!(decoded_headers[0].nonce(), 42);
}

#[test]
fn roundtrip_mixed_headers() {
	let headers = vec![make_header(1), make_auxpow_header(2), make_header(3)];
	let msg = MessageHeaders::new(headers);
	let bytes = msg.to_bytes();
	let decoded = MessageHeaders::from_bytes(&bytes).unwrap();
	let decoded_headers = decoded.headers();
	assert_eq!(decoded_headers.len(), 3);
	assert!(decoded_headers[0].auxpow().is_none());
	assert!(decoded_headers[1].auxpow().is_some());
	assert!(decoded_headers[2].auxpow().is_none());
}
