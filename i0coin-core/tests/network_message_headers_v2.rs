// Tests use unwrap/indexing for brevity since panics are the intended failure mode
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use i0coin_core::network::message_headers_v2::MessageHeadersV2;
use i0coin_core::types::block::{BlockHeader, V2_HEADER_SIZE};
use i0coin_core::types::hash::Hash256;

const fn test_v2_header() -> BlockHeader {
	BlockHeader::v2(
		1,
		Hash256::ZERO,
		Hash256::ZERO,
		1000,
		0x1d00_ffff,
		42,
		500,
		Hash256::ZERO,
		Hash256::ZERO,
		Hash256::ZERO,
		0,
	)
}

#[test]
fn round_trip_single_header() {
	let header = test_v2_header();
	let msg = MessageHeadersV2::new(vec![header.clone()]);
	let bytes = msg.to_bytes();
	let decoded = MessageHeadersV2::from_bytes(&bytes).unwrap();
	assert_eq!(decoded.headers().len(), 1);
	assert_eq!(decoded.headers()[0].block_hash(), header.block_hash());
}

#[test]
fn round_trip_multiple_headers() {
	let headers: Vec<BlockHeader> = (0..10)
		.map(|i| {
			BlockHeader::v2(
				1,
				Hash256::ZERO,
				Hash256::ZERO,
				i,
				0x1d00_ffff,
				i,
				i,
				Hash256::ZERO,
				Hash256::ZERO,
				Hash256::ZERO,
				0,
			)
		})
		.collect();
	let msg = MessageHeadersV2::new(headers.clone());
	let bytes = msg.to_bytes();
	let decoded = MessageHeadersV2::from_bytes(&bytes).unwrap();
	assert_eq!(decoded.headers().len(), 10);
	for (orig, dec) in headers.iter().zip(decoded.headers()) {
		assert_eq!(orig.block_hash(), dec.block_hash());
	}
}

#[test]
fn empty_message() {
	let msg = MessageHeadersV2::new(vec![]);
	let bytes = msg.to_bytes();
	let decoded = MessageHeadersV2::from_bytes(&bytes).unwrap();
	assert!(decoded.headers().is_empty());
}

#[test]
fn rejects_oversized_count() {
	let mut bytes = Vec::new();
	bytes.push(0xfd);
	bytes.extend_from_slice(&1001u16.to_le_bytes());
	let result = MessageHeadersV2::from_bytes(&bytes);
	assert!(result.is_err());
	assert!(result.unwrap_err().to_string().contains("1001"));
}

#[test]
fn wire_format_has_no_tx_count() {
	let header = test_v2_header();
	let msg = MessageHeadersV2::new(vec![header]);
	let bytes = msg.to_bytes();
	// 1 byte varint for count=1, plus 256 bytes for the header
	assert_eq!(bytes.len(), 1 + V2_HEADER_SIZE);
}

#[test]
fn into_headers_consumes() {
	let header = test_v2_header();
	let msg = MessageHeadersV2::new(vec![header.clone()]);
	let headers = msg.into_headers();
	assert_eq!(headers.len(), 1);
	assert_eq!(headers[0].block_hash(), header.block_hash());
}
