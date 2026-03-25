// SPDX-License-Identifier: Apache-2.0

use std::io::Cursor;

use anyhow::{Context, Result, anyhow};

use super::{decode_varint, write_varint};
use crate::types::block::BlockHeader;

/// Maximum number of headers allowed in a single headers2 message
pub const MAX_HEADERS_V2_PER_MSG: usize = 1000;

/// A headers2 message payload carrying V2 block headers
///
/// Unlike V1 `MessageHeaders`, there is no trailing `tx_count` varint
/// after each header -- that was a quirk of V1's reuse of block
/// serialization. V2 headers are 256 bytes each with no `AuxPoW`
#[derive(Debug)]
pub struct MessageHeadersV2 {
	headers: Vec<BlockHeader>,
}

impl MessageHeadersV2 {
	/// Creates a new headers2 message from a list of V2 block headers
	pub const fn new(headers: Vec<BlockHeader>) -> Self {
		Self { headers }
	}

	/// Returns the headers in this message
	pub fn headers(&self) -> &[BlockHeader] {
		&self.headers
	}

	/// Consumes the message and returns the headers
	pub fn into_headers(self) -> Vec<BlockHeader> {
		self.headers
	}

	/// Serializes the headers2 message to wire bytes
	///
	/// Format: `CompactSize` count + (256-byte V2 header) * count
	pub fn to_bytes(&self) -> Vec<u8> {
		debug_assert!(
			self.headers.iter().all(|h| matches!(h, BlockHeader::V2(_))),
			"MessageHeadersV2 should only contain V2 headers"
		);
		// varint (max 3) + 256 bytes per header
		// headers.len() bounded by MAX_HEADERS_V2_PER_MSG, multiplication safe
		#[allow(clippy::arithmetic_side_effects)]
		let capacity = 3 + self.headers.len() * 256;
		let mut bytes = Vec::with_capacity(capacity);

		#[allow(clippy::cast_possible_truncation)]
		write_varint(&mut bytes, self.headers.len() as u64);

		for header in &self.headers {
			bytes.extend_from_slice(&header.to_bytes());
		}

		bytes
	}

	/// Decodes a headers2 message from wire bytes
	///
	/// Enforces a strict maximum of 1000 headers (no legacy tolerance).
	/// Each header is parsed as a 256-byte V2 header
	pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
		let mut cursor = Cursor::new(bytes);
		let count = decode_varint(&mut cursor).context("failed to decode headers2 count")?;

		if count > MAX_HEADERS_V2_PER_MSG as u64 {
			return Err(anyhow!(
				"headers2 message claims {count} headers, max is {MAX_HEADERS_V2_PER_MSG}"
			));
		}

		#[allow(clippy::cast_possible_truncation)]
		let mut headers = Vec::with_capacity(count as usize);

		for i in 0..count {
			let header =
				BlockHeader::from_v2_cursor(&mut cursor).with_context(|| format!("failed to read v2 header {i}"))?;
			headers.push(header);
		}

		Ok(Self { headers })
	}
}
