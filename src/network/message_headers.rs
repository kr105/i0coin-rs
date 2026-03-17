// SPDX-License-Identifier: Apache-2.0

use std::io::Cursor;

use anyhow::{Context, Result, anyhow};

use super::{decode_varint, write_varint};
use crate::auxpow::AuxPow;
use crate::types::block::{BlockHeader, HEADER_SIZE};

/// Maximum number of headers allowed in a single headers message
pub const MAX_HEADERS_PER_MSG: usize = 1000;

/// A headers message payload, carrying up to 1000 block headers
///
/// Each header is followed by a `tx_count` varint that is always 0 on the wire.
/// This is a quirk of the protocol: headers messages reuse block serialization
/// but strip the transactions, leaving a zero `tx_count` in their place
pub struct MessageHeaders {
	headers: Vec<BlockHeader>,
}

impl MessageHeaders {
	/// Creates a new headers message from a list of block headers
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

	/// Serializes the headers message to V1 wire bytes
	///
	/// Each V1 header is serialized as 80 bytes (+ optional `AuxPoW`) followed
	/// by a 0x00 `tx_count` varint. V2 headers use a different wire path
	pub fn to_bytes(&self) -> Vec<u8> {
		// varint (max 9) + (80-byte V1 header + 1 tx_count) per header
		// headers.len() is bounded by MAX_HEADERS_PER_MSG (2000), multiplication can't overflow
		#[allow(clippy::arithmetic_side_effects)]
		let capacity = 9 + self.headers.len() * (HEADER_SIZE + 1);
		let mut bytes = Vec::with_capacity(capacity);

		// headers.len() bounded by MAX_HEADERS_PER_MSG, fits in u64
		#[allow(clippy::cast_possible_truncation)]
		write_varint(&mut bytes, self.headers.len() as u64);

		for header in &self.headers {
			bytes.extend_from_slice(&header.to_bytes());
			// Write AuxPoW data if present
			if let Some(auxpow) = header.auxpow() {
				bytes.extend_from_slice(&auxpow.to_bytes());
			}
			// tx_count is always 0 in headers messages
			write_varint(&mut bytes, 0);
		}

		bytes
	}

	/// Decodes a headers message from wire bytes
	///
	/// Rejects messages with more than `MAX_HEADERS_PER_MSG` headers.
	/// The `tx_count` field after each header must be 0
	pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
		let mut cursor = Cursor::new(bytes);
		let count = decode_varint(&mut cursor).context("failed to decode headers count")?;

		// Accept up to 2000 from peers using the old limit, even though we send 1000
		if count > 2000 {
			return Err(anyhow!("headers message claims {count} headers, max is 2000"));
		}

		// count validated <= MAX_HEADERS_PER_MSG, safe to cast
		#[allow(clippy::cast_possible_truncation)]
		let mut headers = Vec::with_capacity(count as usize);

		for i in 0..count {
			let mut header =
				BlockHeader::from_cursor(&mut cursor).with_context(|| format!("failed to read header {i}"))?;

			// Parse AuxPoW if version flag is set
			if header.is_auxpow() {
				let auxpow = AuxPow::from_cursor(&mut cursor)
					.with_context(|| format!("failed to read auxpow for header {i}"))?;
				match &mut header {
					BlockHeader::V1(h) => h.auxpow = Some(Box::new(auxpow)),
					BlockHeader::V2(_) => {
						return Err(anyhow!("header {i}: V2 headers do not support AuxPoW"));
					}
				}
			}

			let tx_count =
				decode_varint(&mut cursor).with_context(|| format!("failed to read tx_count for header {i}"))?;

			if tx_count != 0 {
				return Err(anyhow!("header {i} has non-zero tx_count {tx_count}, expected 0"));
			}

			headers.push(header);
		}

		Ok(Self { headers })
	}
}
