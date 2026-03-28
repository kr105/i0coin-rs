// SPDX-License-Identifier: Apache-2.0

//! Bitcoin-style variable-length integer and string encoding/decoding

use std::io::{Cursor, Read};

use anyhow::{Context, Result, anyhow};
use byteorder::{LittleEndian, ReadBytesExt};

/// Maximum allowed length for a variable-length string
const MAX_VARSTR_LENGTH: usize = 4096;

/// Returns the byte size of a Bitcoin-style varint encoding for `val`
pub const fn varint_size(val: u64) -> u64 {
	if val < 0xFD {
		1
	} else if val <= 0xFFFF {
		3
	} else if val <= 0xFFFF_FFFF {
		5
	} else {
		9
	}
}

/// Writes a variable length integer (`VarInt`) directly into the given buffer
pub fn write_varint(buf: &mut Vec<u8>, n: u64) {
	// Each cast is guarded by the if/else range check above it
	if n < 0xfd {
		// Range check above guarantees n fits in u8
		#[allow(clippy::cast_possible_truncation)]
		buf.push(n as u8);
	} else if n <= 0xffff {
		buf.push(0xfd);
		#[allow(clippy::cast_possible_truncation)]
		buf.extend_from_slice(&(n as u16).to_le_bytes());
	} else if n <= 0xffff_ffff {
		buf.push(0xfe);
		#[allow(clippy::cast_possible_truncation)]
		buf.extend_from_slice(&(n as u32).to_le_bytes());
	} else {
		buf.push(0xff);
		buf.extend_from_slice(&n.to_le_bytes());
	}
}

/// Writes a variable-length string directly into the given buffer
///
/// More efficient than `encode_varstr` when appending to an existing buffer,
/// as it avoids an intermediate Vec allocation
pub fn write_varstr(buf: &mut Vec<u8>, s: &str) {
	// s.len() fits in u64 on any supported platform (usize <= u64)
	#[allow(clippy::cast_possible_truncation)]
	write_varint(buf, s.len() as u64);
	buf.extend_from_slice(s.as_bytes());
}

/// Decodes a variable-length integer from a cursor
///
/// Rejects non-canonical encodings (e.g. using 0xFD prefix for values < 0xFD)
pub fn decode_varint(cursor: &mut Cursor<&[u8]>) -> Result<u64> {
	let first_byte: u8 = cursor.read_u8()?;

	match first_byte {
		0xFD => {
			let uint16 = cursor.read_u16::<LittleEndian>()?;
			if uint16 < 0xFD {
				return Err(anyhow!("non-canonical varint: 0xFD prefix for value {uint16}"));
			}
			Ok(u64::from(uint16))
		}

		0xFE => {
			let uint32 = cursor.read_u32::<LittleEndian>()?;
			if uint32 <= 0xFFFF {
				return Err(anyhow!("non-canonical varint: 0xFE prefix for value {uint32}"));
			}
			Ok(u64::from(uint32))
		}

		0xFF => {
			let uint64 = cursor.read_u64::<LittleEndian>()?;
			if uint64 <= 0xFFFF_FFFF {
				return Err(anyhow!("non-canonical varint: 0xFF prefix for value {uint64}"));
			}
			Ok(uint64)
		}

		_ => Ok(u64::from(first_byte)),
	}
}

/// Decodes a string from a variable length string
pub fn decode_varstr(cursor: &mut Cursor<&[u8]>) -> Result<String> {
	let length = decode_varint(cursor)?;

	// length is validated <= MAX_VARSTR_LENGTH (4096), fits in usize
	#[allow(clippy::cast_possible_truncation)]
	if length as usize > MAX_VARSTR_LENGTH {
		return Err(anyhow!("varstr length {length} exceeds maximum of {MAX_VARSTR_LENGTH}"));
	}

	#[allow(clippy::cast_possible_truncation)]
	let mut str_bytes = vec![0u8; length as usize];
	cursor.read_exact(&mut str_bytes)?;

	String::from_utf8(str_bytes).context("varstr contains invalid UTF-8")
}
