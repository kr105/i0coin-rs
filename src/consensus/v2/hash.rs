// SPDX-License-Identifier: Apache-2.0

//! V2 hashing using BLAKE3
//!
//! Block identity, Merkle trees, and transaction IDs use plain BLAKE3.
//! Proof-of-work uses `blake3::derive_key` with context `"i0coin-pow-v1"`
//! to domain-separate the `PoW` hash from general-purpose hashing

use crate::consensus::{Hasher, concat_hash_pair};
use crate::types::hash::Hash256;

/// `PoW` `derive_key` context string for BLAKE3 proof-of-work
pub const POW_CONTEXT: &str = "i0coin-pow-v1";

/// Returns a BLAKE3 `Hasher` with the `PoW` context key already derived
///
/// Callers can clone this and feed data without re-deriving the context
/// on every hash, which `blake3::derive_key()` would otherwise do
pub fn pow_base_hasher() -> blake3::Hasher {
	blake3::Hasher::new_derive_key(POW_CONTEXT)
}

/// V2 hasher using BLAKE3 for all operations
pub struct V2Hasher;

impl Hasher for V2Hasher {
	fn block_hash(&self, header_bytes: &[u8]) -> Hash256 {
		Hash256::from_bytes(*blake3::hash(header_bytes).as_bytes())
	}

	fn merkle_pair(&self, left: &Hash256, right: &Hash256) -> Hash256 {
		Hash256::from_bytes(*blake3::hash(&concat_hash_pair(left, right)).as_bytes())
	}

	fn pow_hash(&self, header_bytes: &[u8]) -> [u8; 32] {
		blake3::derive_key(POW_CONTEXT, header_bytes)
	}

	fn txid(&self, tx_bytes: &[u8]) -> Hash256 {
		Hash256::from_bytes(*blake3::hash(tx_bytes).as_bytes())
	}
}
