// SPDX-License-Identifier: Apache-2.0

//! V1 hashing using double SHA-256
//!
//! All v1 hashing (block identity, Merkle tree, `PoW`, txid) uses SHA-256d

use crate::consensus::Hasher;
use crate::types::hash::{Hash256, double_sha256};

/// V1 hasher using double SHA-256 for all operations
pub struct V1Hasher;

impl Hasher for V1Hasher {
	fn block_hash(&self, header_bytes: &[u8]) -> Hash256 {
		double_sha256(header_bytes)
	}

	fn merkle_pair(&self, left: &Hash256, right: &Hash256) -> Hash256 {
		let mut combined = [0u8; 64];
		#[allow(clippy::indexing_slicing)] // fixed-size array, constant ranges
		{
			combined[..32].copy_from_slice(left.as_bytes());
			combined[32..].copy_from_slice(right.as_bytes());
		}
		double_sha256(&combined)
	}

	fn pow_hash(&self, header_bytes: &[u8]) -> [u8; 32] {
		*double_sha256(header_bytes).as_bytes()
	}

	fn txid(&self, tx_bytes: &[u8]) -> Hash256 {
		double_sha256(tx_bytes)
	}
}
