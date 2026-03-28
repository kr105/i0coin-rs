// SPDX-License-Identifier: Apache-2.0

//! V1 hashing using double SHA-256
//!
//! All v1 hashing (block identity, Merkle tree, `PoW`, txid) uses SHA-256d

use crate::consensus::{Hasher, concat_hash_pair};
use crate::types::hash::{Hash256, double_sha256};

/// V1 hasher using double SHA-256 for all operations
pub struct V1Hasher;

impl Hasher for V1Hasher {
	fn block_hash(&self, header_bytes: &[u8]) -> Hash256 {
		double_sha256(header_bytes)
	}

	fn merkle_pair(&self, left: &Hash256, right: &Hash256) -> Hash256 {
		double_sha256(&concat_hash_pair(left, right))
	}

	fn pow_hash(&self, header_bytes: &[u8]) -> [u8; 32] {
		*double_sha256(header_bytes).as_bytes()
	}

	fn txid(&self, tx_bytes: &[u8]) -> Hash256 {
		double_sha256(tx_bytes)
	}
}
