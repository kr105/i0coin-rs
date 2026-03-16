// SPDX-License-Identifier: Apache-2.0

//! Proof-of-work validation using double SHA-256
//!
//! i0coin uses SHA-256d (double SHA-256) as its proof-of-work hash function,
//! identical to Bitcoin. The `PoW` hash is computed over the 80-byte serialized
//! block header and compared against the target decoded from the header's
//! `nBits` field

use crate::{difficulty::compact::compact_to_target, types::block::BlockHeader};

/// Computes the SHA-256d `PoW` hash of a block header
///
/// For `AuxPoW` blocks, the `PoW` is on the parent block header.
/// For regular blocks, the `PoW` is on the block header itself
pub fn pow_hash(header: &BlockHeader) -> [u8; 32] {
	// For AuxPoW blocks, the actual PoW was done on the parent block header
	// by the parent chain's miners. We check that hash against our difficulty
	// target. For regular blocks, the PoW hash is the i0coin header itself
	header.auxpow.as_ref().map_or_else(
		|| *crate::types::hash::double_sha256(&header.to_bytes()).as_bytes(),
		|auxpow| *crate::types::hash::double_sha256(&auxpow.parent_header.to_bytes()).as_bytes(),
	)
}

/// Checks whether a block header satisfies its claimed proof-of-work target
///
/// Returns `true` if `sha256d(header) <= target(nBits)`. The comparison is
/// done in little-endian byte order (hash bytes are already in LE).
/// For `AuxPoW` blocks, the hash comes from the parent header but the
/// target (nBits) comes from the i0coin header
pub fn check_proof_of_work(header: &BlockHeader) -> bool {
	let (target, negative, overflow) = compact_to_target(header.bits);
	if negative || overflow || target.is_zero() {
		return false;
	}

	let hash = pow_hash(header);

	let hash_u256 = crate::difficulty::U256::from_little_endian(&hash);

	hash_u256 <= target
}
