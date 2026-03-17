// SPDX-License-Identifier: Apache-2.0

//! V1 proof-of-work validation using double SHA-256
//!
//! i0coin uses SHA-256d (double SHA-256) as its proof-of-work hash function.
//! The `PoW` hash is computed over the 80-byte serialized block header and
//! compared against the target decoded from the header's nBits field.
//! For `AuxPoW` blocks, the `PoW` is on the parent block header

use anyhow::{Result, bail};

use crate::consensus::compact::compact_to_target;
use crate::consensus::{PowValidator, U256};
use crate::types::block::BlockHeader;

/// V1 proof-of-work validator
pub struct V1Pow;

impl PowValidator for V1Pow {
	/// Check whether a block header satisfies its claimed `PoW` target
	///
	/// Returns `Ok(())` on success, or an error describing why validation
	/// failed
	fn check_proof_of_work(&self, header: &BlockHeader) -> Result<()> {
		let (target, negative, overflow) = compact_to_target(header.bits());
		if negative {
			bail!("negative target in nBits {:#010x}", header.bits());
		}
		if overflow {
			bail!("overflow in nBits {:#010x}", header.bits());
		}
		if target.is_zero() {
			bail!("zero target in nBits {:#010x}", header.bits());
		}

		let hash = pow_hash(header);
		let hash_u256 = U256::from_little_endian(&hash);

		if hash_u256 > target {
			bail!("PoW hash exceeds target");
		}
		Ok(())
	}
}

/// Computes the SHA-256d `PoW` hash of a block header
///
/// For `AuxPoW` blocks, the actual `PoW` was done on the parent block header
/// by the parent chain's miners. For regular blocks, the `PoW` hash is the
/// i0coin header itself
pub fn pow_hash(header: &BlockHeader) -> [u8; 32] {
	header.auxpow().map_or_else(
		|| *crate::types::hash::double_sha256(&header.to_bytes()).as_bytes(),
		|auxpow| *crate::types::hash::double_sha256(&auxpow.parent_header.to_bytes()).as_bytes(),
	)
}
