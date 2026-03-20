// SPDX-License-Identifier: Apache-2.0

//! V2 proof-of-work validation using BLAKE3
//!
//! V2 uses `blake3::derive_key("i0coin-pow-v1", header)` as its `PoW` hash.
//! There is no `AuxPoW`; the `PoW` hash is always computed over the 256-byte
//! header

use anyhow::{Result, bail};

use crate::consensus::compact::compact_to_target;
use crate::consensus::{PowValidator, U256};
use crate::types::block::BlockHeader;

/// V2 proof-of-work validator
pub struct V2Pow;

impl PowValidator for V2Pow {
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

		let hash = blake3::derive_key("i0coin-pow-v1", &header.to_bytes());
		let hash_u256 = U256::from_little_endian(&hash);

		if hash_u256 > target {
			bail!("PoW hash exceeds target");
		}
		Ok(())
	}
}
