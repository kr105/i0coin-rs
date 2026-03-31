// SPDX-License-Identifier: Apache-2.0

//! Per-opcode CPU cost schedule for the 3D fee market
//!
//! Each opcode has a fixed cost in CPU units. Signature verification
//! opcodes depend on the UTXO's `output_type` (ECDSA=50, Schnorr=30).
//! CHECKMULTISIG returns the per-key cost; the caller multiplies
//! by the actual key count

use super::engine::OutputType;

/// Cost for basic operations (push, stack, arithmetic, byte ops, control flow)
pub const COST_BASIC: u64 = 1;
/// Cost for hash operations (SHA256, HASH160, BLAKE3, SIGHASH, etc)
pub const COST_HASH: u64 = 2;
/// Cost for Schnorr signature verification
pub const COST_SCHNORR_SIG: u64 = 30;
/// Cost for ECDSA signature verification (also per-key for CHECKMULTISIG)
pub const COST_ECDSA_SIG: u64 = 50;

/// Returns the CPU cost for a single opcode execution
///
/// Uses raw byte values because `const fn` cannot match on enum variants.
/// Opcode mapping (from opcodes.rs):
///   0xa6=RIPEMD160, 0xa7=SHA1, 0xa8=SHA256, 0xa9=HASH160, 0xaa=HASH256,
///   0xb3=BLAKE3, 0xb5=SIGHASH,
///   0xac=CHECKSIG, 0xad=CHECKSIGVERIFY,
///   0xba=CHECKDATASIG, 0xbb=CHECKDATASIGVERIFY,
///   0xae=CHECKMULTISIG, 0xaf=CHECKMULTISIGVERIFY
pub const fn opcode_cost(byte: u8, output_type: OutputType) -> u64 {
	match byte {
		// Hash: RIPEMD160 | SHA1 | SHA256 | HASH160 | HASH256 | BLAKE3 | SIGHASH
		0xa6 | 0xa7 | 0xa8 | 0xa9 | 0xaa | 0xb3 | 0xb5 => COST_HASH,
		// Signature: CHECKSIG | CHECKSIGVERIFY | CHECKDATASIG | CHECKDATASIGVERIFY
		0xac | 0xad | 0xba | 0xbb => match output_type {
			OutputType::Schnorr => COST_SCHNORR_SIG,
			OutputType::Ecdsa => COST_ECDSA_SIG,
		},
		// CHECKMULTISIG | CHECKMULTISIGVERIFY (always ECDSA, per-key cost)
		0xae | 0xaf => COST_ECDSA_SIG,
		// Everything else (push, stack, arithmetic, control flow, etc)
		_ => COST_BASIC,
	}
}
