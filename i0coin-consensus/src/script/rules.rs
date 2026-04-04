// SPDX-License-Identifier: Apache-2.0

//! Compile-time script validation rules
//!
//! [`ScriptRules`] defines which validation checks the script engine enforces.
//! Each associated constant controls one rule. Two zero-sized marker types
//! implement the trait: [`V1Rules`] (all permissive) and [`V2Rules`] (all
//! strict). `Engine<R: ScriptRules>` is monomorphized per rule set, so the
//! compiler eliminates all branching -- zero runtime cost.
//!
//! ## Adding new rules (Phase 2+)
//!
//! Add a new `const` to `ScriptRules`, set it in both implementations,
//! and add a const assertion if it has invariants with other rules.
//! Then use `if R::NEW_RULE { ... }` in the engine -- the compiler
//! will eliminate the branch for the version that doesn't need it

use super::opcodes::Opcode;

/// Compile-time script validation rule set
///
/// # Invariants
///
/// - `LOW_S` requires `STRICT_DER`: `check_low_s()` indexes into DER
///   structure without bounds checking, relying on `check_signature_encoding()`
///   having validated the structure first. Enforced by const assertions below
pub trait ScriptRules {
	/// Require BIP-66 strict DER encoding for ECDSA signatures
	const STRICT_DER: bool;
	/// Require S <= `curve_order` / 2 (BIP-146)
	const LOW_S: bool;
	/// Failed signature checks must use an empty signature (BIP-146)
	const NULLFAIL: bool;
	/// Multisig dummy element must be empty (BIP-147)
	const NULLDUMMY: bool;
	/// Enable `OP_BLAKE3` (0xb3) instead of NOP4
	const OP_BLAKE3: bool;
	/// Opcode byte for P2SH hash check (`0xa9` = `OP_HASH160` for v1, `0xb3` = `OP_BLAKE3` for v2)
	const P2SH_HASH_OPCODE: u8;
	/// Hash length in P2SH pattern (`20` for v1, `32` for v2)
	const P2SH_HASH_LEN: usize;
	/// P2SH redeem script inherits the UTXO's `output_type` and `sighash_ctx`
	/// When false, P2SH always uses ECDSA + legacy sighash (v1 behavior)
	const P2SH_INHERITS_OUTPUT_TYPE: bool;
	/// Require strict public key encoding (compressed or uncompressed with correct prefix/length)
	const STRICT_PUBKEY: bool;
	/// Disable `OP_SHA1` (0xa7) -- SHA-1 is broken for collision resistance.
	/// When true, `OP_SHA1` is treated as a disabled opcode
	const DISABLE_SHA1: bool;
	/// Enable reactivated opcodes (CAT, SPLIT, AND, OR, XOR, MUL, DIV, MOD, NUM2BIN, BIN2NUM)
	/// and native V2 opcodes (REVERSEBYTES, SIGHASH, CHECKDATASIG, CHECKDATASIGVERIFY)
	const REACTIVATED_OPCODES: bool;
	/// Enable `OP_CHECKLOCKTIMEVERIFY` (0xb1) instead of NOP
	const OP_CLTV: bool;
	/// Enable `OP_CHECKSEQUENCEVERIFY` (0xb2) instead of NOP
	const OP_CSV: bool;
}

/// V1 rules: all permissive (pre-fork chain compatibility)
///
/// Lenient DER via `parse_der_lenient()`, high-S normalized silently,
/// no NULLFAIL or NULLDUMMY enforcement
pub struct V1Rules;

impl ScriptRules for V1Rules {
	const STRICT_DER: bool = false;
	const LOW_S: bool = false;
	const NULLFAIL: bool = false;
	const NULLDUMMY: bool = false;
	const OP_BLAKE3: bool = false;
	const P2SH_HASH_OPCODE: u8 = 0xa9;
	const P2SH_HASH_LEN: usize = 20;
	const P2SH_INHERITS_OUTPUT_TYPE: bool = false;
	const STRICT_PUBKEY: bool = false;
	const DISABLE_SHA1: bool = false;
	const REACTIVATED_OPCODES: bool = false;
	const OP_CLTV: bool = false;
	const OP_CSV: bool = false;
}

/// V2 rules: all strict (post-fork consensus)
///
/// Strict DER, low-S rejection, NULLFAIL, NULLDUMMY -- all as
/// consensus rules, not just policy
pub struct V2Rules;

impl ScriptRules for V2Rules {
	const STRICT_DER: bool = true;
	const LOW_S: bool = true;
	const NULLFAIL: bool = true;
	const NULLDUMMY: bool = true;
	const OP_BLAKE3: bool = true;
	const P2SH_HASH_OPCODE: u8 = Opcode::OP_BLAKE3;
	const P2SH_HASH_LEN: usize = 32;
	const P2SH_INHERITS_OUTPUT_TYPE: bool = true;
	const STRICT_PUBKEY: bool = true;
	const DISABLE_SHA1: bool = true;
	const REACTIVATED_OPCODES: bool = true;
	const OP_CLTV: bool = true;
	const OP_CSV: bool = true;
}

// LOW_S requires STRICT_DER -- check_low_s() indexes into the DER
// structure without bounds checking
const _: () = assert!(!V1Rules::LOW_S || V1Rules::STRICT_DER);
const _: () = assert!(!V2Rules::LOW_S || V2Rules::STRICT_DER);
