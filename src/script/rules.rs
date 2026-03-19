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
}

// LOW_S requires STRICT_DER -- check_low_s() indexes into the DER
// structure without bounds checking
const _: () = assert!(!V1Rules::LOW_S || V1Rules::STRICT_DER);
const _: () = assert!(!V2Rules::LOW_S || V2Rules::STRICT_DER);
