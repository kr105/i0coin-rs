// SPDX-License-Identifier: Apache-2.0

use super::ScriptError;
use super::engine::{Engine, OutputType, SignatureContext, is_truthy};
use super::opcodes::Opcode;
use super::rules::ScriptRules;
use super::sighash_v2::SighashContext;
use crate::types::transaction::Transaction;

/// Verifies a transaction input by executing scriptSig and scriptPubKey
///
/// Runs scriptSig first, then scriptPubKey with the resulting stack.
/// If the scriptPubKey matches the P2SH pattern, also evaluates the
/// redeem script embedded in scriptSig.
///
/// Generic over `R: ScriptRules` so callers choose which signature
/// validation rules apply (v1 lenient vs v2 strict).
/// Delegates to [`verify_script_with_cost`] and discards the cost
pub fn verify_script<R: ScriptRules>(
	script_sig: &[u8],
	script_pubkey: &[u8],
	tx: &Transaction,
	input_idx: usize,
	output_type: OutputType,
	sighash_ctx: Option<&SighashContext<'_>>,
) -> Result<(), ScriptError> {
	verify_script_with_cost::<R>(script_sig, script_pubkey, tx, input_idx, output_type, sighash_ctx)?;
	Ok(())
}

/// Verifies a transaction input and returns the total CPU cost across all phases
///
/// Single source of truth for script verification. Accumulates
/// `engine.cpu_cost()` after each execution phase (scriptSig,
/// scriptPubKey, P2SH) and returns the sum on success
pub fn verify_script_with_cost<R: ScriptRules>(
	script_sig: &[u8],
	script_pubkey: &[u8],
	tx: &Transaction,
	input_idx: usize,
	output_type: OutputType,
	sighash_ctx: Option<&SighashContext<'_>>,
) -> Result<u64, ScriptError> {
	let mut total_cost: u64 = 0;

	// Phase 1: Execute scriptSig
	let sig_ctx = SignatureContext {
		tx,
		input_idx,
		output_type,
		sighash_ctx,
	};
	let mut engine = Engine::<R>::with_sig_context(script_sig, sig_ctx);
	let sig_stack = engine.execute()?;
	total_cost = total_cost.saturating_add(engine.cpu_cost());

	// Save a copy for P2SH evaluation before passing to scriptPubKey
	let p2sh_stack = sig_stack.clone();

	// Phase 2: Execute scriptPubKey with the resulting stack
	let sig_ctx = SignatureContext {
		tx,
		input_idx,
		output_type,
		sighash_ctx,
	};
	let mut engine = Engine::<R>::with_stack_and_sig_context(script_pubkey, sig_stack, sig_ctx);
	let final_stack = engine.execute()?;
	total_cost = total_cost.saturating_add(engine.cpu_cost());

	require_truthy_top(&final_stack)?;

	// Phase 3: P2SH evaluation
	if is_p2sh_for_rules::<R>(script_pubkey) {
		// P2SH requires scriptSig to be push-only
		if !is_push_only(script_sig) {
			return Err(ScriptError::InvalidRedeemScript);
		}

		// The redeem script is the last element pushed by scriptSig
		let mut redeem_stack = p2sh_stack;
		let redeem_script = redeem_stack.pop().ok_or(ScriptError::InvalidRedeemScript)?;

		// Execute the redeem script with the remaining stack elements
		// V2: redeem script inherits the UTXO's output_type and sighash_ctx
		// V1: always ECDSA with legacy sighash
		let (redeem_output_type, redeem_sighash_ctx) = if R::P2SH_INHERITS_OUTPUT_TYPE {
			(output_type, sighash_ctx)
		} else {
			(OutputType::Ecdsa, None)
		};

		let sig_ctx = SignatureContext {
			tx,
			input_idx,
			output_type: redeem_output_type,
			sighash_ctx: redeem_sighash_ctx,
		};
		let mut engine = Engine::<R>::with_stack_and_sig_context(&redeem_script, redeem_stack, sig_ctx);
		let redeem_result = engine.execute()?;
		total_cost = total_cost.saturating_add(engine.cpu_cost());

		require_truthy_top(&redeem_result)?;
	}

	Ok(total_cost)
}

/// Checks that the stack is non-empty and the top element is truthy
fn require_truthy_top(stack: &[Vec<u8>]) -> Result<(), ScriptError> {
	match stack.last() {
		Some(top) if is_truthy(top) => Ok(()),
		_ => Err(ScriptError::FalseReturned),
	}
}

/// Returns true if the script contains only push operations
///
/// Required for P2SH: the scriptSig must be push-only to prevent
/// stack manipulation attacks before redeem script execution
// Byte-level script parsing with indices guarded by bounds checks
#[allow(
	clippy::indexing_slicing,
	clippy::arithmetic_side_effects,
	clippy::cast_possible_truncation
)]
fn is_push_only(script: &[u8]) -> bool {
	let mut i = 0;
	while i < script.len() {
		let op = script[i];
		match op {
			// OP_0, OP_1NEGATE, OP_1 through OP_16: single-byte push opcodes
			#[allow(clippy::match_same_arms)] // logically distinct opcodes kept separate for clarity
			0x00 | 0x4f | 0x51..=0x60 => i += 1,
			// OP_PUSHBYTES_1 through OP_PUSHBYTES_75
			0x01..=0x4b => {
				i += 1 + op as usize;
			}
			// OP_PUSHDATA1
			0x4c => {
				if i + 1 >= script.len() {
					return false;
				}
				let len = script[i + 1] as usize;
				i += 2 + len;
			}
			// OP_PUSHDATA2
			0x4d => {
				if i + 3 > script.len() {
					return false;
				}
				let len = u16::from_le_bytes([script[i + 1], script[i + 2]]) as usize;
				i += 3 + len;
			}
			// OP_PUSHDATA4
			0x4e => {
				if i + 5 > script.len() {
					return false;
				}
				let len = u32::from_le_bytes([script[i + 1], script[i + 2], script[i + 3], script[i + 4]]) as usize;
				i += 5 + len;
			}
			// Anything else is not a push
			_ => return false,
		}
	}
	true
}

/// Version-aware P2SH pattern detection
///
/// V1: `OP_HASH160` `PUSH(20)` <20 bytes> `OP_EQUAL` (23 bytes)
/// V2: `OP_BLAKE3` `PUSH(32)` <32 bytes> `OP_EQUAL` (35 bytes)
// Hash lengths are 20 (v1) and 32 (v2), well within u8
// Addition of three small constants cannot overflow usize
#[allow(
	clippy::indexing_slicing,
	clippy::cast_possible_truncation,
	clippy::arithmetic_side_effects
)]
pub fn is_p2sh_for_rules<R: ScriptRules>(script: &[u8]) -> bool {
	let expected_len = 1 + 1 + R::P2SH_HASH_LEN + 1;
	script.len() == expected_len
		&& script[0] == R::P2SH_HASH_OPCODE
		&& script[1] == R::P2SH_HASH_LEN as u8
		&& script[expected_len - 1] == Opcode::OP_EQUAL
}
