// SPDX-License-Identifier: Apache-2.0

//! V2 script execution configuration
//!
//! Delegates to the script engine with v2 rules: strict DER, low-S,
//! NULLFAIL, NULLDUMMY. Builds `SighashContext` from the spent outputs
//! and extracts `OutputType` from the UTXO being spent.
//!
//! `SighashContext` is rebuilt per `verify_script` call (once per input).
//! This is redundant when verifying multiple inputs of the same tx, but
//! acceptable because signature verification dominates cost (~30-50x
//! hashing). Callers own parallelism -- no rayon in i0coin-consensus

use crate::consensus::ScriptConfig;
use crate::script::ScriptError;
use crate::script::engine::OutputType;
use crate::script::rules::V2Rules;
use crate::script::sighash_v2::{SighashContext, SpentUtxo};
use crate::types::transaction::{Transaction, TxOut};

/// V2 script configuration
pub struct V2ScriptConfig;

impl ScriptConfig for V2ScriptConfig {
	fn verify_script(
		&self,
		script_sig: &[u8],
		script_pubkey: &[u8],
		tx: &Transaction,
		input_idx: usize,
		spent_outputs: &[TxOut],
		height: u32,
	) -> Result<(), ScriptError> {
		self.verify_script_with_cost(script_sig, script_pubkey, tx, input_idx, spent_outputs, height)?;
		Ok(())
	}

	fn verify_script_with_cost(
		&self,
		script_sig: &[u8],
		script_pubkey: &[u8],
		tx: &Transaction,
		input_idx: usize,
		spent_outputs: &[TxOut],
		_height: u32,
	) -> Result<u64, ScriptError> {
		// Parse output_type from the UTXO being spent
		let utxo = spent_outputs
			.get(input_idx)
			.ok_or_else(|| ScriptError::Eval("spent_outputs shorter than input_idx".into()))?;

		let output_type = OutputType::from_byte(utxo.output_type)
			.ok_or_else(|| ScriptError::Eval(format!("unknown output_type {}", utxo.output_type)))?;

		// Build sighash context only for V2 transactions.
		// V1 transactions at post-fork heights use V2Rules but legacy sighash.
		// spent_utxos allocated outside the match so SighashContext can borrow it
		let is_v2 = matches!(tx, Transaction::V2(_));
		let spent_utxos: Vec<SpentUtxo<'_>> = if is_v2 {
			spent_outputs
				.iter()
				.map(|o| SpentUtxo {
					value: o.value,
					script_pubkey: &o.script_pubkey,
				})
				.collect()
		} else {
			Vec::new()
		};

		let sighash_ctx = match tx {
			Transaction::V2(v2_tx) => Some(
				SighashContext::new(v2_tx, &spent_utxos)
					.map_err(|e| ScriptError::Eval(format!("sighash context: {e}")))?,
			),
			Transaction::V1(_) => None,
		};

		crate::script::verify::verify_script_with_cost::<V2Rules>(
			script_sig,
			script_pubkey,
			tx,
			input_idx,
			output_type,
			sighash_ctx.as_ref(),
		)
	}
}
