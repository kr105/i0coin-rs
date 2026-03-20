// SPDX-License-Identifier: Apache-2.0

//! V2 script execution configuration
//!
//! Delegates to the script engine with v2 rules: strict DER, low-S,
//! NULLFAIL, NULLDUMMY. Requires `output_type` and sighash context
//! from the UTXO being spent

use crate::consensus::ScriptConfig;
use crate::script::ScriptError;
use crate::script::engine::OutputType;
use crate::script::rules::V2Rules;
use crate::types::transaction::Transaction;

/// V2 script configuration
pub struct V2ScriptConfig;

impl ScriptConfig for V2ScriptConfig {
	fn verify_script(
		&self,
		script_sig: &[u8],
		script_pubkey: &[u8],
		tx: &Transaction,
		input_idx: usize,
		_height: u32,
	) -> Result<(), ScriptError> {
		// TODO: derive output_type from the UTXO being spent and build
		// sighash_ctx from the transaction. Full plumbing comes in Phase 1.5
		// when V2ScriptConfig is actually used in block validation
		crate::script::verify::verify_script::<V2Rules>(
			script_sig,
			script_pubkey,
			tx,
			input_idx,
			OutputType::Ecdsa,
			None,
		)
	}
}
