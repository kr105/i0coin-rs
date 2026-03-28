// SPDX-License-Identifier: Apache-2.0

//! V2 script execution configuration
//!
//! Delegates to the script engine with v2 rules: strict DER, low-S,
//! NULLFAIL, NULLDUMMY. Requires `output_type` and sighash context
//! from the UTXO being spent

use crate::consensus::ScriptConfig;
use crate::script::ScriptError;
use crate::types::transaction::Transaction;

/// V2 script configuration
///
/// Not yet fully plumbed: needs UTXO-derived `output_type` and sighash
/// context. Until Phase 1.5 wires those through, calling `verify_script`
/// is a hard error so we never silently verify with wrong parameters
pub struct V2ScriptConfig;

impl ScriptConfig for V2ScriptConfig {
	fn verify_script(
		&self,
		_script_sig: &[u8],
		_script_pubkey: &[u8],
		_tx: &Transaction,
		_input_idx: usize,
		_height: u32,
	) -> Result<(), ScriptError> {
		// TODO(Phase 1.5): derive output_type from the UTXO being spent
		// and build sighash_ctx from the transaction
		Err(ScriptError::Eval(
			"v2 script verification not yet implemented: missing UTXO context plumbing".into(),
		))
	}
}
