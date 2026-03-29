// SPDX-License-Identifier: Apache-2.0

//! V1 script execution configuration
//!
//! Thin wrapper that delegates to the script engine with v1 rules:
//! P2SH only, 201-opcode limit, lenient DER signatures

use crate::consensus::ScriptConfig;
use crate::script::ScriptError;
use crate::script::engine::OutputType;
use crate::script::rules::V1Rules;
use crate::types::transaction::{Transaction, TxOut};

/// V1 script configuration
pub struct V1ScriptConfig;

impl ScriptConfig for V1ScriptConfig {
	fn verify_script(
		&self,
		script_sig: &[u8],
		script_pubkey: &[u8],
		tx: &Transaction,
		input_idx: usize,
		_spent_outputs: &[TxOut],
		_height: u32,
	) -> Result<(), ScriptError> {
		crate::script::verify::verify_script::<V1Rules>(
			script_sig,
			script_pubkey,
			tx,
			input_idx,
			OutputType::Ecdsa,
			None,
		)
	}
}
