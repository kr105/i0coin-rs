// SPDX-License-Identifier: Apache-2.0

use ripemd::Ripemd160;
use sha1::Sha1;
use sha2::{Digest, Sha256};

use super::ScriptError;
use super::opcodes::Opcode;
use super::rules::ScriptRules;
use super::schnorr::{check_schnorr_pubkey_encoding, check_schnorr_signature_encoding, verify_schnorr};
use super::signature::{
	check_data_low_s, check_data_signature_encoding, check_low_s, check_pubkey_encoding, check_signature_encoding,
	find_and_delete, signature_hash, verify_ecdsa,
};
use crate::types::hash::Hash256;
use crate::types::transaction::{
	LOCKTIME_THRESHOLD, SEQUENCE_LOCKTIME_DISABLE_FLAG, SEQUENCE_LOCKTIME_MASK, SEQUENCE_LOCKTIME_RESERVED_MASK,
	Transaction,
};

/// Maximum allowed script size in bytes
const MAX_SCRIPT_SIZE: usize = 10_000;

/// Maximum allowed number of non-push operations
const MAX_OPS: usize = 201;

/// Maximum combined stack + alt stack size
const MAX_STACK_SIZE: usize = 1000;

/// Maximum size of a single push element in bytes
const MAX_PUSH_SIZE: usize = 520;

/// Maximum number of public keys allowed in a single `OP_CHECKMULTISIG`
const MAX_MULTISIG_KEYS: i64 = 20;

/// Signature verification scheme for a UTXO being spent
///
/// Parsed from the `output_type` byte in the transaction output.
/// Invalid values are rejected at parse time rather than during
/// script execution
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputType {
	/// Legacy ECDSA verification (`output_type` 0)
	Ecdsa,
	/// BIP-340 Schnorr verification (`output_type` 1)
	Schnorr,
}

impl OutputType {
	/// Parses an output type from the wire format byte
	///
	/// Returns `None` for unrecognized values (2-255 are reserved)
	pub const fn from_byte(byte: u8) -> Option<Self> {
		match byte {
			0 => Some(Self::Ecdsa),
			1 => Some(Self::Schnorr),
			_ => None,
		}
	}

	/// Returns the wire format byte for this output type
	pub const fn as_u8(self) -> u8 {
		match self {
			Self::Ecdsa => 0,
			Self::Schnorr => 1,
		}
	}
}

/// Transaction context needed for signature verification opcodes
pub struct SignatureContext<'a> {
	/// The transaction being validated
	pub tx: &'a Transaction,
	/// The index of the input being verified
	pub input_idx: usize,
	/// Verification scheme for the UTXO being spent
	pub output_type: OutputType,
	/// Pre-built sighash context for v2 transactions
	pub sighash_ctx: Option<&'a crate::script::sighash_v2::SighashContext<'a>>,
}

/// Script execution engine that processes Bitcoin script bytecode
pub struct Engine<'a, R: ScriptRules> {
	stack: Vec<Vec<u8>>,
	alt_stack: Vec<Vec<u8>>,
	script: &'a [u8],
	pc: usize,
	op_count: usize,
	cpu_cost: u64,
	/// Tracks nested IF/ELSE conditions for control flow
	conditions: Vec<bool>,
	/// Position of the last `OP_CODESEPARATOR`
	codesep_pos: usize,
	/// Transaction context for signature verification, if available
	sig_ctx: Option<SignatureContext<'a>>,
	/// Marker for compile-time rule dispatch
	_rules: std::marker::PhantomData<R>,
}

impl<'a, R: ScriptRules> Engine<'a, R> {
	/// Creates a new engine with empty stacks
	pub const fn new(script: &'a [u8]) -> Self {
		Self {
			stack: Vec::new(),
			alt_stack: Vec::new(),
			script,
			pc: 0,
			op_count: 0,
			cpu_cost: 0,
			conditions: Vec::new(),
			codesep_pos: 0,
			sig_ctx: None,
			_rules: std::marker::PhantomData,
		}
	}

	/// Creates a new engine with a pre-loaded stack (for scriptPubKey execution after scriptSig)
	pub const fn with_stack(script: &'a [u8], stack: Vec<Vec<u8>>) -> Self {
		Self {
			stack,
			alt_stack: Vec::new(),
			script,
			pc: 0,
			op_count: 0,
			cpu_cost: 0,
			conditions: Vec::new(),
			codesep_pos: 0,
			sig_ctx: None,
			_rules: std::marker::PhantomData,
		}
	}

	/// Creates a new engine with a signature context for signature verification opcodes
	pub const fn with_sig_context(script: &'a [u8], sig_ctx: SignatureContext<'a>) -> Self {
		Self {
			stack: Vec::new(),
			alt_stack: Vec::new(),
			script,
			pc: 0,
			op_count: 0,
			cpu_cost: 0,
			conditions: Vec::new(),
			codesep_pos: 0,
			sig_ctx: Some(sig_ctx),
			_rules: std::marker::PhantomData,
		}
	}

	/// Creates a new engine with both a pre-loaded stack and a signature context
	pub const fn with_stack_and_sig_context(
		script: &'a [u8],
		stack: Vec<Vec<u8>>,
		sig_ctx: SignatureContext<'a>,
	) -> Self {
		Self {
			stack,
			alt_stack: Vec::new(),
			script,
			pc: 0,
			op_count: 0,
			cpu_cost: 0,
			conditions: Vec::new(),
			codesep_pos: 0,
			sig_ctx: Some(sig_ctx),
			_rules: std::marker::PhantomData,
		}
	}

	/// Returns the total CPU cost accumulated during script execution
	pub const fn cpu_cost(&self) -> u64 {
		self.cpu_cost
	}

	/// Runs the script and returns the final stack
	pub fn execute(&mut self) -> Result<Vec<Vec<u8>>, ScriptError> {
		if self.script.len() > MAX_SCRIPT_SIZE {
			return Err(ScriptError::ScriptTooLarge);
		}

		while self.pc < self.script.len() {
			let byte = self.read_byte()?;
			let opcode = Opcode::from(byte);

			// Disabled opcodes always fail, even inside non-executing branches
			if opcode.is_disabled() {
				return Err(ScriptError::DisabledOpcode(byte));
			}

			// Reactivated opcodes (ex-Disabled) must still abort in V1,
			// even inside non-executing branches -- preserving Bitcoin's rule
			if !R::REACTIVATED_OPCODES && opcode.is_reactivated() {
				return Err(ScriptError::DisabledOpcode(byte));
			}

			// Op counting happens for ALL non-push opcodes, even in false branches
			// Push ops don't count toward the 201 limit
			let is_push = matches!(
				opcode,
				Opcode::Op0
					| Opcode::PushBytes(_)
					| Opcode::PushData1
					| Opcode::PushData2
					| Opcode::PushData4
					| Opcode::Op1Negate
					| Opcode::OpN(_)
			);
			if !is_push {
				self.op_count = self.op_count.checked_add(1).ok_or(ScriptError::TooManyOps)?;
				if self.op_count > MAX_OPS {
					return Err(ScriptError::TooManyOps);
				}
			}

			let executing = self.is_executing();

			if !executing {
				// When not executing, only process control flow opcodes and
				// advance past push data. Everything else is skipped
				match opcode {
					Opcode::OpIf | Opcode::OpNotIf => {
						// Increase nesting depth without evaluating
						self.conditions.push(false);
					}
					Opcode::OpElse => {
						self.op_else()?;
					}
					Opcode::OpEndIf => {
						self.op_endif()?;
					}
					// Push ops must advance pc past their data even when skipping
					Opcode::PushBytes(n) => {
						self.skip_bytes(usize::from(n))?;
					}
					Opcode::PushData1 => {
						let len = usize::from(self.read_byte()?);
						self.skip_bytes(len)?;
					}
					Opcode::PushData2 => {
						let b0 = self.read_byte()?;
						let b1 = self.read_byte()?;
						let len = usize::from(u16::from_le_bytes([b0, b1]));
						self.skip_bytes(len)?;
					}
					Opcode::PushData4 => {
						let b0 = self.read_byte()?;
						let b1 = self.read_byte()?;
						let b2 = self.read_byte()?;
						let b3 = self.read_byte()?;
						#[allow(clippy::cast_possible_truncation)] // script size is bounded to 10000
						let len = u32::from_le_bytes([b0, b1, b2, b3]) as usize;
						self.skip_bytes(len)?;
					}
					_ => {}
				}
				continue;
			}

			// Accumulate CPU cost for executed opcodes
			let output_type = self.sig_ctx.as_ref().map_or(OutputType::Ecdsa, |ctx| ctx.output_type);
			self.cpu_cost = self
				.cpu_cost
				.saturating_add(crate::script::cpu_cost::opcode_cost(byte, output_type));

			self.execute_opcode(opcode, byte)?;

			let total_stack = self
				.stack
				.len()
				.checked_add(self.alt_stack.len())
				.ok_or(ScriptError::StackOverflow)?;
			if total_stack > MAX_STACK_SIZE {
				return Err(ScriptError::StackOverflow);
			}
		}

		if !self.conditions.is_empty() {
			return Err(ScriptError::UnbalancedConditional);
		}

		Ok(self.stack.clone())
	}

	/// Executes a single opcode in an executing branch
	///
	/// Op counting and disabled-opcode checks happen in the main loop before
	/// this is called. This only handles the actual opcode semantics.
	///
	/// Stack manipulation code uses dense indexing and arithmetic on lengths that
	/// are always guarded by `require_stack`, so underflow/out-of-bounds is impossible
	#[allow(clippy::too_many_lines, clippy::indexing_slicing, clippy::arithmetic_side_effects)]
	fn execute_opcode(&mut self, opcode: Opcode, _byte: u8) -> Result<(), ScriptError> {
		match opcode {
			// Push operations
			Opcode::Op0 => {
				self.stack.push(Vec::new());
				Ok(())
			}
			Opcode::PushBytes(n) => {
				self.push_data(usize::from(n))?;
				Ok(())
			}
			Opcode::PushData1 => {
				let len = usize::from(self.read_byte()?);
				self.push_data(len)?;
				Ok(())
			}
			Opcode::PushData2 => {
				let b0 = self.read_byte()?;
				let b1 = self.read_byte()?;
				let len = usize::from(u16::from_le_bytes([b0, b1]));
				self.push_data(len)?;
				Ok(())
			}
			Opcode::PushData4 => {
				let b0 = self.read_byte()?;
				let b1 = self.read_byte()?;
				let b2 = self.read_byte()?;
				let b3 = self.read_byte()?;
				#[allow(clippy::cast_possible_truncation)] // script size is bounded to 10000
				let len = u32::from_le_bytes([b0, b1, b2, b3]) as usize;
				self.push_data(len)?;
				Ok(())
			}
			Opcode::Op1Negate => {
				self.stack.push(vec![0x81]);
				Ok(())
			}
			Opcode::OpN(n) => {
				self.stack.push(vec![n]);
				Ok(())
			}

			// Stack operations
			Opcode::OpDup => {
				let top = self.peek()?.clone();
				self.stack.push(top);
				Ok(())
			}
			Opcode::OpDrop => {
				self.pop()?;
				Ok(())
			}
			Opcode::OpSwap => {
				self.require_stack(2)?;
				let len = self.stack.len();
				self.stack.swap(len - 1, len - 2);
				Ok(())
			}
			Opcode::OpOver => {
				self.require_stack(2)?;
				let item = self.stack[self.stack.len() - 2].clone();
				self.stack.push(item);
				Ok(())
			}
			Opcode::OpRot => {
				self.require_stack(3)?;
				let len = self.stack.len();
				// a b c -> b c a: remove item at len-3, push to top
				let item = self.stack.remove(len - 3);
				self.stack.push(item);
				Ok(())
			}
			Opcode::OpNip => {
				self.require_stack(2)?;
				let len = self.stack.len();
				self.stack.remove(len - 2);
				Ok(())
			}
			Opcode::OpTuck => {
				// a b -> b a b: insert copy of top before second-to-top
				self.require_stack(2)?;
				let top = self.peek()?.clone();
				let len = self.stack.len();
				self.stack.insert(len - 2, top);
				Ok(())
			}
			Opcode::OpPick => {
				let n = self.pop_index()?;
				self.require_stack(n.checked_add(1).ok_or(ScriptError::InvalidStackIndex)?)?;
				let len = self.stack.len();
				let item = self.stack[len - 1 - n].clone();
				self.stack.push(item);
				Ok(())
			}
			Opcode::OpRoll => {
				let n = self.pop_index()?;
				self.require_stack(n.checked_add(1).ok_or(ScriptError::InvalidStackIndex)?)?;
				let len = self.stack.len();
				let item = self.stack.remove(len - 1 - n);
				self.stack.push(item);
				Ok(())
			}
			Opcode::Op2Dup => {
				self.require_stack(2)?;
				let len = self.stack.len();
				let a = self.stack[len - 2].clone();
				let b = self.stack[len - 1].clone();
				self.stack.push(a);
				self.stack.push(b);
				Ok(())
			}
			Opcode::Op2Drop => {
				self.require_stack(2)?;
				self.stack.pop();
				self.stack.pop();
				Ok(())
			}
			Opcode::Op3Dup => {
				self.require_stack(3)?;
				let len = self.stack.len();
				let a = self.stack[len - 3].clone();
				let b = self.stack[len - 2].clone();
				let c = self.stack[len - 1].clone();
				self.stack.push(a);
				self.stack.push(b);
				self.stack.push(c);
				Ok(())
			}
			Opcode::Op2Over => {
				self.require_stack(4)?;
				let len = self.stack.len();
				let a = self.stack[len - 4].clone();
				let b = self.stack[len - 3].clone();
				self.stack.push(a);
				self.stack.push(b);
				Ok(())
			}
			Opcode::Op2Rot => {
				self.require_stack(6)?;
				let len = self.stack.len();
				let a = self.stack.remove(len - 6);
				// After removing one element, the next target is at the same index
				let b = self.stack.remove(len - 6);
				self.stack.push(a);
				self.stack.push(b);
				Ok(())
			}
			Opcode::Op2Swap => {
				self.require_stack(4)?;
				let len = self.stack.len();
				self.stack.swap(len - 4, len - 2);
				self.stack.swap(len - 3, len - 1);
				Ok(())
			}
			Opcode::OpIfDup => {
				let top = self.peek()?.clone();
				if is_truthy(&top) {
					self.stack.push(top);
				}
				Ok(())
			}
			Opcode::OpDepth => {
				let depth = self.stack.len();
				#[allow(clippy::cast_possible_wrap)] // stack size is bounded to 1000
				self.stack.push(encode_script_number(depth as i64));
				Ok(())
			}
			Opcode::OpSize => {
				let size = self.peek()?.len();
				#[allow(clippy::cast_possible_wrap)] // push elements are bounded to 520
				self.stack.push(encode_script_number(size as i64));
				Ok(())
			}
			Opcode::OpToAltStack => {
				let item = self.pop()?;
				self.alt_stack.push(item);
				Ok(())
			}
			Opcode::OpFromAltStack => {
				let item = self.alt_stack.pop().ok_or(ScriptError::StackUnderflow)?;
				self.stack.push(item);
				Ok(())
			}

			// Comparison
			Opcode::OpEqual => {
				self.require_stack(2)?;
				let b = self.pop()?;
				let a = self.pop()?;
				if a == b {
					self.stack.push(vec![0x01]);
				} else {
					self.stack.push(Vec::new());
				}
				Ok(())
			}
			Opcode::OpEqualVerify => {
				self.require_stack(2)?;
				let b = self.pop()?;
				let a = self.pop()?;
				if a != b {
					return Err(ScriptError::EqualVerifyFailed);
				}
				Ok(())
			}

			// Control flow
			Opcode::OpIf => {
				let top = self.pop()?;
				self.conditions.push(is_truthy(&top));
				Ok(())
			}
			Opcode::OpNotIf => {
				let top = self.pop()?;
				self.conditions.push(!is_truthy(&top));
				Ok(())
			}
			Opcode::OpElse => {
				self.op_else()?;
				Ok(())
			}
			Opcode::OpEndIf => {
				self.op_endif()?;
				Ok(())
			}

			// Control
			Opcode::OpNop(_) => Ok(()),
			Opcode::OpCheckLockTimeVerify => {
				if R::OP_CLTV {
					self.op_cltv()?;
				}
				Ok(())
			}
			Opcode::OpCheckSequenceVerify => {
				if R::OP_CSV {
					self.op_csv()?;
				}
				Ok(())
			}
			Opcode::OpVerify => {
				let top = self.pop()?;
				if !is_truthy(&top) {
					return Err(ScriptError::FalseReturned);
				}
				Ok(())
			}
			Opcode::OpReturn => Err(ScriptError::OpReturnEncountered),

			// Arithmetic - unary
			Opcode::Op1Add => {
				let n = self.pop_number()?;
				self.push_number(n.checked_add(1).ok_or(ScriptError::NumericOverflow)?);
				Ok(())
			}
			Opcode::Op1Sub => {
				let n = self.pop_number()?;
				self.push_number(n.checked_sub(1).ok_or(ScriptError::NumericOverflow)?);
				Ok(())
			}
			Opcode::OpNegate => {
				let n = self.pop_number()?;
				self.push_number(n.checked_neg().ok_or(ScriptError::NumericOverflow)?);
				Ok(())
			}
			Opcode::OpAbs => {
				let n = self.pop_number()?;
				self.push_number(n.checked_abs().ok_or(ScriptError::NumericOverflow)?);
				Ok(())
			}
			Opcode::OpNot => {
				let n = self.pop_number()?;
				self.push_number(i64::from(n == 0));
				Ok(())
			}
			Opcode::Op0NotEqual => {
				let n = self.pop_number()?;
				self.push_number(i64::from(n != 0));
				Ok(())
			}

			// Arithmetic - binary
			Opcode::OpAdd => {
				let (a, b) = self.pop_two_numbers()?;
				self.push_number(a.checked_add(b).ok_or(ScriptError::NumericOverflow)?);
				Ok(())
			}
			Opcode::OpSub => {
				let (a, b) = self.pop_two_numbers()?;
				self.push_number(a.checked_sub(b).ok_or(ScriptError::NumericOverflow)?);
				Ok(())
			}
			Opcode::OpBoolAnd => {
				let (a, b) = self.pop_two_numbers()?;
				self.push_number(i64::from(a != 0 && b != 0));
				Ok(())
			}
			Opcode::OpBoolOr => {
				let (a, b) = self.pop_two_numbers()?;
				self.push_number(i64::from(a != 0 || b != 0));
				Ok(())
			}
			Opcode::OpNumEqual => {
				let (a, b) = self.pop_two_numbers()?;
				self.push_number(i64::from(a == b));
				Ok(())
			}
			Opcode::OpNumEqualVerify => {
				let (a, b) = self.pop_two_numbers()?;
				if a != b {
					return Err(ScriptError::FalseReturned);
				}
				Ok(())
			}
			Opcode::OpNumNotEqual => {
				let (a, b) = self.pop_two_numbers()?;
				self.push_number(i64::from(a != b));
				Ok(())
			}
			Opcode::OpLessThan => {
				let (a, b) = self.pop_two_numbers()?;
				self.push_number(i64::from(a < b));
				Ok(())
			}
			Opcode::OpGreaterThan => {
				let (a, b) = self.pop_two_numbers()?;
				self.push_number(i64::from(a > b));
				Ok(())
			}
			Opcode::OpLessThanOrEqual => {
				let (a, b) = self.pop_two_numbers()?;
				self.push_number(i64::from(a <= b));
				Ok(())
			}
			Opcode::OpGreaterThanOrEqual => {
				let (a, b) = self.pop_two_numbers()?;
				self.push_number(i64::from(a >= b));
				Ok(())
			}
			Opcode::OpMin => {
				let (a, b) = self.pop_two_numbers()?;
				self.push_number(a.min(b));
				Ok(())
			}
			Opcode::OpMax => {
				let (a, b) = self.pop_two_numbers()?;
				self.push_number(a.max(b));
				Ok(())
			}
			Opcode::OpWithin => {
				let max = self.pop_number()?;
				let min = self.pop_number()?;
				let x = self.pop_number()?;
				self.push_number(i64::from(x >= min && x < max));
				Ok(())
			}

			// Crypto hash operations
			Opcode::OpSha256 => {
				let data = self.pop()?;
				self.stack.push(Sha256::digest(&data).to_vec());
				Ok(())
			}
			Opcode::OpHash256 => {
				let data = self.pop()?;
				let first = Sha256::digest(&data);
				self.stack.push(Sha256::digest(first).to_vec());
				Ok(())
			}
			Opcode::OpHash160 => {
				let data = self.pop()?;
				let sha = Sha256::digest(&data);
				self.stack.push(Ripemd160::digest(sha).to_vec());
				Ok(())
			}
			Opcode::OpRipemd160 => {
				let data = self.pop()?;
				self.stack.push(Ripemd160::digest(&data).to_vec());
				Ok(())
			}
			Opcode::OpSha1 => {
				// SHA-1 is broken for collision resistance (SHAttered, 2017).
				// V2 disables it to prevent scripts from relying on it
				if R::DISABLE_SHA1 {
					return Err(ScriptError::DisabledOpcode(0xa7));
				}
				let data = self.pop()?;
				self.stack.push(Sha1::digest(&data).to_vec());
				Ok(())
			}
			Opcode::OpBlake3 => {
				if R::OP_BLAKE3 {
					let data = self.pop()?;
					self.stack.push(blake3::hash(&data).as_bytes().to_vec());
				}
				// When !R::OP_BLAKE3, acts as NOP (do nothing)
				Ok(())
			}
			Opcode::OpCodeSeparator => {
				self.codesep_pos = self.pc;
				Ok(())
			}

			// Signature verification
			Opcode::OpCheckSig => {
				self.op_checksig(false)?;
				Ok(())
			}
			Opcode::OpCheckSigVerify => {
				self.op_checksig(true)?;
				Ok(())
			}
			Opcode::OpCheckMultiSig => {
				self.op_checkmultisig(false, 0xae)?;
				Ok(())
			}
			Opcode::OpCheckMultiSigVerify => {
				self.op_checkmultisig(true, 0xaf)?;
				Ok(())
			}

			// Reactivated byte ops
			Opcode::OpCat => {
				let b = self.pop()?;
				let a = self.pop()?;
				let len = a.len().checked_add(b.len()).ok_or(ScriptError::InvalidPushSize)?;
				if len > MAX_PUSH_SIZE {
					return Err(ScriptError::InvalidPushSize);
				}
				let mut result = a;
				result.extend_from_slice(&b);
				self.stack.push(result);
				Ok(())
			}
			Opcode::OpSplit => {
				let n = self.pop_number()?;
				let x = self.pop()?;
				if n < 0 {
					return Err(ScriptError::InvalidSplitRange);
				}
				#[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)] // validated >= 0 above
				let n = n as usize;
				if n > x.len() {
					return Err(ScriptError::InvalidSplitRange);
				}
				let right = x[n..].to_vec();
				let left = x[..n].to_vec();
				self.stack.push(left);
				self.stack.push(right);
				Ok(())
			}
			Opcode::OpNum2Bin => {
				let size = self.pop_number()?;
				if size < 0 {
					return Err(ScriptError::ImpossibleEncoding);
				}
				#[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)] // validated >= 0 above
				let size = size as usize;
				if size > MAX_PUSH_SIZE {
					return Err(ScriptError::InvalidPushSize);
				}
				let num = self.pop_number()?;
				let encoded = encode_script_number(num);

				if encoded.len() > size {
					return Err(ScriptError::ImpossibleEncoding);
				}

				if size == 0 {
					// Only zero fits in 0 bytes
					if num != 0 {
						return Err(ScriptError::ImpossibleEncoding);
					}
					self.stack.push(Vec::new());
					return Ok(());
				}

				let mut result = vec![0u8; size];
				if encoded.is_empty() {
					// num == 0, all zeros already
				} else {
					// Copy the magnitude bytes, strip sign from last encoded byte
					let negative = num < 0;
					result[..encoded.len()].copy_from_slice(&encoded);
					// Clear sign bit from the position it was in
					result[encoded.len() - 1] &= 0x7f;
					// Set sign bit on new last byte
					if negative {
						result[size - 1] |= 0x80;
					}
				}
				self.stack.push(result);
				Ok(())
			}
			Opcode::OpBin2Num => {
				let bin = self.pop()?;
				if bin.is_empty() {
					self.stack.push(Vec::new());
					return Ok(());
				}

				// Decode sign-magnitude LE to minimal script number
				// Sign bit is in MSB of last byte
				#[allow(clippy::indexing_slicing)] // bin is non-empty (checked above)
				let negative = bin[bin.len() - 1] & 0x80 != 0;

				// Strip sign bit, then find last non-zero byte to get magnitude length
				let mut working = bin;
				let last = working.len() - 1;
				working[last] &= 0x7f;

				// Find rightmost significant byte
				let sig_len = working.iter().rposition(|&b| b != 0).map_or(0, |p| p + 1);

				if sig_len == 0 {
					// All magnitude bytes are zero
					self.stack.push(Vec::new());
					return Ok(());
				}

				// Must fit in i64 (8 bytes max for magnitude)
				if sig_len > 8 {
					return Err(ScriptError::NumericOverflow);
				}

				// Build magnitude from significant bytes
				let mut magnitude: u64 = 0;
				#[allow(clippy::indexing_slicing)] // sig_len <= 8, i < sig_len
				for (i, &b) in working[..sig_len].iter().enumerate() {
					magnitude |= u64::from(b) << (i * 8);
				}

				#[allow(clippy::cast_sign_loss)] // i64::MAX is positive
				if magnitude > i64::MAX as u64 {
					return Err(ScriptError::NumericOverflow);
				}

				#[allow(clippy::cast_possible_wrap)] // validated <= i64::MAX above
				let value = if negative {
					-(magnitude as i64)
				} else {
					magnitude as i64
				};

				self.stack.push(encode_script_number(value));
				Ok(())
			}
			Opcode::OpAnd => {
				let b = self.pop()?;
				let a = self.pop()?;
				if a.len() != b.len() {
					return Err(ScriptError::BitwiseLengthMismatch);
				}
				let result: Vec<u8> = a.iter().zip(b.iter()).map(|(&x, &y)| x & y).collect();
				self.stack.push(result);
				Ok(())
			}
			Opcode::OpOr => {
				let b = self.pop()?;
				let a = self.pop()?;
				if a.len() != b.len() {
					return Err(ScriptError::BitwiseLengthMismatch);
				}
				let result: Vec<u8> = a.iter().zip(b.iter()).map(|(&x, &y)| x | y).collect();
				self.stack.push(result);
				Ok(())
			}
			Opcode::OpXor => {
				let b = self.pop()?;
				let a = self.pop()?;
				if a.len() != b.len() {
					return Err(ScriptError::BitwiseLengthMismatch);
				}
				let result: Vec<u8> = a.iter().zip(b.iter()).map(|(&x, &y)| x ^ y).collect();
				self.stack.push(result);
				Ok(())
			}

			Opcode::OpMul => {
				let (a, b) = self.pop_two_numbers()?;
				self.push_number(a.checked_mul(b).ok_or(ScriptError::NumericOverflow)?);
				Ok(())
			}
			Opcode::OpDiv => {
				let (a, b) = self.pop_two_numbers()?;
				if b == 0 {
					return Err(ScriptError::DivisionByZero);
				}
				self.push_number(a.checked_div(b).ok_or(ScriptError::NumericOverflow)?);
				Ok(())
			}
			Opcode::OpMod => {
				let (a, b) = self.pop_two_numbers()?;
				if b == 0 {
					return Err(ScriptError::DivisionByZero);
				}
				self.push_number(a.checked_rem(b).ok_or(ScriptError::NumericOverflow)?);
				Ok(())
			}

			// Native opcodes with NOP fallback (ex-NOP5, ex-NOP6)
			Opcode::OpReverseBytes => {
				if !R::REACTIVATED_OPCODES {
					return Ok(()); // NOP fallback in V1
				}
				let mut data = self.pop()?;
				data.reverse();
				self.stack.push(data);
				Ok(())
			}
			Opcode::OpSighash => {
				if !R::REACTIVATED_OPCODES {
					return Ok(()); // NOP fallback in V1
				}
				let ht_bytes = self.pop()?;
				if ht_bytes.len() != 1 || ht_bytes[0] == 0 {
					return Err(ScriptError::Eval("OP_SIGHASH: invalid hashtype".into()));
				}
				let hash_type = ht_bytes[0];
				let sig_ctx = self
					.sig_ctx
					.as_ref()
					.ok_or_else(|| ScriptError::Eval("OP_SIGHASH: missing signature context".into()))?;
				let script_code = &self.script[self.codesep_pos..];
				let digest = if let Some(ctx) = sig_ctx.sighash_ctx {
					ctx.signature_hash(sig_ctx.input_idx, script_code, hash_type)
						.map_err(|e| ScriptError::Eval(format!("OP_SIGHASH: {e}")))?
				} else {
					signature_hash(sig_ctx.tx, sig_ctx.input_idx, script_code, hash_type)
				};
				self.stack.push(digest.as_bytes().to_vec());
				Ok(())
			}

			// Native opcodes with Invalid fallback (ex-Invalid)
			Opcode::OpCheckDataSig => {
				if !R::REACTIVATED_OPCODES {
					return Err(ScriptError::InvalidOpcode(0xba));
				}
				self.op_checkdatasig(false)?;
				Ok(())
			}
			Opcode::OpCheckDataSigVerify => {
				if !R::REACTIVATED_OPCODES {
					return Err(ScriptError::InvalidOpcode(0xbb));
				}
				self.op_checkdatasig(true)?;
				Ok(())
			}

			// Error cases
			Opcode::Disabled(b) => Err(ScriptError::DisabledOpcode(b)),
			Opcode::Invalid(b) => Err(ScriptError::InvalidOpcode(b)),
		}
	}

	/// Reads a single byte from the script at the current pc, advancing pc
	fn read_byte(&mut self) -> Result<u8, ScriptError> {
		let b = *self.script.get(self.pc).ok_or(ScriptError::InvalidPushSize)?;
		self.pc = self.pc.checked_add(1).ok_or(ScriptError::ScriptTooLarge)?;
		Ok(b)
	}

	/// Reads `len` bytes from the script and pushes them onto the stack
	fn push_data(&mut self, len: usize) -> Result<(), ScriptError> {
		if len > MAX_PUSH_SIZE {
			return Err(ScriptError::InvalidPushSize);
		}
		let end = self.pc.checked_add(len).ok_or(ScriptError::InvalidPushSize)?;
		let data = self
			.script
			.get(self.pc..end)
			.ok_or(ScriptError::InvalidPushSize)?
			.to_vec();
		self.pc = end;
		self.stack.push(data);
		Ok(())
	}

	/// Returns a reference to the top stack element without removing it
	fn peek(&self) -> Result<&Vec<u8>, ScriptError> {
		self.stack.last().ok_or(ScriptError::StackUnderflow)
	}

	/// Pops the top element from the stack
	fn pop(&mut self) -> Result<Vec<u8>, ScriptError> {
		self.stack.pop().ok_or(ScriptError::StackUnderflow)
	}

	/// Checks that the stack has at least `n` elements
	const fn require_stack(&self, n: usize) -> Result<(), ScriptError> {
		if self.stack.len() < n {
			return Err(ScriptError::StackUnderflow);
		}
		Ok(())
	}

	/// Pops the top element and interprets it as a stack index
	fn pop_index(&mut self) -> Result<usize, ScriptError> {
		let val = self.pop()?;
		let n = decode_script_number(&val).map_err(|_| ScriptError::InvalidStackIndex)?;
		if n < 0 {
			return Err(ScriptError::InvalidStackIndex);
		}
		usize::try_from(n).map_err(|_| ScriptError::InvalidStackIndex)
	}

	/// Returns true if we are currently in an executing branch
	fn is_executing(&self) -> bool {
		self.conditions.iter().all(|&c| c)
	}

	/// Handles `OP_ELSE`: flips the last condition entry
	fn op_else(&mut self) -> Result<(), ScriptError> {
		let last = self.conditions.last_mut().ok_or(ScriptError::UnbalancedConditional)?;
		*last = !*last;
		Ok(())
	}

	/// Handles `OP_ENDIF`: pops the last condition entry
	fn op_endif(&mut self) -> Result<(), ScriptError> {
		self.conditions.pop().ok_or(ScriptError::UnbalancedConditional)?;
		Ok(())
	}

	/// Handles `OP_CHECKLOCKTIMEVERIFY` (0xb1)
	///
	/// Peeks top stack value (does NOT pop). Fails if negative, if locktime
	/// is disabled for this tx, if either operand is time-based under V2,
	/// or if `tx.locktime < stack_value`
	fn op_cltv(&self) -> Result<(), ScriptError> {
		let top = self.peek()?;
		let lock_value = decode_script_number(top)?;
		if lock_value < 0 {
			return Err(ScriptError::NegativeLocktime);
		}
		let sig_ctx = self
			.sig_ctx
			.as_ref()
			.ok_or_else(|| ScriptError::Eval("CLTV requires signature context".to_string()))?;
		// If this input has sequence 0xFFFFFFFF, locktime is disabled for it
		let input = sig_ctx
			.tx
			.vin()
			.get(sig_ctx.input_idx)
			.ok_or_else(|| ScriptError::Eval(format!("CLTV input index {} out of range", sig_ctx.input_idx)))?;
		if input.sequence == 0xFFFF_FFFF {
			return Err(ScriptError::UnsatisfiedLocktime);
		}
		// lock_value is non-negative and fits in i64; locktime is u32
		#[allow(clippy::cast_sign_loss)] // lock_value >= 0 checked above
		let lock_value = lock_value as u64;
		let tx_locktime = u64::from(sig_ctx.tx.locktime());
		let threshold = u64::from(LOCKTIME_THRESHOLD);
		// Post-fork consensus only supports height-based locktimes. Reject any
		// time-based operand here so script behavior matches chainstate/mempool.
		if lock_value >= threshold || tx_locktime >= threshold {
			return Err(ScriptError::TimeBasedLocktimeUnsupported);
		}
		// Defense-in-depth for future rule changes that may re-enable time locks.
		if (lock_value < threshold) != (tx_locktime < threshold) {
			return Err(ScriptError::LocktimeTypeMismatch);
		}
		if tx_locktime < lock_value {
			return Err(ScriptError::UnsatisfiedLocktime);
		}
		Ok(())
	}

	/// Handles `OP_CHECKSEQUENCEVERIFY` (0xb2)
	///
	/// Peeks top stack value (does NOT pop). Compares against input's
	/// nSequence for relative lock enforcement
	fn op_csv(&self) -> Result<(), ScriptError> {
		let top = self.peek()?;
		let stack_value = decode_script_number(top)?;
		if stack_value < 0 {
			return Err(ScriptError::NegativeLocktime);
		}
		// stack_value is non-negative and fits in i64; cast to u32 for bit ops
		#[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
		let stack_value = stack_value as u32;
		let sig_ctx = self
			.sig_ctx
			.as_ref()
			.ok_or_else(|| ScriptError::Eval("CSV requires signature context".to_string()))?;
		let input = sig_ctx
			.tx
			.vin()
			.get(sig_ctx.input_idx)
			.ok_or_else(|| ScriptError::Eval(format!("CSV input index {} out of range", sig_ctx.input_idx)))?;
		// If input opted out of relative locks (bit 31 set) but script requires one
		if input.sequence & SEQUENCE_LOCKTIME_DISABLE_FLAG != 0 {
			return Err(ScriptError::UnsatisfiedLocktime);
		}
		// Reject reserved bits in the stack value
		if stack_value & SEQUENCE_LOCKTIME_RESERVED_MASK != 0 {
			return Err(ScriptError::UnsatisfiedLocktime);
		}
		let script_lock = stack_value & SEQUENCE_LOCKTIME_MASK;
		let input_lock = input.sequence & SEQUENCE_LOCKTIME_MASK;
		if input_lock < script_lock {
			return Err(ScriptError::UnsatisfiedLocktime);
		}
		Ok(())
	}

	/// Advances the program counter by `n` bytes without reading data
	fn skip_bytes(&mut self, n: usize) -> Result<(), ScriptError> {
		self.pc = self.pc.checked_add(n).ok_or(ScriptError::InvalidPushSize)?;
		if self.pc > self.script.len() {
			return Err(ScriptError::InvalidPushSize);
		}
		Ok(())
	}

	/// Pops the top element and decodes it as a script number
	fn pop_number(&mut self) -> Result<i64, ScriptError> {
		let val = self.pop()?;
		decode_script_number(&val)
	}

	/// Pops two elements: second-to-top as `a`, top as `b`
	fn pop_two_numbers(&mut self) -> Result<(i64, i64), ScriptError> {
		let b = self.pop_number()?;
		let a = self.pop_number()?;
		Ok((a, b))
	}

	/// Pushes an i64 as a script number onto the stack
	fn push_number(&mut self, n: i64) {
		self.stack.push(encode_script_number(n));
	}

	/// Implements `OP_CHECKSIG` and `OP_CHECKSIGVERIFY`
	///
	/// Pops pubkey and signature, dispatches to ECDSA or Schnorr based on
	/// `output_type`. If `verify` is true, returns an error on failure
	/// instead of pushing false
	fn op_checksig(&mut self, verify: bool) -> Result<(), ScriptError> {
		let pubkey = self.pop()?;
		let sig = self.pop()?;

		if sig.is_empty() {
			if verify {
				return Err(ScriptError::CheckSigFailed);
			}
			self.stack.push(Vec::new());
			return Ok(());
		}

		let output_type = self.sig_ctx.as_ref().ok_or(ScriptError::CheckSigFailed)?.output_type;

		match output_type {
			OutputType::Ecdsa => self.checksig_ecdsa(&sig, &pubkey, verify),
			OutputType::Schnorr => self.checksig_schnorr(&sig, &pubkey, verify),
		}
	}

	/// ECDSA signature verification path for `OP_CHECKSIG`
	///
	/// If `sighash_ctx` is present, uses v2 sighash (no `find_and_delete`).
	/// Otherwise falls back to legacy sighash with `find_and_delete`
	// sig length checked before indexing; arithmetic on validated lengths
	#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
	fn checksig_ecdsa(&mut self, sig: &[u8], pubkey: &[u8], verify: bool) -> Result<(), ScriptError> {
		let sig_ctx = self.sig_ctx.as_ref().ok_or(ScriptError::CheckSigFailed)?;
		if R::STRICT_DER {
			check_signature_encoding(sig)?;
		}
		if R::LOW_S {
			check_low_s(sig)?;
		}
		if R::STRICT_PUBKEY {
			check_pubkey_encoding(pubkey)?;
		}
		let hash_type = sig[sig.len() - 1];

		let sighash = if let Some(ctx) = sig_ctx.sighash_ctx {
			// V2 path: use pre-built SighashContext, no find_and_delete
			let script_code = &self.script[self.codesep_pos..];
			ctx.signature_hash(sig_ctx.input_idx, script_code, hash_type)
				.map_err(|_| ScriptError::CheckSigFailed)?
		} else {
			// V2 transactions must always have a sighash context. Silently
			// falling back to V1 sighash would cause incorrect verification
			if matches!(sig_ctx.tx, Transaction::V2(_)) {
				return Err(ScriptError::CheckSigFailed);
			}
			// V1 path: legacy sighash with find_and_delete
			let input_idx = sig_ctx.input_idx;
			let tx = sig_ctx.tx;
			let script_code = &self.script[self.codesep_pos..];
			let script_code = find_and_delete(script_code, sig);
			signature_hash(tx, input_idx, &script_code, hash_type)
		};

		let valid = verify_ecdsa(sig, pubkey, &sighash);
		self.push_checksig_result(valid, verify)
	}

	/// Schnorr signature verification path for `OP_CHECKSIG`
	///
	/// Validates encoding, requires a v2 sighash context, and calls
	/// `verify_schnorr` on the 64-byte signature
	// sig length validated by check_schnorr_signature_encoding before slicing
	#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
	fn checksig_schnorr(&mut self, sig: &[u8], pubkey: &[u8], verify: bool) -> Result<(), ScriptError> {
		check_schnorr_signature_encoding(sig)?;
		check_schnorr_pubkey_encoding(pubkey)?;

		let sig_ctx = self.sig_ctx.as_ref().ok_or(ScriptError::CheckSigFailed)?;
		let hash_type = sig[sig.len() - 1];
		let sighash_ctx = sig_ctx.sighash_ctx.ok_or(ScriptError::CheckSigFailed)?;
		let script_code = &self.script[self.codesep_pos..];
		let sighash = sighash_ctx
			.signature_hash(sig_ctx.input_idx, script_code, hash_type)
			.map_err(|_| ScriptError::CheckSigFailed)?;

		let valid = verify_schnorr(&sig[..64], pubkey, &sighash);
		self.push_checksig_result(valid, verify)
	}

	/// Shared helper for pushing `OP_CHECKSIG` / `OP_CHECKSIGVERIFY` results
	///
	/// `NULLFAIL` (`R::NULLFAIL`): if verification failed, return
	/// `NullFailViolation`. The sig is guaranteed non-empty here -- empty
	/// sigs short-circuit in `op_checksig` before reaching this function
	fn push_checksig_result(&mut self, valid: bool, verify: bool) -> Result<(), ScriptError> {
		if valid {
			if !verify {
				self.stack.push(vec![1]);
			}
			Ok(())
		} else if R::NULLFAIL {
			Err(ScriptError::NullFailViolation)
		} else if verify {
			Err(ScriptError::CheckSigFailed)
		} else {
			self.stack.push(Vec::new());
			Ok(())
		}
	}

	/// Implements `OP_CHECKDATASIG` and `OP_CHECKDATASIGVERIFY`
	///
	/// Verifies a signature over an arbitrary 32-byte message (hash digest).
	/// The script chooses the hash function; this opcode only verifies.
	/// Signature algorithm follows the UTXO's `output_type`
	fn op_checkdatasig(&mut self, verify: bool) -> Result<(), ScriptError> {
		let pubkey = self.pop()?;
		let msg = self.pop()?;
		let sig = self.pop()?;

		// Message must be exactly 32 bytes (a hash digest)
		if msg.len() != 32 {
			return Err(ScriptError::CheckDataSigFailed);
		}

		// Empty sig: push false / fail for verify
		if sig.is_empty() {
			if verify {
				return Err(ScriptError::CheckDataSigFailed);
			}
			self.stack.push(Vec::new());
			return Ok(());
		}

		let output_type = self
			.sig_ctx
			.as_ref()
			.ok_or(ScriptError::CheckDataSigFailed)?
			.output_type;

		// Enforce pubkey encoding under strict rules
		if R::STRICT_PUBKEY && output_type == OutputType::Ecdsa {
			check_pubkey_encoding(&pubkey)?;
		}

		// Safe: msg.len() == 32 checked above
		let msg_bytes: [u8; 32] = msg.try_into().map_err(|_| ScriptError::CheckDataSigFailed)?;
		let msg_hash = Hash256::from_bytes(msg_bytes);

		let valid = match output_type {
			OutputType::Ecdsa => {
				// Enforce same DER/low-S rules as OP_CHECKSIG for consistency.
				// Data signatures have no hashtype byte, so use the dedicated
				// data-signature variants of the encoding checks
				if R::STRICT_DER {
					check_data_signature_encoding(&sig)?;
				}
				if R::LOW_S {
					check_data_low_s(&sig)?;
				}
				// verify_ecdsa expects DER + hashtype byte at end (strips it).
				// Append dummy 0x00 to reuse existing verification logic
				let mut sig_with_ht = sig;
				sig_with_ht.push(0x00);
				verify_ecdsa(&sig_with_ht, &pubkey, &msg_hash)
			}
			OutputType::Schnorr => verify_schnorr(&sig, &pubkey, &msg_hash),
		};

		// NULLFAIL: non-empty invalid sig under strict rules
		if !valid && R::NULLFAIL {
			return Err(ScriptError::NullFailViolation);
		}

		if valid {
			if !verify {
				self.stack.push(vec![1]);
			}
			Ok(())
		} else if verify {
			Err(ScriptError::CheckDataSigFailed)
		} else {
			self.stack.push(Vec::new());
			Ok(())
		}
	}

	/// Implements `OP_CHECKMULTISIG` and `OP_CHECKMULTISIGVERIFY`
	///
	/// Verifies M-of-N multisig. Pops key count, keys, sig count, signatures,
	/// and the dummy element. Signatures must match keys in order. If `verify`
	/// is true, returns an error on failure instead of pushing false.
	/// `opcode_byte` is the raw opcode (0xae or 0xaf) for accurate error reporting
	#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects, clippy::too_many_lines)] // indices guarded by length checks; CPU cost tracking adds lines
	fn op_checkmultisig(&mut self, verify: bool, opcode_byte: u8) -> Result<(), ScriptError> {
		let sig_ctx = self.sig_ctx.as_ref().ok_or(ScriptError::CheckMultiSigFailed)?;
		if sig_ctx.output_type == OutputType::Schnorr {
			return Err(ScriptError::DisabledOpcode(opcode_byte));
		}

		let n_keys = self.pop_number()?;
		if !(0..=MAX_MULTISIG_KEYS).contains(&n_keys) {
			return Err(ScriptError::MultisigKeyCount);
		}

		#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // validated 0..=20
		let n_keys = n_keys as usize;

		// CHECKMULTISIG CPU cost = ECDSA_SIG * n_keys. The main loop already
		// counted one ECDSA_SIG for the opcode itself, add the remaining (n_keys - 1)
		if n_keys > 1 {
			self.cpu_cost = self
				.cpu_cost
				.saturating_add(crate::script::cpu_cost::COST_ECDSA_SIG.saturating_mul((n_keys - 1) as u64));
		}

		self.require_stack(n_keys)?;
		let mut keys = Vec::with_capacity(n_keys);
		for _ in 0..n_keys {
			keys.push(self.pop()?);
		}

		// n_keys counts toward the 201 op limit
		self.op_count = self.op_count.checked_add(n_keys).ok_or(ScriptError::TooManyOps)?;
		if self.op_count > MAX_OPS {
			return Err(ScriptError::TooManyOps);
		}

		let n_sigs = self.pop_number()?;
		#[allow(clippy::cast_possible_wrap)] // n_keys <= 20, fits in i64
		if n_sigs < 0 || n_sigs > n_keys as i64 {
			return Err(ScriptError::MultisigSigCount);
		}

		#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // validated 0..=n_keys
		let n_sigs = n_sigs as usize;

		self.require_stack(n_sigs)?;
		let mut sigs = Vec::with_capacity(n_sigs);
		for _ in 0..n_sigs {
			sigs.push(self.pop()?);
		}

		// Pop the dummy element (Bitcoin's off-by-one bug)
		let dummy = self.pop()?;
		if R::NULLDUMMY && !dummy.is_empty() {
			return Err(ScriptError::NullDummyViolation);
		}

		let sig_ctx = self.sig_ctx.as_ref().ok_or(ScriptError::CheckMultiSigFailed)?;
		let script_code_raw = &self.script[self.codesep_pos..];

		// FindAndDelete: remove each signature push from script_code (v1 only)
		let mut script_code = script_code_raw.to_vec();
		if sig_ctx.sighash_ctx.is_none() {
			for sig in &sigs {
				if !sig.is_empty() {
					script_code = find_and_delete(&script_code, sig);
				}
			}
		}

		let mut key_idx = 0;
		let mut success = true;

		for sig in &sigs {
			// Empty sig always fails verification -- no key will match
			if sig.is_empty() {
				success = false;
				break;
			}

			if R::STRICT_DER {
				check_signature_encoding(sig)?;
			}
			if R::LOW_S {
				check_low_s(sig)?;
			}

			let hash_type = sig[sig.len() - 1];
			let sighash = if let Some(ctx) = sig_ctx.sighash_ctx {
				ctx.signature_hash(sig_ctx.input_idx, &script_code, hash_type)
					.map_err(|_| ScriptError::CheckMultiSigFailed)?
			} else {
				signature_hash(sig_ctx.tx, sig_ctx.input_idx, &script_code, hash_type)
			};

			let mut matched = false;
			while key_idx < n_keys {
				let valid = verify_ecdsa(sig, &keys[key_idx], &sighash);
				key_idx += 1;
				if valid {
					matched = true;
					break;
				}
			}

			if !matched {
				success = false;
				break;
			}
		}

		// NULLFAIL: if result is false, ALL signatures must be empty
		if !success && R::NULLFAIL {
			for sig in &sigs {
				if !sig.is_empty() {
					return Err(ScriptError::NullFailViolation);
				}
			}
		}

		if success {
			if !verify {
				self.stack.push(vec![1]);
			}
			Ok(())
		} else if verify {
			Err(ScriptError::CheckMultiSigFailed)
		} else {
			self.stack.push(Vec::new());
			Ok(())
		}
	}
}

/// Returns true if a stack element is considered truthy in Bitcoin script.
/// An element is falsy if it's empty, all zeros, or negative zero (0x80)
pub(crate) fn is_truthy(data: &[u8]) -> bool {
	if data.is_empty() {
		return false;
	}
	// Check for all zeros or negative zero
	// Negative zero: last byte is 0x80, all other bytes are 0x00
	for (i, &b) in data.iter().enumerate() {
		#[allow(clippy::arithmetic_side_effects)] // i < data.len(), so data.len() - 1 won't underflow
		if i == data.len() - 1 {
			// Last byte: 0x00 is zero, 0x80 is negative zero
			if b != 0x00 && b != 0x80 {
				return true;
			}
		} else if b != 0x00 {
			return true;
		}
	}
	false
}

/// Encodes an i64 as a Bitcoin script number
#[allow(clippy::cast_sign_loss)] // intentional: we handle sign separately
fn encode_script_number(value: i64) -> Vec<u8> {
	if value == 0 {
		return Vec::new();
	}

	let negative = value < 0;
	let mut abs_value = if negative {
		// Handles i64::MIN correctly by casting to u64 first
		value.cast_unsigned().wrapping_neg()
	} else {
		value.cast_unsigned()
	};

	let mut result = Vec::new();
	while abs_value > 0 {
		#[allow(clippy::cast_possible_truncation)] // intentional truncation to get low byte
		result.push((abs_value & 0xff) as u8);
		abs_value >>= 8;
	}

	// If the most significant byte has the high bit set, we need an extra byte
	// for the sign
	if let Some(last) = result.last_mut() {
		if *last & 0x80 != 0 {
			result.push(if negative { 0x80 } else { 0x00 });
		} else if negative {
			*last |= 0x80;
		}
	}

	result
}

/// Decodes a Bitcoin script number from bytes
#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)] // length is checked <= 4
fn decode_script_number(data: &[u8]) -> Result<i64, ScriptError> {
	if data.is_empty() {
		return Ok(0);
	}
	if data.len() > 4 {
		return Err(ScriptError::NumericOverflow);
	}

	let mut result: i64 = 0;
	for (i, &b) in data.iter().enumerate() {
		result |= i64::from(b) << (i * 8);
	}

	// Check sign bit of the last byte
	if data[data.len() - 1] & 0x80 != 0 {
		// Remove sign bit and negate
		let shift = (data.len() - 1) * 8;
		result &= !(0x80i64 << shift);
		result = -result;
	}

	Ok(result)
}
