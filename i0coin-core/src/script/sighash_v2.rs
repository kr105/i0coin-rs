// SPDX-License-Identifier: Apache-2.0

use anyhow::{Result, bail};

use crate::network::write_varint;
use crate::script::signature::SigHashType;
use crate::types::hash::Hash256;
use crate::types::transaction::{OutPoint, TxIn, TxOut, V2Transaction};

/// i0coin v2 fork identifier for replay protection ("I0C2" in ASCII)
pub const FORK_ID: u32 = 0x4930_4332;

/// UTXO data needed for sighash computation
///
/// Holds the value and scriptPubKey of the UTXO being spent by a
/// transaction input. The sighash preimage commits to these values
/// to protect hardware wallets from fee manipulation attacks
pub struct SpentUtxo<'a> {
	/// Value in satoshis of the UTXO being spent
	pub value: i64,
	/// The scriptPubKey of the UTXO being spent
	pub script_pubkey: &'a [u8],
}

/// Pre-computed sighash context for a V2 transaction
///
/// Validates inputs on construction and caches sub-hashes for
/// efficient batch signing of multiple inputs. Construct once
/// with [`SighashContext::new`], then call [`SighashContext::signature_hash`]
/// for each input
pub struct SighashContext<'a> {
	/// The transaction being signed
	pub tx: &'a V2Transaction,
	/// Spent UTXOs corresponding to each input (same order as tx.vin)
	pub spent_utxos: &'a [SpentUtxo<'a>],
	/// BLAKE3 of all input outpoints
	pub hash_prevouts: Hash256,
	/// BLAKE3 of all input sequence numbers
	pub hash_sequence: Hash256,
	/// BLAKE3 of all spent UTXOs (value + scriptPubKey)
	pub hash_utxos: Hash256,
	/// BLAKE3 of all data input outpoints
	pub hash_data_inputs: Hash256,
	/// BLAKE3 of all outputs (ALL variant only; SINGLE computed per-call)
	pub hash_all_outputs: Hash256,
}

impl<'a> SighashContext<'a> {
	/// Creates a new sighash context for a V2 transaction
	///
	/// Validates that `spent_utxos` has one entry per input and that the
	/// transaction is not a coinbase. Eagerly computes all cached sub-hashes
	pub fn new(tx: &'a V2Transaction, spent_utxos: &'a [SpentUtxo<'a>]) -> Result<Self> {
		if tx.is_coinbase() {
			bail!("cannot compute sighash for coinbase transaction");
		}
		if spent_utxos.len() != tx.vin.len() {
			bail!(
				"spent_utxos length ({}) does not match input count ({})",
				spent_utxos.len(),
				tx.vin.len()
			);
		}

		let hash_prevouts = compute_hash_prevouts(&tx.vin);
		let hash_sequence = compute_hash_sequence(&tx.vin);
		let hash_utxos = compute_hash_utxos(spent_utxos);
		let hash_data_inputs = compute_hash_data_inputs(&tx.data_inputs);
		let hash_all_outputs = compute_hash_all_outputs(&tx.vout);

		Ok(Self {
			tx,
			spent_utxos,
			hash_prevouts,
			hash_sequence,
			hash_utxos,
			hash_data_inputs,
			hash_all_outputs,
		})
	}

	/// Computes the sighash digest for a specific input
	///
	/// Builds the full preimage from cached sub-hashes, per-input data,
	/// and the sighash type flags, then returns BLAKE3(preimage)
	pub fn signature_hash(&self, input_idx: usize, script_code: &[u8], hash_type: u8) -> Result<Hash256> {
		let sighash_type = SigHashType::from_byte(hash_type)
			.ok_or_else(|| anyhow::anyhow!("invalid sighash type: 0x{hash_type:02x}"))?;

		let input = self.tx.vin.get(input_idx).ok_or_else(|| {
			anyhow::anyhow!(
				"input index {} out of range for {} inputs",
				input_idx,
				self.tx.vin.len()
			)
		})?;
		let utxo = self.spent_utxos.get(input_idx).ok_or_else(|| {
			anyhow::anyhow!(
				"spent_utxo index {} out of range for {} entries",
				input_idx,
				self.spent_utxos.len()
			)
		})?;

		let base = sighash_type.base_type();
		let anyonecanpay = sighash_type.is_anyonecanpay();

		// Field 11: hash_outputs -- ALL: cached, SINGLE: per-output, NONE: ZERO
		let hash_outputs = match base {
			1 => self.hash_all_outputs,
			3 => {
				let output = self.tx.vout.get(input_idx).ok_or_else(|| {
					anyhow::anyhow!(
						"SIGHASH_SINGLE input index {} out of range for {} outputs",
						input_idx,
						self.tx.vout.len()
					)
				})?;
				compute_hash_single_output(output)
			}
			_ => Hash256::ZERO,
		};

		// Field 3: hash_prevouts -- ZERO if ANYONECANPAY
		let hash_prevouts = if anyonecanpay {
			Hash256::ZERO
		} else {
			self.hash_prevouts
		};

		// Field 4: hash_sequence -- ZERO if ANYONECANPAY or NONE or SINGLE
		let hash_sequence = if anyonecanpay || base == 2 || base == 3 {
			Hash256::ZERO
		} else {
			self.hash_sequence
		};

		// Field 5: hash_utxos -- ZERO if ANYONECANPAY
		let hash_utxos = if anyonecanpay { Hash256::ZERO } else { self.hash_utxos };

		let mut preimage = Vec::new();

		// 1. version
		preimage.extend_from_slice(&self.tx.version.to_le_bytes());
		// 2. FORK_ID
		preimage.extend_from_slice(&FORK_ID.to_le_bytes());
		// 3. hash_prevouts
		preimage.extend_from_slice(hash_prevouts.as_bytes());
		// 4. hash_sequence
		preimage.extend_from_slice(hash_sequence.as_bytes());
		// 5. hash_utxos
		preimage.extend_from_slice(hash_utxos.as_bytes());
		// 6. hash_data_inputs (never zeroed)
		preimage.extend_from_slice(self.hash_data_inputs.as_bytes());
		// 7. outpoint of input being signed
		preimage.extend_from_slice(input.prev_output.txid.as_bytes());
		preimage.extend_from_slice(&input.prev_output.index.to_le_bytes());
		// 8. script_code
		write_varint(&mut preimage, script_code.len() as u64);
		preimage.extend_from_slice(script_code);
		// 9. value of UTXO being spent
		preimage.extend_from_slice(&utxo.value.to_le_bytes());
		// 10. sequence of input being signed
		preimage.extend_from_slice(&input.sequence.to_le_bytes());
		// 11. hash_outputs
		preimage.extend_from_slice(hash_outputs.as_bytes());
		// 12. max_fee_cpu
		preimage.extend_from_slice(&self.tx.max_fee_cpu.to_le_bytes());
		// 13. max_fee_storage
		preimage.extend_from_slice(&self.tx.max_fee_storage.to_le_bytes());
		// 14. max_fee_bandwidth
		preimage.extend_from_slice(&self.tx.max_fee_bandwidth.to_le_bytes());
		// 15. priority_fee_rate
		preimage.extend_from_slice(&self.tx.priority_fee_rate.to_le_bytes());
		// 16. locktime
		preimage.extend_from_slice(&self.tx.locktime.to_le_bytes());
		// 17. hash_type
		preimage.push(hash_type);

		Ok(Hash256::from_bytes(*blake3::hash(&preimage).as_bytes()))
	}
}

/// BLAKE3 of `txid(32) || index(4 LE)` for each input
fn compute_hash_prevouts(inputs: &[TxIn]) -> Hash256 {
	let mut buf = Vec::new();
	for input in inputs {
		buf.extend_from_slice(input.prev_output.txid.as_bytes());
		buf.extend_from_slice(&input.prev_output.index.to_le_bytes());
	}
	Hash256::from_bytes(*blake3::hash(&buf).as_bytes())
}

/// BLAKE3 of `sequence(4 LE)` for each input
fn compute_hash_sequence(inputs: &[TxIn]) -> Hash256 {
	let mut buf = Vec::new();
	for input in inputs {
		buf.extend_from_slice(&input.sequence.to_le_bytes());
	}
	Hash256::from_bytes(*blake3::hash(&buf).as_bytes())
}

/// BLAKE3 of `value(8 LE) || varint(script.len) || script` for each spent UTXO
fn compute_hash_utxos(spent_utxos: &[SpentUtxo<'_>]) -> Hash256 {
	let mut buf = Vec::new();
	for utxo in spent_utxos {
		buf.extend_from_slice(&utxo.value.to_le_bytes());
		write_varint(&mut buf, utxo.script_pubkey.len() as u64);
		buf.extend_from_slice(utxo.script_pubkey);
	}
	Hash256::from_bytes(*blake3::hash(&buf).as_bytes())
}

/// BLAKE3 of `txid(32) || index(4 LE)` for each data input
///
/// Returns `Hash256::ZERO` when the data inputs list is empty
fn compute_hash_data_inputs(data_inputs: &[OutPoint]) -> Hash256 {
	if data_inputs.is_empty() {
		return Hash256::ZERO;
	}
	let mut buf = Vec::new();
	for di in data_inputs {
		buf.extend_from_slice(di.txid.as_bytes());
		buf.extend_from_slice(&di.index.to_le_bytes());
	}
	Hash256::from_bytes(*blake3::hash(&buf).as_bytes())
}

/// BLAKE3 of a single output for `SIGHASH_SINGLE`
///
/// Same serialization as `compute_hash_all_outputs` but for one output only
fn compute_hash_single_output(output: &TxOut) -> Hash256 {
	let mut buf = Vec::new();
	buf.extend_from_slice(&output.value.to_le_bytes());
	buf.push(output.output_type);
	write_varint(&mut buf, output.script_pubkey.len() as u64);
	buf.extend_from_slice(&output.script_pubkey);
	Hash256::from_bytes(*blake3::hash(&buf).as_bytes())
}

/// BLAKE3 of `value(8 LE) || output_type(1) || varint(script.len) || script` for each output
fn compute_hash_all_outputs(outputs: &[TxOut]) -> Hash256 {
	let mut buf = Vec::new();
	for output in outputs {
		buf.extend_from_slice(&output.value.to_le_bytes());
		buf.push(output.output_type);
		write_varint(&mut buf, output.script_pubkey.len() as u64);
		buf.extend_from_slice(&output.script_pubkey);
	}
	Hash256::from_bytes(*blake3::hash(&buf).as_bytes())
}
