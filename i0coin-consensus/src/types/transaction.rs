// SPDX-License-Identifier: Apache-2.0

use std::io::{Cursor, Read};

use anyhow::{Context, Result, anyhow};
use byteorder::{LittleEndian, ReadBytesExt};

use super::hash::{HASH_LEN, Hash256, double_sha256};
use crate::codec::{decode_varint, write_varint};

/// Maximum size of a script in bytes (10KB)
pub const MAX_SCRIPT_SIZE: usize = 10_000;

/// Maximum size of a serialized transaction in bytes (2MB)
const MAX_TX_SIZE: usize = 2_000_000;

/// Maximum number of inputs or outputs in a single transaction
///
/// A 2MB tx can fit at most ~48K minimal inputs (41 bytes each). Using 50K
/// as a generous upper bound that catches absurd counts without being reachable
/// by legitimate transactions
pub const MAX_TX_IN_OUT: u64 = 50_000;

/// Maximum number of data inputs in a V2 transaction
pub const MAX_DATA_INPUTS: u64 = 256;

/// Boundary between height-based and time-based locktimes.
///
/// Values below this are block heights; values at or above would be UNIX
/// timestamps. V2 transactions reject locktime >= this threshold since
/// only height-based locks are supported
pub const LOCKTIME_THRESHOLD: u32 = 500_000_000;

/// Bit 31: disables relative lock for this input
pub const SEQUENCE_LOCKTIME_DISABLE_FLAG: u32 = 1 << 31;

/// Mask for the relative lock height (bits 0-15)
pub const SEQUENCE_LOCKTIME_MASK: u32 = 0x0000_FFFF;

/// Mask for reserved bits (16-30) that must be zero when lock is active.
/// This intentionally covers the BIP68 type flag (bit 22) because V2
/// only supports height-based relative locks, not time-based
pub const SEQUENCE_LOCKTIME_RESERVED_MASK: u32 = 0x7FFF_0000;

/// A reference to a specific output of a previous transaction
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OutPoint {
	/// Hash of the referenced transaction
	pub txid: Hash256,
	/// Index of the specific output in the transaction (0xFFFFFFFF for coinbase)
	pub index: u32,
}

impl OutPoint {
	/// Coinbase outpoint: zero hash with index 0xFFFFFFFF
	pub const COINBASE: Self = Self {
		txid: Hash256::ZERO,
		index: 0xFFFF_FFFF,
	};

	/// Serializes the outpoint to 36 bytes
	pub fn to_bytes(&self) -> Vec<u8> {
		let mut bytes = Vec::with_capacity(36);
		bytes.extend_from_slice(self.txid.as_bytes());
		bytes.extend_from_slice(&self.index.to_le_bytes());
		bytes
	}

	/// Deserializes an outpoint from a cursor
	pub fn from_cursor(cursor: &mut Cursor<&[u8]>) -> Result<Self> {
		let mut hash_bytes = [0u8; HASH_LEN];
		cursor
			.read_exact(&mut hash_bytes)
			.context("failed to read outpoint txid")?;
		let txid = Hash256::from_bytes(hash_bytes);
		let index = cursor
			.read_u32::<LittleEndian>()
			.context("failed to read outpoint index")?;
		Ok(Self { txid, index })
	}
}

/// A transaction input
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxIn {
	/// Reference to the output being spent
	pub prev_output: OutPoint,
	/// Unlocking script (scriptSig)
	pub script_sig: Vec<u8>,
	/// Sequence number (0xFFFFFFFF to disable locktime)
	pub sequence: u32,
}

impl TxIn {
	/// Returns true if the sequence number disables relative lock (bit 31 set)
	pub const fn is_sequence_lock_disabled(&self) -> bool {
		self.sequence & SEQUENCE_LOCKTIME_DISABLE_FLAG != 0
	}

	/// Returns the relative lock height (bits 0-15), only meaningful when
	/// `is_sequence_lock_disabled()` is false
	pub const fn relative_lock_height(&self) -> u32 {
		self.sequence & SEQUENCE_LOCKTIME_MASK
	}

	/// Returns true if any reserved bits (16-30) are set when lock is active.
	/// Always returns false when bit 31 is set (lock disabled)
	pub const fn has_reserved_sequence_bits(&self) -> bool {
		!self.is_sequence_lock_disabled() && (self.sequence & SEQUENCE_LOCKTIME_RESERVED_MASK != 0)
	}

	/// Serializes the input to bytes
	pub fn to_bytes(&self) -> Vec<u8> {
		// 36 (outpoint) + varint + script + 4 (sequence)
		// All operands are bounded by available memory; sum can't overflow usize
		#[allow(clippy::arithmetic_side_effects)]
		let capacity = 36 + 9 + self.script_sig.len() + 4;
		let mut bytes = Vec::with_capacity(capacity);
		bytes.extend_from_slice(&self.prev_output.to_bytes());

		// script_sig.len() fits in u64 on any supported platform
		#[allow(clippy::cast_possible_truncation)]
		write_varint(&mut bytes, self.script_sig.len() as u64);
		bytes.extend_from_slice(&self.script_sig);
		bytes.extend_from_slice(&self.sequence.to_le_bytes());
		bytes
	}

	/// Deserializes an input from a cursor
	pub fn from_cursor(cursor: &mut Cursor<&[u8]>) -> Result<Self> {
		let prev_output = OutPoint::from_cursor(cursor).context("failed to read txin outpoint")?;

		let script_len = decode_varint(cursor).context("failed to read txin script length")?;
		if script_len > MAX_SCRIPT_SIZE as u64 {
			return Err(anyhow!(
				"txin script too large: {script_len} bytes, max {MAX_SCRIPT_SIZE}"
			));
		}

		// script_len validated <= MAX_SCRIPT_SIZE (10K), safe to cast
		#[allow(clippy::cast_possible_truncation)]
		let script_len = script_len as usize;

		let mut script_sig = vec![0u8; script_len];
		cursor
			.read_exact(&mut script_sig)
			.context("failed to read txin script bytes")?;

		let sequence = cursor
			.read_u32::<LittleEndian>()
			.context("failed to read txin sequence")?;

		Ok(Self {
			prev_output,
			script_sig,
			sequence,
		})
	}
}

/// A transaction output
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxOut {
	/// Amount in base units (can be negative on wire, consensus validates later)
	pub value: i64,
	/// Output type (V2 only): 0 = ECDSA, 1 = Schnorr, 2-255 reserved
	///
	/// V1 transactions always have type 0. The field is not present in the V1
	/// wire format -- it is only serialized/deserialized in V2 transactions
	pub output_type: u8,
	/// Locking script (scriptPubKey)
	pub script_pubkey: Vec<u8>,
}

impl TxOut {
	/// Serializes the output to V1 bytes (no `output_type` field)
	pub fn to_bytes(&self) -> Vec<u8> {
		// 8 (value) + varint + script
		// All operands are bounded by available memory; sum can't overflow usize
		#[allow(clippy::arithmetic_side_effects)]
		let capacity = 8 + 9 + self.script_pubkey.len();
		let mut bytes = Vec::with_capacity(capacity);
		bytes.extend_from_slice(&self.value.to_le_bytes());

		// script_pubkey.len() fits in u64 on any supported platform
		#[allow(clippy::cast_possible_truncation)]
		write_varint(&mut bytes, self.script_pubkey.len() as u64);
		bytes.extend_from_slice(&self.script_pubkey);
		bytes
	}

	/// Serializes the output to V2 bytes (includes `output_type` field)
	pub fn to_v2_bytes(&self) -> Vec<u8> {
		// All operands are bounded by available memory; sum can't overflow usize
		#[allow(clippy::arithmetic_side_effects)]
		let capacity = 8 + 1 + 9 + self.script_pubkey.len();
		let mut bytes = Vec::with_capacity(capacity);
		bytes.extend_from_slice(&self.value.to_le_bytes());
		bytes.push(self.output_type);

		// script_pubkey.len() fits in u64 on any supported platform
		#[allow(clippy::cast_possible_truncation)]
		write_varint(&mut bytes, self.script_pubkey.len() as u64);
		bytes.extend_from_slice(&self.script_pubkey);
		bytes
	}

	/// Deserializes a V1 output from a cursor (no `output_type` field)
	pub fn from_cursor(cursor: &mut Cursor<&[u8]>) -> Result<Self> {
		let value = cursor
			.read_i64::<LittleEndian>()
			.context("failed to read txout value")?;

		let script_len = decode_varint(cursor).context("failed to read txout script length")?;
		if script_len > MAX_SCRIPT_SIZE as u64 {
			return Err(anyhow!(
				"txout script too large: {script_len} bytes, max {MAX_SCRIPT_SIZE}"
			));
		}

		// script_len validated <= MAX_SCRIPT_SIZE (10K), safe to cast
		#[allow(clippy::cast_possible_truncation)]
		let script_len = script_len as usize;

		let mut script_pubkey = vec![0u8; script_len];
		cursor
			.read_exact(&mut script_pubkey)
			.context("failed to read txout script bytes")?;

		Ok(Self {
			value,
			output_type: 0,
			script_pubkey,
		})
	}

	/// Deserializes a V2 output from a cursor (includes `output_type` field)
	pub fn from_v2_cursor(cursor: &mut Cursor<&[u8]>) -> Result<Self> {
		let value = cursor
			.read_i64::<LittleEndian>()
			.context("failed to read txout value")?;

		let output_type = cursor.read_u8().context("failed to read txout output_type")?;

		let script_len = decode_varint(cursor).context("failed to read txout script length")?;
		if script_len > MAX_SCRIPT_SIZE as u64 {
			return Err(anyhow!(
				"txout script too large: {script_len} bytes, max {MAX_SCRIPT_SIZE}"
			));
		}

		// script_len validated <= MAX_SCRIPT_SIZE (10K), safe to cast
		#[allow(clippy::cast_possible_truncation)]
		let script_len = script_len as usize;

		let mut script_pubkey = vec![0u8; script_len];
		cursor
			.read_exact(&mut script_pubkey)
			.context("failed to read txout script bytes")?;

		Ok(Self {
			value,
			output_type,
			script_pubkey,
		})
	}
}

/// V1 transaction format: `version | vin[] | vout[] | locktime`
///
/// The original Bitcoin-derived format. No witness, no data inputs
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V1Transaction {
	/// Transaction format version
	pub version: i32,
	/// List of inputs
	pub vin: Vec<TxIn>,
	/// List of outputs
	pub vout: Vec<TxOut>,
	/// Block height or timestamp after which this tx is valid
	pub locktime: u32,
}

impl V1Transaction {
	/// Serializes the transaction to bytes
	pub fn to_bytes(&self) -> Vec<u8> {
		let mut bytes = Vec::with_capacity(64);
		bytes.extend_from_slice(&self.version.to_le_bytes());

		// vin/vout lengths fit in u64 on any supported platform
		#[allow(clippy::cast_possible_truncation)]
		write_varint(&mut bytes, self.vin.len() as u64);
		for input in &self.vin {
			bytes.extend_from_slice(&input.to_bytes());
		}

		// vout length fits in u64 on any supported platform
		#[allow(clippy::cast_possible_truncation)]
		write_varint(&mut bytes, self.vout.len() as u64);
		for output in &self.vout {
			bytes.extend_from_slice(&output.to_bytes());
		}

		bytes.extend_from_slice(&self.locktime.to_le_bytes());
		bytes
	}

	/// Deserializes a V1 transaction from a cursor (version already consumed)
	fn from_cursor_after_version(version: i32, cursor: &mut Cursor<&[u8]>) -> Result<Self> {
		let vin_count = decode_varint(cursor).context("failed to read vin count")?;
		if vin_count > MAX_TX_IN_OUT {
			return Err(anyhow!("vin count {vin_count} exceeds maximum {MAX_TX_IN_OUT}"));
		}

		// vin_count validated <= MAX_TX_IN_OUT (25K), safe to cast
		#[allow(clippy::cast_possible_truncation)]
		let mut vin = Vec::with_capacity(vin_count as usize);
		for _ in 0..vin_count {
			vin.push(TxIn::from_cursor(cursor)?);
		}

		let vout_count = decode_varint(cursor).context("failed to read vout count")?;
		if vout_count > MAX_TX_IN_OUT {
			return Err(anyhow!("vout count {vout_count} exceeds maximum {MAX_TX_IN_OUT}"));
		}

		// vout_count validated <= MAX_TX_IN_OUT (25K), safe to cast
		#[allow(clippy::cast_possible_truncation)]
		let mut vout = Vec::with_capacity(vout_count as usize);
		for _ in 0..vout_count {
			vout.push(TxOut::from_cursor(cursor)?);
		}

		let locktime = cursor
			.read_u32::<LittleEndian>()
			.context("failed to read tx locktime")?;

		Ok(Self {
			version,
			vin,
			vout,
			locktime,
		})
	}

	/// Computes the transaction ID (double SHA-256)
	pub fn txid(&self) -> Hash256 {
		double_sha256(&self.to_bytes())
	}

	/// Returns true if this is a coinbase transaction
	pub fn is_coinbase(&self) -> bool {
		self.vin.len() == 1
			&& self
				.vin
				.first()
				.is_some_and(|input| input.prev_output == OutPoint::COINBASE)
	}
}

/// V2 transaction format: `version | vin[] | vout[] | data_inputs[] | locktime`
///
/// Extends V1 with data inputs (read-only UTXO references for introspection).
/// See `docs/transaction_v2.md` for the full specification
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V2Transaction {
	/// Transaction format version (must be 2)
	pub version: i32,
	/// Maximum base fee for CPU dimension (`u32::MAX` = no limit)
	pub max_fee_cpu: u32,
	/// Maximum base fee for storage dimension (`u32::MAX` = no limit)
	pub max_fee_storage: u32,
	/// Maximum base fee for bandwidth dimension (`u32::MAX` = no limit)
	pub max_fee_bandwidth: u32,
	/// Priority fee rate (tip to miner for mempool ordering)
	pub priority_fee_rate: u32,
	/// List of inputs
	pub vin: Vec<TxIn>,
	/// List of outputs
	pub vout: Vec<TxOut>,
	/// Read-only UTXO references for introspection
	pub data_inputs: Vec<OutPoint>,
	/// Block height after which this tx is valid (must be < `LOCKTIME_THRESHOLD`)
	pub locktime: u32,
}

impl V2Transaction {
	/// Serializes the transaction to bytes
	pub fn to_bytes(&self) -> Vec<u8> {
		let mut bytes = Vec::with_capacity(80);
		bytes.extend_from_slice(&self.version.to_le_bytes());
		bytes.extend_from_slice(&self.max_fee_cpu.to_le_bytes());
		bytes.extend_from_slice(&self.max_fee_storage.to_le_bytes());
		bytes.extend_from_slice(&self.max_fee_bandwidth.to_le_bytes());
		bytes.extend_from_slice(&self.priority_fee_rate.to_le_bytes());

		// vin/vout/data_inputs lengths fit in u64 on any supported platform
		#[allow(clippy::cast_possible_truncation)]
		write_varint(&mut bytes, self.vin.len() as u64);
		for input in &self.vin {
			bytes.extend_from_slice(&input.to_bytes());
		}

		#[allow(clippy::cast_possible_truncation)] // see comment above
		write_varint(&mut bytes, self.vout.len() as u64);
		for output in &self.vout {
			bytes.extend_from_slice(&output.to_v2_bytes());
		}

		#[allow(clippy::cast_possible_truncation)] // see comment above
		write_varint(&mut bytes, self.data_inputs.len() as u64);
		for di in &self.data_inputs {
			bytes.extend_from_slice(&di.to_bytes());
		}

		bytes.extend_from_slice(&self.locktime.to_le_bytes());
		bytes
	}

	/// Deserializes a V2 transaction from a cursor (version already consumed)
	fn from_cursor_after_version(version: i32, cursor: &mut Cursor<&[u8]>) -> Result<Self> {
		let max_fee_cpu = cursor
			.read_u32::<LittleEndian>()
			.context("failed to read v2 max_fee_cpu")?;
		let max_fee_storage = cursor
			.read_u32::<LittleEndian>()
			.context("failed to read v2 max_fee_storage")?;
		let max_fee_bandwidth = cursor
			.read_u32::<LittleEndian>()
			.context("failed to read v2 max_fee_bandwidth")?;
		let priority_fee_rate = cursor
			.read_u32::<LittleEndian>()
			.context("failed to read v2 priority_fee_rate")?;

		let vin_count = decode_varint(cursor).context("failed to read vin count")?;
		if vin_count > MAX_TX_IN_OUT {
			return Err(anyhow!("vin count {vin_count} exceeds maximum {MAX_TX_IN_OUT}"));
		}

		// vin_count validated <= MAX_TX_IN_OUT (25K), safe to cast
		#[allow(clippy::cast_possible_truncation)]
		let mut vin = Vec::with_capacity(vin_count as usize);
		for _ in 0..vin_count {
			vin.push(TxIn::from_cursor(cursor)?);
		}

		let vout_count = decode_varint(cursor).context("failed to read vout count")?;
		if vout_count > MAX_TX_IN_OUT {
			return Err(anyhow!("vout count {vout_count} exceeds maximum {MAX_TX_IN_OUT}"));
		}

		// vout_count validated <= MAX_TX_IN_OUT (25K), safe to cast
		#[allow(clippy::cast_possible_truncation)]
		let mut vout = Vec::with_capacity(vout_count as usize);
		for _ in 0..vout_count {
			vout.push(TxOut::from_v2_cursor(cursor)?);
		}

		let data_in_count = decode_varint(cursor).context("failed to read data_in count")?;
		if data_in_count > MAX_DATA_INPUTS {
			return Err(anyhow!(
				"data_in count {data_in_count} exceeds maximum {MAX_DATA_INPUTS}"
			));
		}

		// data_in_count validated <= MAX_DATA_INPUTS (256), safe to cast
		#[allow(clippy::cast_possible_truncation)]
		let mut data_inputs = Vec::with_capacity(data_in_count as usize);
		for _ in 0..data_in_count {
			data_inputs.push(OutPoint::from_cursor(cursor)?);
		}

		let locktime = cursor
			.read_u32::<LittleEndian>()
			.context("failed to read tx locktime")?;

		Ok(Self {
			version,
			max_fee_cpu,
			max_fee_storage,
			max_fee_bandwidth,
			priority_fee_rate,
			vin,
			vout,
			data_inputs,
			locktime,
		})
	}

	/// Computes the transaction ID (BLAKE3 of the full serialized transaction)
	pub fn txid(&self) -> Hash256 {
		Hash256::from_bytes(*blake3::hash(&self.to_bytes()).as_bytes())
	}

	/// Returns true if this is a coinbase transaction
	pub fn is_coinbase(&self) -> bool {
		self.vin.len() == 1
			&& self
				.vin
				.first()
				.is_some_and(|input| input.prev_output == OutPoint::COINBASE)
	}
}

/// A transaction with version-based dispatch
///
/// V1 transactions use the original Bitcoin format. V2 transactions extend
/// the format with data inputs. The parser dispatches based on the version
/// field: version 2 parses as V2, all other versions parse as V1.
/// Post-fork consensus requires the V2 transaction variant
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transaction {
	/// Pre-fork transaction format
	V1(V1Transaction),
	/// Post-fork transaction format with data inputs
	V2(V2Transaction),
}

impl Transaction {
	/// Creates a V1 transaction
	pub const fn v1(version: i32, vin: Vec<TxIn>, vout: Vec<TxOut>, locktime: u32) -> Self {
		Self::V1(V1Transaction {
			version,
			vin,
			vout,
			locktime,
		})
	}

	/// Creates a V2 transaction with no fee caps, zero priority, and empty data inputs
	pub const fn v2(vin: Vec<TxIn>, vout: Vec<TxOut>, locktime: u32) -> Self {
		Self::V2(V2Transaction {
			version: 2,
			max_fee_cpu: u32::MAX,
			max_fee_storage: u32::MAX,
			max_fee_bandwidth: u32::MAX,
			priority_fee_rate: 0,
			vin,
			vout,
			data_inputs: Vec::new(),
			locktime,
		})
	}

	/// Transaction format version
	pub const fn version(&self) -> i32 {
		match self {
			Self::V1(tx) => tx.version,
			Self::V2(tx) => tx.version,
		}
	}

	/// List of inputs
	pub fn vin(&self) -> &[TxIn] {
		match self {
			Self::V1(tx) => &tx.vin,
			Self::V2(tx) => &tx.vin,
		}
	}

	/// List of outputs
	pub fn vout(&self) -> &[TxOut] {
		match self {
			Self::V1(tx) => &tx.vout,
			Self::V2(tx) => &tx.vout,
		}
	}

	/// Block height after which this tx is valid
	pub const fn locktime(&self) -> u32 {
		match self {
			Self::V1(tx) => tx.locktime,
			Self::V2(tx) => tx.locktime,
		}
	}

	/// Returns true if locktime is active (at least one input has sequence != 0xFFFFFFFF)
	pub fn is_locktime_active(&self) -> bool {
		self.vin().iter().any(|input| input.sequence != 0xFFFF_FFFF)
	}

	/// Read-only UTXO references (empty for V1)
	pub fn data_inputs(&self) -> &[OutPoint] {
		match self {
			Self::V1(_) => &[],
			Self::V2(tx) => &tx.data_inputs,
		}
	}

	/// Serializes the transaction to bytes
	pub fn to_bytes(&self) -> Vec<u8> {
		match self {
			Self::V1(tx) => tx.to_bytes(),
			Self::V2(tx) => tx.to_bytes(),
		}
	}

	/// Computes the transaction ID
	///
	/// V1 uses double SHA-256, V2 uses BLAKE3
	pub fn txid(&self) -> Hash256 {
		match self {
			Self::V1(tx) => tx.txid(),
			Self::V2(tx) => tx.txid(),
		}
	}

	/// Returns true if this is a coinbase transaction
	pub fn is_coinbase(&self) -> bool {
		match self {
			Self::V1(tx) => tx.is_coinbase(),
			Self::V2(tx) => tx.is_coinbase(),
		}
	}

	/// Deserializes a transaction from a byte slice as V1 format
	///
	/// Validates that the total size does not exceed `MAX_TX_SIZE` (2MB)
	pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
		if bytes.len() > MAX_TX_SIZE {
			return Err(anyhow!(
				"transaction too large: {} bytes, max {MAX_TX_SIZE}",
				bytes.len()
			));
		}
		let mut cursor = Cursor::new(bytes);
		Self::from_cursor(&mut cursor)
	}

	/// Deserializes a transaction from a byte slice with V2 format dispatch
	///
	/// Only use for post-fork data. Version 2 -> V2 path, otherwise V1
	pub fn from_v2_bytes(bytes: &[u8]) -> Result<Self> {
		if bytes.len() > MAX_TX_SIZE {
			return Err(anyhow!(
				"transaction too large: {} bytes, max {MAX_TX_SIZE}",
				bytes.len()
			));
		}
		let mut cursor = Cursor::new(bytes);
		Self::from_v2_cursor(&mut cursor)
	}

	/// Deserializes a transaction from a cursor as V1 format
	///
	/// All transactions are parsed as V1 regardless of version field.
	/// V2 dispatch is activated at the consensus layer when the fork is
	/// active, using [`from_v2_cursor`] instead. This prevents breaking
	/// sync on existing V1 chains where version=2 transactions (BIP-68)
	/// use the V1 wire format
	pub fn from_cursor(cursor: &mut Cursor<&[u8]>) -> Result<Self> {
		let version = cursor.read_i32::<LittleEndian>().context("failed to read tx version")?;
		Ok(Self::V1(V1Transaction::from_cursor_after_version(version, cursor)?))
	}

	/// Deserializes a transaction from a cursor with V2 format dispatch
	///
	/// Version 2 -> V2 path (reads `data_inputs` between vout and locktime).
	/// All other versions -> V1 path. Only call this for post-fork blocks
	pub fn from_v2_cursor(cursor: &mut Cursor<&[u8]>) -> Result<Self> {
		let version = cursor.read_i32::<LittleEndian>().context("failed to read tx version")?;
		if version == 2 {
			Ok(Self::V2(V2Transaction::from_cursor_after_version(version, cursor)?))
		} else {
			Ok(Self::V1(V1Transaction::from_cursor_after_version(version, cursor)?))
		}
	}
}
