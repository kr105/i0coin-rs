// SPDX-License-Identifier: Apache-2.0

use std::io::{Cursor, Read};

use anyhow::{Context, Result, anyhow};
use byteorder::{LittleEndian, ReadBytesExt};

use super::hash::{HASH_LEN, Hash256, double_sha256};
use super::transaction::Transaction;
use crate::auxpow::AuxPow;
use crate::codec::{decode_varint, varint_size, write_varint};
use crate::consensus::Hasher;
use crate::consensus::v1::hash::V1Hasher;

/// Size of a serialized V1 block header core in bytes
pub const HEADER_SIZE: usize = 80;

/// Size of a serialized V2 block header in bytes
pub const V2_HEADER_SIZE: usize = 256;

/// Size of the reserved field in V2 headers
pub const V2_RESERVED_SIZE: usize = 72;

/// The 80-byte core shared by all block header versions
///
/// Contains the 6 fields that are common to every block header format.
/// Version-specific extensions (`AuxPoW` for v1, history/UTXO/filter roots for v2)
/// are stored separately
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderCore {
	/// Block version -- encodes chain ID (bits 16+), `AuxPoW` flag (bit 8), and base version (bits 0-7)
	pub version: i32,
	/// Hash of the previous block header
	pub prev_hash: Hash256,
	/// Root of the Merkle tree of transactions
	pub merkle_root: Hash256,
	/// Block creation timestamp (Unix seconds)
	pub timestamp: u32,
	/// Encoded difficulty target
	pub bits: u32,
	/// Nonce varied by miners to find a valid proof-of-work
	pub nonce: u32,
}

impl HeaderCore {
	/// Returns true if version bit 8 is set (`AuxPoW` flag)
	pub const fn is_auxpow(&self) -> bool {
		self.version & 0x100 != 0
	}

	/// Returns the base version (low 8 bits, excluding chain ID and `AuxPoW` flag)
	pub const fn base_version(&self) -> i32 {
		self.version & 0xFF
	}

	/// Returns the chain ID encoded in bits 16+ of the version
	#[allow(clippy::cast_sign_loss)] // chain ID extraction from version field
	pub const fn chain_id(&self) -> u32 {
		(self.version >> 16) as u32
	}

	/// Returns true if this is a legacy v1 header (no chain ID, no `AuxPoW`)
	pub const fn is_legacy(&self) -> bool {
		self.version == 1
	}

	/// Serializes the core to exactly 80 bytes
	pub fn to_bytes(&self) -> Vec<u8> {
		let mut bytes = Vec::with_capacity(HEADER_SIZE);
		bytes.extend_from_slice(&self.version.to_le_bytes());
		bytes.extend_from_slice(self.prev_hash.as_bytes());
		bytes.extend_from_slice(self.merkle_root.as_bytes());
		bytes.extend_from_slice(&self.timestamp.to_le_bytes());
		bytes.extend_from_slice(&self.bits.to_le_bytes());
		bytes.extend_from_slice(&self.nonce.to_le_bytes());
		bytes
	}

	/// Deserializes a core from a byte slice (must be >= 80 bytes)
	pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
		if bytes.len() < HEADER_SIZE {
			return Err(anyhow!(
				"block header too short: {} bytes, need {}",
				bytes.len(),
				HEADER_SIZE
			));
		}
		let mut cursor = Cursor::new(bytes);
		Self::from_cursor(&mut cursor)
	}

	/// Deserializes a core from a cursor, advancing it by 80 bytes
	pub fn from_cursor(cursor: &mut Cursor<&[u8]>) -> Result<Self> {
		let version = cursor
			.read_i32::<LittleEndian>()
			.context("failed to read block header version")?;

		let mut prev_bytes = [0u8; HASH_LEN];
		cursor
			.read_exact(&mut prev_bytes)
			.context("failed to read block header prev_hash")?;
		let prev_hash = Hash256::from_bytes(prev_bytes);

		let mut merkle_bytes = [0u8; HASH_LEN];
		cursor
			.read_exact(&mut merkle_bytes)
			.context("failed to read block header merkle_root")?;
		let merkle_root = Hash256::from_bytes(merkle_bytes);

		let timestamp = cursor
			.read_u32::<LittleEndian>()
			.context("failed to read block header timestamp")?;
		let bits = cursor
			.read_u32::<LittleEndian>()
			.context("failed to read block header bits")?;
		let nonce = cursor
			.read_u32::<LittleEndian>()
			.context("failed to read block header nonce")?;

		Ok(Self {
			version,
			prev_hash,
			merkle_root,
			timestamp,
			bits,
			nonce,
		})
	}
}

/// V1 block header: 80-byte core with optional `AuxPoW` merge-mining proof
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V1Header {
	/// The 80-byte core fields
	pub core: HeaderCore,
	/// `AuxPoW` data, present when `version & 0x100` is set (heights >= 160,000)
	///
	/// Boxed to break the recursive type cycle (`AuxPow` contains a `BlockHeader`
	/// for the parent block)
	pub auxpow: Option<Box<AuxPow>>,
}

/// V2 block header: 256-byte fixed format with commitment fields
///
/// Extends the 80-byte core with height, three commitment hashes
/// (history, UTXO, block filter), signaling bits for soft fork
/// coordination, and reserved space for future extensions
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V2Header {
	/// The 80-byte core fields (shared with V1)
	pub core: HeaderCore,
	/// Block height encoded directly in the header
	pub height: u32,
	/// Root of the Balanced Merkle Forest over all historical headers
	pub hash_history_root: Hash256,
	/// Commitment to the UTXO set state
	pub hash_utxo_commitment: Hash256,
	/// Commitment to the compact block filter
	pub hash_filter_root: Hash256,
	/// Signaling bits for soft fork coordination (BIP-9 style)
	pub signal_bits: u32,
	/// Reserved for future use, must be all zeros
	pub reserved: [u8; V2_RESERVED_SIZE],
}

/// Block header with version-specific extensions
///
/// V1 headers are 80 bytes (core only) with optional `AuxPoW` merge-mining data.
/// V2 headers are 256 bytes (core + height + commitment hashes + signaling + reserved).
///
/// `block_hash()` uses double SHA-256 for V1 and BLAKE3 for V2
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockHeader {
	/// Pre-fork header (SHA-256d, optional `AuxPoW`)
	V1(V1Header),
	/// Post-fork header (BLAKE3, 256 bytes, no `AuxPoW`)
	V2(V2Header),
}

impl BlockHeader {
	/// Creates a V1 header without `AuxPoW` data
	pub const fn v1(
		version: i32,
		prev_hash: Hash256,
		merkle_root: Hash256,
		timestamp: u32,
		bits: u32,
		nonce: u32,
	) -> Self {
		Self::V1(V1Header {
			core: HeaderCore {
				version,
				prev_hash,
				merkle_root,
				timestamp,
				bits,
				nonce,
			},
			auxpow: None,
		})
	}

	/// Creates a V2 header with the given fields (reserved is zeroed)
	#[allow(clippy::too_many_arguments)] // header fields are distinct and required, no builder needed
	pub const fn v2(
		version: i32,
		prev_hash: Hash256,
		merkle_root: Hash256,
		timestamp: u32,
		bits: u32,
		nonce: u32,
		height: u32,
		hash_history_root: Hash256,
		hash_utxo_commitment: Hash256,
		hash_filter_root: Hash256,
		signal_bits: u32,
	) -> Self {
		Self::V2(V2Header {
			core: HeaderCore {
				version,
				prev_hash,
				merkle_root,
				timestamp,
				bits,
				nonce,
			},
			height,
			hash_history_root,
			hash_utxo_commitment,
			hash_filter_root,
			signal_bits,
			reserved: [0u8; V2_RESERVED_SIZE],
		})
	}

	/// Returns the 80-byte core shared by all header versions
	pub const fn core(&self) -> &HeaderCore {
		match self {
			Self::V1(h) => &h.core,
			Self::V2(h) => &h.core,
		}
	}

	/// Block version
	pub const fn version(&self) -> i32 {
		self.core().version
	}

	/// Hash of the previous block header
	pub const fn prev_hash(&self) -> Hash256 {
		self.core().prev_hash
	}

	/// Root of the Merkle tree of transactions
	pub const fn merkle_root(&self) -> Hash256 {
		self.core().merkle_root
	}

	/// Block creation timestamp (Unix seconds)
	pub const fn timestamp(&self) -> u32 {
		self.core().timestamp
	}

	/// Encoded difficulty target
	pub const fn bits(&self) -> u32 {
		self.core().bits
	}

	/// Nonce varied by miners to find a valid proof-of-work
	pub const fn nonce(&self) -> u32 {
		self.core().nonce
	}

	/// Removes `AuxPow` data from a V1 header, freeing heap memory
	///
	/// No-op for V2 headers (they don't have `AuxPow`) or V1 headers
	/// without `AuxPow`. The header core fields are preserved
	pub fn strip_auxpow(&mut self) {
		if let Self::V1(h) = self {
			h.auxpow = None;
		}
	}

	/// `AuxPoW` data, if present (V1 only, V2 never has `AuxPoW`)
	pub fn auxpow(&self) -> Option<&AuxPow> {
		match self {
			Self::V1(h) => h.auxpow.as_deref(),
			Self::V2(_) => None,
		}
	}

	/// Block height, if encoded in the header (V2 only)
	pub const fn height(&self) -> Option<u32> {
		match self {
			Self::V1(_) => None,
			Self::V2(h) => Some(h.height),
		}
	}

	/// Returns true if this header carries `AuxPoW` data (version bit 8 set)
	pub const fn is_auxpow(&self) -> bool {
		self.core().is_auxpow()
	}

	/// Returns the base version (low 8 bits, excluding chain ID and `AuxPoW` flag)
	pub const fn base_version(&self) -> i32 {
		self.core().base_version()
	}

	/// Returns the chain ID encoded in bits 16+ of the version
	#[allow(clippy::cast_sign_loss)] // chain ID extraction from version field
	pub const fn chain_id(&self) -> u32 {
		self.core().chain_id()
	}

	/// Returns true if this is a legacy v1 header (no chain ID, no `AuxPoW`)
	pub const fn is_legacy(&self) -> bool {
		self.core().is_legacy()
	}

	/// Serializes the header to its wire format
	///
	/// V1: 80 bytes (core only, excludes `AuxPoW`).
	/// V2: 256 bytes (core + height + commitments + signal bits + reserved)
	pub fn to_bytes(&self) -> Vec<u8> {
		match self {
			Self::V1(_) => self.core().to_bytes(),
			Self::V2(h) => {
				let mut bytes = Vec::with_capacity(V2_HEADER_SIZE);
				bytes.extend_from_slice(&h.core.to_bytes());
				bytes.extend_from_slice(&h.height.to_le_bytes());
				bytes.extend_from_slice(h.hash_history_root.as_bytes());
				bytes.extend_from_slice(h.hash_utxo_commitment.as_bytes());
				bytes.extend_from_slice(h.hash_filter_root.as_bytes());
				bytes.extend_from_slice(&h.signal_bits.to_le_bytes());
				bytes.extend_from_slice(&h.reserved);
				bytes
			}
		}
	}

	/// Deserializes a header from a byte slice (must be >= 80 bytes)
	pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
		let core = HeaderCore::from_bytes(bytes)?;
		Ok(Self::V1(V1Header { core, auxpow: None }))
	}

	/// Computes the block hash from a raw network block payload
	///
	/// Peeks at the version field (first 4 bytes) to determine V1 vs V2,
	/// then parses just the header and returns it with its hash. This avoids
	/// full block parsing when only the hash is needed (e.g. the peer
	/// block receive path)
	pub fn hash_from_network_payload(payload: &[u8]) -> Result<(Self, Hash256)> {
		if payload.len() < HEADER_SIZE {
			return Err(anyhow!(
				"block payload too short: {} bytes, need at least {}",
				payload.len(),
				HEADER_SIZE
			));
		}

		let mut cursor = Cursor::new(payload);
		let version = cursor
			.read_i32::<LittleEndian>()
			.context("failed to read block version")?;
		cursor.set_position(0);

		let header = if version & 0xFF == 2 && payload.len() >= V2_HEADER_SIZE && is_v2_reserved_zero(payload) {
			Self::from_v2_cursor(&mut cursor)?
		} else {
			Self::from_cursor(&mut cursor)?
		};

		let hash = header.block_hash();
		Ok((header, hash))
	}

	/// Deserializes a header from a cursor, advancing it by 80 bytes
	pub fn from_cursor(cursor: &mut Cursor<&[u8]>) -> Result<Self> {
		let core = HeaderCore::from_cursor(cursor)?;
		Ok(Self::V1(V1Header { core, auxpow: None }))
	}

	/// Deserializes a V2 header from a byte slice (must be >= 256 bytes)
	///
	/// Validates that the reserved field is all zeros (consensus rule)
	pub fn from_v2_bytes(bytes: &[u8]) -> Result<Self> {
		if bytes.len() < V2_HEADER_SIZE {
			return Err(anyhow!(
				"v2 block header too short: {} bytes, need {}",
				bytes.len(),
				V2_HEADER_SIZE
			));
		}
		let mut cursor = Cursor::new(bytes);
		Self::from_v2_cursor(&mut cursor)
	}

	/// Deserializes a V2 header from a cursor, advancing it by 256 bytes
	///
	/// Validates that the reserved field is all zeros (consensus rule)
	pub fn from_v2_cursor(cursor: &mut Cursor<&[u8]>) -> Result<Self> {
		let core = HeaderCore::from_cursor(cursor)?;

		let height = cursor
			.read_u32::<LittleEndian>()
			.context("failed to read v2 header height")?;

		let mut history_bytes = [0u8; HASH_LEN];
		cursor
			.read_exact(&mut history_bytes)
			.context("failed to read v2 header hash_history_root")?;

		let mut utxo_bytes = [0u8; HASH_LEN];
		cursor
			.read_exact(&mut utxo_bytes)
			.context("failed to read v2 header hash_utxo_commitment")?;

		let mut filter_bytes = [0u8; HASH_LEN];
		cursor
			.read_exact(&mut filter_bytes)
			.context("failed to read v2 header hash_filter_root")?;

		let signal_bits = cursor
			.read_u32::<LittleEndian>()
			.context("failed to read v2 header signal_bits")?;

		let mut reserved = [0u8; V2_RESERVED_SIZE];
		cursor
			.read_exact(&mut reserved)
			.context("failed to read v2 header reserved field")?;

		if reserved.iter().any(|&b| b != 0) {
			return Err(anyhow!("v2 header reserved field must be all zeros"));
		}

		Ok(Self::V2(V2Header {
			core,
			height,
			hash_history_root: Hash256::from_bytes(history_bytes),
			hash_utxo_commitment: Hash256::from_bytes(utxo_bytes),
			hash_filter_root: Hash256::from_bytes(filter_bytes),
			signal_bits,
			reserved,
		}))
	}

	/// Computes the identity hash of this block header
	///
	/// V1 uses double SHA-256 over the 80-byte serialization.
	/// V2 uses BLAKE3 over the 256-byte serialization
	pub fn block_hash(&self) -> Hash256 {
		match self {
			Self::V1(_) => double_sha256(&self.to_bytes()),
			Self::V2(_) => Hash256::from_bytes(*blake3::hash(&self.to_bytes()).as_bytes()),
		}
	}
}

/// Checks if the V2 header reserved field is all zeros
///
/// Used by `hash_from_network_payload` to distinguish V1 blocks with
/// BIP-68 version 2 from actual V2 blocks. The reserved field starts
/// at byte offset 184 (80 core + 4 height + 32 history + 32 utxo +
/// 32 filter + 4 `signal_bits`) and is 72 bytes long
#[allow(clippy::indexing_slicing)] // bounds checked by the len() guard
fn is_v2_reserved_zero(payload: &[u8]) -> bool {
	const RESERVED_OFFSET: usize = 184;
	payload.len() >= RESERVED_OFFSET + V2_RESERVED_SIZE
		&& payload[RESERVED_OFFSET..RESERVED_OFFSET + V2_RESERVED_SIZE]
			.iter()
			.all(|&b| b == 0)
}

/// Maximum number of transactions in a block
///
/// A generous upper bound to prevent OOM from malicious data. Real blocks
/// are limited by the 1MB block size, which fits far fewer transactions
const MAX_BLOCK_TXS: u64 = 100_000;

/// A full block: header plus transactions
#[derive(Debug, Clone)]
pub struct Block {
	/// Block header (80 bytes for V1, 256 bytes for V2)
	pub header: BlockHeader,
	/// Transactions included in this block
	pub transactions: Vec<Transaction>,
}

impl Block {
	/// Returns the serialized size of this block in bytes (wire format)
	///
	/// Includes the header (with `AuxPoW` for V1), varint tx count, and all
	/// transactions. Equivalent to `to_bytes().len()` without a single
	/// full-block allocation (still allocates per-component internally)
	pub fn serialized_size(&self) -> u64 {
		#[allow(clippy::cast_possible_truncation)]
		// tx_count bounded by available memory; truncation impossible on 64-bit
		let tx_count = self.transactions.len() as u64;

		let header_size: u64 = match &self.header {
			BlockHeader::V1(h) => {
				#[allow(clippy::cast_possible_truncation)]
				// auxpow.to_bytes() is bounded by wire format size; truncation impossible in practice
				let auxpow_size = h.auxpow.as_ref().map_or(0u64, |ap| ap.to_bytes().len() as u64);
				#[allow(clippy::arithmetic_side_effects)]
				// HEADER_SIZE (80) + auxpow_size cannot overflow u64
				{
					HEADER_SIZE as u64 + auxpow_size
				}
			}
			BlockHeader::V2(_) => V2_HEADER_SIZE as u64,
		};

		#[allow(clippy::arithmetic_side_effects)]
		// sum of bounded sizes cannot overflow u64
		let size = header_size
			+ varint_size(tx_count)
			+ self
				.transactions
				.iter()
				.map(|tx| {
					#[allow(clippy::cast_possible_truncation)]
					// tx.to_bytes() bounded by memory; truncation impossible in practice
					{
						tx.to_bytes().len() as u64
					}
				})
				.sum::<u64>();

		size
	}

	/// Serializes a block to its wire format
	///
	/// V1: 80-byte header core + `AuxPoW` (if present) + varint tx count + transactions.
	/// V2: 256-byte header + varint tx count + transactions (V2 wire format)
	pub fn to_bytes(&self) -> Vec<u8> {
		let mut bytes = Vec::with_capacity(512);

		match &self.header {
			BlockHeader::V1(h) => {
				bytes.extend_from_slice(&h.core.to_bytes());
				if let Some(auxpow) = &h.auxpow {
					bytes.extend_from_slice(&auxpow.to_bytes());
				}
			}
			BlockHeader::V2(_) => {
				bytes.extend_from_slice(&self.header.to_bytes());
			}
		}

		// tx_count bounded by available memory; truncation impossible on 64-bit
		#[allow(clippy::cast_possible_truncation)]
		write_varint(&mut bytes, self.transactions.len() as u64);
		for tx in &self.transactions {
			bytes.extend_from_slice(&tx.to_bytes());
		}

		bytes
	}

	/// Deserializes a V2 block from a byte slice
	///
	/// Parses the 256-byte V2 header, varint tx count, and each transaction
	/// using V2 format dispatch (version 2 -> V2 path, otherwise V1)
	pub fn from_v2_bytes(bytes: &[u8]) -> Result<Self> {
		let mut cursor = Cursor::new(bytes);
		let header = BlockHeader::from_v2_cursor(&mut cursor).context("failed to parse v2 block header")?;

		let tx_count = decode_varint(&mut cursor).context("failed to read block tx count")?;
		if tx_count > MAX_BLOCK_TXS {
			return Err(anyhow!("block tx count {tx_count} exceeds maximum {MAX_BLOCK_TXS}"));
		}

		// tx_count validated <= MAX_BLOCK_TXS (100K), safe to cast
		#[allow(clippy::cast_possible_truncation)]
		let mut transactions = Vec::with_capacity(tx_count as usize);
		for i in 0..tx_count {
			let tx =
				Transaction::from_v2_cursor(&mut cursor).with_context(|| format!("failed to parse transaction {i}"))?;
			transactions.push(tx);
		}

		#[allow(clippy::cast_possible_truncation)] // cursor position bounded by input length
		let consumed = cursor.position() as usize;
		if consumed != bytes.len() {
			#[allow(clippy::arithmetic_side_effects)]
			// consumed < bytes.len() guaranteed by the inequality check above
			return Err(anyhow!(
				"v2 block has {} trailing bytes after parsing",
				bytes.len() - consumed
			));
		}

		Ok(Self { header, transactions })
	}

	/// Deserializes a V2 block and validates that the BLAKE3 merkle root matches
	///
	/// Returns an error if the block has no transactions or if the computed
	/// merkle root (using V2Hasher/BLAKE3) does not match the header
	pub fn from_v2_bytes_and_validate(bytes: &[u8]) -> Result<Self> {
		let block = Self::from_v2_bytes(bytes)?;

		if block.transactions.is_empty() {
			return Err(anyhow!("block has no transactions"));
		}

		let txids: Vec<Hash256> = block.transactions.iter().map(Transaction::txid).collect();

		let (computed, mutated) = compute_merkle_root(&crate::consensus::v2::hash::V2Hasher, &txids);

		if mutated {
			return Err(anyhow!("block contains duplicate transaction (CVE-2012-2459)"));
		}

		if computed != block.header.merkle_root() {
			return Err(anyhow!(
				"merkle root mismatch: header has {}, computed {}",
				block.header.merkle_root(),
				computed
			));
		}

		Ok(block)
	}

	/// Deserializes a V1 block from a byte slice
	///
	/// Parses the header core, optional `AuxPoW`, varint tx count, and each transaction
	pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
		let mut cursor = Cursor::new(bytes);
		let core = HeaderCore::from_cursor(&mut cursor).context("failed to parse block header")?;

		// AuxPoW data sits between the header core and the tx count.
		// It is only present when the version flag (bit 8) is set
		let auxpow = if core.is_auxpow() {
			let ap = AuxPow::from_cursor(&mut cursor).context("failed to parse block auxpow data")?;
			Some(Box::new(ap))
		} else {
			None
		};

		let header = BlockHeader::V1(V1Header { core, auxpow });

		let tx_count = decode_varint(&mut cursor).context("failed to read block tx count")?;
		if tx_count > MAX_BLOCK_TXS {
			return Err(anyhow!("block tx count {tx_count} exceeds maximum {MAX_BLOCK_TXS}"));
		}

		// tx_count validated <= MAX_BLOCK_TXS (100K), safe to cast
		#[allow(clippy::cast_possible_truncation)]
		let mut transactions = Vec::with_capacity(tx_count as usize);
		for i in 0..tx_count {
			let tx =
				Transaction::from_cursor(&mut cursor).with_context(|| format!("failed to parse transaction {i}"))?;
			transactions.push(tx);
		}

		#[allow(clippy::cast_possible_truncation)] // cursor position bounded by input length
		let consumed = cursor.position() as usize;
		if consumed != bytes.len() {
			#[allow(clippy::arithmetic_side_effects)]
			// consumed < bytes.len() guaranteed by the inequality check above
			return Err(anyhow!(
				"block has {} trailing bytes after parsing",
				bytes.len() - consumed
			));
		}

		Ok(Self { header, transactions })
	}

	/// Deserializes a block and validates that the merkle root matches
	///
	/// Returns an error if the block has no transactions or if the computed
	/// merkle root does not match the header's `merkle_root` field
	pub fn from_bytes_and_validate(bytes: &[u8]) -> Result<Self> {
		let block = Self::from_bytes(bytes)?;

		if block.transactions.is_empty() {
			return Err(anyhow!("block has no transactions"));
		}

		let txids: Vec<Hash256> = block.transactions.iter().map(Transaction::txid).collect();

		let (computed, mutated) = compute_merkle_root(&V1Hasher, &txids);

		// CVE-2012-2459: reject blocks with duplicate subtrees at any tree level.
		// Bitcoin's merkle tree duplicates the last hash when count is odd, so
		// different tx lists can produce the same root. The mutation flag is set
		// when any adjacent pair being hashed together is identical at any level
		if mutated {
			return Err(anyhow!("block contains duplicate transaction (CVE-2012-2459)"));
		}

		if computed != block.header.merkle_root() {
			return Err(anyhow!(
				"merkle root mismatch: header has {}, computed {}",
				block.header.merkle_root(),
				computed
			));
		}

		Ok(block)
	}

	/// Deserializes a block at a given height with fork-aware parsing
	///
	/// Heights below `fork_height` use V1 parsing (SHA-256d merkle).
	/// Heights at or above `fork_height` use V2 parsing (BLAKE3 merkle).
	/// Validates the merkle root with the correct hasher for the version
	pub fn from_bytes_and_validate_at_height(bytes: &[u8], height: u32, fork_height: u32) -> Result<Self> {
		if height >= fork_height {
			Self::from_v2_bytes_and_validate(bytes)
		} else {
			Self::from_bytes_and_validate(bytes)
		}
	}
}

/// Computes a merkle root from a list of transaction hashes
///
/// The hash function is determined by the [`Hasher`] implementation:
/// [`V1Hasher`](crate::consensus::v1::hash::V1Hasher) uses double-SHA-256,
/// [`V2Hasher`](crate::consensus::v2::hash::V2Hasher) uses BLAKE3.
/// Monomorphized at compile time -- zero runtime dispatch
///
/// At each level, if the number of hashes is odd the last hash is duplicated.
/// Adjacent pairs are hashed via `hasher.merkle_pair()` until one root remains.
///
/// Returns `(root, mutated)` where `mutated` is true if any adjacent pair
/// being hashed together was identical at any tree level (CVE-2012-2459).
/// This follows Bitcoin Core's `ComputeMerkleRoot` detection strategy
///
/// # Panics
///
/// Panics if `txids` is empty (caller must verify non-empty input)
pub fn compute_merkle_root<H: Hasher>(hasher: &H, txids: &[Hash256]) -> (Hash256, bool) {
	assert!(!txids.is_empty(), "compute_merkle_root called with empty txids");

	let mut mutated = false;
	let mut level: Vec<Hash256> = txids.to_vec();

	while level.len() > 1 {
		// CVE-2012-2459: check all complete pairs for equality BEFORE
		// the odd-count duplication step. If any pair being hashed together
		// is identical, a shorter tx list can produce the same root.
		// This matches Bitcoin Core's ComputeMerkleRoot detection
		#[allow(clippy::indexing_slicing)] // chunks_exact(2) guarantees 2 elements
		for pair in level.chunks_exact(2) {
			if pair[0] == pair[1] {
				mutated = true;
			}
		}

		// Duplicate last if odd count
		if !level.len().is_multiple_of(2)
			&& let Some(&last) = level.last()
		{
			level.push(last);
		}

		// chunks_exact(2) guarantees each slice has exactly 2 elements
		#[allow(clippy::indexing_slicing)]
		let next_level: Vec<Hash256> = level
			.chunks_exact(2)
			.map(|pair| hasher.merkle_pair(&pair[0], &pair[1]))
			.collect();
		level = next_level;
	}

	// assert! at the top guarantees at least one element entered the loop,
	// and each iteration halves the count, converging to exactly one
	#[allow(clippy::indexing_slicing)] // level always has exactly one element here
	(level[0], mutated)
}
