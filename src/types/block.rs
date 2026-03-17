// SPDX-License-Identifier: Apache-2.0

use std::io::{Cursor, Read};

use anyhow::{Context, Result, anyhow};
use byteorder::{LittleEndian, ReadBytesExt};

use super::hash::{HASH_LEN, Hash256, double_sha256};
use super::transaction::Transaction;
use crate::auxpow::AuxPow;
use crate::network::decode_varint;

/// Size of a serialized block header core in bytes
pub const HEADER_SIZE: usize = 80;

/// The 80-byte core shared by all block header versions
///
/// Contains the 6 fields that are common to every block header format.
/// Version-specific extensions (`AuxPoW` for v1, interlink root for v2)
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

/// Block header with version-specific extensions
///
/// The `block_hash()` method returns the identity hash (double SHA-256 of the
/// 80-byte serialized core). For `AuxPoW` blocks (merge-mined), the actual
/// proof-of-work is checked against the parent block header inside the `AuxPoW` data
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockHeader {
	/// Pre-fork header (SHA-256d, optional `AuxPoW`)
	V1(V1Header),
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

	/// Returns the 80-byte core shared by all header versions
	pub const fn core(&self) -> &HeaderCore {
		match self {
			Self::V1(h) => &h.core,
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

	/// `AuxPoW` data, if present
	pub fn auxpow(&self) -> Option<&AuxPow> {
		match self {
			Self::V1(h) => h.auxpow.as_deref(),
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

	/// Serializes the header to exactly 80 bytes
	///
	/// This intentionally excludes `AuxPoW` data -- only the 80-byte core header
	/// is serialized. `block_hash()` depends on this being exactly 80 bytes
	pub fn to_bytes(&self) -> Vec<u8> {
		self.core().to_bytes()
	}

	/// Deserializes a header from a byte slice (must be >= 80 bytes)
	pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
		let core = HeaderCore::from_bytes(bytes)?;
		Ok(Self::V1(V1Header { core, auxpow: None }))
	}

	/// Deserializes a header from a cursor, advancing it by 80 bytes
	pub fn from_cursor(cursor: &mut Cursor<&[u8]>) -> Result<Self> {
		let core = HeaderCore::from_cursor(cursor)?;
		Ok(Self::V1(V1Header { core, auxpow: None }))
	}

	/// Computes the identity hash of this block header (double SHA-256)
	///
	/// This is the hash used to reference blocks in the protocol.
	// TODO(v2): dispatch through Hasher trait when V2 switches to BLAKE3
	pub fn block_hash(&self) -> Hash256 {
		double_sha256(&self.to_bytes())
	}
}

/// Maximum number of transactions in a block
///
/// A generous upper bound to prevent OOM from malicious data. Real blocks
/// are limited by the 1MB block size, which fits far fewer transactions
const MAX_BLOCK_TXS: u64 = 100_000;

/// A full block: header plus transactions
#[derive(Debug, Clone)]
pub struct Block {
	/// The 80-byte block header
	pub header: BlockHeader,
	/// Transactions included in this block
	pub transactions: Vec<Transaction>,
}

impl Block {
	/// Deserializes a block from a byte slice
	///
	/// Parses the 80-byte header, varint tx count, and each transaction
	pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
		let mut cursor = Cursor::new(bytes);
		let core = HeaderCore::from_cursor(&mut cursor).context("failed to parse block header")?;

		// AuxPoW data sits between the 80-byte header and the tx count.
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

		let (computed, mutated) = compute_merkle_root(&txids);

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
}

/// Computes a Bitcoin-style merkle root from a list of transaction hashes
///
// TODO(v2): dispatch through Hasher trait when V2 switches to BLAKE3
/// At each level, if the number of hashes is odd the last hash is duplicated.
/// Adjacent pairs are concatenated and double-SHA256'd until one root remains.
///
/// Returns `(root, mutated)` where `mutated` is true if any adjacent pair
/// being hashed together was identical at any tree level (CVE-2012-2459).
/// This follows Bitcoin Core's `ComputeMerkleRoot` detection strategy
///
/// # Panics
///
/// Panics if `txids` is empty (caller must verify non-empty input)
pub fn compute_merkle_root(txids: &[Hash256]) -> (Hash256, bool) {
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
			.map(|pair| {
				let mut combined = [0u8; 64];
				combined[..32].copy_from_slice(pair[0].as_bytes());
				combined[32..].copy_from_slice(pair[1].as_bytes());
				double_sha256(&combined)
			})
			.collect();
		level = next_level;
	}

	// assert! at the top guarantees at least one element entered the loop,
	// and each iteration halves the count, converging to exactly one
	#[allow(clippy::indexing_slicing)] // level always has exactly one element here
	(level[0], mutated)
}
