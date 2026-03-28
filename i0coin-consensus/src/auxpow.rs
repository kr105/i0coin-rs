// SPDX-License-Identifier: Apache-2.0

//! Auxiliary proof-of-work (merge mining) data structures and validation
//!
//! `AuxPoW` allows i0coin blocks to be mined alongside a parent chain (e.g.
//! Bitcoin). The `AuxPoW` blob is appended to the 80-byte header when
//! `nVersion & 0x100` is set. It contains:
//!
//! - The parent block's coinbase transaction (proves commitment)
//! - A merkle branch linking the coinbase to the parent block's merkle root
//! - A chain merkle branch linking the aux block hash into the coinbase
//! - The parent block's 80-byte header (carries the actual `PoW`)

use std::io::{Cursor, Read};

use anyhow::{Context, Result, anyhow};
use byteorder::{LittleEndian, ReadBytesExt};

use crate::codec::{decode_varint, write_varint};
use crate::consensus::ConsensusParams;
use crate::types::block::BlockHeader;
use crate::types::hash::{HASH_LEN, Hash256, double_sha256};
use crate::types::transaction::Transaction;

/// Maximum number of hashes in a merkle branch (2^30 leaves is absurd)
const MAX_MERKLE_BRANCH_SIZE: u64 = 30;

/// Merged mining header magic bytes
const MERGED_MINING_HEADER: [u8; 4] = [0xfa, 0xbe, 0x6d, 0x6d];

/// Merge-mining data attached to block headers at heights >= `AUXPOW_START_HEIGHT`
///
/// Serialization order matches the C++ implementation:
/// 1. Coinbase transaction (`CTransaction`)
/// 2. Parent block hash (uint256) -- `CMerkleTx::hashBlock`
/// 3. Coinbase merkle branch + index -- `CMerkleTx::vMerkleBranch`, `nIndex`
/// 4. Chain merkle branch + index -- `CAuxPow::vChainMerkleBranch`, `nChainIndex`
/// 5. Parent block header (80 bytes) -- `CAuxPow::parentBlock`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuxPow {
	/// The parent block's coinbase transaction
	pub coinbase_tx: Transaction,
	/// Hash of the parent block (`CMerkleTx::hashBlock`)
	pub parent_block_hash: Hash256,
	/// Merkle branch proving `coinbase_tx` is in the parent block
	pub coinbase_branch: Vec<Hash256>,
	/// Index of the coinbase in the parent block's tx list (must be 0)
	pub coinbase_index: i32,
	/// Merkle branch proving aux block hash is committed in the coinbase
	pub chain_branch: Vec<Hash256>,
	/// Index of the aux block in the chain merkle tree
	pub chain_index: i32,
	/// The parent block header (80 bytes, carries the actual `PoW`)
	pub parent_header: BlockHeader,
}

impl AuxPow {
	/// Deserializes `AuxPoW` data from a cursor
	///
	/// Reads the full `CMerkleTx` (`CTransaction` + hashBlock + branch + index)
	/// followed by `CAuxPow` fields (chain branch + chain index + parent header)
	pub fn from_cursor(cursor: &mut Cursor<&[u8]>) -> Result<Self> {
		// 1. CTransaction (coinbase)
		let coinbase_tx = Transaction::from_cursor(cursor).context("failed to parse auxpow coinbase transaction")?;

		// 2. CMerkleTx::hashBlock
		let mut hash_bytes = [0u8; HASH_LEN];
		cursor
			.read_exact(&mut hash_bytes)
			.context("failed to read auxpow parent block hash")?;
		let parent_block_hash = Hash256::from_bytes(hash_bytes);

		// 3. CMerkleTx::vMerkleBranch
		let coinbase_branch = read_merkle_branch(cursor).context("failed to read auxpow coinbase merkle branch")?;

		// 4. CMerkleTx::nIndex
		let coinbase_index = cursor
			.read_i32::<LittleEndian>()
			.context("failed to read auxpow coinbase index")?;

		// 5. CAuxPow::vChainMerkleBranch
		let chain_branch = read_merkle_branch(cursor).context("failed to read auxpow chain merkle branch")?;

		// 6. CAuxPow::nChainIndex
		let chain_index = cursor
			.read_i32::<LittleEndian>()
			.context("failed to read auxpow chain index")?;

		// 7. CAuxPow::parentBlock (80-byte pure header from the parent chain).
		// The C++ reference uses CPureBlockHeader here which has no auxpow field.
		// We don't check the parent's version bits because the parent is from a
		// different chain (e.g. Bitcoin) where version bits have different semantics
		let parent_header = BlockHeader::from_cursor(cursor).context("failed to read auxpow parent block header")?;

		Ok(Self {
			coinbase_tx,
			parent_block_hash,
			coinbase_branch,
			coinbase_index,
			chain_branch,
			chain_index,
			parent_header,
		})
	}

	/// Serializes `AuxPoW` data to bytes
	pub fn to_bytes(&self) -> Vec<u8> {
		let mut bytes = Vec::with_capacity(256);

		// 1. CTransaction
		bytes.extend_from_slice(&self.coinbase_tx.to_bytes());

		// 2. hashBlock
		bytes.extend_from_slice(self.parent_block_hash.as_bytes());

		// 3. vMerkleBranch + nIndex
		write_merkle_branch(&mut bytes, &self.coinbase_branch);
		bytes.extend_from_slice(&self.coinbase_index.to_le_bytes());

		// 4. vChainMerkleBranch + nChainIndex
		write_merkle_branch(&mut bytes, &self.chain_branch);
		bytes.extend_from_slice(&self.chain_index.to_le_bytes());

		// 5. parentBlock (80 bytes)
		bytes.extend_from_slice(&self.parent_header.to_bytes());

		bytes
	}

	/// Validates the `AuxPoW` proof against the given block hash
	///
	/// This checks all merkle branches and commitments but does NOT verify
	/// the actual `PoW` on the parent block header (that's done by the `PoW` module)
	pub fn validate(&self, aux_block_hash: Hash256, params: &ConsensusParams) -> Result<()> {
		// The coinbase tx must be at index 0 in the parent block (it always is
		// by Bitcoin consensus, but we verify to prevent crafted proofs)
		if self.coinbase_index != 0 {
			return Err(anyhow!("auxpow coinbase index is {}, must be 0", self.coinbase_index));
		}

		// The parent block must not have our chain ID. Without this check, a
		// miner could submit an i0coin block as its own parent, reusing the
		// same PoW for both the parent and child -- effectively free mining
		if params.strict_chain_id {
			#[allow(clippy::cast_sign_loss)] // version >> 16 for chain ID extraction
			let parent_chain_id = (self.parent_header.version() >> 16) as u32;
			if parent_chain_id == params.auxpow_chain_id {
				return Err(anyhow!("auxpow parent has our chain ID {}", params.auxpow_chain_id));
			}
		}

		// Cap chain merkle branch depth at 30 (2^30 leaves). Deeper trees
		// would allow an attacker to inflate memory usage and slow validation
		if self.chain_branch.len() > 30 {
			return Err(anyhow!(
				"auxpow chain merkle branch too long: {} > 30",
				self.chain_branch.len()
			));
		}

		// Compute the chain merkle root: starting from the aux block hash,
		// walk up the chain merkle tree using the branch hashes. The result
		// is the root that should appear in the coinbase scriptSig
		let chain_merkle_root = check_merkle_branch(aux_block_hash, &self.chain_branch, self.chain_index);

		// The root hash is stored big-endian in the coinbase scriptSig
		// (the C++ reference reverses it before searching)
		let mut root_bytes_be = *chain_merkle_root.as_bytes();
		root_bytes_be.reverse();

		// Verify the coinbase tx is actually in the parent block by computing
		// the merkle root from the coinbase hash + branch and comparing it
		// to the parent header's merkle root field
		let coinbase_hash = self.coinbase_tx.txid();
		let computed_merkle_root = check_merkle_branch(coinbase_hash, &self.coinbase_branch, self.coinbase_index);
		if computed_merkle_root != self.parent_header.merkle_root() {
			return Err(anyhow!(
				"auxpow coinbase merkle root mismatch: computed {}, parent header has {}",
				computed_merkle_root,
				self.parent_header.merkle_root()
			));
		}

		// Search the coinbase scriptSig for the chain merkle root. This is
		// how the parent block commits to mining our chain: the miner embeds
		// the root hash in the coinbase input script
		let script = &self
			.coinbase_tx
			.vin()
			.first()
			.ok_or_else(|| anyhow!("auxpow coinbase has no inputs"))?
			.script_sig;

		let root_pos = find_subsequence(script, &root_bytes_be)
			.ok_or_else(|| anyhow!("auxpow chain merkle root not found in coinbase scriptSig"))?;

		// Look for the 4-byte merged mining header (0xfabe6d6d) that marks
		// the start of the merge-mining commitment in the coinbase
		let header_pos = find_subsequence(script, &MERGED_MINING_HEADER);

		if let Some(hp) = header_pos {
			// Modern format: the merged mining header must appear exactly once
			// and be immediately followed by the chain merkle root. This
			// prevents ambiguity about which bytes are the commitment
			let after_header = hp
				.checked_add(MERGED_MINING_HEADER.len())
				.ok_or_else(|| anyhow!("auxpow header position overflow"))?;

			// Ensure no second merged mining header exists (prevents a miner
			// from embedding multiple commitments and choosing which to use)
			// hp + 1 is safe: hp is a valid position in script
			#[allow(clippy::arithmetic_side_effects, clippy::indexing_slicing)]
			if find_subsequence(&script[hp + 1..], &MERGED_MINING_HEADER).is_some() {
				return Err(anyhow!("multiple merged mining headers in coinbase"));
			}

			if after_header != root_pos {
				return Err(anyhow!("merged mining header is not directly before chain merkle root"));
			}
		} else {
			// Legacy format (pre-merged-mining-header): the root hash must
			// appear within the first 20 bytes of the scriptSig. The 20-byte
			// limit prevents the same work from being reused across chains by
			// restricting where the commitment can be placed (8-12 bytes of
			// extranonce + nBits leaves little room for manipulation)
			if root_pos > 20 {
				return Err(anyhow!(
					"auxpow chain merkle root must start in first 20 bytes (legacy mode), found at {root_pos}"
				));
			}
		}

		// After the 32-byte chain merkle root in the scriptSig, 8 bytes follow:
		// - nSize (u32 LE): number of slots in the chain merkle tree
		// - nNonce (u32 LE): randomizer for deterministic slot assignment
		let after_root = root_pos
			.checked_add(32)
			.ok_or_else(|| anyhow!("auxpow root position overflow"))?;
		// after_root + 8 bounded by script.len() which is at most 10KB
		#[allow(clippy::arithmetic_side_effects)]
		if script.len() < after_root + 8 {
			return Err(anyhow!("auxpow missing nSize and nNonce after chain merkle root"));
		}

		// after_root + 4 and after_root + 8 bounded by script.len() check above
		#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
		let n_size = u32::from_le_bytes(
			script[after_root..after_root + 4]
				.try_into()
				.context("failed to read auxpow nSize")?,
		);
		#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
		let n_nonce = u32::from_le_bytes(
			script[after_root + 4..after_root + 8]
				.try_into()
				.context("failed to read auxpow nNonce")?,
		);

		// nSize must be exactly 2^(chain branch length). This ties the
		// declared tree size to the actual branch provided, preventing
		// a miner from claiming a larger tree to get a different slot
		#[allow(clippy::cast_possible_truncation)] // chain_branch.len() <= 30
		let merkle_height = self.chain_branch.len() as u32;
		let expected_size = 1u32 << merkle_height;
		if n_size != expected_size {
			return Err(anyhow!(
				"auxpow nSize {n_size} does not match expected {expected_size} (2^{merkle_height})"
			));
		}

		// The chain index must match a deterministic slot computed from nNonce
		// and our chain ID. This prevents the same parent block PoW from being
		// submitted to our chain at multiple positions in the merkle tree
		let expected_idx = get_expected_index(n_nonce, params.auxpow_chain_id, merkle_height);
		#[allow(clippy::cast_possible_wrap)] // expected_idx <= 2^30, fits in i32
		if self.chain_index != expected_idx as i32 {
			return Err(anyhow!(
				"auxpow chain index {} does not match expected {}",
				self.chain_index,
				expected_idx
			));
		}

		Ok(())
	}
}

/// Computes a merkle branch root from a leaf hash, branch, and index
///
/// At each level, the index's lowest bit determines whether `hash` is
/// on the left (bit=0) or right (bit=1). This matches Bitcoin Core's
/// `CheckMerkleBranch`
pub fn check_merkle_branch(hash: Hash256, branch: &[Hash256], index: i32) -> Hash256 {
	// Use unsigned arithmetic for bit manipulation -- the caller validates
	// that chain_index matches the expected slot (which is always non-negative),
	// but we cast here defensively to avoid arithmetic right shift on negative values
	#[allow(clippy::cast_sign_loss)] // caller-validated non-negative via get_expected_index check
	let mut index = index as u32;
	let mut current = hash;
	for sibling in branch {
		// At each tree level, the low bit of index tells us which side our
		// hash is on: bit=0 means left (hash||sibling), bit=1 means right
		// (sibling||hash). We concatenate in the correct order and hash
		let mut combined = [0u8; 64];
		if index & 1 != 0 {
			combined[..32].copy_from_slice(sibling.as_bytes());
			combined[32..].copy_from_slice(current.as_bytes());
		} else {
			combined[..32].copy_from_slice(current.as_bytes());
			combined[32..].copy_from_slice(sibling.as_bytes());
		}
		current = double_sha256(&combined);
		// Shift right to get the next level's position bit
		index >>= 1;
	}
	current
}

/// Computes the expected chain merkle index for a given nonce and chain ID
///
/// Uses a simple LCG (linear congruential generator) to deterministically
/// assign a slot in the chain merkle tree, preventing the same work from
/// being submitted to the same chain twice
pub const fn get_expected_index(nonce: u32, chain_id: u32, merkle_height: u32) -> u32 {
	// Two rounds of LCG (glibc constants) mixing the nonce and chain ID.
	// The chain ID is added between rounds so different chains get different
	// slots even with the same nonce. Wrapping arithmetic is intentional --
	// the C++ reference uses uint32_t overflow for the same effect
	let mut rand = nonce;
	rand = rand.wrapping_mul(1_103_515_245).wrapping_add(12345);
	rand = rand.wrapping_add(chain_id);
	rand = rand.wrapping_mul(1_103_515_245).wrapping_add(12345);

	if merkle_height == 0 {
		// Only one slot in the tree, index is always 0
		0
	} else {
		// Take the low bits to get a position in [0, 2^height)
		// merkle_height is always <= 30 (enforced by branch size limit),
		// so the shift and modulo cannot overflow
		#[allow(clippy::arithmetic_side_effects)]
		{
			rand % (1 << merkle_height)
		}
	}
}

/// Reads a merkle branch (varint count + N * 32-byte hashes) from a cursor
fn read_merkle_branch(cursor: &mut Cursor<&[u8]>) -> Result<Vec<Hash256>> {
	let count = decode_varint(cursor).context("failed to read merkle branch count")?;
	if count > MAX_MERKLE_BRANCH_SIZE {
		return Err(anyhow!(
			"merkle branch too long: {count} hashes, max {MAX_MERKLE_BRANCH_SIZE}"
		));
	}

	#[allow(clippy::cast_possible_truncation)] // count <= 30
	let mut branch = Vec::with_capacity(count as usize);
	for _ in 0..count {
		let mut hash_bytes = [0u8; HASH_LEN];
		cursor
			.read_exact(&mut hash_bytes)
			.context("failed to read merkle branch hash")?;
		branch.push(Hash256::from_bytes(hash_bytes));
	}

	Ok(branch)
}

/// Writes a merkle branch (varint count + N * 32-byte hashes) to a buffer
fn write_merkle_branch(buf: &mut Vec<u8>, branch: &[Hash256]) {
	#[allow(clippy::cast_possible_truncation)] // branch.len() <= 30
	write_varint(buf, branch.len() as u64);
	for hash in branch {
		buf.extend_from_slice(hash.as_bytes());
	}
}

/// Finds the first occurrence of `needle` in `haystack`, returning the byte offset
fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
	haystack.windows(needle.len()).position(|window| window == needle)
}
