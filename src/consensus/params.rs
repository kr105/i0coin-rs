// SPDX-License-Identifier: Apache-2.0

//! Chain-wide consensus parameters
//!
//! Network-level constants and configuration that apply across all consensus
//! versions. Individual difficulty algorithms and validation rules reference
//! these parameters

use super::U256;

/// Height at which `AuxPoW` (merge mining) activates
pub const AUXPOW_START_HEIGHT: u32 = 160_000;

/// i0coin's chain ID for merge mining
pub const AUXPOW_CHAIN_ID: u32 = 0x0002;

/// Consensus parameters that control difficulty adjustment behavior
///
/// Parameterized to support both mainnet and future testnet configurations.
/// Use [`ConsensusParams::mainnet`] for production values
#[derive(Debug, Clone)]
pub struct ConsensusParams {
	/// Maximum allowed proof-of-work target (lowest difficulty)
	pub pow_limit: U256,
	/// Whether min-difficulty blocks are allowed (false on mainnet, true on testnet)
	pub allow_min_difficulty: bool,
	/// Known-good block hashes at specific heights, sorted by height
	///
	/// Proof-of-work validation is skipped for headers at or below the last
	/// checkpoint height. At exact checkpoint heights, the block hash is
	/// verified against the checkpoint value
	pub checkpoints: &'static [(u32, [u8; 32])],
	/// Chain ID for merge mining (bits 16+ of nVersion)
	pub auxpow_chain_id: u32,
	/// Height at which `AuxPoW` activates
	pub auxpow_start_height: u32,
	/// Whether to enforce strict chain ID checks on parent blocks
	pub strict_chain_id: bool,
	/// Height at which v2 consensus rules activate
	pub v2_fork_height: u32,
}

impl ConsensusParams {
	/// Returns the consensus parameters for i0coin mainnet
	pub fn mainnet() -> Self {
		Self {
			// The lowest possible difficulty target:
			// uint256S("00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff")
			// 4 leading zero bytes (32 bits) followed by 28 bytes of 0xFF (224 bits)
			#[allow(clippy::arithmetic_side_effects)] // constant expression, cannot overflow U256
			pow_limit: (U256::one() << 224) - U256::one(),
			allow_min_difficulty: false,
			checkpoints: &[],
			auxpow_chain_id: AUXPOW_CHAIN_ID,
			auxpow_start_height: AUXPOW_START_HEIGHT,
			strict_chain_id: true,
			v2_fork_height: 4_695_000,
		}
	}

	/// Returns consensus parameters for tests using fake headers
	///
	/// Sets a checkpoint at `u32::MAX` so proof-of-work validation is skipped
	/// for all heights. Use this when tests build chains with synthetic headers
	/// that don't have valid SHA-256d hashes
	pub fn testing() -> Self {
		Self {
			checkpoints: &[(u32::MAX, [0u8; 32])],
			auxpow_start_height: u32::MAX, // disable AuxPoW checks in generic tests
			..Self::mainnet()
		}
	}

	/// Returns the height of the last checkpoint, or 0 if no checkpoints exist
	pub fn last_checkpoint_height(&self) -> u32 {
		self.checkpoints.last().map_or(0, |&(h, _)| h)
	}

	/// Returns the expected block hash at a checkpoint height, if one exists
	pub fn checkpoint_hash_at(&self, height: u32) -> Option<[u8; 32]> {
		self.checkpoints
			.iter()
			.find(|&&(h, _)| h == height)
			.map(|&(_, hash)| hash)
	}
}
