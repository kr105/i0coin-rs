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
			checkpoints: &[
				(1_000_000, [0x9c, 0x87, 0x6a, 0x29, 0xb0, 0xb4, 0xfc, 0x91, 0xe8, 0x0d, 0xb4, 0xd5, 0xb5, 0x61, 0x61, 0x62, 0xef, 0x33, 0x62, 0x7b, 0x71, 0xb8, 0xc1, 0x05, 0x1b, 0x87, 0x98, 0xa7, 0xd2, 0x0b, 0xad, 0xa1]),
				(2_000_000, [0xce, 0x20, 0x8d, 0x04, 0x0d, 0xf0, 0x0a, 0xde, 0xc9, 0x4c, 0x4c, 0xff, 0x9d, 0x1f, 0x1e, 0x40, 0x10, 0xa7, 0x64, 0x24, 0x36, 0x66, 0xdc, 0x6f, 0x29, 0xb7, 0x6b, 0xa6, 0x94, 0x17, 0x31, 0x66]),
				(3_000_000, [0xb1, 0x3d, 0x92, 0xd2, 0x36, 0xe2, 0x54, 0xe7, 0x45, 0x01, 0x44, 0x67, 0x8a, 0x9e, 0x4b, 0x97, 0xb3, 0x53, 0xde, 0xa0, 0x6f, 0xaf, 0x71, 0x1e, 0x68, 0x59, 0xdc, 0x6e, 0x4d, 0x56, 0xf1, 0x2f]),
				(4_000_000, [0xb8, 0xac, 0x7f, 0x37, 0xde, 0xe2, 0xb0, 0xb0, 0x0c, 0x3f, 0xc2, 0x66, 0xfc, 0xbb, 0xed, 0x39, 0x45, 0x83, 0x57, 0x49, 0xcd, 0x7e, 0xe0, 0x8e, 0xa3, 0xcf, 0x81, 0xd7, 0x6a, 0xe6, 0xdd, 0x85]),
				(4_500_000, [0x9a, 0x0a, 0xc7, 0xda, 0x05, 0x3f, 0x0b, 0x2a, 0x8d, 0x42, 0x30, 0x2a, 0xfe, 0xf0, 0x96, 0xe9, 0x67, 0xa2, 0xd7, 0xc2, 0x95, 0x83, 0x57, 0xdb, 0x8b, 0xb1, 0xa6, 0x7a, 0x84, 0xae, 0x90, 0x4b]),
			],
			auxpow_chain_id: AUXPOW_CHAIN_ID,
			auxpow_start_height: AUXPOW_START_HEIGHT,
			strict_chain_id: true,
			v2_fork_height: 4_703_000,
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
