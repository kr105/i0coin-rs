// SPDX-License-Identifier: Apache-2.0

//! V1 consensus rule implementations (pre-fork i0coin)
//!
//! Contains all consensus logic for the original i0coin chain: SHA-256d `PoW`,
//! three difficulty adjustment algorithms, 48 I0C halving subsidy, P2SH-only
//! script validation, and standard Bitcoin-derived block/transaction rules

pub mod block_rules;
pub mod difficulty;
pub mod hash;
pub mod pow;
pub mod script_config;
pub mod subsidy;

use super::ConsensusProfile;

/// V1 consensus profile builder
#[derive(Default)]
pub struct V1Profile;

impl V1Profile {
	/// Creates a new V1 profile builder
	pub const fn new() -> Self {
		Self
	}

	/// Builds the complete V1 consensus profile
	pub fn into_profile(self) -> ConsensusProfile {
		ConsensusProfile {
			hasher: Box::new(hash::V1Hasher),
			difficulty: Box::new(difficulty::V1Difficulty),
			subsidy: Box::new(subsidy::V1Subsidy),
			block_rules: Box::new(block_rules::V1BlockRules),
			script_config: Box::new(script_config::V1ScriptConfig),
			pow: Box::new(pow::V1Pow),
		}
	}
}
