// SPDX-License-Identifier: Apache-2.0

//! V2 consensus rule implementations (post-fork i0coin)
//!
//! Contains consensus logic for the v2 hard fork: BLAKE3 hashing, ASERT
//! difficulty, tail emission subsidy, and expanded script VM

pub mod block_rules;
pub mod difficulty;
pub mod hash;
pub mod pow;
pub mod script_config;
pub mod subsidy;

use super::ConsensusProfile;

/// V2 consensus profile builder
#[derive(Default)]
pub struct V2Profile;

impl V2Profile {
	/// Creates a new V2 profile builder
	pub const fn new() -> Self {
		Self
	}

	/// Builds the complete V2 consensus profile
	pub fn into_profile(self) -> ConsensusProfile {
		ConsensusProfile {
			difficulty: Box::new(difficulty::V2Difficulty::new(difficulty::AsertParams {
				halflife: 21_600,
				target_spacing: 90,
				// Standalone v2 profile for testing; real anchor is set via ConsensusProfile::fork()
				anchor_height: 0,
				anchor_target: None,
			})),
			subsidy: Box::new(subsidy::V2Subsidy),
			block_rules: Box::new(block_rules::V2BlockRules),
			script_config: Box::new(script_config::V2ScriptConfig),
			pow: Box::new(pow::V2Pow),
			fork_height: 0,
		}
	}
}
