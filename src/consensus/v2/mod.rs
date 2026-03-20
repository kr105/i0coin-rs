// SPDX-License-Identifier: Apache-2.0

//! V2 consensus rule implementations (post-fork i0coin)
//!
//! Contains consensus logic for the v2 hard fork: BLAKE3 hashing, ASERT
//! difficulty, tail emission subsidy, and expanded script VM

pub mod difficulty;
pub mod hash;
pub mod script_config;
pub mod subsidy;
