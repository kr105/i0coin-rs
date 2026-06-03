// SPDX-License-Identifier: Apache-2.0

//! Test support infrastructure for i0coin-rs conformance testing
//!
//! Provides deterministic key generation, transaction builders, synthetic
//! chain construction, and fixture types for building reproducible test
//! scenarios against the consensus layer

// Test support crate: relaxed lints since this is only used in tests
#![allow(
	clippy::unwrap_used,
	clippy::indexing_slicing,
	clippy::arithmetic_side_effects,
	clippy::cast_possible_truncation,
	clippy::missing_const_for_fn,
	clippy::missing_panics_doc,
	clippy::must_use_candidate,
	clippy::return_self_not_must_use,
	clippy::doc_markdown,
	clippy::unused_self
)]

pub mod conformance;
