// SPDX-License-Identifier: Apache-2.0

//! Tests for fork migration block parsing dispatch

// Tests use unwrap/indexing for brevity since panics are the intended failure mode
#![allow(
	clippy::unwrap_used,
	clippy::indexing_slicing,
	clippy::arithmetic_side_effects,
	clippy::panic
)]

mod common;

use i0coin_core::types::block::Block;

// ---------------------------------------------------------------------------
// Version detection: V1 and V2 blocks parse with the correct parser
// ---------------------------------------------------------------------------

#[test]
fn v1_block_parses_as_v1_not_v2() {
	let block = common::make_v1_block(100, 1_700_000_000);
	let bytes = block.to_bytes();
	assert!(Block::from_bytes(&bytes).is_ok());
	assert!(Block::from_v2_bytes(&bytes).is_err());
}

#[test]
fn v2_block_parses_as_v2_not_v1() {
	let block = common::make_v2_block(100, 1_700_000_000);
	let bytes = block.to_bytes();
	assert!(Block::from_v2_bytes(&bytes).is_ok());
	assert!(Block::from_bytes(&bytes).is_err());
}

// ---------------------------------------------------------------------------
// from_bytes_and_validate_at_height dispatches correctly
// ---------------------------------------------------------------------------

#[test]
fn at_height_at_fork_uses_v2() {
	let block = common::make_v2_block(100, 1_700_000_000);
	let bytes = block.to_bytes();
	// height 100 >= fork_height 100 -> V2 parsing succeeds (merkle is correct)
	assert!(Block::from_bytes_and_validate_at_height(&bytes, 100, 100).is_ok());
}

#[test]
fn v1_block_at_fork_height_fails() {
	let block = common::make_v1_block(100, 1_700_000_000);
	let bytes = block.to_bytes();
	// V1 data at height >= fork_height -> V2 parser rejects it
	assert!(Block::from_bytes_and_validate_at_height(&bytes, 100, 100).is_err());
}

#[test]
fn v2_block_below_fork_height_fails() {
	let block = common::make_v2_block(99, 1_700_000_000);
	let bytes = block.to_bytes();
	// V2 data at height < fork_height -> V1 parser rejects it
	assert!(Block::from_bytes_and_validate_at_height(&bytes, 99, 100).is_err());
}
