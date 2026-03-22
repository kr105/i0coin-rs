// SPDX-License-Identifier: Apache-2.0

//! Fork migration: detects and rolls back blocks stored under the wrong
//! consensus version after the fork height changes.
//!
//! Runs at startup after the block index is verified/rebuilt but before
//! crash recovery. Two checks:
//!
//! **Check A** (fork moved backward / first activation): if `tip >= fork_height`,
//! verifies the block at `fork_height` is V2. If not (or missing from store),
//! rolls back to `fork_height - 1`.
//!
//! **Check B** (fork moved forward / defense in depth): if `tip < fork_height`,
//! verifies the block at tip is V1. If it is V2, rolls back 1000 blocks at a
//! time until the tip block is V1

use anyhow::{Context, Result, bail};
use tracing::{debug, info};

use crate::chainstate::ChainState;
use crate::headers::HeaderStore;
use crate::storage::block_store::BlockStore;
use crate::types::block::Block;
use crate::types::hash::Hash256;

/// Batch size for check B rollback
const ROLLBACK_BATCH: u32 = 1000;

/// Runs fork migration checks and rolls back mismatched blocks if needed
///
/// Must be called at startup after the block index is known to be
/// consistent. Returns an error if the state is unrecoverable
pub fn check_and_migrate(
	chainstate: &ChainState,
	block_store: &BlockStore,
	headers: &mut HeaderStore,
	fork_height: u32,
) -> Result<()> {
	let tip = chainstate.tip_height();
	if tip == 0 {
		return Ok(());
	}

	// Check A: tip >= fork_height, block at fork_height should be V2
	if tip >= fork_height && fork_height > 0 {
		let needs_rollback = match headers.hash_at_height(fork_height) {
			Some(hash) if block_store.has_block(&hash) => {
				let raw = block_store
					.load_block(&hash)
					.context("failed to load block at fork height for migration check")?;
				if Block::from_v2_bytes(&raw).is_ok() {
					debug!(fork_height, hash = %hash, "block at fork height is V2, no migration needed");
					false
				} else {
					debug!(fork_height, hash = %hash, "block at fork height is V1, needs rollback");
					true
				}
			}
			Some(hash) => {
				debug!(
					fork_height, hash = %hash,
					"block at fork height not in store, needs rollback"
				);
				true
			}
			None => {
				bail!(
					"chainstate tip ({tip}) is past fork height ({fork_height}) but no header \
					 exists at the fork height"
				);
			}
		};

		if needs_rollback {
			let target = fork_height.saturating_sub(1);
			info!(fork_height, tip, target, "rolling back to re-sync from fork height");
			rollback_to(chainstate, block_store, headers, target)?;
		}
	}

	// Check B: tip < fork_height, block at tip should be V1
	loop {
		let tip = chainstate.tip_height();
		if tip == 0 || tip >= fork_height {
			break;
		}

		let Some(hash) = headers.hash_at_height(tip) else {
			debug!(tip, "no header at tip height, skipping check B");
			break;
		};

		if !block_store.has_block(&hash) {
			debug!(tip, hash = %hash, "tip block not in store, skipping check B");
			break;
		}

		let raw = block_store
			.load_block(&hash)
			.context("failed to load tip block for migration check")?;

		if Block::from_bytes(&raw).is_ok() {
			debug!(tip, hash = %hash, "block at tip is V1, no migration needed");
			break;
		}

		let target = tip.saturating_sub(ROLLBACK_BATCH);
		info!(
			tip,
			target, fork_height, "V2 block found below fork height, rolling back"
		);
		rollback_to(chainstate, block_store, headers, target)?;
	}

	Ok(())
}

/// Disconnects blocks from chainstate tip down to `target_height`,
/// deletes them from the block store index, and truncates the header
/// store to match
fn rollback_to(
	chainstate: &ChainState,
	block_store: &BlockStore,
	headers: &mut HeaderStore,
	target_height: u32,
) -> Result<()> {
	let mut deleted_hashes: Vec<Hash256> = Vec::new();

	while chainstate.tip_height() > target_height {
		let tip = chainstate.tip_height();
		let tip_hash = chainstate.tip();

		let raw = block_store.load_block(&tip_hash).with_context(|| {
			format!(
				"block {tip_hash} at height {tip} is missing from the store but present in \
				 chainstate. Delete chainstate.redb and restart to re-sync"
			)
		})?;

		let block = Block::from_v2_bytes(&raw)
			.or_else(|_| Block::from_bytes(&raw))
			.with_context(|| format!("failed to parse block {tip_hash} at height {tip}"))?;

		chainstate
			.disconnect_block(&block, tip, &tip_hash)
			.with_context(|| format!("failed to disconnect block at height {tip}"))?;

		debug!(height = tip, hash = %tip_hash, "disconnected block");
		deleted_hashes.push(tip_hash);
	}

	if !deleted_hashes.is_empty() {
		block_store
			.delete_blocks(&deleted_hashes)
			.context("failed to delete rolled-back blocks from store")?;
	}

	headers.truncate_to_height(target_height);

	let new_tip = chainstate.tip_height();
	info!(
		disconnected = deleted_hashes.len(),
		new_tip, "fork migration rollback complete"
	);

	Ok(())
}
