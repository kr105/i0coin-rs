// SPDX-License-Identifier: Apache-2.0

use std::io::Cursor;
use std::net::IpAddr;
use std::sync::Arc;

use anyhow::{Context, Result};
use tracing::{debug, error, info, warn};

use super::{MAX_TIMEOUT_STRIKES, NodeManager};
use crate::auxpow::AuxPow;
use crate::headers::AcceptResult;
use crate::network::{
	SharedTcpWriter, SharedTcpWriterExt,
	message_getheaders::MessageGetHeaders,
	message_headers::{MAX_HEADERS_PER_MSG, MessageHeaders},
	message_headers_v2::{MAX_HEADERS_V2_PER_MSG, MessageHeadersV2},
};
use crate::storage::block_store::BlockStore;
use crate::types::block::{BlockHeader, HEADER_SIZE};
use crate::types::hash::Hash256;
use crate::utils::unix_now;

/// Handles an incoming sendheaders message (BIP 130)
///
/// Sets the peer's preference flag so we send future block
/// announcements via headers instead of inv
pub(super) fn handle_sendheaders(node_manager: &NodeManager, address: &IpAddr) {
	if let Some(mut node) = node_manager.nodes.get_mut(address) {
		node.prefer_headers = true;
		debug!(peer = %address, "peer prefers headers announcements");
	}
}

/// Handles an incoming headers message from a peer
///
/// Validates chain continuity via batch insertion, then requests
/// more headers if we received a full batch (2000). Post-IBD, falls
/// back to individual `accept_header` for fork headers and triggers
/// reorg when a fork has more cumulative work
#[allow(clippy::too_many_lines)] // sequential handling phases, splitting would obscure the flow
pub(super) async fn handle_headers(
	node_manager: &Arc<NodeManager>,
	address: &IpAddr,
	tcp_writer: &SharedTcpWriter,
	payload: &[u8],
) -> Result<()> {
	let msg = match MessageHeaders::from_bytes(payload) {
		Ok(m) => m,
		Err(e) => {
			warn!(peer = %address, error = %e, payload_len = payload.len(), "failed to parse headers message");
			return Err(e.context("failed to parse headers message"));
		}
	};
	let msg_count = msg.headers().len();

	// Clear pending request tracker -- response received
	if let Some(mut node) = node_manager.nodes.get_mut(address) {
		node.pending_getheaders = None;
	}

	if msg_count == 0 {
		return Ok(());
	}

	let headers = msg.into_headers();

	// Discard post-fork V1 headers from unupgraded peers.
	// Look up the first header's parent to derive batch heights,
	// then truncate at the fork boundary
	let fork_height = node_manager.fork_height;
	let headers = if fork_height < u32::MAX {
		let first_parent_height = headers.first().and_then(|h| {
			let store = node_manager.header_store.read();
			store.get(&h.prev_hash()).map(|s| s.height)
		});

		match first_parent_height {
			Some(parent_height) if parent_height.saturating_add(1) >= fork_height => {
				// Entire batch is post-fork V1, discard all
				debug!(
					peer = %address,
					parent_height,
					fork_height,
					msg_count,
					"discarding entire V1 headers batch (all post-fork)"
				);
				if let Some(mut node) = node_manager.nodes.get_mut(address) {
					node.v2_support = Some(false);
				}
				return Ok(());
			}
			Some(parent_height) => {
				// split_index is how many pre-fork headers to keep
				// parent_height + 1 < fork_height guaranteed by the match guard above
				#[allow(clippy::arithmetic_side_effects)]
				let split_index = (fork_height - parent_height - 1) as usize;
				if split_index < headers.len() {
					// Partial batch: truncate post-fork portion
					#[allow(clippy::arithmetic_side_effects)] // split_index < len checked above
					let discarded = headers.len() - split_index;
					debug!(
						peer = %address,
						kept = split_index,
						discarded,
						fork_height,
						"truncating V1 headers batch at fork boundary"
					);
					if let Some(mut node) = node_manager.nodes.get_mut(address) {
						node.v2_support = Some(false);
					}
					#[allow(clippy::indexing_slicing)] // split_index < len checked above
					headers[..split_index].to_vec()
				} else {
					headers
				}
			}
			None => {
				// Parent not found, orphan batch -- let existing logic handle it
				headers
			}
		}
	} else {
		// No fork configured (v1-only profile), pass through
		headers
	};
	let count = headers.len();

	if count == 0 {
		return Ok(());
	}

	// Track whether we discarded post-fork headers to suppress "request more"
	let had_discards = count < msg_count;

	// Validate and commit under write lock (fast, in-memory only)
	// Persist to redb outside the lock to avoid blocking readers during disk I/O
	// Don't disconnect on failure -- the peer may have sent orphan or fork headers
	// that we can't connect yet
	// Cache IBD state before taking the write lock to avoid deadlock
	// (is_in_ibd takes a read lock on header_store)
	let in_ibd = node_manager.is_in_ibd();
	#[allow(clippy::cast_possible_truncation)] // Unix timestamp fits u32 until 2106
	let adjusted_time = unix_now() as u32;

	let start = tokio::time::Instant::now();
	let (batch, locator, need_reorg) = {
		let mut store = node_manager.header_store.write();
		let result = store.validate_and_commit_with_time(&headers, adjusted_time);
		let elapsed_ms = start.elapsed().as_millis();

		let (batch, need_reorg) = match result {
			Ok(b) => (b, false),
			Err(e) => {
				// Batch validation failed -- try accept_header individually (fork headers)
				if in_ibd {
					warn!(peer = %address, error = %e, elapsed_ms, "batch validation failed during IBD");
					return Ok(());
				}

				let mut need_reorg = false;
				let mut accepted = 0u32;
				for header in &headers {
					match store.accept_header_with_time(header.clone(), adjusted_time) {
						Ok(AcceptResult::NeedReorg) => {
							need_reorg = true;
							accepted = accepted.saturating_add(1);
						}
						Ok(AcceptResult::Accepted) => {
							accepted = accepted.saturating_add(1);
						}
						Ok(AcceptResult::AlreadyKnown) => {}
						Err(accept_err) => {
							debug!(
								peer = %address,
								error = %accept_err,
								"accept_header rejected individual header"
							);
						}
					}
				}

				if accepted > 0 {
					info!(
						peer = %address,
						accepted,
						elapsed_ms,
						"accepted fork headers individually"
					);
				} else {
					warn!(peer = %address, error = %e, "failed to add headers, ignoring batch");
				}

				(Vec::new(), need_reorg)
			}
		};

		// Build locator while we still hold the lock (avoids a second acquire)
		// Only request more if we actually added new headers -- otherwise we loop
		// forever requesting batches of duplicates we already have.
		// The C++ node (SIZE_HEADERS_LIMIT_VERSION) also considers a batch
		// "full" when its serialized size >= 4MB (THRESHOLD_HEADERS_SIZE), since
		// AuxPoW headers are much larger than 80 bytes and the peer caps at 4MB.
		// We approximate by checking if payload_len >= 4MB
		let batch_looks_full = !had_discards && (msg_count == MAX_HEADERS_PER_MSG || payload.len() >= 4 * 1024 * 1024);
		let locator = if batch_looks_full && !batch.is_empty() {
			Some(store.build_locator())
		} else {
			None
		};

		let tip_height = store.height();
		drop(store);

		if !batch.is_empty() {
			info!(
				received = count,
				added = batch.len(),
				tip = tip_height,
				elapsed_ms = start.elapsed().as_millis(),
				peer = %address,
				"processed headers"
			);
		}

		(batch, locator, need_reorg)
	};

	if !batch.is_empty() {
		node_manager.refresh_chain_cache();
	}

	// Sender sent us headers, so they have at least what we have
	#[allow(clippy::cast_possible_wrap)] // chain height fits in i32 for the foreseeable chain
	let tip = node_manager.chain_height() as i32;
	if let Some(mut node) = node_manager.nodes.get_mut(address)
		&& tip > node.height
	{
		node.height = tip;
	}

	// Request more headers so the next batch arrives while we process this one
	if let Some(locator) = locator {
		let excluded = node_manager
			.nodes
			.get(address)
			.is_some_and(|n| n.timeout_strikes >= MAX_TIMEOUT_STRIKES);

		if !excluded {
			let getheaders = MessageGetHeaders::new(locator, Hash256::ZERO);
			tcp_writer
				.send_message("getheaders", &getheaders.to_bytes())
				.await
				.context("failed to send follow-up getheaders")?;

			if let Some(mut node) = node_manager.nodes.get_mut(address) {
				node.pending_getheaders = Some(tokio::time::Instant::now());
			}

			debug!(peer = %address, "requesting more headers");
		}
	}

	// Persist atomically outside the write lock so readers aren't blocked
	if !batch.is_empty() {
		let persist_result = node_manager.header_store.read().persist_and_activate_batch(&batch);
		if let Err(e) = persist_result {
			error!(peer = %address, error = %e, "failed to persist headers to disk");
		}
	}

	// Trigger reorg if a fork with more work was detected
	if need_reorg {
		let nm = Arc::clone(node_manager);
		if let Err(e) = tokio::task::spawn_blocking(move || nm.try_activate_best_chain()).await {
			error!(error = %e, "reorg task panicked");
		}
	}

	Ok(())
}

/// Handles an incoming getheaders request from a peer
///
/// Finds the fork point using the locator hashes, then sends
/// up to 2000 headers from our chain via the height index
pub(super) async fn handle_getheaders(
	node_manager: &Arc<NodeManager>,
	address: &IpAddr,
	tcp_writer: &SharedTcpWriter,
	payload: &[u8],
) -> Result<()> {
	let msg = MessageGetHeaders::from_bytes(payload).context("failed to parse getheaders")?;

	// Scope the read lock so it drops before any await point
	let (response_headers, start_height) = {
		let store = node_manager.header_store.read();

		// Find fork point: first locator hash that exists in our chain
		let mut start_height: u32 = 0;
		for hash in msg.locator_hashes() {
			if *hash == store.genesis() {
				start_height = 0;
				break;
			}
			if let Some(stored) = store.get(hash) {
				start_height = stored.height;
				break;
			}
		}

		(
			store.get_headers_after(start_height, MAX_HEADERS_PER_MSG, msg.hash_stop()),
			start_height,
		)
	};

	if response_headers.is_empty() {
		debug!(peer = %address, "no headers to send for getheaders");
		return Ok(());
	}

	let fork_height = node_manager.fork_height;

	// Partition headers into pre-fork (V1) and post-fork (V2) portions.
	// Headers start at start_height + 1, so header[i] is at height start_height + 1 + i
	let split_index = if fork_height == u32::MAX {
		response_headers.len() // v1-only profile, all V1
	} else if start_height.saturating_add(1) >= fork_height {
		0 // all post-fork
	} else {
		#[allow(clippy::arithmetic_side_effects)] // start_height + 1 < fork_height checked above
		let idx = (fork_height - start_height - 1) as usize;
		idx.min(response_headers.len())
	};

	// Send pre-fork headers via "headers" message
	if split_index > 0 {
		#[allow(clippy::indexing_slicing)] // split_index <= len, checked by min() above
		let mut v1_headers = response_headers[..split_index].to_vec();

		// Restore AuxPow from block flat files for headers that need it.
		// In-memory headers have AuxPow stripped to save RAM; the block
		// store has the full block bytes including header + AuxPow
		if let Some(block_store) = node_manager.block_store() {
			restore_auxpow_from_blocks(&block_store, &mut v1_headers);
		}

		debug!(count = v1_headers.len(), peer = %address, "sending v1 headers response");
		let response = MessageHeaders::new(v1_headers);
		tcp_writer
			.send_message("headers", &response.to_bytes())
			.await
			.context("failed to send headers response")?;
	}

	// Send post-fork headers via "headers2" message
	if split_index < response_headers.len() {
		#[allow(clippy::indexing_slicing)] // split_index < len, checked by condition
		let v2_headers = response_headers[split_index..].to_vec();
		debug!(count = v2_headers.len(), peer = %address, "sending v2 headers2 response");
		let response = MessageHeadersV2::new(v2_headers);
		tcp_writer
			.send_message("headers2", &response.to_bytes())
			.await
			.context("failed to send headers2 response")?;
	}

	Ok(())
}

/// Restores `AuxPow` data from the block store for V1 headers that need it
///
/// In-memory headers have `AuxPow` stripped to save RAM. When serving headers
/// to peers, `AuxPow` is read back from the block flat files (which contain
/// full block data including headers). Headers whose blocks haven't been
/// downloaded yet are sent without `AuxPow` -- receiving nodes with
/// checkpoints skip `AuxPow` validation for those heights anyway
pub fn restore_auxpow_from_blocks(block_store: &BlockStore, headers: &mut [BlockHeader]) {
	for header in headers.iter_mut() {
		if !header.is_auxpow() || header.auxpow().is_some() {
			continue;
		}
		let hash = header.block_hash();
		let BlockHeader::V1(h) = header else {
			continue;
		};
		let Ok(raw) = block_store.load_block(&hash) else {
			continue; // block not downloaded yet
		};
		// Raw block: [header_core HEADER_SIZE][auxpow ...][tx_count varint][txs ...]
		// Parse just the AuxPow from after the header core
		let Some(auxpow_bytes) = raw.get(HEADER_SIZE..) else {
			warn!(%hash, len = raw.len(), "block data too short, expected at least {HEADER_SIZE} bytes");
			continue;
		};
		let mut cursor = Cursor::new(auxpow_bytes);
		match AuxPow::from_cursor(&mut cursor) {
			Ok(auxpow) => h.auxpow = Some(Box::new(auxpow)),
			Err(e) => warn!(%hash, error = %e, "failed to parse AuxPow from block data"),
		}
	}
}

/// Handles an incoming headers2 message containing V2 block headers
///
/// Parses the payload as V2 headers, feeds them into the header store
/// via the same validate/commit path as V1 headers, and marks the peer
/// as v2-capable. Clears `pending_getheaders` since this may be the sole
/// response to a getheaders that returned only post-fork headers
#[allow(clippy::too_many_lines)] // sequential handling phases, splitting would obscure the flow
pub(super) async fn handle_headers_v2(
	node_manager: &Arc<NodeManager>,
	address: &IpAddr,
	tcp_writer: &SharedTcpWriter,
	payload: &[u8],
) -> Result<()> {
	let msg = match MessageHeadersV2::from_bytes(payload) {
		Ok(m) => m,
		Err(e) => {
			warn!(peer = %address, error = %e, payload_len = payload.len(), "failed to parse headers2 message");
			return Err(e.context("failed to parse headers2 message"));
		}
	};
	let count = msg.headers().len();

	// Clear pending request tracker and mark peer as v2-capable
	if let Some(mut node) = node_manager.nodes.get_mut(address) {
		node.pending_getheaders = None;
		node.v2_support = Some(true);
	}

	if count == 0 {
		return Ok(());
	}

	let headers = msg.into_headers();

	let in_ibd = node_manager.is_in_ibd();
	#[allow(clippy::cast_possible_truncation)] // Unix timestamp fits u32 until 2106
	let adjusted_time = unix_now() as u32;

	let start = tokio::time::Instant::now();
	let (batch, locator, need_reorg) = {
		let mut store = node_manager.header_store.write();
		let result = store.validate_and_commit_with_time(&headers, adjusted_time);
		let elapsed_ms = start.elapsed().as_millis();

		let (batch, need_reorg) = match result {
			Ok(b) => (b, false),
			Err(e) => {
				if in_ibd {
					warn!(peer = %address, error = %e, elapsed_ms, "headers2 batch validation failed during IBD");
					return Ok(());
				}

				let mut need_reorg = false;
				let mut accepted = 0u32;
				for header in &headers {
					match store.accept_header_with_time(header.clone(), adjusted_time) {
						Ok(AcceptResult::NeedReorg) => {
							need_reorg = true;
							accepted = accepted.saturating_add(1);
						}
						Ok(AcceptResult::Accepted) => {
							accepted = accepted.saturating_add(1);
						}
						Ok(AcceptResult::AlreadyKnown) => {}
						Err(accept_err) => {
							debug!(
								peer = %address,
								error = %accept_err,
								"accept_header rejected individual v2 header"
							);
						}
					}
				}

				if accepted > 0 {
					info!(
						peer = %address,
						accepted,
						elapsed_ms,
						"accepted v2 fork headers individually"
					);
				} else {
					warn!(peer = %address, error = %e, "failed to add v2 headers, ignoring batch");
				}

				(Vec::new(), need_reorg)
			}
		};

		let batch_looks_full = count == MAX_HEADERS_V2_PER_MSG;
		let locator = if batch_looks_full && !batch.is_empty() {
			Some(store.build_locator())
		} else {
			None
		};

		let tip_height = store.height();
		drop(store);

		if !batch.is_empty() {
			info!(
				received = count,
				added = batch.len(),
				tip = tip_height,
				elapsed_ms = start.elapsed().as_millis(),
				peer = %address,
				"processed v2 headers"
			);
		}

		(batch, locator, need_reorg)
	};

	if !batch.is_empty() {
		node_manager.refresh_chain_cache();
	}

	#[allow(clippy::cast_possible_wrap)] // chain height fits in i32 for the foreseeable chain
	let tip = node_manager.chain_height() as i32;
	if let Some(mut node) = node_manager.nodes.get_mut(address)
		&& tip > node.height
	{
		node.height = tip;
	}

	if let Some(locator) = locator {
		let excluded = node_manager
			.nodes
			.get(address)
			.is_some_and(|n| n.timeout_strikes >= MAX_TIMEOUT_STRIKES);

		if !excluded {
			let getheaders = MessageGetHeaders::new(locator, Hash256::ZERO);
			tcp_writer
				.send_message("getheaders", &getheaders.to_bytes())
				.await
				.context("failed to send follow-up getheaders after headers2")?;

			if let Some(mut node) = node_manager.nodes.get_mut(address) {
				node.pending_getheaders = Some(tokio::time::Instant::now());
			}

			debug!(peer = %address, "requesting more headers after headers2");
		}
	}

	// Persist atomically outside the write lock so readers aren't blocked
	if !batch.is_empty() {
		let persist_result = node_manager.header_store.read().persist_and_activate_batch(&batch);
		if let Err(e) = persist_result {
			error!(peer = %address, error = %e, "failed to persist v2 headers to disk");
		}
	}

	if need_reorg {
		let nm = Arc::clone(node_manager);
		if let Err(e) = tokio::task::spawn_blocking(move || nm.try_activate_best_chain()).await {
			error!(error = %e, "reorg task panicked");
		}
	}

	Ok(())
}
