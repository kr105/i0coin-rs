// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::Context;
use tokio::sync::{broadcast, mpsc, watch};
use tracing::{debug, error, info, warn};

use crate::chainstate::ChainState;
use crate::consensus::ConsensusProfile;
use crate::miner::MinedBlock;
use crate::network::message_inv::{InvItem, InvType, MessageInv};
use crate::network::{SharedTcpWriter, SharedTcpWriterExt};
use crate::nodes::{MAX_TIMEOUT_STRIKES, NodeManager};
use crate::storage::block_store::BlockStore;
use crate::types::block::Block;
use crate::types::hash::Hash256;

/// Maximum blocks in flight across all peers
const WINDOW_SIZE: usize = 512;

/// Maximum blocks in flight per individual peer
const PER_PEER_LIMIT: usize = 48;

/// How long before a request is considered stale and reassigned
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// How often to scan for timed-out requests when blocks are in flight
const SCAN_INTERVAL: Duration = Duration::from_secs(5);

/// How often to poll when idle (waiting for headers to sync)
const IDLE_POLL: Duration = Duration::from_secs(1);

/// Flush block store to disk every N stored blocks
const FLUSH_INTERVAL: u32 = 1000;

/// Flush chainstate to disk every N stored blocks during IBD
const CHAINSTATE_FLUSH_INTERVAL: u32 = 5_000;

/// Log block download progress every N stored blocks
const PROGRESS_LOG_INTERVAL: u32 = 100;

/// How many heights to fetch from the header store per batch during
/// `fill_window` scanning. Larger means fewer `RwLock` acquires when
/// skipping past already-stored blocks
const SCAN_BATCH_SIZE: u32 = 4096;

/// Only refill the window when at least this many slots are free.
/// Prevents micro-batches (getdata count=1) by accumulating free slots
/// before issuing requests, producing larger batches per peer
const REFILL_THRESHOLD: usize = WINDOW_SIZE / 4;

/// Shorter timeout for the gap block (at `next_connect_height`) since
/// it blocks all chainstate progress
const GAP_TIMEOUT: Duration = Duration::from_secs(4);

/// When pending blocks exceed this count, stop requesting new blocks
/// and focus entirely on the gap block
const PENDING_PRESSURE: usize = WINDOW_SIZE / 2;

/// Maximum total bytes buffered in `pending_blocks` (512 MB)
const PENDING_BYTES_BUDGET: usize = 512 * 1024 * 1024;

/// Sliding-window block download manager
///
/// Requests blocks by hash from connected peers, validates merkle roots,
/// and writes raw block data to flat files on disk.
///
/// Performance design:
/// - Batch header lookups via `hashes_in_range` (one `RwLock` acquire per fill)
/// - Refill threshold prevents micro-batches (waits for 25% window free)
pub struct BlockDownloadManager {
	node_manager: Arc<NodeManager>,
	block_store: Arc<BlockStore>,
	chainstate: Arc<ChainState>,
	/// Consensus rules for block validation
	profile: Arc<ConsensusProfile>,
	/// Shared mempool for removing confirmed transactions
	mempool: Arc<tokio::sync::RwLock<crate::mempool::Mempool>>,
	block_rx: mpsc::Receiver<(Hash256, Vec<u8>)>,
	/// Receives locally mined blocks for connection and storage
	mined_rx: mpsc::Receiver<MinedBlock>,
	/// Receives peer disconnect notifications for immediate in-flight expiry
	disconnect_rx: mpsc::UnboundedReceiver<IpAddr>,
	/// Receives reorg notifications (new tip height) to reset download state
	reorg_rx: mpsc::UnboundedReceiver<u32>,
	/// Blocks currently being downloaded, keyed by block hash
	pub in_flight: HashMap<Hash256, InFlightEntry>,
	/// Next chain height to request
	pub next_height: u32,
	/// Blocks waiting to be connected in order, keyed by height
	pub pending_blocks: BTreeMap<u32, (Hash256, Block, Vec<u8>)>,
	/// Next height that needs to be connected to the chainstate
	pub next_connect_height: u32,
	/// Last peer that failed to deliver the gap block (for rotation)
	pub last_gap_peer: Option<IpAddr>,
	/// Blocks stored since last flush
	blocks_since_flush: u32,
	/// Blocks connected since last chainstate flush
	blocks_since_cs_flush: u32,
	/// Blocks stored since last progress log
	blocks_since_progress_log: u32,
	/// Channel to announce newly connected tip blocks for relay to peers
	block_announce_tx: broadcast::Sender<Hash256>,
	/// Sends the current chainstate tip height for miner coordination
	tip_height_tx: watch::Sender<u32>,
	/// Channel to notify the wallet of block connect/disconnect events
	wallet_tx: Option<tokio::sync::mpsc::UnboundedSender<crate::wallet::WalletNotification>>,
	/// In-memory set of block hashes stored since last flush.
	/// After flush, these hashes are in the redb index and `has_block()`
	/// finds them there, so the set is cleared to bound memory usage
	stored_hashes: HashSet<Hash256>,
	/// Cached count of all stored blocks (this session + previous, avoids per-block redb reads)
	stored_count: u32,
	/// When the download manager was created (for IBD timing)
	ibd_start: Instant,
	/// Snapshot for rolling bps calculation
	bps_snapshot: (Instant, u32),
	/// Peak `pending_blocks` size observed
	peak_pending: usize,
	/// Whether IBD completion has been logged
	ibd_complete_logged: bool,
	/// Blocks at or below this height skip contextual validation (MTP, BIP34)
	last_checkpoint_height: u32,
	/// Last tip hash sent to the block relay channel
	last_announced: Option<Hash256>,
	/// Shutdown flag checked in sync-heavy loops
	shutdown: Arc<AtomicBool>,
	/// Total bytes currently buffered in `pending_blocks`
	pending_bytes: usize,
}

/// Tracks a single in-flight block request
pub struct InFlightEntry {
	/// Peer that was sent the getdata
	pub peer: IpAddr,
	/// When the request was sent
	pub requested_at: Instant,
	/// Chain height of the requested block
	pub height: u32,
}

impl BlockDownloadManager {
	/// Creates a new download manager starting from height 1
	///
	/// Initializes `next_connect_height` from the chainstate tip so
	/// already-connected blocks are not re-processed
	#[allow(clippy::too_many_arguments)] // constructor receives pre-built channels and shared state, no benefit from a builder
	pub fn new(
		node_manager: Arc<NodeManager>,
		block_store: Arc<BlockStore>,
		block_rx: mpsc::Receiver<(Hash256, Vec<u8>)>,
		mined_rx: mpsc::Receiver<MinedBlock>,
		disconnect_rx: mpsc::UnboundedReceiver<IpAddr>,
		reorg_rx: mpsc::UnboundedReceiver<u32>,
		chainstate: Arc<ChainState>,
		mempool: Arc<tokio::sync::RwLock<crate::mempool::Mempool>>,
		block_announce_tx: broadcast::Sender<Hash256>,
		tip_height_tx: watch::Sender<u32>,
		profile: Arc<ConsensusProfile>,
		wallet_tx: Option<tokio::sync::mpsc::UnboundedSender<crate::wallet::WalletNotification>>,
		last_checkpoint_height: u32,
		shutdown: Arc<AtomicBool>,
	) -> Self {
		let stored_count = match block_store.indexed_count() {
			Ok(count) => {
				#[allow(clippy::cast_possible_truncation)] // block count fits u32
				let c = count as u32;
				c
			}
			Err(e) => {
				warn!(error = %e, "failed to count indexed blocks, assuming 0");
				0
			}
		};
		node_manager.set_block_height(stored_count);

		// Start connecting from one past the chainstate tip (tip=0 means empty, start at 1)
		let cs_height = chainstate.tip_height();
		let next_connect_height = cs_height.saturating_add(1);

		info!(
			stored_blocks = stored_count,
			chainstate_tip_height = cs_height,
			next_connect_height,
			"BlockDownloadManager initialized"
		);

		Self {
			node_manager,
			block_store,
			chainstate,
			profile,
			mempool,
			block_rx,
			mined_rx,
			disconnect_rx,
			reorg_rx,
			in_flight: HashMap::new(),
			next_height: next_connect_height,
			pending_blocks: BTreeMap::new(),
			next_connect_height,
			last_gap_peer: None,
			blocks_since_flush: 0,
			blocks_since_cs_flush: 0,
			blocks_since_progress_log: 0,
			block_announce_tx,
			tip_height_tx,
			wallet_tx,
			stored_hashes: HashSet::new(),
			stored_count,
			ibd_start: Instant::now(),
			bps_snapshot: (Instant::now(), stored_count),
			peak_pending: 0,
			ibd_complete_logged: false,
			last_checkpoint_height,
			last_announced: None,
			shutdown,
			pending_bytes: 0,
		}
	}

	/// Checks if a block is already stored (session cache then disk fallback)
	fn is_block_stored(&self, hash: &Hash256) -> bool {
		self.stored_hashes.contains(hash) || self.block_store.has_block(hash)
	}

	/// Connects stored-but-unconnected blocks from disk to the chainstate
	///
	/// On restart the block store may be ahead of the chainstate. Instead
	/// of re-downloading those blocks from peers, reads them from the flat
	/// files and connects them in order
	fn catch_up_chainstate(&mut self) {
		// Small batches to bound memory: each Block is loaded from disk
		// and kept in RAM until connect_blocks commits the batch
		const CATCHUP_BATCH: u32 = 128;

		let chain_height = self.node_manager.chain_height();
		let mut connected: u32 = 0;

		'outer: while self.next_connect_height <= chain_height && !self.shutdown.load(Ordering::Relaxed) {
			let range_end = self
				.next_connect_height
				.saturating_add(CATCHUP_BATCH)
				.min(chain_height.saturating_add(1));
			let height_hashes = self
				.node_manager
				.header_store
				.read()
				.hashes_in_range(self.next_connect_height, range_end);

			if height_hashes.is_empty() {
				break;
			}

			// Collect a batch of stored blocks for batch connection
			let mut batch: Vec<(u32, Hash256, Block)> = Vec::new();

			for (height, hash) in &height_hashes {
				if !self.is_block_stored(hash) {
					break;
				}

				let raw_bytes = match self.block_store.load_block(hash) {
					Ok(bytes) => bytes,
					Err(e) => {
						error!(block = %hash, height, error = %e, "failed to load block from store for chainstate catch-up");
						break;
					}
				};

				let block =
					match Block::from_bytes_and_validate_at_height(&raw_bytes, *height, self.profile.fork_height) {
						Ok(b) => b,
						Err(e) => {
							error!(block = %hash, height, error = %e, "failed to parse stored block for chainstate catch-up");
							break;
						}
					};

				batch.push((*height, *hash, block));
			}

			if batch.is_empty() {
				break 'outer;
			}

			let batch_refs: Vec<(&Block, u32, &Hash256)> =
				batch.iter().map(|(h, hash, block)| (block, *h, hash)).collect();

			if let Err(e) = self.chainstate.connect_blocks(&batch_refs) {
				error!(
					height = self.next_connect_height,
					batch_size = batch_refs.len(),
					error = %e,
					"failed to connect batch during chainstate catch-up"
				);
				break 'outer;
			}

			for (height, _hash, block) in &batch {
				self.notify_wallet(crate::wallet::WalletNotification::BlockConnected {
					block: Box::new(block.clone()),
					height: *height,
				});
				self.next_connect_height = height.saturating_add(1);
			}

			#[allow(clippy::cast_possible_truncation)] // batch len fits u32
			{
				connected = connected.saturating_add(batch.len() as u32);
			}

			self.node_manager
				.set_block_height(self.next_connect_height.saturating_sub(1));

			if connected.is_multiple_of(FLUSH_INTERVAL) {
				self.flush_store();
				info!(
					connected,
					tip = self.next_connect_height.saturating_sub(1),
					"chainstate catch-up in progress"
				);
			}
		}

		if connected > 0 {
			self.flush_store();
			let tip = self.next_connect_height.saturating_sub(1);
			let _ = self.tip_height_tx.send(tip);
			info!(connected, tip_height = tip, "chainstate catch-up from disk complete");
		}
	}

	/// Main download loop
	///
	/// Continuously fills the request window, drains all available blocks
	/// from the channel, and scans for timed-out requests until the
	/// channel is closed
	pub async fn run(&mut self) {
		self.chainstate.set_ibd(true);
		self.block_store.set_ibd(true);
		self.catch_up_chainstate();

		let mut was_caught_up = false;

		loop {
			if self.shutdown.load(Ordering::Relaxed) {
				self.flush_store();
				self.flush_chainstate();
				info!("download manager shutting down");
				break;
			}

			// 1. Timeout scan first -- clear stale entries before requesting new ones
			self.handle_timeout_scan();

			// 2. Fill window (gap block always, rest if threshold met)
			self.fill_window().await;

			// 3. Check caught-up transition
			let caught_up = self.is_caught_up();
			if caught_up {
				self.chainstate.set_ibd(false);
				self.block_store.set_ibd(false);
				if !was_caught_up {
					self.flush_store();
					self.flush_chainstate();
					let tip = self.next_connect_height.saturating_sub(1);
					let _ = self.tip_height_tx.send(tip);
					info!(height = tip, "Block download caught up to header tip");
				}
			}
			was_caught_up = caught_up;

			// 4. Wait for next event
			let sleep_duration = if self.in_flight.is_empty() {
				IDLE_POLL
			} else {
				SCAN_INTERVAL
			};

			tokio::select! {
				result = self.block_rx.recv() => {
					let Some((hash, raw_bytes)) = result else {
						self.flush_store();
						self.flush_chainstate();
						info!("block channel closed, shutting down download manager");
						break;
					};
					self.handle_received_block(hash, raw_bytes);

					// Drain all remaining buffered blocks
					while let Ok((hash, raw_bytes)) = self.block_rx.try_recv() {
						self.handle_received_block(hash, raw_bytes);
					}

					// Batch-connect all pending blocks accumulated during the burst
					self.drain_pending();
					self.try_announce_tip();
				}
				Some(mined) = self.mined_rx.recv() => {
					self.handle_mined_block(mined);
				}
				Some(peer) = self.disconnect_rx.recv() => {
					self.handle_peer_disconnect(peer);
				}
				Some(new_tip_height) = self.reorg_rx.recv() => {
					self.handle_reorg(new_tip_height);
				}
				() = tokio::time::sleep(sleep_duration) => {
					// Force-drain any deferred pending blocks that didn't
					// reach the batch threshold before the timer fired
					self.drain_pending_force();
					self.try_announce_tip();
					if self.blocks_since_flush > 0 {
						self.flush_store();
						// During normal operation, also make chainstate durable
						if !self.chainstate.is_ibd() {
							self.flush_chainstate();
						}
					}
				}
			}

			// 5. Drain disconnect + reorg channels to prevent starvation when
			// continuous block arrivals win the select every iteration
			while let Ok(peer) = self.disconnect_rx.try_recv() {
				self.handle_peer_disconnect(peer);
			}
			while let Ok(new_tip_height) = self.reorg_rx.try_recv() {
				self.handle_reorg(new_tip_height);
			}
		}
	}

	/// Returns true when all requested blocks are received and we are past the header tip
	pub fn is_caught_up(&self) -> bool {
		self.in_flight.is_empty() && self.next_height > self.node_manager.chain_height()
	}

	/// Announces the current tip block to the relay task if caught up
	///
	/// Looks up the tip hash at `next_connect_height - 1` from the header
	/// store. Only sends if `is_caught_up()` returns true. Called after
	/// `drain_pending` in the Equal branch of `handle_received_block`
	pub fn try_announce_tip(&mut self) {
		if !self.is_caught_up() {
			return;
		}

		let tip_height = self.next_connect_height.saturating_sub(1);
		let tip_hash = self.node_manager.header_store.read().hash_at_height(tip_height);

		let Some(hash) = tip_hash else {
			warn!(tip_height, "block announcement skipped: no hash at tip height");
			return;
		};

		if self.last_announced == Some(hash) {
			return;
		}

		self.last_announced = Some(hash);
		if self.block_announce_tx.send(hash).is_err() {
			debug!(block = %hash, "block announcement channel has no receivers");
		}
	}

	/// Fills empty window slots by requesting blocks from connected peers
	///
	/// Structure:
	/// - Phase 0: Gap block (always, unconditionally, bypasses all thresholds)
	/// - Phase 1: Cap `next_height` relative to `next_connect_height`
	/// - Phase 2: Pending pressure check (stop if too many buffered)
	/// - Phase 3: Normal windowed download with priority-sorted peers
	#[allow(clippy::too_many_lines)] // four sequential phases that share local state
	pub async fn fill_window(&mut self) {
		let writers = self.get_connected_writers();

		// --- Phase 0: Gap block (unconditional, bypasses all thresholds) ---
		self.request_gap_block(&writers).await;

		// --- Phase 1: Cap next_height (always, even if returning early) ---
		#[allow(clippy::cast_possible_truncation)] // WINDOW_SIZE fits u32
		let cap = self.next_connect_height.saturating_add(WINDOW_SIZE as u32);
		if self.next_height > cap {
			self.next_height = cap;
		}

		let chain_height = self.node_manager.chain_height();
		if writers.is_empty() || self.next_height > chain_height {
			return;
		}

		// --- Phase 2: Pending pressure check ---
		if self.pending_blocks.len() >= PENDING_PRESSURE {
			return;
		}

		// --- Phase 3: Normal windowed download with priority-sorted peers ---
		// REFILL_THRESHOLD only applies here (gap block was handled in Phase 0)
		let free_slots = WINDOW_SIZE.saturating_sub(self.in_flight.len());

		// Don't bother refilling for tiny batches -- wait until enough slots
		// are free to produce meaningful getdata messages.
		// Exception: when window is completely empty (startup or after timeout
		// scan clears everything), always fill immediately
		if free_slots < REFILL_THRESHOLD && !self.in_flight.is_empty() {
			return;
		}

		// Collect all requestable (height, hash) pairs
		let mut requestable: Vec<(u32, Hash256)> = Vec::new();

		while requestable.len() < free_slots && self.next_height <= chain_height {
			let range_end = self
				.next_height
				.saturating_add(SCAN_BATCH_SIZE)
				.min(chain_height.saturating_add(1));
			let height_hashes = self
				.node_manager
				.header_store
				.read()
				.hashes_in_range(self.next_height, range_end);

			if height_hashes.is_empty() {
				break;
			}

			let mut made_progress = false;
			for (height, hash) in &height_hashes {
				if requestable.len() >= free_slots {
					break;
				}

				self.next_height = self.next_height.max(height.saturating_add(1));
				made_progress = true;

				// Skip blocks we already have, are in flight, or are pending connection
				if self.is_block_stored(hash)
					|| self.in_flight.contains_key(hash)
					|| self.pending_blocks.contains_key(height)
				{
					continue;
				}

				requestable.push((*height, *hash));
			}

			if !made_progress {
				break;
			}
		}

		if requestable.is_empty() {
			return;
		}

		// Compute how many slots each peer has available
		let mut peer_used: HashMap<IpAddr, usize> = HashMap::new();
		for entry in self.in_flight.values() {
			#[allow(clippy::arithmetic_side_effects)] // bounded by WINDOW_SIZE
			{
				*peer_used.entry(entry.peer).or_insert(0) += 1;
			}
		}

		// Build peer list sorted by (timeout_strikes ASC, available_slots DESC)
		let mut available_peers: Vec<(usize, IpAddr, usize)> = writers
			.iter()
			.enumerate()
			.map(|(i, (ip, _))| {
				let used = peer_used.get(ip).copied().unwrap_or(0);
				let free = PER_PEER_LIMIT.saturating_sub(used);
				(i, *ip, free)
			})
			.filter(|(_, _, free)| *free > 0)
			.collect();

		available_peers.sort_by(|(_, ip_a, slots_a), (_, ip_b, slots_b)| {
			let strikes_a = self.node_manager.nodes.get(ip_a).map_or(0u8, |n| n.timeout_strikes);
			let strikes_b = self.node_manager.nodes.get(ip_b).map_or(0u8, |n| n.timeout_strikes);
			strikes_a.cmp(&strikes_b).then(slots_b.cmp(slots_a))
		});

		// Exclude peers at max strikes (same policy as header requests)
		available_peers.retain(|(_, ip, _)| {
			self.node_manager
				.nodes
				.get(ip)
				.is_some_and(|n| n.timeout_strikes < MAX_TIMEOUT_STRIKES)
		});

		if available_peers.is_empty() {
			debug!("all peers at per-peer limit, pausing fill_window");
			return;
		}

		// Assign contiguous chunks: fill each peer to its limit before moving
		// to the next. A slow peer only blocks its own height range
		let mut peer_requests: HashMap<usize, Vec<InvItem>> = HashMap::new();
		let mut new_entries: Vec<(Hash256, InFlightEntry, usize)> = Vec::new();
		let mut peer_idx = 0;

		let fork_height = self.profile.fork_height;
		let mut assigned_count: usize = 0;
		for (height, hash) in &requestable {
			// Post-fork blocks require a V2-capable peer
			let needs_v2 = *height >= fork_height;

			// Advance to next peer if current one is full or can't serve this block
			#[allow(clippy::indexing_slicing)] // peer_idx < len checked by condition
			while peer_idx < available_peers.len() && {
				let (_, ip, slots) = &available_peers[peer_idx];
				let peer_is_v2 = self
					.node_manager
					.nodes
					.get(ip)
					.is_some_and(|n| n.v2_support == Some(true));
				*slots == 0 || (needs_v2 && !peer_is_v2)
			} {
				peer_idx = peer_idx.saturating_add(1);
			}
			if peer_idx >= available_peers.len() {
				break;
			}

			assigned_count = assigned_count.saturating_add(1);

			// available_peers[peer_idx] is valid (checked above)
			#[allow(clippy::indexing_slicing)]
			let (widx, peer_ip, ref mut remaining) = available_peers[peer_idx];

			peer_requests.entry(widx).or_default().push(InvItem {
				inv_type: InvType::Block,
				hash: *hash,
			});

			new_entries.push((
				*hash,
				InFlightEntry {
					peer: peer_ip,
					requested_at: Instant::now(),
					height: *height,
				},
				widx,
			));

			#[allow(clippy::arithmetic_side_effects)] // remaining > 0 checked by while loop
			{
				*remaining -= 1;
			}
		}

		// If peers were exhausted before all requestable items were assigned,
		// rewind next_height so unassigned heights get re-scanned next call
		if assigned_count < requestable.len() {
			// requestable is sorted by height; the first unassigned item is at assigned_count
			#[allow(clippy::indexing_slicing)] // assigned_count < len checked above
			let first_unassigned_height = requestable[assigned_count].0;
			self.next_height = self.next_height.min(first_unassigned_height);
		}

		if new_entries.is_empty() {
			return;
		}

		// Send getdata messages (one per peer)
		let mut failed_min_height: Option<u32> = None;

		for (widx, items) in &peer_requests {
			// widx comes from enumerate() on writers above
			#[allow(clippy::indexing_slicing)]
			let (peer_ip, ref writer) = writers[*widx];

			let count = items.len();
			let msg = MessageInv::new(items.clone());
			if let Err(e) = writer
				.send_message("getdata", &msg.to_bytes())
				.await
				.context("failed to send batched getdata")
			{
				warn!(peer = %peer_ip, count, error = %e, "failed to send batched getdata");
				// Track minimum height of dropped entries so we can re-request them
				for entry in new_entries.iter().filter(|(_, _, w)| *w == *widx) {
					let h = entry.1.height;
					failed_min_height = Some(failed_min_height.map_or(h, |m: u32| m.min(h)));
				}
				new_entries.retain(|(_h, _e, w)| *w != *widx);
				continue;
			}

			debug!(peer = %peer_ip, count, "sent batched getdata");
		}

		// Commit successful entries to in_flight
		for (hash, entry, _widx) in new_entries {
			self.in_flight.insert(hash, entry);
		}

		// Re-request blocks whose getdata send failed
		if let Some(min_height) = failed_min_height {
			self.schedule_redownload(min_height);
		}
	}

	/// Requests the gap block (at `next_connect_height`) from the best available peer
	///
	/// The gap block blocks all chainstate progress, so it bypasses every
	/// threshold and is always requested first. When `last_gap_peer` is set
	/// (previous gap attempt timed out), a secondary fire-and-forget request
	/// is sent to a different peer for redundancy
	async fn request_gap_block(&mut self, writers: &[(IpAddr, SharedTcpWriter)]) {
		if writers.is_empty() {
			return;
		}

		let gap_hash = self
			.node_manager
			.header_store
			.read()
			.hash_at_height(self.next_connect_height);

		let Some(gap_hash) = gap_hash else {
			return;
		};

		// Skip if already in flight, stored, or pending
		if self.in_flight.contains_key(&gap_hash)
			|| self.is_block_stored(&gap_hash)
			|| self.pending_blocks.contains_key(&self.next_connect_height)
		{
			return;
		}

		let needs_v2 = self.next_connect_height >= self.profile.fork_height;

		let Some((primary_idx, primary_ip)) = self.pick_gap_peer(writers, needs_v2) else {
			return;
		};

		// Build the getdata message
		let msg = MessageInv::new(vec![InvItem {
			inv_type: InvType::Block,
			hash: gap_hash,
		}]);
		let msg_bytes = msg.to_bytes();

		// Send primary request
		#[allow(clippy::indexing_slicing)] // primary_idx comes from pick_gap_peer iterating writers
		let (_, ref writer) = writers[primary_idx];
		if let Err(e) = writer.send_message("getdata", &msg_bytes).await {
			warn!(
				peer = %primary_ip,
				height = self.next_connect_height,
				error = %e,
				"failed to send gap block request"
			);
			return;
		}

		// Register the primary request in in_flight
		self.in_flight.insert(
			gap_hash,
			InFlightEntry {
				peer: primary_ip,
				requested_at: Instant::now(),
				height: self.next_connect_height,
			},
		);

		debug!(
			peer = %primary_ip,
			height = self.next_connect_height,
			block = %gap_hash,
			"sent gap block request"
		);

		// If last_gap_peer is set (previous attempt timed out), send a
		// secondary fire-and-forget request to a different peer for redundancy
		if self.last_gap_peer.is_some() {
			// Temporarily set last_gap_peer to primary so pick_gap_peer
			// returns a different peer
			let saved = self.last_gap_peer;
			self.last_gap_peer = Some(primary_ip);

			if let Some((secondary_idx, secondary_ip)) = self.pick_gap_peer(writers, needs_v2)
				&& secondary_ip != primary_ip
			{
				#[allow(clippy::indexing_slicing)] // secondary_idx from pick_gap_peer
				let (_, ref sec_writer) = writers[secondary_idx];
				// Fire-and-forget: no in_flight entry for the secondary
				if let Err(e) = sec_writer.send_message("getdata", &msg_bytes).await {
					debug!(
						peer = %secondary_ip,
						height = self.next_connect_height,
						error = %e,
						"failed to send secondary gap block request"
					);
				} else {
					debug!(
						peer = %secondary_ip,
						height = self.next_connect_height,
						"sent secondary gap block request"
					);
				}
			}

			self.last_gap_peer = saved;
		}
	}

	/// Picks the best peer for the gap block request
	///
	/// Returns the writer index and IP of the lowest-strike peer that
	/// is not `last_gap_peer`. Falls back to `last_gap_peer` if it's
	/// the only option. When `needs_v2` is true, only considers peers
	/// with confirmed V2 support
	pub fn pick_gap_peer(&self, writers: &[(IpAddr, SharedTcpWriter)], needs_v2: bool) -> Option<(usize, IpAddr)> {
		let mut best: Option<(usize, IpAddr, u8)> = None;
		let mut fallback: Option<(usize, IpAddr)> = None;

		for (i, (ip, _)) in writers.iter().enumerate() {
			let (strikes, is_v2) = self
				.node_manager
				.nodes
				.get(ip)
				.map_or((u8::MAX, false), |n| (n.timeout_strikes, n.v2_support == Some(true)));

			// Skip peers at max strikes (same policy as header requests)
			if strikes >= MAX_TIMEOUT_STRIKES {
				continue;
			}

			if needs_v2 && !is_v2 {
				continue;
			}

			if Some(*ip) == self.last_gap_peer {
				fallback = Some((i, *ip));
				continue;
			}

			if best.is_none() || strikes < best.as_ref().map_or(u8::MAX, |b| b.2) {
				best = Some((i, *ip, strikes));
			}
		}

		best.map(|(i, ip, _)| (i, ip)).or(fallback)
	}

	/// Processes a received block: validates structure, context, and stores to disk
	///
	/// On any validation or connection failure the block is scheduled for
	/// re-download from a different peer via `schedule_redownload`
	#[allow(clippy::too_many_lines)] // sequential validation stages with error handling at each step
	#[allow(clippy::needless_pass_by_value)] // takes ownership to avoid a .to_vec() copy at the call site
	fn handle_received_block(&mut self, hash: Hash256, raw_bytes: Vec<u8>) {
		let Some(entry) = self.in_flight.remove(&hash) else {
			debug!(block = %hash, "received block not in flight, ignoring");
			return;
		};

		// Parse and validate merkle root
		let block = match Block::from_bytes_and_validate_at_height(&raw_bytes, entry.height, self.profile.fork_height) {
			Ok(block) => block,
			Err(e) => {
				self.node_manager
					.record_misbehavior(&entry.peer, "invalid block payload");
				warn!(
					block = %hash,
					height = entry.height,
					peer = %entry.peer,
					error = %e,
					"block parsing/merkle validation failed, will re-request"
				);
				self.schedule_redownload(entry.height);
				return;
			}
		};

		// Structural validation (coinbase, weight, tx checks)
		if let Err(e) = self.profile.block_rules.check_block(&block) {
			self.node_manager
				.record_misbehavior(&entry.peer, "block failed structural validation");
			warn!(
				block = %hash,
				height = entry.height,
				peer = %entry.peer,
				error = %e,
				"block structural validation failed, will re-request"
			);
			self.schedule_redownload(entry.height);
			return;
		}

		// Contextual validation (timestamp, BIP34, subsidy).
		// Skip for blocks at or below the last checkpoint -- they are
		// already trusted by PoW and the MTP lookups are expensive
		// during IBD due to header cache contention
		if entry.height > 0 && entry.height > self.last_checkpoint_height {
			let mtp = {
				let headers = self.node_manager.header_store.read();
				headers.median_time_past_for_head(block.header.prev_hash())
			};

			let Some(mtp) = mtp else {
				warn!(
					block = %hash,
					height = entry.height,
					"could not compute MTP for contextual validation, will re-request"
				);
				self.schedule_redownload(entry.height);
				return;
			};

			// Use system time as adjusted time (peer-based offset is a future refinement)
			let adjusted_time = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
				Ok(d) => {
					#[allow(clippy::cast_possible_truncation)] // Unix timestamp fits u32 until 2106
					let secs = d.as_secs() as u32;
					secs
				}
				Err(e) => {
					warn!(error = %e, "system clock is before Unix epoch, will re-request");
					self.schedule_redownload(entry.height);
					return;
				}
			};

			if let Err(e) = self
				.profile
				.block_rules
				.check_block_context(&block, entry.height, mtp, adjusted_time)
			{
				self.node_manager
					.record_misbehavior(&entry.peer, "block failed contextual validation");
				warn!(
					block = %hash,
					height = entry.height,
					peer = %entry.peer,
					error = %e,
					"block contextual validation failed, will re-request"
				);
				self.schedule_redownload(entry.height);
				return;
			}
		}

		// Buffer block for batch connection in drain_pending
		match entry.height.cmp(&self.next_connect_height) {
			std::cmp::Ordering::Equal | std::cmp::Ordering::Greater => {
				if self.pending_blocks.len() >= WINDOW_SIZE
					|| self.pending_bytes.saturating_add(raw_bytes.len()) > PENDING_BYTES_BUDGET
				{
					debug!(
						height = entry.height,
						pending = self.pending_blocks.len(),
						pending_bytes = self.pending_bytes,
						"pending full or byte budget exceeded, discarding block"
					);
					self.schedule_redownload(entry.height);
					return;
				}
				self.pending_bytes = self.pending_bytes.saturating_add(raw_bytes.len());
				self.pending_blocks.insert(entry.height, (hash, block, raw_bytes));
			}
			std::cmp::Ordering::Less => {
				self.store_block_data(&hash, &raw_bytes, entry.height);
			}
		}
	}

	/// Processes a locally mined block: inserts header, connects, and stores
	///
	/// Unlike peer-received blocks, mined blocks skip validation (the miner
	/// assembled them) and don't need to be in `in_flight`. The header is
	/// inserted into the header store first since `drain_pending` and
	/// `try_announce_tip` expect it to be there
	fn handle_mined_block(&mut self, mined: MinedBlock) {
		// Insert header so difficulty lookups and block announcements work
		{
			let mut headers = self.node_manager.header_store.write();
			#[allow(clippy::cast_possible_truncation)] // Unix timestamp fits u32 until 2106
			let adjusted_time = crate::utils::unix_now() as u32;
			if let Err(e) = headers.accept_header_with_time(mined.block.header.clone(), adjusted_time) {
				warn!(
					height = mined.height,
					hash = %mined.hash,
					error = %e,
					"failed to insert mined header (may already exist)"
				);
			}
		}
		self.node_manager.refresh_chain_cache();

		match mined.height.cmp(&self.next_connect_height) {
			std::cmp::Ordering::Equal | std::cmp::Ordering::Greater => {
				self.pending_blocks
					.insert(mined.height, (mined.hash, mined.block, mined.raw_bytes));
				self.drain_pending();
				self.try_announce_tip();
			}
			std::cmp::Ordering::Less => {
				self.store_block_data(&mined.hash, &mined.raw_bytes, mined.height);
			}
		}
	}

	/// Resets `next_height` so `fill_window` will re-request a failed block
	///
	/// The block was removed from `in_flight` but never stored. Without
	/// this, `next_height` has already advanced past it and the block
	/// would never be requested again
	fn schedule_redownload(&mut self, height: u32) {
		self.next_height = self.next_height.min(height);
	}

	/// Sends a wallet notification if the wallet channel is configured
	fn notify_wallet(&self, notification: crate::wallet::WalletNotification) {
		if let Some(tx) = &self.wallet_tx
			&& tx.send(notification).is_err()
		{
			debug!("wallet notification channel closed");
		}
	}

	/// Drains buffered pending blocks, deferring small batches during IBD
	///
	/// While blocks are still in flight, waits until at least
	/// `PER_PEER_LIMIT` consecutive blocks are ready, converting many
	/// single-block redb commits into fewer large-batch commits
	fn drain_pending(&mut self) {
		self.drain_pending_inner(false);
	}

	/// Unconditionally drains all consecutive pending blocks
	///
	/// Used by the timer branch to flush deferred blocks that never
	/// reached the batch threshold
	fn drain_pending_force(&mut self) {
		self.drain_pending_inner(true);
	}

	/// Inner drain logic shared by `drain_pending` and `drain_pending_force`
	fn drain_pending_inner(&mut self, force: bool) {
		let drain_start = Instant::now();

		// Collect a consecutive run of blocks for batch connection
		let mut batch_heights: Vec<u32> = Vec::new();
		let mut h = self.next_connect_height;
		while self.pending_blocks.contains_key(&h) {
			batch_heights.push(h);
			h = h.saturating_add(1);
		}

		if batch_heights.is_empty() {
			return;
		}

		// During IBD, defer small batches while more blocks are expected.
		// This turns many drained=1 commits into fewer large-batch commits.
		// Always drain immediately when nothing is in flight (no more blocks coming)
		if !force && batch_heights.len() < PER_PEER_LIMIT && !self.in_flight.is_empty() {
			return;
		}

		// Build the slice of (block, height, hash) refs for connect_blocks
		let batch_refs: Vec<(&Block, u32, &Hash256)> = batch_heights
			.iter()
			.map(|height| {
				#[allow(clippy::indexing_slicing)] // height was collected from contains_key above
				let (hash, block, _) = &self.pending_blocks[height];
				(block, *height, hash)
			})
			.collect();

		if let Err(e) = self.chainstate.connect_blocks(&batch_refs) {
			warn!(
				height = self.next_connect_height,
				batch_size = batch_refs.len(),
				error = %e,
				"failed to connect block batch, will retry next iteration"
			);
			return;
		}

		// Batch connected -- do per-block bookkeeping
		#[allow(clippy::cast_possible_truncation)] // batch size fits u32
		let drained = batch_heights.len() as u32;
		for height in &batch_heights {
			let Some((hash, block, raw_bytes)) = self.pending_blocks.remove(height) else {
				continue;
			};
			self.pending_bytes = self.pending_bytes.saturating_sub(raw_bytes.len());

			#[allow(clippy::cast_possible_truncation)] // transaction count won't exceed u32
			self.node_manager
				.record_block_connected(block.transactions.len() as u32);

			if let Ok(mut pool) = self.mempool.try_write() {
				pool.remove_block_txs(&block);
			}

			self.store_block_data(&hash, &raw_bytes, *height);
			self.next_connect_height = height.saturating_add(1);
			self.last_gap_peer = None;
			let _ = self.tip_height_tx.send(*height);
			self.notify_wallet(crate::wallet::WalletNotification::BlockConnected {
				block: Box::new(block),
				height: *height,
			});
		}

		// Periodically compact the chainstate WAL during IBD
		self.blocks_since_cs_flush = self.blocks_since_cs_flush.saturating_add(drained);
		if self.chainstate.is_ibd() && self.blocks_since_cs_flush >= CHAINSTATE_FLUSH_INTERVAL {
			self.flush_chainstate();
			self.blocks_since_cs_flush = 0;
		}

		let elapsed = drain_start.elapsed();
		let ms = elapsed.as_millis();
		if ms > 100 {
			#[allow(clippy::float_arithmetic)] // stats logging
			let bps = f64::from(drained) / elapsed.as_secs_f64();
			info!(
				drained,
				elapsed_ms = ms,
				blocks_per_sec = format_args!("{bps:.1}"),
				tip = self.next_connect_height.saturating_sub(1),
				remaining_pending = self.pending_blocks.len(),
				"drain_pending"
			);
		}

		self.peak_pending = self.peak_pending.max(self.pending_blocks.len());

		if !self.ibd_complete_logged {
			let header_tip = self.node_manager.chain_height();
			if self.next_connect_height >= header_tip && header_tip > 0 {
				let elapsed = self.ibd_start.elapsed();
				#[allow(clippy::float_arithmetic)] // stats logging, division for blocks/sec
				let bps = f64::from(self.next_connect_height) / elapsed.as_secs_f64();
				info!(
					blocks = self.next_connect_height,
					elapsed_secs = elapsed.as_secs(),
					blocks_per_sec = format_args!("{bps:.1}"),
					peak_pending = self.peak_pending,
					"initial block download complete"
				);
				self.ibd_complete_logged = true;
			}
		}
	}

	/// Stores raw block data and updates progress counters
	///
	/// Skips the flat file write if the block is already in the store
	fn store_block_data(&mut self, hash: &Hash256, raw_bytes: &[u8], height: u32) {
		if self.is_block_stored(hash) {
			debug!(block = %hash, height, "block already stored, skipping");
			return;
		}

		if let Err(e) = self.block_store.store_block_unchecked(hash, raw_bytes) {
			warn!(
				block = %hash,
				height,
				error = %e,
				"failed to store block"
			);
			return;
		}

		self.stored_hashes.insert(*hash);
		self.blocks_since_flush = self.blocks_since_flush.saturating_add(1);

		// Batch flush: fsync + redb commit every FLUSH_INTERVAL blocks
		if self.blocks_since_flush >= FLUSH_INTERVAL {
			self.flush_store();
		}

		// Report actual stored count (cached, no redb read per block)
		self.stored_count = self.stored_count.saturating_add(1);
		self.node_manager.set_block_height(self.stored_count);

		self.blocks_since_progress_log = self.blocks_since_progress_log.saturating_add(1);
		if self.blocks_since_progress_log >= PROGRESS_LOG_INTERVAL {
			let chain_height = self.node_manager.chain_height();
			let now = Instant::now();
			let (snap_time, snap_count) = self.bps_snapshot;
			let dt = now.duration_since(snap_time).as_secs_f64();
			#[allow(clippy::float_arithmetic)] // stats logging
			let bps = if dt > 0.0 {
				f64::from(self.stored_count.saturating_sub(snap_count)) / dt
			} else {
				0.0
			};
			// Reset snapshot every 10 seconds
			if dt >= 10.0 {
				self.bps_snapshot = (now, self.stored_count);
			}
			info!(
				stored = self.stored_count,
				chain_height,
				in_flight = self.in_flight.len(),
				pending = self.pending_blocks.len(),
				blocks_per_sec = format_args!("{bps:.1}"),
				"block download progress"
			);
			self.node_manager.header_store.read().log_cache_stats();
			self.blocks_since_progress_log = 0;
		}

		debug!(block = %hash, height, "block stored");
	}

	/// Flushes the block store and undo files, then resets the counter
	///
	/// During IBD the chainstate uses `Durability::None` so its WAL grows
	/// large. Flushing it (durable commit that compacts the WAL) is very
	/// expensive with a large UTXO set and would stall the download loop.
	/// The chainstate is flushed only at IBD completion and shutdown via
	/// `flush_chainstate`
	fn flush_store(&mut self) {
		if let Err(e) = self.block_store.flush() {
			warn!(error = %e, "failed to flush block store");
		} else {
			// Flush succeeded -- hashes are now in the redb index,
			// so `has_block()` will find them. Clear to bound memory
			self.stored_hashes.clear();
		}
		if let Err(e) = self.chainstate.fsync_undo() {
			warn!(error = %e, "failed to fsync undo store");
		}
		self.blocks_since_flush = 0;
	}

	/// Flushes the chainstate database for crash safety
	///
	/// Expensive during IBD because it compacts the WAL accumulated from
	/// many `Durability::None` commits. Called at IBD completion, shutdown,
	/// and during normal (non-IBD) operation
	fn flush_chainstate(&self) {
		if let Err(e) = self.chainstate.flush_db() {
			warn!(error = %e, "failed to flush chainstate db");
		}
	}

	/// Expires all in-flight requests for a disconnected peer and resets
	/// `next_height` so those blocks are immediately re-requested from
	/// other peers instead of waiting for the timeout scanner
	pub fn handle_peer_disconnect(&mut self, peer: IpAddr) {
		let mut min_height: Option<u32> = None;
		let mut expired: u32 = 0;

		self.in_flight.retain(|_hash, entry| {
			if entry.peer == peer {
				min_height = Some(min_height.map_or(entry.height, |h: u32| h.min(entry.height)));
				expired = expired.saturating_add(1);
				false
			} else {
				true
			}
		});

		if let Some(min_h) = min_height {
			debug!(
				peer = %peer,
				expired,
				min_height = min_h,
				"expired in-flight blocks for disconnected peer"
			);
			self.schedule_redownload(min_h);
		}
	}

	/// Scans in-flight requests for timeouts and resets `next_height` as needed
	///
	/// Uses `GAP_TIMEOUT` for the gap block (at `next_connect_height`) and
	/// `REQUEST_TIMEOUT` for all other blocks. Sets `last_gap_peer` when
	/// the gap block times out so `fill_window` can rotate to a different peer.
	/// Stale entries are removed and `next_height` is set back to the minimum
	/// timed-out height so `fill_window` will re-request them
	pub fn handle_timeout_scan(&mut self) {
		let now = Instant::now();
		let mut min_stale_height: Option<u32> = None;
		let mut stale_hashes: Vec<Hash256> = Vec::new();
		let mut stale_peers: HashSet<IpAddr> = HashSet::new();

		for (hash, entry) in &self.in_flight {
			let timeout = if entry.height == self.next_connect_height {
				GAP_TIMEOUT
			} else {
				REQUEST_TIMEOUT
			};

			if now.duration_since(entry.requested_at) > timeout {
				if entry.height == self.next_connect_height {
					self.last_gap_peer = Some(entry.peer);
				}
				stale_hashes.push(*hash);
				stale_peers.insert(entry.peer);
				min_stale_height = Some(min_stale_height.map_or(entry.height, |h: u32| h.min(entry.height)));
			}
		}

		for hash in &stale_hashes {
			if let Some(entry) = self.in_flight.remove(hash) {
				warn!(
					block = %hash,
					height = entry.height,
					peer = %entry.peer,
					"block request timed out"
				);
			}
		}

		// One strike per peer per scan pass (same policy as header timeouts)
		for peer in &stale_peers {
			let strikes = self.node_manager.increment_strike(peer);
			if strikes >= MAX_TIMEOUT_STRIKES {
				warn!(
					peer = %peer,
					strikes,
					"peer reached max timeout strikes from block timeouts, excluding from requests"
				);
			}
		}

		// Check if all connected peers are now excluded
		if !stale_peers.is_empty() {
			let all_excluded = self.node_manager.nodes.iter().all(|entry| {
				let node = entry.value();
				!node.state.is_connected() || node.timeout_strikes >= MAX_TIMEOUT_STRIKES
			});
			if all_excluded && self.node_manager.connected_count() > 0 {
				warn!("all connected peers are excluded from block requests");
			}
		}

		if let Some(min_height) = min_stale_height {
			debug!(
				old_next = self.next_height,
				new_next = min_height,
				stale_count = stale_hashes.len(),
				"resetting next_height after timeout scan"
			);
			self.schedule_redownload(min_height);
		}
	}

	/// Resets download state after a chain reorganization
	///
	/// Clears all in-flight requests and pending blocks since they may
	/// reference the old chain. Resets both `next_height` and
	/// `next_connect_height` to resume downloading from the new tip
	pub fn handle_reorg(&mut self, new_tip_height: u32) {
		self.next_connect_height = new_tip_height.saturating_add(1);
		self.next_height = self.next_connect_height;
		self.in_flight.clear();
		self.pending_blocks.clear();
		self.pending_bytes = 0;

		info!(
			new_tip_height,
			next_connect = self.next_connect_height,
			"block download manager reset after reorg"
		);
	}

	/// Collects writers for all currently connected peers
	///
	/// Results are collected without holding `DashMap` locks across the iteration
	fn get_connected_writers(&self) -> Vec<(IpAddr, SharedTcpWriter)> {
		self.node_manager.get_connected_writers()
	}
}
