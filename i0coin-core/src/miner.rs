// SPDX-License-Identifier: Apache-2.0

//! Embedded block miner for v2 blocks
//!
//! Provides block assembly, nonce grinding with BLAKE3 `derive_key` `PoW`,
//! and a tokio task that mines coinbase-only blocks after the v2 fork height

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::Instant;

use tokio::sync::{Notify, mpsc, watch};
use tracing::{debug, error, info, warn};

use crate::chainstate::ChainState;
use crate::consensus::v2::block_rules::encode_script_height;
use crate::consensus::v2::hash::{V2Hasher, pow_base_hasher};
use crate::consensus::v2::subsidy::TAIL_EMISSION;
use crate::consensus::{ConsensusParams, ConsensusProfile, U256, V2_BLOCK_VERSION};
use crate::nodes::NodeManager;
use crate::types::block::{Block, BlockHeader, V2Header, compute_merkle_root};
use crate::types::hash::Hash256;
use crate::types::transaction::{OutPoint, Transaction, TxIn, TxOut, V2Transaction};

/// Number of nonces between cancel flag checks
const CANCEL_CHECK_INTERVAL: u32 = 100_000;

/// Number of nonces between progress logs
const PROGRESS_LOG_INTERVAL: u32 = 10_000_000;

/// Formats a u64 with thousand separators (e.g. 1234567890 -> "1,234,567,890")
#[allow(clippy::arithmetic_side_effects)] // display-only string formatting
pub fn format_u64(n: u64) -> String {
	let s = n.to_string();
	let mut result = String::with_capacity(s.len() + s.len() / 3);
	for (i, c) in s.chars().enumerate() {
		if i > 0 && (s.len() - i).is_multiple_of(3) {
			result.push(',');
		}
		result.push(c);
	}
	result
}

/// Formats a hashrate as a human-readable string (e.g. "4.12 MH/s")
#[allow(clippy::float_arithmetic)] // display-only formatting
pub fn format_hashrate(hps: f64) -> String {
	if hps >= 1_000_000_000.0 {
		format!("{:.2} GH/s", hps / 1_000_000_000.0)
	} else if hps >= 1_000_000.0 {
		format!("{:.2} MH/s", hps / 1_000_000.0)
	} else if hps >= 1_000.0 {
		format!("{:.2} KH/s", hps / 1_000.0)
	} else {
		format!("{hps:.2} H/s")
	}
}

/// Returns current time as unix epoch milliseconds, or 0 on clock error.
/// Used for TUI elapsed time display -- clock adjustments are harmless
#[allow(clippy::cast_possible_truncation)] // millis since epoch fits u64 for centuries
pub fn now_epoch_ms() -> u64 {
	std::time::SystemTime::now()
		.duration_since(std::time::UNIX_EPOCH)
		.map_or(0, |d| d.as_millis() as u64)
}

/// Returns true if the miner should be active given the current tip height
///
/// The miner produces v2 blocks, so it should start when the next block
/// to mine (`tip + 1`) is at or past `fork_height`
pub const fn should_mine_at_tip(tip: u32, fork_height: u32) -> bool {
	tip.saturating_add(1) >= fork_height
}

/// Result of a nonce grinding attempt
#[derive(Debug, PartialEq, Eq)]
pub enum GrindResult {
	/// Valid nonce found (stored in header.core.nonce)
	Found,
	/// Full u32 nonce range exhausted without finding valid hash
	Exhausted,
	/// Grinding was cancelled via the cancel flag
	Cancelled,
}

/// Live mining statistics shared between the miner task and the TUI
///
/// Atomic fields are used for the hot path (hash counting) while
/// mutexes protect rarely-changing data (prev hash, last mined block).
/// All atomics use `Relaxed` ordering since these are display-only
/// statistics where stale reads are harmless
pub struct MinerStats {
	/// True while `grind_nonce` is actively running
	pub is_grinding: AtomicBool,
	/// Height of block being mined (0 when idle)
	pub mining_height: AtomicU32,
	/// Compact difficulty bits for current attempt
	pub difficulty_bits: AtomicU32,
	/// Grind start time as unix epoch milliseconds.
	/// Uses `SystemTime` rather than `Instant` because `Instant` cannot be stored
	/// atomically. Clock adjustments (NTP) could cause minor display glitches
	/// but this is display-only data
	pub grind_start_ms: AtomicU64,
	/// CPU threads used for grinding
	pub thread_count: AtomicU32,
	/// Total hashes in current grind attempt (shared with grind threads)
	pub current_hashes: Arc<AtomicU64>,
	/// Total blocks mined this session
	pub blocks_mined: AtomicU32,
	/// Previous block hash for current attempt
	pub current_prev_hash: std::sync::Mutex<Hash256>,
	/// Recently mined blocks (most recent first, capped at 4)
	pub last_mined: std::sync::Mutex<VecDeque<LastMinedBlock>>,
}

impl MinerStats {
	/// Creates a new `MinerStats` with all fields at zero/default
	pub fn new() -> Self {
		Self {
			is_grinding: AtomicBool::new(false),
			mining_height: AtomicU32::new(0),
			difficulty_bits: AtomicU32::new(0),
			grind_start_ms: AtomicU64::new(0),
			thread_count: AtomicU32::new(0),
			current_hashes: Arc::new(AtomicU64::new(0)),
			blocks_mined: AtomicU32::new(0),
			current_prev_hash: std::sync::Mutex::new(Hash256::ZERO),
			last_mined: std::sync::Mutex::new(VecDeque::new()),
		}
	}
}

impl Default for MinerStats {
	fn default() -> Self {
		Self::new()
	}
}

/// Information about a successfully mined block
pub struct LastMinedBlock {
	/// Block height
	pub height: u32,
	/// Block hash
	pub hash: Hash256,
	/// Nonce that solved the block
	pub nonce: u32,
	/// Time spent grinding in seconds
	pub elapsed_secs: f64,
}

/// A mined block ready for the download manager to connect and store
pub struct MinedBlock {
	/// The fully assembled block with valid nonce
	pub block: Block,
	/// Serialized block bytes
	pub raw_bytes: Vec<u8>,
	/// Block height
	pub height: u32,
	/// Block hash
	pub hash: Hash256,
}

/// Searches for a valid nonce using the specified number of CPU threads
///
/// Spawns `num_threads` threads. Each thread gets a strided slice
/// of the nonce space (thread 0: 0, N, 2N...; thread 1: 1, N+1, 2N+1...).
/// All threads share atomic counters for coordination: `found` signals
/// success, `total_hashes` tracks real progress across all threads.
/// Thread 0 logs progress periodically
#[allow(clippy::too_many_lines)] // setup for pre-computed hasher + thread spawn is sequential, splitting would obscure the flow
pub fn grind_nonce(
	header: &mut V2Header,
	target: &U256,
	keep_running: &Arc<AtomicBool>,
	cancel: &Arc<AtomicBool>,
	total_hashes: &Arc<AtomicU64>,
	num_threads: usize,
) -> GrindResult {
	if !keep_running.load(Ordering::Relaxed) || cancel.load(Ordering::Relaxed) {
		return GrindResult::Cancelled;
	}

	let num_threads = num_threads.max(1);
	// num_threads is caller-controlled and small, fits in u32
	#[allow(clippy::cast_possible_truncation)]
	let stride = num_threads as u32;

	let header_bytes = BlockHeader::V2(header.clone()).to_bytes();

	// Pre-compute the derive_key context hash once instead of per-nonce.
	// blake3::derive_key() re-derives the context key on every call;
	// by creating a Hasher with new_derive_key we do it once and clone
	let base_hasher = pow_base_hasher();

	// Pre-feed the header prefix (bytes before the nonce field at offset 76)
	// so each nonce attempt only needs to clone this state, feed 4 nonce
	// bytes + 176 suffix bytes, and finalize -- saving ~25% of compression work
	let mut prefix_hasher = base_hasher;
	#[allow(clippy::indexing_slicing)] // header is always 256 bytes
	prefix_hasher.update(&header_bytes[..76]);

	#[allow(clippy::indexing_slicing)] // header is always 256 bytes
	let suffix = &header_bytes[80..];

	// Pre-compute target high limb for fast rejection.
	// In little-endian U256, bytes 24..32 are the most significant limb.
	// Most random hashes will fail here, avoiding full U256 construction
	#[allow(clippy::indexing_slicing)] // target serializes to 32 bytes
	let target_high = {
		let target_bytes = target.to_little_endian();
		u64::from_le_bytes([
			target_bytes[24],
			target_bytes[25],
			target_bytes[26],
			target_bytes[27],
			target_bytes[28],
			target_bytes[29],
			target_bytes[30],
			target_bytes[31],
		])
	};

	let found_nonce = AtomicU32::new(0);
	let found = AtomicBool::new(false);
	let start = Instant::now();

	// Thread 0 logs progress every this many local flushes.
	// Each flush is CANCEL_CHECK_INTERVAL hashes, so this controls
	// how many hashes thread 0 does between progress logs
	#[allow(clippy::arithmetic_side_effects)] // both constants, no overflow
	let flushes_per_log = PROGRESS_LOG_INTERVAL / CANCEL_CHECK_INTERVAL;

	debug!(threads = num_threads, "starting nonce grind");

	// Use scoped threads so all shared state can be borrowed directly
	// from the stack, eliminating Arc overhead and heap indirection
	std::thread::scope(|s| {
		for thread_id in 0..num_threads {
			let prefix_ref = &prefix_hasher;
			let suffix_ref = suffix;
			let found_nonce_ref = &found_nonce;
			let found_ref = &found;
			s.spawn(move || {
				// Copy prefix hasher into thread-local stack memory so each
				// iteration clones from L1 cache instead of shared memory
				let local_prefix = prefix_ref.clone();

				let mut local_count: u64 = 0;
				let mut flush_count: u32 = 0;

				#[allow(clippy::cast_possible_truncation)] // thread_id < num_threads < u32
				let mut nonce = thread_id as u32;
				loop {
					// Clone the pre-fed hasher (has context key + header prefix),
					// append nonce + suffix, finalize
					let mut hasher = local_prefix.clone();
					hasher.update(&nonce.to_le_bytes());
					hasher.update(suffix_ref);
					let pow_hash = hasher.finalize();
					let hash_bytes = pow_hash.as_bytes();

					// Fast rejection: check the most significant limb first.
					// In LE layout, bytes 24..32 are the highest 64 bits.
					// Most hashes fail here, skipping the full U256 construction
					#[allow(clippy::indexing_slicing)] // hash is always 32 bytes
					let hash_high = u64::from_le_bytes([
						hash_bytes[24],
						hash_bytes[25],
						hash_bytes[26],
						hash_bytes[27],
						hash_bytes[28],
						hash_bytes[29],
						hash_bytes[30],
						hash_bytes[31],
					]);

					let is_valid = match hash_high.cmp(&target_high) {
						std::cmp::Ordering::Greater => false,
						std::cmp::Ordering::Less => true,
						std::cmp::Ordering::Equal => U256::from_little_endian(hash_bytes) <= *target,
					};

					if is_valid {
						found_nonce_ref.store(nonce, Ordering::Relaxed);
						found_ref.store(true, Ordering::Relaxed);
						local_count = local_count.saturating_add(1);
						total_hashes.fetch_add(local_count, Ordering::Relaxed);
						return;
					}

					local_count = local_count.saturating_add(1);

					if local_count.is_multiple_of(u64::from(CANCEL_CHECK_INTERVAL)) {
						total_hashes.fetch_add(local_count, Ordering::Relaxed);
						local_count = 0;
						flush_count = flush_count.saturating_add(1);

						if found_ref.load(Ordering::Relaxed)
							|| !keep_running.load(Ordering::Relaxed)
							|| cancel.load(Ordering::Relaxed)
						{
							return;
						}

						// Thread 0 logs progress at deterministic intervals
						if thread_id == 0 && flush_count >= flushes_per_log {
							flush_count = 0;
							let done = total_hashes.load(Ordering::Relaxed);
							let elapsed = start.elapsed().as_secs_f64();
							#[allow(clippy::cast_precision_loss, clippy::float_arithmetic)]
							let rate = done as f64 / elapsed;
							debug!(
								hashes = format_u64(done),
								hashrate = format_hashrate(rate),
								"mining progress"
							);
						}
					}

					// Advance to this thread's next nonce
					if let Some(next) = nonce.checked_add(stride) {
						nonce = next;
					} else {
						total_hashes.fetch_add(local_count, Ordering::Relaxed);
						return; // wrapped past u32::MAX
					}
				}
			});
		}
	});

	if found.load(Ordering::Relaxed) {
		let nonce = found_nonce.load(Ordering::Relaxed);
		header.core.nonce = nonce;

		let elapsed = start.elapsed().as_secs_f64();
		let hashes = total_hashes.load(Ordering::Relaxed);
		#[allow(clippy::cast_precision_loss, clippy::float_arithmetic)]
		let rate = hashes as f64 / elapsed;
		info!(
			nonce = format_u64(u64::from(nonce)),
			hashes = format_u64(hashes),
			elapsed_secs = format!("{elapsed:.1}"),
			hashrate = format_hashrate(rate),
			"nonce found"
		);
		return GrindResult::Found;
	}

	if !keep_running.load(Ordering::Relaxed) || cancel.load(Ordering::Relaxed) {
		return GrindResult::Cancelled;
	}

	GrindResult::Exhausted
}

/// Assembles a coinbase-only v2 block for mining
///
/// Creates a v2 coinbase transaction with tail emission reward and
/// the specified height encoded in scriptSig. Computes the BLAKE3
/// merkle root and builds a 256-byte V2 header.
/// `utxo_commitment` is the BLAKE3 Merkle root of the pre-state UTXO set.
/// `history_root` is the BMF root of the block history up to the previous block.
/// `filter_root` is the BLAKE3 hash of the block's compact filter
#[allow(clippy::too_many_arguments)] // all 9 params are distinct header fields, no sensible grouping
pub fn assemble_v2_block(
	height: u32,
	prev_hash: Hash256,
	timestamp: u32,
	bits: u32,
	coinbase_script: &[u8],
	coinbase_output_type: u8,
	utxo_commitment: Hash256,
	history_root: Hash256,
	filter_root: Hash256,
) -> Block {
	// Build coinbase scriptSig with height encoding, padded to minimum 2 bytes
	let mut script_sig = encode_script_height(height);
	while script_sig.len() < 2 {
		script_sig.push(0x00);
	}

	let coinbase = Transaction::V2(V2Transaction {
		version: 2,
		max_fee_cpu: 0,
		max_fee_storage: 0,
		max_fee_bandwidth: 0,
		priority_fee_rate: 0,
		vin: vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig,
			sequence: 0xFFFF_FFFF,
		}],
		vout: vec![TxOut {
			value: TAIL_EMISSION,
			output_type: coinbase_output_type,
			script_pubkey: coinbase_script.to_vec(),
		}],
		data_inputs: vec![],
		locktime: 0,
	});

	let txids = vec![coinbase.txid()];
	let (merkle_root, _) = compute_merkle_root(&V2Hasher, &txids);

	let header = BlockHeader::v2(
		V2_BLOCK_VERSION,
		prev_hash,
		merkle_root,
		timestamp,
		bits,
		0, // nonce (will be set by grind_nonce)
		height,
		history_root,    // hash_history_root
		utxo_commitment, // hash_utxo_commitment
		filter_root,     // hash_filter_root
		0,               // signal_bits
	);

	Block {
		header,
		transactions: vec![coinbase],
	}
}

/// Handle for controlling a running miner task
///
/// Cloning shares the same underlying state, so the TUI and miner
/// can both hold a handle to the same miner
#[derive(Clone)]
pub struct MinerHandle {
	enabled: Arc<AtomicBool>,
	stats: Arc<MinerStats>,
	wake: Arc<Notify>,
}

impl MinerHandle {
	/// Creates a new `MinerHandle` with the given initial enabled state
	pub fn new(enabled: bool) -> Self {
		Self {
			enabled: Arc::new(AtomicBool::new(enabled)),
			stats: Arc::new(MinerStats::new()),
			wake: Arc::new(Notify::new()),
		}
	}

	/// Enables the miner and wakes the mining loop
	pub fn start(&self) {
		self.enabled.store(true, Ordering::Relaxed);
		self.wake.notify_one();
	}

	/// Disables the miner
	pub fn stop(&self) {
		self.enabled.store(false, Ordering::Relaxed);
	}

	/// Toggles the miner on/off, waking the loop if newly enabled.
	/// Returns the new enabled state.
	///
	/// Uses `fetch_xor` which is only safe with a single caller --
	/// currently only the TUI key handler invokes this
	pub fn toggle(&self) -> bool {
		let was_enabled = self.enabled.fetch_xor(true, Ordering::Relaxed);
		let now_enabled = !was_enabled;
		if now_enabled {
			self.wake.notify_one();
		}
		now_enabled
	}

	/// Returns true if the miner is enabled
	pub fn is_running(&self) -> bool {
		self.enabled.load(Ordering::Relaxed)
	}

	/// Returns a reference to the shared mining statistics
	pub fn stats(&self) -> &MinerStats {
		&self.stats
	}

	/// Waits for a wake notification (for testing the notify mechanism)
	pub async fn wake_notified(&self) {
		self.wake.notified().await;
	}

	/// Returns a clone of the enabled flag Arc
	pub(crate) fn enabled(&self) -> Arc<AtomicBool> {
		Arc::clone(&self.enabled)
	}

	/// Returns a clone of the stats Arc
	pub(crate) fn stats_arc(&self) -> Arc<MinerStats> {
		Arc::clone(&self.stats)
	}

	/// Returns a clone of the wake Arc
	pub(crate) fn wake_arc(&self) -> Arc<Notify> {
		Arc::clone(&self.wake)
	}
}

/// Embedded block miner that produces v2 blocks after the fork height
///
/// Runs as a tokio task. Waits for the chain tip to reach the fork
/// height, then assembles coinbase-only blocks and grinds nonces
/// using BLAKE3 `derive_key` `PoW`. Mined blocks are sent to the
/// download manager for connection and storage
pub struct Miner {
	node_manager: Arc<NodeManager>,
	chainstate: Arc<ChainState>,
	profile: Arc<ConsensusProfile>,
	params: ConsensusParams,
	tip_rx: watch::Receiver<u32>,
	enabled: Arc<AtomicBool>,
	stats: Arc<MinerStats>,
	wake: Arc<Notify>,
	mined_tx: mpsc::Sender<MinedBlock>,
	/// Script to pay coinbase rewards to
	coinbase_script: Vec<u8>,
	/// Output type byte for the coinbase output
	coinbase_output_type: u8,
}

impl Miner {
	/// Creates a new miner
	///
	/// The `handle` provides shared state (enabled flag, stats, wake notify)
	/// so the TUI can observe and control the miner through the same handle.
	/// Mined blocks are sent through `mined_tx` to the download manager
	#[allow(clippy::too_many_arguments)] // wiring struct, all params are distinct and required
	pub fn new(
		node_manager: Arc<NodeManager>,
		chainstate: Arc<ChainState>,
		profile: Arc<ConsensusProfile>,
		params: ConsensusParams,
		tip_rx: watch::Receiver<u32>,
		mined_tx: mpsc::Sender<MinedBlock>,
		handle: &MinerHandle,
		coinbase_script: Vec<u8>,
		coinbase_output_type: u8,
	) -> Self {
		Self {
			node_manager,
			chainstate,
			profile,
			params,
			tip_rx,
			enabled: handle.enabled(),
			stats: handle.stats_arc(),
			wake: handle.wake_arc(),
			mined_tx,
			coinbase_script,
			coinbase_output_type,
		}
	}

	/// Spawns the miner as a tokio task
	pub fn spawn(self) {
		tokio::spawn(self.run());
	}

	/// Main mining loop
	#[allow(clippy::too_many_lines)] // sequential mining steps, splitting would obscure the flow
	async fn run(mut self) {
		let thread_count = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
		#[allow(clippy::cast_possible_truncation)] // core count fits u32
		self.stats.thread_count.store(thread_count as u32, Ordering::Relaxed);

		info!(
			"miner task started, waiting for tip to reach fork height {}",
			self.params.v2_fork_height
		);

		loop {
			// Wait until the next block to mine is at or past fork_height AND miner is enabled
			while !should_mine_at_tip(*self.tip_rx.borrow(), self.params.v2_fork_height)
				|| !self.enabled.load(Ordering::Relaxed)
			{
				tokio::select! {
					result = self.tip_rx.changed() => {
						if result.is_err() {
							info!("miner tip channel closed, shutting down");
							return;
						}
					}
					() = self.wake.notified() => {}
				}
			}

			let tip_height = *self.tip_rx.borrow();
			let tip_hash = {
				let headers = self.node_manager.header_store.read();
				let Some(h) = headers.hash_at_height(tip_height) else {
					drop(headers);
					error!(height = tip_height, "no header at tip height");
					continue;
				};
				drop(headers);
				h
			};
			let new_height = tip_height.saturating_add(1);

			info!(height = new_height, prev = %tip_hash, "assembling block for mining");

			// Compute difficulty
			let bits = {
				let headers = self.node_manager.header_store.read();
				match self
					.profile
					.difficulty
					.next_work_required(new_height, &*headers, &self.params)
				{
					Ok(b) => b,
					Err(e) => {
						error!(height = new_height, error = %e, "failed to compute difficulty");
						continue;
					}
				}
			};

			// Use current time as timestamp
			// Unix timestamps fit u32 until 2106
			#[allow(clippy::cast_possible_truncation)]
			let timestamp = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
				Ok(d) => d.as_secs() as u32,
				Err(e) => {
					error!(error = %e, "system clock before Unix epoch");
					continue;
				}
			};

			// Compute UTXO set commitment (pre-state for the new block).
			// This is a snapshot read -- if the tip changes between here and
			// block submission, the commitment will be stale and the block
			// won't connect. The tip_rx.changed() select below handles that
			let utxo_commitment = match self.chainstate.utxo_commitment() {
				Ok(c) => c,
				Err(e) => {
					error!(error = %e, "failed to compute UTXO commitment");
					continue;
				}
			};

			let history_root = match self.chainstate.history_root() {
				Ok(h) => h,
				Err(e) => {
					error!(error = %e, "failed to compute history root");
					continue;
				}
			};

			// Compute filter root for the coinbase-only block.
			// Build a throwaway block to reuse block_filter_elements, avoiding
			// duplicated exclusion logic. filter_root is in the header (not the
			// tx), so it does not affect the txid -- a placeholder header is fine
			let filter_root = {
				use crate::filter::{block_filter_elements, filter_hash, gcs_build, siphash_key_from_prev_hash};

				let placeholder = assemble_v2_block(
					new_height,
					tip_hash,
					timestamp,
					bits,
					&self.coinbase_script,
					self.coinbase_output_type,
					utxo_commitment,
					history_root,
					Hash256::ZERO, // placeholder filter_root
				);
				let sip_key = siphash_key_from_prev_hash(&tip_hash);
				let (elements, n) = block_filter_elements(&placeholder, &[]);
				let filter_bytes = gcs_build(&elements, sip_key);
				filter_hash(n, &filter_bytes)
			};

			let mut block = assemble_v2_block(
				new_height,
				tip_hash,
				timestamp,
				bits,
				&self.coinbase_script,
				self.coinbase_output_type,
				utxo_commitment,
				history_root,
				filter_root,
			);

			let target = {
				let (t, negative, overflow) = crate::consensus::compact_to_target(bits);
				if negative || overflow || t.is_zero() {
					error!(bits, "invalid target from compact bits");
					continue;
				}
				t
			};

			// Update stats before grinding
			self.stats.mining_height.store(new_height, Ordering::Relaxed);
			self.stats.difficulty_bits.store(bits, Ordering::Relaxed);
			{
				let mut prev = self
					.stats
					.current_prev_hash
					.lock()
					.unwrap_or_else(std::sync::PoisonError::into_inner);
				*prev = tip_hash;
			}
			self.stats.current_hashes.store(0, Ordering::Relaxed);
			self.stats.grind_start_ms.store(now_epoch_ms(), Ordering::Relaxed);
			self.stats.is_grinding.store(true, Ordering::Relaxed);

			info!(height = new_height, bits = format!("{bits:#010x}"), "grinding nonce");

			// Grind nonce on blocking pool.
			// The grind checks `enabled` (shared with MinerHandle) so shutdown
			// can stop it by calling handle.stop(). A separate `cancel` flag
			// handles tip-change cancellation without disabling the miner
			let cancel = Arc::new(AtomicBool::new(false));
			let cancel_grind = Arc::clone(&cancel);
			let enabled_grind = Arc::clone(&self.enabled);
			let hashes_for_grind = Arc::clone(&self.stats.current_hashes);

			let BlockHeader::V2(ref mut v2_header) = block.header else {
				error!("assembled block has non-V2 header");
				self.stats.is_grinding.store(false, Ordering::Relaxed);
				continue;
			};
			let mut header_for_grind = v2_header.clone();
			let target_clone = target;
			let grind_start = Instant::now();

			let grind_handle = tokio::task::spawn_blocking(move || {
				let result = grind_nonce(
					&mut header_for_grind,
					&target_clone,
					&enabled_grind,
					&cancel_grind,
					&hashes_for_grind,
					thread_count,
				);
				(result, header_for_grind)
			});

			// Race grind against tip change
			let result = tokio::select! {
				grind_result = grind_handle => {
					match grind_result {
						Ok(r) => r,
						Err(e) => {
							error!(error = %e, "grind task panicked");
							self.stats.is_grinding.store(false, Ordering::Relaxed);
							continue;
						}
					}
				}
				_ = self.tip_rx.changed() => {
					cancel.store(true, Ordering::Relaxed);
					self.stats.is_grinding.store(false, Ordering::Relaxed);
					info!(height = new_height, "tip changed during mining, restarting");
					continue;
				}
			};

			let (grind_result, mined_header) = result;

			match grind_result {
				GrindResult::Found => {
					self.stats.is_grinding.store(false, Ordering::Relaxed);

					// Update header with the mined nonce
					block.header = BlockHeader::V2(mined_header);
					let block_hash = block.header.block_hash();
					let nonce = block.header.nonce();

					self.stats.blocks_mined.fetch_add(1, Ordering::Relaxed);
					{
						let elapsed_secs = grind_start.elapsed().as_secs_f64();
						let mut history = self
							.stats
							.last_mined
							.lock()
							.unwrap_or_else(std::sync::PoisonError::into_inner);
						history.push_front(LastMinedBlock {
							height: new_height,
							hash: block_hash,
							nonce,
							elapsed_secs,
						});
						while history.len() > 4 {
							history.pop_back();
						}
						drop(history);
					}

					info!(
						height = new_height,
						hash = %block_hash,
						nonce,
						"mined new v2 block"
					);

					// Send to download manager for connection, storage, and relay
					let raw_bytes = block.to_bytes();
					if self
						.mined_tx
						.send(MinedBlock {
							block,
							raw_bytes,
							height: new_height,
							hash: block_hash,
						})
						.await
						.is_err()
					{
						error!("mined block channel closed, shutting down miner");
						return;
					}
				}
				GrindResult::Exhausted => {
					self.stats.is_grinding.store(false, Ordering::Relaxed);
					warn!(
						height = new_height,
						"nonce space exhausted, will retry with new timestamp"
					);
					// Loop will reassemble with a new timestamp
				}
				GrindResult::Cancelled => {
					self.stats.is_grinding.store(false, Ordering::Relaxed);
					info!(height = new_height, "mining cancelled");
					// Loop will restart
				}
			}
		}
	}
}
