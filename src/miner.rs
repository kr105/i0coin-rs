// SPDX-License-Identifier: Apache-2.0

//! Embedded block miner for v2 blocks
//!
//! Provides block assembly, nonce grinding with BLAKE3 `derive_key` `PoW`,
//! and a tokio task that mines coinbase-only blocks after the v2 fork height

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::Instant;

use tokio::sync::watch;
use tracing::{debug, error, info, warn};

use crate::chainstate::ChainState;
use crate::consensus::v2::block_rules::encode_script_height;
use crate::consensus::v2::hash::{POW_CONTEXT, V2Hasher};
use crate::consensus::v2::subsidy::TAIL_EMISSION;
use crate::consensus::{ConsensusParams, ConsensusProfile, U256};
use crate::nodes::NodeManager;
use crate::storage::block_store::BlockStore;
use crate::types::block::{Block, BlockHeader, V2Header, compute_merkle_root};
use crate::types::hash::Hash256;
use crate::types::transaction::{OutPoint, Transaction, TxIn, TxOut, V2Transaction};

/// Number of nonces between cancel flag checks
const CANCEL_CHECK_INTERVAL: u32 = 100_000;

/// Number of nonces between progress logs
const PROGRESS_LOG_INTERVAL: u32 = 10_000_000;

/// Formats a u64 with thousand separators (e.g. 1234567890 -> "1,234,567,890")
#[allow(clippy::arithmetic_side_effects)] // display-only string formatting
fn format_u64(n: u64) -> String {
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
fn format_hashrate(hps: f64) -> String {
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

/// Searches for a valid nonce using all available CPU cores
///
/// Spawns one thread per logical CPU. Each thread gets a strided slice
/// of the nonce space (thread 0: 0, N, 2N...; thread 1: 1, N+1, 2N+1...).
/// All threads share atomic counters for coordination: `found` signals
/// success, `total_hashes` tracks real progress across all threads.
/// Thread 0 logs progress periodically
pub fn grind_nonce(
	header: &mut V2Header,
	target: &U256,
	keep_running: &Arc<AtomicBool>,
	cancel: &Arc<AtomicBool>,
) -> GrindResult {
	if !keep_running.load(Ordering::Relaxed) || cancel.load(Ordering::Relaxed) {
		return GrindResult::Cancelled;
	}

	let num_threads = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
	// num_threads <= logical CPUs, fits in u32 on any real system
	#[allow(clippy::cast_possible_truncation)]
	let stride = num_threads as u32;

	let header_bytes = Arc::new(BlockHeader::V2(header.clone()).to_bytes());
	let target = Arc::new(*target);
	let found_nonce = Arc::new(AtomicU32::new(0));
	let found = Arc::new(AtomicBool::new(false));
	let total_hashes = Arc::new(AtomicU64::new(0));
	let start = Instant::now();

	// Thread 0 logs progress every this many local flushes.
	// Each flush is CANCEL_CHECK_INTERVAL hashes, so this controls
	// how many hashes thread 0 does between progress logs
	#[allow(clippy::arithmetic_side_effects)] // both constants, no overflow
	let flushes_per_log = PROGRESS_LOG_INTERVAL / CANCEL_CHECK_INTERVAL;

	debug!(threads = num_threads, "starting nonce grind");

	let mut handles = Vec::with_capacity(num_threads);

	for thread_id in 0..num_threads {
		let header_bytes = Arc::clone(&header_bytes);
		let target = Arc::clone(&target);
		let found_nonce = Arc::clone(&found_nonce);
		let found = Arc::clone(&found);
		let total_hashes = Arc::clone(&total_hashes);
		let keep_running = Arc::clone(keep_running);
		let cancel = Arc::clone(cancel);

		handles.push(std::thread::spawn(move || {
			let mut local_bytes = (*header_bytes).clone();
			let mut local_count: u64 = 0;
			let mut flush_count: u32 = 0;

			#[allow(clippy::cast_possible_truncation)] // thread_id < num_threads < u32
			let mut nonce = thread_id as u32;
			loop {
				#[allow(clippy::indexing_slicing)] // header is always 256 bytes
				local_bytes[76..80].copy_from_slice(&nonce.to_le_bytes());
				let pow_hash = blake3::derive_key(POW_CONTEXT, &local_bytes);

				let hash_value = U256::from_little_endian(&pow_hash);
				if hash_value <= *target {
					found_nonce.store(nonce, Ordering::Relaxed);
					found.store(true, Ordering::Relaxed);
					local_count = local_count.saturating_add(1);
					total_hashes.fetch_add(local_count, Ordering::Relaxed);
					return;
				}

				local_count = local_count.saturating_add(1);

				if local_count.is_multiple_of(u64::from(CANCEL_CHECK_INTERVAL)) {
					total_hashes.fetch_add(local_count, Ordering::Relaxed);
					local_count = 0;
					flush_count = flush_count.saturating_add(1);

					if found.load(Ordering::Relaxed)
						|| !keep_running.load(Ordering::Relaxed)
						|| cancel.load(Ordering::Relaxed)
					{
						return;
					}

					// Thread 0 logs progress at deterministic intervals
					if thread_id == 0 && flush_count >= flushes_per_log {
						flush_count = 0;
						let hashes = total_hashes.load(Ordering::Relaxed);
						let elapsed = start.elapsed().as_secs_f64();
						#[allow(clippy::cast_precision_loss, clippy::float_arithmetic)]
						let rate = hashes as f64 / elapsed;
						debug!(
							hashes = format_u64(hashes),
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
		}));
	}

	for handle in handles {
		let _ = handle.join();
	}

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
/// merkle root and builds a 256-byte V2 header
pub fn assemble_v2_block(height: u32, prev_hash: Hash256, timestamp: u32, bits: u32) -> Block {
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
			output_type: 0,
			script_pubkey: vec![0x51], // OP_TRUE placeholder
		}],
		data_inputs: vec![],
		locktime: 0,
	});

	let txids = vec![coinbase.txid()];
	let (merkle_root, _) = compute_merkle_root(&V2Hasher, &txids);

	let header = BlockHeader::v2(
		2, // version
		prev_hash,
		merkle_root,
		timestamp,
		bits,
		0, // nonce (will be set by grind_nonce)
		height,
		Hash256::ZERO, // hash_history_root
		Hash256::ZERO, // hash_utxo_commitment
		Hash256::ZERO, // hash_filter_root
		0,             // signal_bits
	);

	Block {
		header,
		transactions: vec![coinbase],
	}
}

/// Handle for controlling a running miner task
pub struct MinerHandle {
	enabled: Arc<AtomicBool>,
}

impl MinerHandle {
	/// Enables the miner
	pub fn start(&self) {
		self.enabled.store(true, Ordering::Relaxed);
	}

	/// Disables the miner
	pub fn stop(&self) {
		self.enabled.store(false, Ordering::Relaxed);
	}

	/// Returns true if the miner is enabled
	pub fn is_running(&self) -> bool {
		self.enabled.load(Ordering::Relaxed)
	}
}

/// Embedded block miner that produces v2 blocks after the fork height
///
/// Runs as a tokio task. Waits for the chain tip to reach the fork
/// height, then assembles coinbase-only blocks and grinds nonces
/// using BLAKE3 `derive_key` `PoW`
pub struct Miner {
	chainstate: Arc<ChainState>,
	node_manager: Arc<NodeManager>,
	profile: Arc<ConsensusProfile>,
	params: ConsensusParams,
	tip_rx: watch::Receiver<u32>,
	enabled: Arc<AtomicBool>,
	block_store: Arc<BlockStore>,
}

impl Miner {
	/// Creates a new miner
	pub fn new(
		chainstate: Arc<ChainState>,
		node_manager: Arc<NodeManager>,
		profile: Arc<ConsensusProfile>,
		params: ConsensusParams,
		tip_rx: watch::Receiver<u32>,
		block_store: Arc<BlockStore>,
	) -> Self {
		Self {
			chainstate,
			node_manager,
			profile,
			params,
			tip_rx,
			enabled: Arc::new(AtomicBool::new(true)),
			block_store,
		}
	}

	/// Spawns the miner as a tokio task and returns a handle for control
	pub fn spawn(self) -> MinerHandle {
		let enabled = Arc::clone(&self.enabled);
		tokio::spawn(self.run());
		MinerHandle { enabled }
	}

	/// Main mining loop
	#[allow(clippy::too_many_lines)] // sequential mining steps, splitting would obscure the flow
	async fn run(mut self) {
		info!(
			"miner task started, waiting for tip to reach fork height {}",
			self.params.v2_fork_height
		);

		loop {
			// Wait until the next block to mine is at or past fork_height AND miner is enabled
			while !should_mine_at_tip(*self.tip_rx.borrow(), self.params.v2_fork_height)
				|| !self.enabled.load(Ordering::Relaxed)
			{
				if self.tip_rx.changed().await.is_err() {
					info!("miner tip channel closed, shutting down");
					return;
				}
			}

			let tip_height = self.chainstate.tip_height();
			let tip_hash = self.chainstate.tip();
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

			let mut block = assemble_v2_block(new_height, tip_hash, timestamp, bits);

			let target = {
				let (t, negative, overflow) = crate::consensus::compact_to_target(bits);
				if negative || overflow || t.is_zero() {
					error!(bits, "invalid target from compact bits");
					continue;
				}
				t
			};

			info!(height = new_height, bits = format!("{bits:#010x}"), "grinding nonce");

			// Grind nonce on blocking pool.
			// The grind checks `enabled` (shared with MinerHandle) so shutdown
			// can stop it by calling handle.stop(). A separate `cancel` flag
			// handles tip-change cancellation without disabling the miner
			let cancel = Arc::new(AtomicBool::new(false));
			let cancel_grind = Arc::clone(&cancel);
			let enabled_grind = Arc::clone(&self.enabled);
			let mut tip_rx_clone = self.tip_rx.clone();

			let BlockHeader::V2(ref mut v2_header) = block.header else {
				error!("assembled block has non-V2 header");
				continue;
			};
			let mut header_for_grind = v2_header.clone();
			let target_clone = target;

			let grind_handle = tokio::task::spawn_blocking(move || {
				let result = grind_nonce(&mut header_for_grind, &target_clone, &enabled_grind, &cancel_grind);
				(result, header_for_grind)
			});

			// Race grind against tip change
			let result = tokio::select! {
				grind_result = grind_handle => {
					match grind_result {
						Ok(r) => r,
						Err(e) => {
							error!(error = %e, "grind task panicked");
							continue;
						}
					}
				}
				_ = tip_rx_clone.changed() => {
					cancel.store(true, Ordering::Relaxed);
					info!(height = new_height, "tip changed during mining, restarting");
					continue;
				}
			};

			let (grind_result, mined_header) = result;

			match grind_result {
				GrindResult::Found => {
					// Update header with the mined nonce
					block.header = BlockHeader::V2(mined_header);
					let block_hash = block.header.block_hash();

					info!(
						height = new_height,
						hash = %block_hash,
						nonce = block.header.nonce(),
						"mined new v2 block"
					);

					// Connect block to chainstate
					if let Err(e) = self.chainstate.connect_block(&block, new_height, &block_hash) {
						error!(
							height = new_height,
							hash = %block_hash,
							error = %e,
							"failed to connect mined block"
						);
						continue;
					}

					// Store raw block data so catch-up can replay it on restart
					let raw_bytes = block.to_bytes();
					if let Err(e) = self.block_store.store_block(&block_hash, &raw_bytes) {
						warn!(
							height = new_height,
							hash = %block_hash,
							error = %e,
							"failed to store mined block data"
						);
					}

					// Insert header into header store
					{
						let mut headers = self.node_manager.header_store.write();
						if let Err(e) = headers.accept_header(block.header.clone()) {
							warn!(
								height = new_height,
								hash = %block_hash,
								error = %e,
								"failed to insert mined header (may already exist)"
							);
						}
					}

					// The miner reads the next tip from chainstate.tip_height()
					// directly. The watch channel is owned by BlockDownloadManager
					// and will reflect this block only when BDM processes it
				}
				GrindResult::Exhausted => {
					warn!(
						height = new_height,
						"nonce space exhausted, will retry with new timestamp"
					);
					// Loop will reassemble with a new timestamp
				}
				GrindResult::Cancelled => {
					info!(height = new_height, "mining cancelled");
					// Loop will restart
				}
			}
		}
	}
}
