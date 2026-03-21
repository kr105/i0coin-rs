// SPDX-License-Identifier: Apache-2.0

//! Embedded block miner for v2 blocks
//!
//! Provides block assembly, nonce grinding with BLAKE3 `derive_key` `PoW`,
//! and a tokio task that mines coinbase-only blocks after the v2 fork height

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::sync::watch;
use tracing::{error, info, warn};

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
const CANCEL_CHECK_INTERVAL: u32 = 1_000_000;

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

/// Searches for a valid nonce that produces a `PoW` hash below the target
///
/// Iterates nonces from 0 to `u32::MAX`, computing the BLAKE3 `derive_key`
/// `PoW` hash for each. Checks the cancel flag every 1M nonces and at the
/// start. The header's nonce field is updated in place when a valid nonce
/// is found
pub fn grind_nonce(header: &mut V2Header, target: &U256, cancel: &AtomicBool) -> GrindResult {
	// Check cancel before starting
	if cancel.load(Ordering::Relaxed) {
		return GrindResult::Cancelled;
	}

	// Serialize once, then patch only the 4 nonce bytes (offset 76-79) per iteration
	let wrapped = BlockHeader::V2(header.clone());
	let mut header_bytes = wrapped.to_bytes();

	for nonce in 0..=u32::MAX {
		// Nonce bytes at fixed offset 76-79 in the 256-byte V2 header
		#[allow(clippy::indexing_slicing)]
		header_bytes[76..80].copy_from_slice(&nonce.to_le_bytes());
		let pow_hash = blake3::derive_key(POW_CONTEXT, &header_bytes);

		let hash_value = U256::from_little_endian(&pow_hash);
		if hash_value <= *target {
			header.core.nonce = nonce;
			return GrindResult::Found;
		}

		// Check cancel flag periodically
		// nonce % constant cannot overflow
		#[allow(clippy::arithmetic_side_effects)]
		if nonce > 0 && nonce % CANCEL_CHECK_INTERVAL == 0 && cancel.load(Ordering::Relaxed) {
			return GrindResult::Cancelled;
		}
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

			// Grind nonce on blocking pool
			let cancel = Arc::new(AtomicBool::new(false));
			let cancel_grind = Arc::clone(&cancel);
			let mut tip_rx_clone = self.tip_rx.clone();

			let BlockHeader::V2(ref mut v2_header) = block.header else {
				error!("assembled block has non-V2 header");
				continue;
			};
			let mut header_for_grind = v2_header.clone();
			let target_clone = target;

			let grind_handle = tokio::task::spawn_blocking(move || {
				let result = grind_nonce(&mut header_for_grind, &target_clone, &cancel_grind);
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
