// SPDX-License-Identifier: Apache-2.0

//! Stateful chain harness wrapping real `ChainState` + `HeaderStore`
//!
//! Unlike `SyntheticChain` which simulates everything in memory, this
//! harness exercises the full block connection pipeline including the
//! redb UTXO database, undo files, MuHash, BMF, and header storage

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result, bail};

use i0coin_consensus::consensus::fee::BaseFees;
use i0coin_consensus::consensus::params::{ConsensusParams, genesis_block};
use i0coin_consensus::consensus::v2::block_rules::encode_script_height;
use i0coin_consensus::consensus::{ConsensusProfile, V2_BLOCK_VERSION};
use i0coin_consensus::filter::{block_filter_elements, filter_hash, gcs_build, siphash_key_from_prev_hash};
use i0coin_consensus::types::block::{Block, BlockHeader, compute_merkle_root};
use i0coin_consensus::types::hash::Hash256;
use i0coin_consensus::types::transaction::{OutPoint, Transaction, TxIn, TxOut, V2Transaction};

use i0coin_core::chainstate::ChainState;
use i0coin_core::headers::{AcceptResult, HeaderStore};

use i0coin_test_support::conformance::builders::{KeyStore, p2pkh_schnorr_script, p2pkh_script};

// ---------------------------------------------------------------------------
// ChainHarnessParams
// ---------------------------------------------------------------------------

/// Configuration for creating a `ChainHarness`
pub struct ChainHarnessParams {
	/// Data directory for chainstate redb
	pub datadir: PathBuf,
	/// Consensus parameters (checkpoints, fork height, etc)
	pub consensus: ConsensusParams,
	/// Consensus profile (validation trait objects)
	pub profile: ConsensusProfile,
	/// Height at which script verification starts (u32::MAX to skip)
	pub script_verify_height: u32,
}

// ---------------------------------------------------------------------------
// ChainHarness
// ---------------------------------------------------------------------------

/// Full-pipeline test harness backed by real `ChainState` and `HeaderStore`
pub struct ChainHarness {
	/// The chainstate database (UTXO set, undo data, MuHash, BMF)
	pub chainstate: ChainState,
	/// In-memory header store
	pub headers: HeaderStore,
	/// Deterministic key pool for test transactions
	keys: KeyStore,
	/// Consensus parameters
	params: ConsensusParams,
	/// Shared profile reference
	profile_arc: Arc<ConsensusProfile>,
}

impl ChainHarness {
	/// Creates a new harness from the given parameters
	///
	/// Opens a fresh `ChainState` database and `HeaderStore`, both seeded
	/// with the genesis block
	pub fn new(p: ChainHarnessParams) -> Self {
		let profile_arc = Arc::new(p.profile);
		let chainstate = ChainState::open(&p.datadir, p.script_verify_height, Arc::clone(&profile_arc))
			.expect("failed to open chainstate");

		let genesis = genesis_block();
		let headers = HeaderStore::new(genesis.header, p.consensus.clone(), Arc::clone(&profile_arc));

		Self {
			chainstate,
			headers,
			keys: KeyStore::default(),
			params: p.consensus,
			profile_arc,
		}
	}

	// -----------------------------------------------------------------------
	// State queries
	// -----------------------------------------------------------------------

	/// Returns the active chain tip height
	pub fn tip_height(&self) -> u32 {
		self.headers.height()
	}

	/// Returns the active chain tip hash
	pub fn tip_hash(&self) -> Hash256 {
		self.headers.tip().0
	}

	/// Returns a reference to the key store
	pub fn keys(&self) -> &KeyStore {
		&self.keys
	}

	/// Returns a mutable reference to the key store
	pub fn keys_mut(&mut self) -> &mut KeyStore {
		&mut self.keys
	}

	/// Returns the base fees for the next block (delegates to chainstate)
	pub fn current_base_fees(&self) -> Result<Option<BaseFees>> {
		self.chainstate.current_base_fees()
	}

	// -----------------------------------------------------------------------
	// Block operations
	// -----------------------------------------------------------------------

	/// Mines `n` empty blocks (coinbase-only) on top of the current tip
	pub fn mine_empty_blocks(&mut self, n: u32) -> Result<()> {
		for _ in 0..n {
			let block = self.build_next_block().build()?;
			self.connect_block(&block)?;
		}
		Ok(())
	}

	/// Accepts a header then connects the full block to the chainstate
	///
	/// 1. Validates the merkle root matches the block's transactions
	/// 2. Feeds the header to `HeaderStore::accept_header_with_time`
	/// 3. Verifies it was accepted and extends the active tip
	/// 4. Connects the block to `ChainState`
	pub fn connect_block(&mut self, block: &Block) -> Result<()> {
		// Mirror the real pipeline: validate merkle root before connecting
		let next_height = self.tip_height() + 1;
		let fork_height = self.profile_arc.fork_height;
		if block.transactions.is_empty() {
			bail!("block has no transactions (missing coinbase)");
		}
		let txids: Vec<Hash256> = block.transactions.iter().map(Transaction::txid).collect();
		let (computed_root, mutated) = if next_height >= fork_height {
			compute_merkle_root(&i0coin_consensus::consensus::v2::hash::V2Hasher, &txids)
		} else {
			compute_merkle_root(&i0coin_consensus::consensus::v1::hash::V1Hasher, &txids)
		};
		if mutated {
			bail!("block contains duplicate transaction (CVE-2012-2459)");
		}
		if computed_root != block.header.merkle_root() {
			bail!(
				"merkle root mismatch: header has {}, computed {}",
				block.header.merkle_root(),
				computed_root
			);
		}

		// Use a generous adjusted time so test timestamps always pass
		let adjusted_time = block.header.timestamp() + 7200;

		let result = self
			.headers
			.accept_header_with_time(block.header.clone(), adjusted_time)
			.context("header acceptance failed")?;

		match result {
			AcceptResult::Accepted => {}
			AcceptResult::AlreadyKnown => bail!("header already known"),
			AcceptResult::NeedReorg => bail!("header triggered unexpected reorg"),
		}

		let (tip_hash, tip_height) = self.headers.tip();
		let block_hash = block.header.block_hash();

		if tip_hash != block_hash {
			bail!("header store tip {tip_hash} does not match block hash {block_hash} after accept");
		}

		self.chainstate
			.connect_block(block, tip_height, &block_hash)
			.context("chainstate connect_block failed")?;

		Ok(())
	}

	/// Returns a builder pre-configured for the next block on the active chain
	pub fn build_next_block(&self) -> ConnectedBlockBuilder<'_> {
		ConnectedBlockBuilder::new(self)
	}
}

// ---------------------------------------------------------------------------
// Convenience constructors
// ---------------------------------------------------------------------------

/// Creates a harness with testing params and script verification disabled
///
/// `script_verify_height = u32::MAX` means scripts are never verified,
/// which is appropriate for tests that focus on block structure, headers,
/// chainstate transitions, etc
pub fn test_harness(dir: &tempfile::TempDir) -> ChainHarness {
	let consensus = ConsensusParams::testing();
	let profile = ConsensusProfile::fork(&consensus);
	ChainHarness::new(ChainHarnessParams {
		datadir: dir.path().to_path_buf(),
		consensus,
		profile,
		script_verify_height: u32::MAX,
	})
}

/// Creates a harness with testing params and full script verification
///
/// `script_verify_height = 0` means every block gets script checks,
/// useful for testing transaction signing and script execution
pub fn test_harness_with_scripts(dir: &tempfile::TempDir) -> ChainHarness {
	let consensus = ConsensusParams::testing();
	let profile = ConsensusProfile::fork(&consensus);
	ChainHarness::new(ChainHarnessParams {
		datadir: dir.path().to_path_buf(),
		consensus,
		profile,
		script_verify_height: 0,
	})
}

// ---------------------------------------------------------------------------
// ConnectedBlockBuilder
// ---------------------------------------------------------------------------

/// Builds a valid block for the next height on the harness chain
///
/// Generates a coinbase, computes merkle root, and fills in the header
/// with correct difficulty, timestamp, and (for V2) commitments from
/// the live chainstate
pub struct ConnectedBlockBuilder<'a> {
	harness: &'a ChainHarness,
	transactions: Vec<Transaction>,
	timestamp: Option<u32>,
	coinbase_script: Option<(Vec<u8>, u8)>,
	solve_pow: bool,
}

impl<'a> ConnectedBlockBuilder<'a> {
	/// Creates a builder for the next block on `harness`
	fn new(harness: &'a ChainHarness) -> Self {
		Self {
			harness,
			transactions: Vec::new(),
			timestamp: None,
			coinbase_script: None,
			solve_pow: false,
		}
	}

	/// Sets the non-coinbase transactions to include
	pub fn with_transactions(mut self, txs: Vec<Transaction>) -> Self {
		self.transactions = txs;
		self
	}

	/// Overrides the block timestamp
	pub fn with_timestamp(mut self, t: u32) -> Self {
		self.timestamp = Some(t);
		self
	}

	/// Overrides the coinbase output script and output_type
	pub fn with_coinbase_script(mut self, script: Vec<u8>, output_type: u8) -> Self {
		self.coinbase_script = Some((script, output_type));
		self
	}

	/// Whether to brute-force a valid nonce (only needed when PoW is checked)
	pub fn with_valid_pow(mut self, solve: bool) -> Self {
		self.solve_pow = solve;
		self
	}

	/// Builds the block
	///
	/// Generates a coinbase, computes the merkle root, queries chainstate
	/// for V2 commitments, and assembles the header with correct difficulty
	pub fn build(self) -> Result<Block> {
		let next_height = self.harness.tip_height() + 1;
		let fork_height = self.harness.profile_arc.fork_height;
		let is_v2 = next_height >= fork_height;

		let tip_hash = self.harness.tip_hash();
		let tip_header = self
			.harness
			.headers
			.get(&tip_hash)
			.expect("tip header must exist in header store");

		// Timestamp: default to max(tip_ts + 1, mtp + 1)
		let timestamp = self.timestamp.unwrap_or_else(|| {
			let tip_ts = tip_header.header.timestamp();
			let mtp = self.harness.headers.median_time_past_for_head(tip_hash).unwrap_or(0);
			std::cmp::max(tip_ts + 1, mtp + 1)
		});

		// Difficulty
		let bits = self
			.harness
			.profile_arc
			.difficulty
			.next_work_required(next_height, &self.harness.headers, &self.harness.params)
			.unwrap_or(0x207f_ffff);

		// Coinbase
		let subsidy = self.harness.profile_arc.subsidy.block_subsidy(next_height);
		let coinbase = if is_v2 {
			let (script, output_type) = self.coinbase_script.unwrap_or_else(|| {
				let (_sk, pk) = self.harness.keys.coinbase_schnorr_keypair(next_height);
				(p2pkh_schnorr_script(&pk), 1)
			});
			make_v2_coinbase(next_height, subsidy, script, output_type)
		} else {
			let (script, _output_type) = self.coinbase_script.unwrap_or_else(|| {
				let (_sk, pk) = self.harness.keys.coinbase_keypair(next_height);
				(p2pkh_script(&pk), 0)
			});
			make_v1_coinbase(next_height, subsidy, script)
		};

		// Assemble transaction list
		let mut all_txs = Vec::with_capacity(self.transactions.len() + 1);
		all_txs.push(coinbase);
		all_txs.extend(self.transactions);

		// Merkle root
		let txids: Vec<Hash256> = all_txs.iter().map(Transaction::txid).collect();
		let (merkle_root, _mutated) = if is_v2 {
			compute_merkle_root(&i0coin_consensus::consensus::v2::hash::V2Hasher, &txids)
		} else {
			compute_merkle_root(&i0coin_consensus::consensus::v1::hash::V1Hasher, &txids)
		};

		// Build header
		let header = if is_v2 {
			let utxo_commitment = self
				.harness
				.chainstate
				.utxo_commitment()
				.context("failed to compute utxo commitment")?;
			let history_root = self
				.harness
				.chainstate
				.history_root()
				.context("failed to compute history root")?;
			// Compute filter root: build placeholder block with ZERO filter root,
			// derive the GCS filter from its transactions, then use the real hash
			let filter_root = {
				let placeholder = BlockHeader::v2(
					V2_BLOCK_VERSION,
					tip_hash,
					merkle_root,
					timestamp,
					bits,
					0,
					next_height,
					history_root,
					utxo_commitment,
					Hash256::ZERO,
					0,
				);
				let placeholder_block = Block {
					header: placeholder,
					transactions: all_txs.clone(),
				};
				let sip_key = siphash_key_from_prev_hash(&tip_hash);
				let (elements, n) = block_filter_elements(&placeholder_block, &[]);
				let filter_bytes = gcs_build(&elements, sip_key);
				filter_hash(n, &filter_bytes)
			};

			BlockHeader::v2(
				V2_BLOCK_VERSION,
				tip_hash,
				merkle_root,
				timestamp,
				bits,
				0, // nonce
				next_height,
				history_root,
				utxo_commitment,
				filter_root,
				0, // signal_bits
			)
		} else {
			BlockHeader::v1(1, tip_hash, merkle_root, timestamp, bits, 0)
		};

		// PoW solving is a no-op for testing params (checkpoint at u32::MAX
		// skips PoW). If callers ever need real PoW they can iterate nonces
		// externally; we don't implement a solver here because testing() params
		// make it unnecessary
		if self.solve_pow {
			// Not implemented -- testing params skip PoW validation
		}

		Ok(Block {
			header,
			transactions: all_txs,
		})
	}
}

// ---------------------------------------------------------------------------
// Coinbase builders
// ---------------------------------------------------------------------------

/// Builds a V1 coinbase transaction with BIP34-style height encoding
fn make_v1_coinbase(height: u32, value: i64, script_pubkey: Vec<u8>) -> Transaction {
	let script_sig = v1_encode_script_height(height);

	Transaction::v1(
		1,
		vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig,
			sequence: 0xFFFF_FFFF,
		}],
		vec![TxOut {
			value,
			output_type: 0,
			script_pubkey,
		}],
		0,
	)
}

/// Builds a V2 coinbase transaction with v2 height encoding
fn make_v2_coinbase(height: u32, value: i64, script_pubkey: Vec<u8>, output_type: u8) -> Transaction {
	let script_sig = encode_script_height(height);

	Transaction::V2(V2Transaction {
		version: 2,
		max_fee_cpu: u32::MAX,
		max_fee_storage: u32::MAX,
		max_fee_bandwidth: u32::MAX,
		priority_fee_rate: 0,
		vin: vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig,
			sequence: 0xFFFF_FFFF,
		}],
		vout: vec![TxOut {
			value,
			output_type,
			script_pubkey,
		}],
		data_inputs: Vec::new(),
		locktime: 0,
	})
}

/// Encodes height as a BIP34-style CScript push for V1 coinbase
///
/// Same logic as the v1 block_rules encode_script_height, duplicated here
/// because that function is private in v1::block_rules
fn v1_encode_script_height(height: u32) -> Vec<u8> {
	if height == 0 {
		return vec![0x00]; // OP_0
	}

	if height <= 16 {
		return vec![0x50 + height as u8];
	}

	let mut data = Vec::with_capacity(5);
	let mut val = height;
	while val > 0 {
		data.push((val & 0xff) as u8);
		val >>= 8;
	}

	if data.last().unwrap() & 0x80 != 0 {
		data.push(0x00);
	}

	let len_byte = data.len() as u8;
	let mut result = Vec::with_capacity(data.len() + 1);
	result.push(len_byte);
	result.extend_from_slice(&data);
	result
}
