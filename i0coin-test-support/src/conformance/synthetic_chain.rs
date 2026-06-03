// SPDX-License-Identifier: Apache-2.0

//! Synthetic chain for conformance tests
//!
//! Builds and validates blocks against a simulated chain state without
//! needing a full node or database. Tracks headers, UTXOs, timestamps,
//! and base fees internally

use std::collections::{HashMap, VecDeque};

use anyhow::{Context, Result};

use i0coin_consensus::consensus::fee::BaseFees;
use i0coin_consensus::consensus::params::{ConsensusParams, genesis_block};
use i0coin_consensus::consensus::v2::block_rules::encode_script_height;
use i0coin_consensus::consensus::{ChainLookup, ConsensusProfile, U256, V2_BLOCK_VERSION};
use i0coin_consensus::types::block::{Block, BlockHeader, compute_merkle_root};
use i0coin_consensus::types::hash::Hash256;
use i0coin_consensus::types::transaction::{OutPoint, Transaction, TxIn, TxOut, V2Transaction};

use super::builders::{KeyStore, SigningMaterial, p2pkh_schnorr_script, p2pkh_script};
use super::fixtures::{ResolvedBlockInputs, SpendableCoin, SyntheticCoin};

// ---------------------------------------------------------------------------
// SyntheticChainParams
// ---------------------------------------------------------------------------

/// Configuration for a synthetic test chain
pub struct SyntheticChainParams {
	/// The genesis block
	pub genesis_block: Block,
	/// Consensus parameters
	pub consensus: ConsensusParams,
	/// Consensus profile (validation rules)
	pub profile: ConsensusProfile,
	/// Initial base fees at chain start
	pub initial_base_fees: BaseFees,
	/// PoW limit for synthetic blocks (typically U256::MAX to skip PoW)
	pub synthetic_pow_limit: U256,
	/// Default time step between blocks in seconds
	pub synthetic_time_step: u32,
}

impl SyntheticChainParams {
	/// Test preset: fork-aware profile with default testing params
	pub fn test() -> Self {
		let consensus = ConsensusParams::testing();
		let profile = ConsensusProfile::fork(&consensus);
		Self {
			genesis_block: genesis_block(),
			consensus,
			profile,
			initial_base_fees: BaseFees::initial(),
			synthetic_pow_limit: U256::MAX,
			synthetic_time_step: 60,
		}
	}

	/// V1-only preset: no fork, v1 rules only
	pub fn v1_only() -> Self {
		let consensus = ConsensusParams::testing();
		let profile = ConsensusProfile::v1();
		Self {
			genesis_block: genesis_block(),
			consensus,
			profile,
			initial_base_fees: BaseFees::initial(),
			synthetic_pow_limit: U256::MAX,
			synthetic_time_step: 60,
		}
	}

	/// V2-only preset: fork at height 0, v2 rules from the start
	pub fn v2_only() -> Self {
		let consensus = ConsensusParams::testing();
		let profile = ConsensusProfile::v2();
		Self {
			genesis_block: genesis_block(),
			consensus,
			profile,
			initial_base_fees: BaseFees::initial(),
			synthetic_pow_limit: U256::MAX,
			synthetic_time_step: 60,
		}
	}
}

// ---------------------------------------------------------------------------
// SyntheticChain
// ---------------------------------------------------------------------------

/// A simulated chain that tracks headers, UTXOs, and consensus state
pub struct SyntheticChain {
	/// Full header chain (index = height)
	headers: Vec<BlockHeader>,
	/// UTXO set: outpoint -> (coin, optional signing material)
	utxos: HashMap<OutPoint, (SyntheticCoin, Option<SigningMaterial>)>,
	/// Recent timestamps for MTP calculation
	timestamps: VecDeque<u32>,
	/// Current chain height (tip)
	height: u32,
	/// Current base fees
	base_fees: BaseFees,
	/// Deterministic key store
	keys: KeyStore,
	/// Chain configuration
	params: SyntheticChainParams,
}

impl ChainLookup for SyntheticChain {
	fn header_at(&self, height: u32) -> Option<(u32, u32)> {
		self.headers.get(height as usize).map(|h| (h.timestamp(), h.bits()))
	}
}

impl SyntheticChain {
	/// Creates a new chain starting from the genesis block
	pub fn new(params: SyntheticChainParams) -> Self {
		let genesis = &params.genesis_block;
		let header = genesis.header.clone();
		let ts = header.timestamp();

		let mut timestamps = VecDeque::with_capacity(16);
		timestamps.push_back(ts);

		let mut chain = Self {
			headers: vec![header],
			utxos: HashMap::new(),
			timestamps,
			height: 0,
			base_fees: params.initial_base_fees,
			keys: KeyStore::default(),
			params,
		};

		// Index genesis coinbase outputs
		if let Some(coinbase) = chain.params.genesis_block.transactions.first() {
			let txid = coinbase.txid();
			for (vout_idx, output) in coinbase.vout().iter().enumerate() {
				let outpoint = OutPoint {
					txid,
					index: vout_idx as u32,
				};
				let coin = SyntheticCoin {
					value: output.value,
					output_type: output.output_type,
					script_pubkey: output.script_pubkey.clone(),
					height: 0,
				};
				chain.utxos.insert(outpoint, (coin, None));
			}
		}

		chain
	}

	/// Creates a chain at a given height with placeholder headers
	///
	/// Fills in synthetic headers from height 0 to `target_height` with
	/// trivial values. Useful for tests that need a chain at a specific
	/// height without building every block
	pub fn new_at_height(params: SyntheticChainParams, target_height: u32) -> Self {
		let genesis = &params.genesis_block;
		let genesis_header = genesis.header.clone();
		let genesis_ts = genesis_header.timestamp();
		let fork_height = params.profile.fork_height;

		let mut headers = Vec::with_capacity(target_height as usize + 1);
		headers.push(genesis_header);

		let mut timestamps = VecDeque::with_capacity(16);
		timestamps.push_back(genesis_ts);

		for h in 1..=target_height {
			let prev = &headers[h as usize - 1];
			let prev_hash = prev.block_hash();
			let ts = genesis_ts + h * params.synthetic_time_step;

			let header = if h >= fork_height {
				BlockHeader::v2(
					V2_BLOCK_VERSION,
					prev_hash,
					Hash256::ZERO,
					ts,
					0x207f_ffff, // Easy target
					0,
					h,
					Hash256::ZERO,
					Hash256::ZERO,
					Hash256::ZERO,
					0,
				)
			} else {
				BlockHeader::v1(1, prev_hash, Hash256::ZERO, ts, 0x1d00_ffff, 0)
			};

			headers.push(header);

			timestamps.push_back(ts);
			if timestamps.len() > 16 {
				timestamps.pop_front();
			}
		}

		Self {
			headers,
			utxos: HashMap::new(),
			timestamps,
			height: target_height,
			base_fees: params.initial_base_fees,
			keys: KeyStore::default(),
			params,
		}
	}

	// -----------------------------------------------------------------------
	// State queries
	// -----------------------------------------------------------------------

	/// Returns the tip header
	pub fn tip(&self) -> &BlockHeader {
		&self.headers[self.height as usize]
	}

	/// Returns the current chain height
	pub fn height(&self) -> u32 {
		self.height
	}

	/// Looks up a UTXO by outpoint
	pub fn get_utxo(&self, outpoint: &OutPoint) -> Option<&SyntheticCoin> {
		self.utxos.get(outpoint).map(|(coin, _)| coin)
	}

	/// Computes the median time past for the current tip
	pub fn median_time(&self) -> u32 {
		i0coin_consensus::consensus::compute_median_time_past(self, self.height).unwrap_or(0)
	}

	/// Returns the adjusted time (tip timestamp + time step)
	pub fn adjusted_time(&self) -> u32 {
		self.tip().timestamp() + self.params.synthetic_time_step
	}

	/// Computes the next difficulty target
	pub fn next_difficulty(&self) -> u32 {
		self.params
			.profile
			.difficulty
			.next_work_required(self.height + 1, self, &self.params.consensus)
			.unwrap_or(0x207f_ffff)
	}

	/// Returns all spendable coins in the UTXO set
	pub fn available_coins(&self) -> Vec<SpendableCoin> {
		self.utxos
			.iter()
			.map(|(outpoint, (coin, signer))| SpendableCoin {
				outpoint: outpoint.clone(),
				coin: SyntheticCoin {
					value: coin.value,
					output_type: coin.output_type,
					script_pubkey: coin.script_pubkey.clone(),
					height: coin.height,
				},
				signer: signer.clone(),
			})
			.collect()
	}

	/// Returns a reference to the key store
	pub fn keys(&self) -> &KeyStore {
		&self.keys
	}

	/// Returns a mutable reference to the key store
	pub fn keys_mut(&mut self) -> &mut KeyStore {
		&mut self.keys
	}

	/// Returns the current base fees
	pub fn base_fees(&self) -> &BaseFees {
		&self.base_fees
	}

	/// Returns the consensus parameters
	pub fn consensus(&self) -> &ConsensusParams {
		&self.params.consensus
	}

	/// Returns the consensus profile
	pub fn profile(&self) -> &ConsensusProfile {
		&self.params.profile
	}

	// -----------------------------------------------------------------------
	// Header manipulation
	// -----------------------------------------------------------------------

	/// Pushes a header sample with explicit timestamp and bits
	pub fn push_header_sample(&mut self, timestamp: u32, bits: u32) {
		let prev_hash = self.tip().block_hash();
		self.height += 1;

		let header = if self.height >= self.params.profile.fork_height {
			BlockHeader::v2(
				V2_BLOCK_VERSION,
				prev_hash,
				Hash256::ZERO,
				timestamp,
				bits,
				0,
				self.height,
				Hash256::ZERO,
				Hash256::ZERO,
				Hash256::ZERO,
				0,
			)
		} else {
			BlockHeader::v1(1, prev_hash, Hash256::ZERO, timestamp, bits, 0)
		};

		self.headers.push(header);
		self.timestamps.push_back(timestamp);
		if self.timestamps.len() > 16 {
			self.timestamps.pop_front();
		}
	}

	/// Extends the chain with `n` headers using the default time step
	pub fn extend_headers(&mut self, n: u32) {
		let step = self.params.synthetic_time_step;
		for _ in 0..n {
			let ts = self.tip().timestamp() + step;
			let bits = self.next_difficulty();
			self.push_header_sample(ts, bits);
		}
	}

	/// Extends the chain with `n` headers using a custom function
	///
	/// The function receives `(height, prev_timestamp)` and returns `(timestamp, bits)`
	pub fn extend_headers_with<F>(&mut self, n: u32, mut f: F)
	where
		F: FnMut(u32, u32) -> (u32, u32),
	{
		for _ in 0..n {
			let prev_ts = self.tip().timestamp();
			let next_height = self.height + 1;
			let (ts, bits) = f(next_height, prev_ts);
			self.push_header_sample(ts, bits);
		}
	}

	// -----------------------------------------------------------------------
	// Block building
	// -----------------------------------------------------------------------

	/// Returns a block builder for the next block
	pub fn build_block(&self) -> SyntheticBlockBuilder<'_> {
		SyntheticBlockBuilder::new(self)
	}

	// -----------------------------------------------------------------------
	// Block acceptance
	// -----------------------------------------------------------------------

	/// Validates and accepts a block, updating internal state
	pub fn accept_block_for_test(&mut self, block: &Block) -> Result<()> {
		self.accept_block_with_resolved_inputs(block, None)
	}

	/// Validates and accepts a block with optional externally-resolved inputs
	pub fn accept_block_with_resolved_inputs(
		&mut self,
		block: &Block,
		resolved: Option<&ResolvedBlockInputs>,
	) -> Result<()> {
		let next_height = self.height + 1;
		let mtp = self.median_time();
		let adjusted = self.adjusted_time();

		// 1. Header context
		self.params
			.profile
			.block_rules
			.check_header_context(&block.header, next_height, mtp, adjusted, &self.params.consensus)
			.context("check_header_context failed")?;

		// 2. Block structural
		self.params
			.profile
			.block_rules
			.check_block(block)
			.context("check_block failed")?;

		// 3. Block context
		self.params
			.profile
			.block_rules
			.check_block_context(block, next_height, mtp, adjusted)
			.context("check_block_context failed")?;

		// 4-5. Transaction validation
		for (i, tx) in block.transactions.iter().enumerate() {
			self.params
				.profile
				.block_rules
				.check_transaction(tx)
				.with_context(|| format!("check_transaction failed for tx {i}"))?;

			// Post-fork: check transaction context (dust limits)
			if next_height >= self.params.profile.fork_height {
				self.params
					.profile
					.block_rules
					.check_transaction_context(tx, &self.base_fees)
					.with_context(|| format!("check_transaction_context failed for tx {i}"))?;
			}
		}

		// 6. Script verification for non-coinbase transactions
		for (tx_idx, tx) in block.transactions.iter().enumerate().skip(1) {
			let spent_outputs = self.resolve_spent_outputs(tx, tx_idx, resolved);
			if let Some(spent) = spent_outputs {
				for (input_idx, input) in tx.vin().iter().enumerate() {
					let script_pubkey = &spent[input_idx].script_pubkey;
					self.params
						.profile
						.script_config
						.verify_script(&input.script_sig, script_pubkey, tx, input_idx, &spent, next_height)
						.map_err(|e| {
							anyhow::anyhow!("script verification failed for tx {tx_idx} input {input_idx}: {e}")
						})?;
				}
			}
		}

		// 7. Accept: update state
		self.update_state_from_block(block, next_height);

		Ok(())
	}

	/// Tries to resolve spent outputs for a transaction from internal UTXO map
	/// or resolved inputs
	fn resolve_spent_outputs(
		&self,
		tx: &Transaction,
		tx_idx: usize,
		resolved: Option<&ResolvedBlockInputs>,
	) -> Option<Vec<TxOut>> {
		// Try resolved inputs first
		if let Some(res) = resolved
			&& let Some(spent) = res.spent_outputs_by_tx.get(tx_idx)
			&& !spent.is_empty()
		{
			return Some(spent.clone());
		}

		// Try internal UTXO map
		let mut outputs = Vec::with_capacity(tx.vin().len());
		for input in tx.vin() {
			if let Some((coin, _)) = self.utxos.get(&input.prev_output) {
				outputs.push(TxOut {
					value: coin.value,
					output_type: coin.output_type,
					script_pubkey: coin.script_pubkey.clone(),
				});
			} else {
				// Can't resolve all inputs, skip script verification
				return None;
			}
		}
		Some(outputs)
	}

	/// Updates headers, timestamps, UTXOs after accepting a block
	fn update_state_from_block(&mut self, block: &Block, height: u32) {
		// Update headers and timestamps
		self.headers.push(block.header.clone());
		self.height = height;
		let ts = block.header.timestamp();
		self.timestamps.push_back(ts);
		if self.timestamps.len() > 16 {
			self.timestamps.pop_front();
		}

		// Derive coinbase signing material for this height
		let is_v2 = height >= self.params.profile.fork_height;
		let coinbase_signer = if is_v2 {
			let (sk, pk) = self.keys.coinbase_schnorr_keypair(height);
			let expected_script = p2pkh_schnorr_script(&pk);
			Some((expected_script, 1u8, SigningMaterial::Schnorr(sk)))
		} else {
			let (sk, pk) = self.keys.coinbase_keypair(height);
			let expected_script = p2pkh_script(&pk);
			Some((expected_script, 0u8, SigningMaterial::Ecdsa(sk)))
		};

		// Remove spent UTXOs, add new ones
		for (tx_idx, tx) in block.transactions.iter().enumerate() {
			// Remove spent
			if !tx.is_coinbase() {
				for input in tx.vin() {
					self.utxos.remove(&input.prev_output);
				}
			}

			// Add new outputs
			let txid = tx.txid();
			for (vout_idx, output) in tx.vout().iter().enumerate() {
				let outpoint = OutPoint {
					txid,
					index: vout_idx as u32,
				};
				let coin = SyntheticCoin {
					value: output.value,
					output_type: output.output_type,
					script_pubkey: output.script_pubkey.clone(),
					height,
				};

				// Track signing material for coinbase outputs that match key-store keys
				let signer = if tx_idx == 0 {
					if let Some((ref expected_script, expected_type, ref material)) = coinbase_signer {
						if &output.script_pubkey == expected_script && output.output_type == expected_type {
							Some(material.clone())
						} else {
							None
						}
					} else {
						None
					}
				} else {
					None
				};

				self.utxos.insert(outpoint, (coin, signer));
			}
		}
	}
}

// ---------------------------------------------------------------------------
// SyntheticBlockBuilder
// ---------------------------------------------------------------------------

/// Builds a block on top of the synthetic chain's current tip
pub struct SyntheticBlockBuilder<'a> {
	chain: &'a SyntheticChain,
	transactions: Vec<Transaction>,
	timestamp: Option<u32>,
	version: Option<i32>,
	bits: Option<u32>,
	solve_pow: bool,
}

impl<'a> SyntheticBlockBuilder<'a> {
	/// Creates a new block builder for the given chain
	pub fn new(chain: &'a SyntheticChain) -> Self {
		Self {
			chain,
			transactions: Vec::new(),
			timestamp: None,
			version: None,
			bits: None,
			solve_pow: false,
		}
	}

	/// Sets the transactions to include (coinbase is auto-prepended)
	pub fn with_transactions(mut self, txs: Vec<Transaction>) -> Self {
		self.transactions = txs;
		self
	}

	/// Overrides the block timestamp
	pub fn with_timestamp(mut self, t: u32) -> Self {
		self.timestamp = Some(t);
		self
	}

	/// Overrides the block version
	pub fn with_version(mut self, v: i32) -> Self {
		self.version = Some(v);
		self
	}

	/// Overrides the difficulty bits
	pub fn with_bits(mut self, b: u32) -> Self {
		self.bits = Some(b);
		self
	}

	/// Enables PoW solving (brute-force nonce search)
	pub fn with_valid_pow(mut self, solve: bool) -> Self {
		self.solve_pow = solve;
		self
	}

	/// Builds the block with auto-generated coinbase and merkle root
	pub fn build(self) -> Block {
		let next_height = self.chain.height + 1;
		let fork_height = self.chain.params.profile.fork_height;
		let is_v2 = next_height >= fork_height;

		let bits = self.bits.unwrap_or_else(|| self.chain.next_difficulty());
		let timestamp = self.timestamp.unwrap_or_else(|| self.chain.adjusted_time());
		let prev_hash = self.chain.tip().block_hash();

		// Generate coinbase with key-store-owned output
		let subsidy = self.chain.params.profile.subsidy.block_subsidy(next_height);
		let coinbase = if is_v2 {
			let (_sk, pk) = self.chain.keys.coinbase_schnorr_keypair(next_height);
			let script = p2pkh_schnorr_script(&pk);
			make_v2_coinbase(next_height, subsidy, script, 1)
		} else {
			let (_sk, pk) = self.chain.keys.coinbase_keypair(next_height);
			let script = p2pkh_script(&pk);
			make_v1_coinbase(next_height, subsidy, script)
		};

		// Prepend coinbase
		let mut all_txs = Vec::with_capacity(self.transactions.len() + 1);
		all_txs.push(coinbase);
		all_txs.extend(self.transactions);

		// Compute merkle root
		let txids: Vec<Hash256> = all_txs.iter().map(Transaction::txid).collect();
		let (merkle_root, _mutated) = if is_v2 {
			compute_merkle_root(&i0coin_consensus::consensus::v2::hash::V2Hasher, &txids)
		} else {
			compute_merkle_root(&i0coin_consensus::consensus::v1::hash::V1Hasher, &txids)
		};

		// Build header
		let header = if is_v2 {
			let version = self.version.unwrap_or(V2_BLOCK_VERSION);
			BlockHeader::v2(
				version,
				prev_hash,
				merkle_root,
				timestamp,
				bits,
				0, // nonce
				next_height,
				Hash256::ZERO,
				Hash256::ZERO,
				Hash256::ZERO,
				0, // signal_bits
			)
		} else {
			let version = self.version.unwrap_or(1);
			BlockHeader::v1(version, prev_hash, merkle_root, timestamp, bits, 0)
		};

		Block {
			header,
			transactions: all_txs,
		}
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

	if let Some(&last) = data.last()
		&& last & 0x80 != 0
	{
		data.push(0x00);
	}

	let len_byte = data.len() as u8;
	let mut result = Vec::with_capacity(data.len() + 1);
	result.push(len_byte);
	result.extend_from_slice(&data);
	result
}
