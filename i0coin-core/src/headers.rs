// SPDX-License-Identifier: Apache-2.0

use std::collections::{HashMap, HashSet};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, anyhow, bail};
use lru::LruCache;
use parking_lot::Mutex;
use tracing::{debug, error, info, trace, warn};

use crate::{
	consensus::v1::block_rules::MAX_FUTURE_BLOCK_TIME as V1_MAX_FUTURE_BLOCK_TIME,
	consensus::v2::difficulty::MAX_FUTURE_BLOCK_TIME as V2_MAX_FUTURE_BLOCK_TIME,
	consensus::{ChainLookup, ConsensusParams, ConsensusProfile, U256, work_from_bits},
	storage::header_store_backend::HeaderStoreBackend,
	types::{block::BlockHeader, hash::Hash256},
	utils::unix_now,
};

/// Maximum number of hashes in a block locator vector
const MAX_LOCATOR_HASHES: usize = 101;

/// Maximum reorg depth allowed
const MAX_REORG_DEPTH: u32 = 1_000;

/// Maximum number of non-active-chain headers to keep in memory
const MAX_FORK_HEADERS: usize = 10_000;

/// Forks older than this many blocks behind the active tip are purged
const MAX_FORK_AGE: u32 = 1_000;

/// Number of headers kept in the LRU cache when a backend is present
const HEADER_LRU_CAPACITY: usize = 100_000;

/// Pre-computed `NonZeroUsize` for the LRU capacity, avoids repeated construction
const HEADER_LRU_CAP: NonZeroUsize = {
	// SAFETY: HEADER_LRU_CAPACITY is 100000, always non-zero
	match NonZeroUsize::new(HEADER_LRU_CAPACITY) {
		Some(v) => v,
		None => unreachable!(),
	}
};

/// Loaded header chain state: (`tip_height`, `tip_hash`, `tips`, `best_known_tip`, `invalid_tips`)
type LoadedChainState = (u32, Hash256, HashSet<Hash256>, (Hash256, U256), HashSet<Hash256>);

/// A block header stored alongside its height and cumulative chainwork
#[derive(Debug, Clone)]
pub struct StoredHeader {
	/// The block header data
	pub header: BlockHeader,
	/// Height of this header in the chain
	pub height: u32,
	/// Cumulative proof-of-work from genesis to this header
	pub chainwork: U256,
}

/// Result of accepting a header via [`HeaderStore::accept_header`]
#[derive(Debug)]
pub enum AcceptResult {
	/// Header accepted, extends active chain or a fork with less work
	Accepted,
	/// Header accepted, fork now has more work than active chain
	NeedReorg,
	/// Header already known
	AlreadyKnown,
}

/// LRU-cached block header store backed by an optional disk backend
///
/// Headers are stored primarily on disk via the `HeaderStoreBackend`. An LRU
/// cache keeps recently-accessed headers in memory for fast lookups. The active
/// chain (height-to-hash mapping) is maintained in the backend; `tip_height`
/// and `tip_hash` track the current chain tip in memory
pub struct HeaderStore {
	cache: Mutex<LruCache<Hash256, StoredHeader>>,
	tip_height: u32,
	tip_hash: Hash256,
	tips: HashSet<Hash256>,
	best_known_tip: (Hash256, U256),
	invalid_tips: HashSet<Hash256>,
	backend: Option<Arc<dyn HeaderStoreBackend>>,
	params: ConsensusParams,
	profile: Arc<ConsensusProfile>,
	cache_hits: AtomicU64,
	cache_misses: AtomicU64,
}

impl ChainLookup for HeaderStore {
	fn header_at(&self, height: u32) -> Option<(u32, u32)> {
		let hash = self.active_hash_at(height)?;
		let stored = self.lookup(&hash)?;
		Some((stored.header.timestamp(), stored.header.bits()))
	}
}

/// Overlays pending batch headers on top of the committed store
///
/// During batch validation, headers already validated in the current batch
/// are not yet committed to the store. This struct makes them visible to
/// difficulty algorithms via [`ChainLookup`]
struct BatchLookup<'a> {
	store: &'a HeaderStore,
	/// Headers validated so far in the current batch, with sequential heights
	pending: &'a [(Hash256, &'a BlockHeader, u32, U256)],
}

impl ChainLookup for BatchLookup<'_> {
	fn header_at(&self, height: u32) -> Option<(u32, u32)> {
		// Check pending batch first (heights are sequential, so O(1) index lookup)
		if let Some(&(_, _, first_height, _)) = self.pending.first()
			&& height >= first_height
		{
			#[allow(clippy::arithmetic_side_effects)] // height >= first_height checked above
			let idx = (height - first_height) as usize;
			if let Some(&(_, header, _, _)) = self.pending.get(idx) {
				return Some((header.timestamp(), header.bits()));
			}
		}
		// Fall back to committed store
		self.store.header_at(height)
	}
}

/// Provides [`ChainLookup`] for fork headers not on the active chain
///
/// Walks `prev_hash` links from a fork tip back until hitting the active chain,
/// collecting fork-specific header data. Falls back to the active chain for
/// shared ancestry
struct ForkLookup<'a> {
	store: &'a HeaderStore,
	/// Fork-specific headers by height (above the fork point)
	fork_headers: HashMap<u32, (u32, u32)>,
}

impl ForkLookup<'_> {
	/// Builds a lookup by walking `prev_hash` from `start` back until hitting
	/// the active chain
	fn build(store: &HeaderStore, start: Hash256) -> ForkLookup<'_> {
		let mut fork_headers = HashMap::new();
		let mut current = start;
		while let Some(stored) = store.lookup(&current) {
			if store.active_hash_at(stored.height) == Some(current) {
				break;
			}
			fork_headers.insert(stored.height, (stored.header.timestamp(), stored.header.bits()));
			if stored.height == 0 {
				break;
			}
			current = stored.header.prev_hash();
		}
		ForkLookup { store, fork_headers }
	}
}

impl ChainLookup for ForkLookup<'_> {
	fn header_at(&self, height: u32) -> Option<(u32, u32)> {
		if let Some(&(ts, bits)) = self.fork_headers.get(&height) {
			return Some((ts, bits));
		}
		// Fall back to active chain (shared ancestry)
		self.store.header_at(height)
	}
}

impl HeaderStore {
	/// Returns the current adjusted time used for header timestamp checks
	///
	/// Today this is local wall clock time. Peer-derived adjustment is handled
	/// by higher layers and can be threaded here later without changing the
	/// validation call sites
	fn current_adjusted_time() -> u32 {
		#[allow(clippy::cast_possible_truncation)] // Unix timestamp fits u32 until 2106
		{
			unix_now() as u32
		}
	}

	/// Returns the median-time-past for a specific chain head
	///
	/// If `chain_head` is on the active chain, uses the active-chain lookup
	/// directly. Otherwise overlays the fork ancestry rooted at `chain_head`
	pub fn median_time_past_for_head(&self, chain_head: Hash256) -> Option<u32> {
		let stored = self.lookup(&chain_head)?;
		if self.active_hash_at(stored.height) == Some(chain_head) {
			return self.profile.block_rules.compute_median_time_past(self, stored.height);
		}

		let fork_lookup = ForkLookup::build(self, chain_head);
		self.profile
			.block_rules
			.compute_median_time_past(&fork_lookup, stored.height)
	}

	/// Validates timestamp rules for a header using the ancestry of its parent
	///
	/// Headers must be strictly newer than the parent chain's MTP and not too
	/// far in the future relative to `adjusted_time`
	fn validate_header_time(&self, header: &BlockHeader, height: u32, adjusted_time: u32) -> Result<()> {
		if height == 0 {
			return Ok(());
		}

		let parent_hash = header.prev_hash();
		let mtp = self
			.median_time_past_for_head(parent_hash)
			.ok_or_else(|| anyhow!("failed to compute MTP for parent {parent_hash}"))?;

		let max_future = Self::max_future_time(height, self.params.v2_fork_height);
		Self::check_timestamp(header.timestamp(), mtp, adjusted_time, max_future)
	}

	/// Checks that `timestamp` is strictly after `mtp` and not more than
	/// `max_future` seconds past `adjusted_time`
	fn check_timestamp(timestamp: u32, mtp: u32, adjusted_time: u32, max_future: u32) -> Result<()> {
		if timestamp <= mtp {
			bail!("time-too-old: header timestamp {timestamp} <= MTP {mtp}");
		}
		let max_time = adjusted_time.saturating_add(max_future);
		if timestamp > max_time {
			bail!("time-too-new: header timestamp {timestamp} > adjusted_time + {max_future} ({max_time})");
		}
		Ok(())
	}

	/// Returns the future-time limit that applies at `height`
	const fn max_future_time(height: u32, fork_height: u32) -> u32 {
		if height >= fork_height {
			V2_MAX_FUTURE_BLOCK_TIME
		} else {
			V1_MAX_FUTURE_BLOCK_TIME
		}
	}

	/// Creates a new header store initialized with the genesis block at height 0
	///
	/// The LRU cache is unbounded (no backend), so nothing gets evicted.
	/// No persistence backend is used
	pub fn new(genesis_header: BlockHeader, params: ConsensusParams, profile: Arc<ConsensusProfile>) -> Self {
		Self::with_backend(genesis_header, params, profile, None)
	}

	/// Creates a header store with an optional persistence backend
	///
	/// If a backend is provided and contains stored headers, the in-memory
	/// state is populated from disk. The genesis block hash is verified on
	/// reload -- a mismatch means wrong network, so we clear the database
	/// and start fresh
	pub fn with_backend(
		genesis_header: BlockHeader,
		params: ConsensusParams,
		profile: Arc<ConsensusProfile>,
		backend: Option<Arc<dyn HeaderStoreBackend>>,
	) -> Self {
		let genesis_hash = genesis_header.block_hash();

		if let Some(ref be) = backend {
			match Self::try_load_from_backend(be.as_ref(), genesis_hash) {
				Ok(Some((tip_height, tip_hash, tips, best_known_tip, invalid_tips))) => {
					info!(tip_height, tip_hash = %tip_hash, "loaded headers from disk");

					// Pre-populate LRU with recent headers
					let cache_cap = HEADER_LRU_CAP;
					let mut cache = LruCache::new(cache_cap);
					// HEADER_LRU_CAPACITY is a small constant (5000), well within u32
					#[allow(clippy::cast_possible_truncation)]
					let start = tip_height.saturating_sub(HEADER_LRU_CAPACITY as u32);
					for h in start..=tip_height {
						if let Ok(Some(hash)) = be.load_active_hash(h)
							&& let Ok(Some((header, height, chainwork))) = be.load_one(&hash)
						{
							cache.put(
								hash,
								StoredHeader {
									header,
									height,
									chainwork,
								},
							);
						}
					}

					return Self {
						cache: Mutex::new(cache),
						tip_height,
						tip_hash,
						tips,
						best_known_tip,
						invalid_tips,
						backend,
						params,
						profile,
						cache_hits: AtomicU64::new(0),
						cache_misses: AtomicU64::new(0),
					};
				}
				Ok(None) => {
					// Empty database or cleared after mismatch, persist genesis
					let genesis_chainwork = work_from_bits(genesis_header.bits());
					if let Err(e) = be.persist_header(&genesis_hash, &genesis_header, 0, genesis_chainwork) {
						error!(error = %e, "failed to persist genesis header, disabling backend");
						return Self::make_fresh(genesis_header, genesis_hash, params, profile, None);
					}
					if let Err(e) = be.set_active_hash(0, &genesis_hash) {
						error!(error = %e, "failed to persist genesis active hash, disabling backend");
						return Self::make_fresh(genesis_header, genesis_hash, params, profile, None);
					}
				}
				Err(e) => {
					error!(error = %e, "failed to load headers from backend, disabling backend");
					return Self::make_fresh(genesis_header, genesis_hash, params, profile, None);
				}
			}
		}

		Self::make_fresh(genesis_header, genesis_hash, params, profile, backend)
	}

	/// Attempts to load header chain info from the backend
	///
	/// Returns `Ok(Some(...))` on successful load with (`tip_height`, `tip_hash`,
	/// `tips`, `best_known_tip`, `invalid_tips`). Returns `Ok(None)` if empty or
	/// cleared due to genesis mismatch, and `Err` on failure
	pub(crate) fn try_load_from_backend(
		be: &dyn HeaderStoreBackend,
		genesis_hash: Hash256,
	) -> Result<Option<LoadedChainState>> {
		// Load invalid tips
		let invalid_tips: HashSet<Hash256> = be.load_invalid_tips()?.into_iter().collect();

		let chain_len = be.active_chain_len()?;
		if chain_len == 0 {
			return Ok(None);
		}

		// Verify genesis matches
		let stored_genesis = be.load_active_hash(0)?;
		match stored_genesis {
			Some(h) if h == genesis_hash => {}
			Some(_) => {
				error!("genesis mismatch in header database, clearing and starting fresh");
				be.clear()?;
				return Ok(None);
			}
			None => {
				error!("active chain has entries but no genesis, clearing");
				be.clear()?;
				return Ok(None);
			}
		}

		// Get tip info
		#[allow(clippy::arithmetic_side_effects)] // chain_len > 0 checked above
		let tip_height = chain_len - 1;
		let tip_hash = be
			.load_active_hash(tip_height)?
			.context("active chain missing tip entry")?;

		// Load tip header to get chainwork
		let (_, _, tip_chainwork) = be.load_one(&tip_hash)?.context("tip header not found in backend")?;

		// Start with just the active tip. Fork tips are re-discovered
		// via accept_header when peers send headers on other chains
		let mut tips = HashSet::new();
		tips.insert(tip_hash);
		let best_known_tip = (tip_hash, tip_chainwork);

		Ok(Some((tip_height, tip_hash, tips, best_known_tip, invalid_tips)))
	}

	/// Creates a fresh in-memory store with only the genesis header
	fn make_fresh(
		genesis_header: BlockHeader,
		genesis_hash: Hash256,
		params: ConsensusParams,
		profile: Arc<ConsensusProfile>,
		backend: Option<Arc<dyn HeaderStoreBackend>>,
	) -> Self {
		let genesis_chainwork = work_from_bits(genesis_header.bits());

		// Without backend, use unbounded cache so tests work without eviction
		let mut cache = if backend.is_some() {
			LruCache::new(HEADER_LRU_CAP)
		} else {
			LruCache::unbounded()
		};
		cache.put(
			genesis_hash,
			StoredHeader {
				header: genesis_header,
				height: 0,
				chainwork: genesis_chainwork,
			},
		);

		// Persist genesis to active chain if backend exists
		if let Some(ref be) = backend
			&& let Err(e) = be.set_active_hash(0, &genesis_hash)
		{
			error!(error = %e, "failed to persist genesis active hash");
		}

		let mut tips = HashSet::new();
		tips.insert(genesis_hash);

		Self {
			cache: Mutex::new(cache),
			tip_height: 0,
			tip_hash: genesis_hash,
			tips,
			best_known_tip: (genesis_hash, genesis_chainwork),
			invalid_tips: HashSet::new(),
			backend,
			params,
			profile,
			cache_hits: AtomicU64::new(0),
			cache_misses: AtomicU64::new(0),
		}
	}

	/// Applies pre-loaded backend data and stores the backend reference
	///
	/// Called after [`try_load_from_backend`] has done the heavy lifting
	/// outside of any lock. This method only does a fast pointer swap
	pub(crate) fn apply_backend_load(
		&mut self,
		result: Result<Option<LoadedChainState>>,
		backend: Arc<dyn HeaderStoreBackend>,
	) {
		match result {
			Ok(Some((tip_height, tip_hash, tips, best_known_tip, invalid_tips))) => {
				info!(tip_height, tip_hash = %tip_hash, "loaded headers from disk");

				// Pre-populate LRU cache with recent headers
				let cap = HEADER_LRU_CAP;
				let mut cache = LruCache::new(cap);
				// HEADER_LRU_CAPACITY is a small constant (5000), well within u32
				#[allow(clippy::cast_possible_truncation)]
				let start = tip_height.saturating_sub(HEADER_LRU_CAPACITY as u32);
				for h in start..=tip_height {
					if let Ok(Some(hash)) = backend.load_active_hash(h)
						&& let Ok(Some((header, height, chainwork))) = backend.load_one(&hash)
					{
						cache.put(
							hash,
							StoredHeader {
								header,
								height,
								chainwork,
							},
						);
					}
				}

				self.cache = Mutex::new(cache);
				self.tip_height = tip_height;
				self.tip_hash = tip_hash;
				self.tips = tips;
				self.best_known_tip = best_known_tip;
				self.invalid_tips = invalid_tips;
				self.backend = Some(backend);
			}
			Ok(None) => {
				// Empty database or cleared after genesis mismatch, persist our genesis
				let genesis_hash = self.genesis();
				let genesis_stored = self.lookup(&genesis_hash);
				if let Some(ref stored) = genesis_stored {
					let genesis_chainwork = work_from_bits(stored.header.bits());
					if let Err(e) = backend.persist_header(&genesis_hash, &stored.header, 0, genesis_chainwork) {
						error!(error = %e, "failed to persist genesis header, disabling backend");
						return;
					}
					if let Err(e) = backend.set_active_hash(0, &genesis_hash) {
						error!(error = %e, "failed to persist genesis active hash, disabling backend");
						return;
					}
				}
				// Replace unbounded cache with bounded one now that we have a backend
				let cap = HEADER_LRU_CAP;
				let mut new_cache = LruCache::new(cap);
				if let Some(stored) = genesis_stored {
					new_cache.put(genesis_hash, stored);
				}
				self.cache = Mutex::new(new_cache);
				self.backend = Some(backend);
			}
			Err(e) => {
				error!(error = %e, "failed to load headers from backend, disabling backend");
			}
		}
	}

	/// Looks up a header by hash, checking LRU cache first then backend
	fn lookup(&self, hash: &Hash256) -> Option<StoredHeader> {
		let mut cache = self.cache.lock();
		if let Some(stored) = cache.get(hash) {
			self.cache_hits.fetch_add(1, Ordering::Relaxed);
			return Some(stored.clone());
		}
		drop(cache);
		self.cache_misses.fetch_add(1, Ordering::Relaxed);
		let be = self.backend.as_ref()?;
		match be.load_one(hash) {
			Ok(Some((header, height, chainwork))) => {
				let stored = StoredHeader {
					header,
					height,
					chainwork,
				};
				self.cache.lock().put(*hash, stored.clone());
				Some(stored)
			}
			Ok(None) => None,
			Err(e) => {
				error!(error = %e, hash = %hash, "failed to load header from backend");
				None
			}
		}
	}

	/// Looks up the hash at a given height on the active chain
	///
	/// In production (with backend), reads from the `ACTIVE_CHAIN` table.
	/// Without a backend (tests only), falls back to walking `prev_hash`
	/// links through the cache. The fallback returns `None` if any link
	/// has been evicted from the LRU -- this is acceptable because tests
	/// use an unbounded cache, and production always has a backend
	fn active_hash_at(&self, height: u32) -> Option<Hash256> {
		if height > self.tip_height {
			return None;
		}
		// Try backend first
		if let Some(ref be) = self.backend {
			match be.load_active_hash(height) {
				Ok(Some(hash)) => return Some(hash),
				Ok(None) => {} // Fall through to cache walk
				Err(e) => {
					error!(error = %e, height, "failed to load active chain hash from backend");
				}
			}
		}
		// Fallback: walk backward from tip via prev_hash (tests only)
		let mut current = self.tip_hash;
		loop {
			let cache = self.cache.lock();
			let stored = cache.peek(&current)?.clone();
			drop(cache);
			if stored.height == height {
				return Some(current);
			}
			if stored.height == 0 {
				return None;
			}
			current = stored.header.prev_hash();
		}
	}

	/// Validates a header chains to the given tip, returning the new height
	///
	/// Shared logic between `add_header` (real tip) and `add_headers` (shadow tip)
	fn validate_chains_to_tip(
		&self,
		hash: Hash256,
		header: &BlockHeader,
		tip_hash: Hash256,
		tip_height: u32,
	) -> Result<u32> {
		if header.prev_hash() != tip_hash {
			if self.lookup(&header.prev_hash()).is_some() {
				warn!(
					block_hash = %hash,
					prev_hash = %header.prev_hash(),
					tip = %tip_hash,
					"rejecting header that forks off a non-tip block"
				);
				bail!("header {hash} chains to {}, not tip {tip_hash}", header.prev_hash());
			}
			warn!(
				block_hash = %hash,
				prev_hash = %header.prev_hash(),
				"rejecting orphan header with unknown prev_hash"
			);
			bail!("orphan header {hash}: unknown prev_hash {}", header.prev_hash());
		}

		let height = tip_height.checked_add(1).context("chain height would overflow u32")?;

		Ok(height)
	}

	/// Validates a single header against the current tip without modifying state
	///
	/// Returns `(hash, height)` on success
	fn validate_header(&self, header: &BlockHeader) -> Result<(Hash256, u32)> {
		let hash = header.block_hash();

		if self.lookup(&hash).is_some() {
			warn!(block_hash = %hash, "rejecting duplicate header");
			bail!("duplicate header {hash}");
		}

		let (tip_hash, tip_height) = self.tip();
		let height = self.validate_chains_to_tip(hash, header, tip_hash, tip_height)?;

		Ok((hash, height))
	}

	/// Validates proof-of-work and checkpoint hash for a header
	///
	/// `PoW` is skipped for heights at or below the last checkpoint (assumed valid).
	/// At exact checkpoint heights, the block hash must match the checkpoint value
	fn validate_pow_and_checkpoint(&self, hash: Hash256, header: &BlockHeader, height: u32) -> Result<()> {
		let last_cp = self.params.last_checkpoint_height();

		// At exact checkpoint heights, verify the hash matches
		if let Some(expected) = self.params.checkpoint_hash_at(height) {
			let expected_hash = Hash256::from_bytes(expected);
			if hash != expected_hash {
				warn!(
					height,
					expected = %expected_hash,
					got = %hash,
					"block hash does not match checkpoint"
				);
				bail!("checkpoint mismatch at height {height}: expected {expected_hash}, got {hash}");
			}
		}

		// Non-legacy blocks must carry our chain ID. Without this, blocks from
		// other Namecoin-derived chains could be injected into our chain
		// (matches CheckBlockHeader in the C++ node)
		if !header.is_legacy() && self.params.strict_chain_id && header.chain_id() != self.params.auxpow_chain_id {
			bail!(
				"block at height {height} has wrong chain ID {} (expected {})",
				header.chain_id(),
				self.params.auxpow_chain_id
			);
		}

		// After AuxPoW activation, legacy blocks (version == 1) are no longer
		// accepted. Miners must use versioned headers with a chain ID
		// (matches ContextualCheckBlockHeader / AllowLegacyBlocks)
		if height >= self.params.auxpow_start_height && header.is_legacy() {
			bail!(
				"legacy block at height {height} not allowed (height >= {})",
				self.params.auxpow_start_height
			);
		}

		// If the AuxPoW flag is set, validate the full merge-mining proof:
		// merkle branches, coinbase commitment, chain ID exclusion, slot index.
		// The actual PoW hash check happens below (pow_hash routes to the
		// parent header automatically for AuxPoW blocks)
		if header.is_auxpow() && height > last_cp {
			let auxpow = header
				.auxpow()
				.ok_or_else(|| anyhow!("block at height {height} has auxpow flag but no auxpow data"))?;
			auxpow
				.validate(hash, &self.params)
				.with_context(|| format!("auxpow validation failed at height {height}"))?;
		}

		// PoW validation: skip for heights at or below last checkpoint
		if height > last_cp {
			self.profile
				.pow
				.check_proof_of_work(header)
				.with_context(|| format!("header at height {height} fails proof-of-work check"))?;
		}

		Ok(())
	}

	/// Inserts a validated header into the cache and updates active chain state
	fn commit_to_memory(&mut self, hash: Hash256, header: &BlockHeader, height: u32, chainwork: U256) {
		// Update tips: the new header's parent is no longer a tip since it has a child
		self.tips.remove(&header.prev_hash());
		self.tips.insert(hash);

		let mut stripped = header.clone();
		stripped.strip_auxpow();

		self.cache.lock().put(
			hash,
			StoredHeader {
				header: stripped,
				height,
				chainwork,
			},
		);

		self.tip_height = height;
		self.tip_hash = hash;

		if chainwork > self.best_known_tip.1 {
			self.best_known_tip = (hash, chainwork);
		}
		debug!(block_hash = %hash, height, "stored header");
	}

	/// Adds a single block header to the chain, returning its height
	///
	/// The header's `prev_hash` must reference the current chain tip.
	/// Duplicate headers (same block hash already stored) are rejected.
	/// Headers that reference a known block that is NOT the tip are rejected
	/// (linear chain only during IBD, no forks).
	///
	/// If a backend is configured, the header is persisted BEFORE being added
	/// to in-memory state. A persist failure prevents the in-memory insert
	pub fn add_header(&mut self, header: &BlockHeader) -> Result<u32> {
		self.add_header_with_time(header, Self::current_adjusted_time())
	}

	/// Adds a single block header to the active chain using the provided adjusted time
	///
	/// This is used by network handlers and tests that need deterministic
	/// timestamp validation
	pub fn add_header_with_time(&mut self, header: &BlockHeader, adjusted_time: u32) -> Result<u32> {
		let (hash, height) = self.validate_header(header)?;

		// Validate difficulty target matches expected value
		let expected_bits = self
			.profile
			.difficulty
			.next_work_required(height, self as &Self, &self.params)?;
		if header.bits() != expected_bits {
			warn!(
				height,
				expected = format_args!("{expected_bits:#010x}"),
				got = format_args!("{:#010x}", header.bits()),
				"rejecting header with invalid difficulty"
			);
			bail!(
				"invalid difficulty at height {height}: expected {expected_bits:#010x}, got {:#010x}",
				header.bits()
			);
		}

		self.validate_header_time(header, height, adjusted_time)
			.with_context(|| format!("header at height {height} fails contextual time checks"))?;

		self.validate_pow_and_checkpoint(hash, header, height)?;

		// Compute chainwork
		let parent_chainwork = self.lookup(&self.tip_hash).map_or_else(U256::zero, |s| s.chainwork);
		#[allow(clippy::arithmetic_side_effects)] // chainwork addition cannot overflow U256 in practice
		let chainwork = parent_chainwork + work_from_bits(header.bits());

		// Persist first, then commit to memory
		if let Some(ref be) = self.backend {
			be.persist_header(&hash, header, height, chainwork)
				.with_context(|| format!("failed to persist header at height {height}"))?;
			be.set_active_hash(height, &hash)
				.with_context(|| format!("failed to persist active chain at height {height}"))?;
		}

		self.commit_to_memory(hash, header, height, chainwork);
		Ok(height)
	}

	/// Adds multiple block headers in sequence, skipping duplicates
	///
	/// Validates that headers form a continuous chain: each header's `prev_hash`
	/// must be the hash of the previous header in the batch (or connect to the
	/// current tip for the first non-duplicate). Duplicates at the start of the
	/// batch are skipped. Returns the number of headers actually added
	///
	/// If a backend is configured, the entire batch is persisted in a single
	/// transaction BEFORE being added to in-memory state
	pub fn add_headers(&mut self, headers: &[BlockHeader]) -> Result<u32> {
		self.add_headers_with_time(headers, Self::current_adjusted_time())
	}

	/// Adds multiple block headers in sequence using the provided adjusted time
	pub fn add_headers_with_time(&mut self, headers: &[BlockHeader], adjusted_time: u32) -> Result<u32> {
		let validated = self.validate_batch(headers, adjusted_time)?;

		if validated.is_empty() {
			return Ok(0);
		}

		// Persist first, then commit to memory (safe API: no side effects on failure)
		if let Some(ref be) = self.backend {
			let batch: Vec<(Hash256, BlockHeader, u32, U256)> = validated
				.iter()
				.map(|&(hash, header, height, chainwork)| (hash, header.clone(), height, chainwork))
				.collect();
			be.persist_headers(&batch).context("failed to persist header batch")?;

			// Batch-write the active chain entries in a single transaction
			let active_entries: Vec<(u32, Hash256)> =
				validated.iter().map(|&(hash, _, height, _)| (height, hash)).collect();
			be.set_active_hashes(&active_entries)
				.context("failed to persist active chain batch")?;
		}

		#[allow(clippy::cast_possible_truncation)] // validated.len() <= headers.len() <= u32::MAX
		let added = validated.len() as u32;
		for (hash, header, height, chainwork) in validated {
			self.commit_to_memory(hash, header, height, chainwork);
		}

		Ok(added)
	}

	/// Validates and commits headers to in-memory state
	///
	/// Returns the batch data needed for persistence. The caller must
	/// call `persist_and_activate_batch` outside the write lock to avoid
	/// blocking readers during disk I/O
	pub fn validate_and_commit(&mut self, headers: &[BlockHeader]) -> Result<Vec<(Hash256, BlockHeader, u32, U256)>> {
		self.validate_and_commit_with_time(headers, Self::current_adjusted_time())
	}

	/// Validates and commits headers using the provided adjusted time
	pub fn validate_and_commit_with_time(
		&mut self,
		headers: &[BlockHeader],
		adjusted_time: u32,
	) -> Result<Vec<(Hash256, BlockHeader, u32, U256)>> {
		let validated = self.validate_batch(headers, adjusted_time)?;

		if validated.is_empty() {
			return Ok(Vec::new());
		}

		let batch: Vec<(Hash256, BlockHeader, u32, U256)> = validated
			.iter()
			.map(|&(hash, header, height, chainwork)| (hash, header.clone(), height, chainwork))
			.collect();

		for (hash, header, height, chainwork) in &validated {
			self.commit_to_memory(*hash, header, *height, *chainwork);
		}

		Ok(batch)
	}

	/// Persists headers and active chain entries atomically
	///
	/// Only requires `&self` so it can be called with a read lock,
	/// allowing other readers to proceed concurrently. Uses a single
	/// redb transaction so a crash cannot leave `ACTIVE_CHAIN`
	/// referencing headers missing from the HEADERS table
	pub fn persist_and_activate_batch(&self, batch: &[(Hash256, BlockHeader, u32, U256)]) -> Result<()> {
		if let Some(ref be) = self.backend {
			let active_entries: Vec<(u32, Hash256)> =
				batch.iter().map(|(hash, _, height, _)| (*height, *hash)).collect();
			be.persist_and_activate(batch, &active_entries)
				.context("failed to persist headers and active chain")?;
		}
		Ok(())
	}

	/// Validates a batch of headers without modifying state
	///
	/// Two-phase validation: phase 1 checks chain continuity, difficulty, and
	/// checkpoint hashes sequentially. Phase 2 validates SHA-256d proof-of-work
	/// in parallel using rayon, since each SHA-256d call is independent and
	/// CPU-expensive (~2ms per header)
	#[allow(clippy::too_many_lines)] // validation steps are sequential and splitting would obscure the flow
	fn validate_batch<'a>(
		&self,
		headers: &'a [BlockHeader],
		adjusted_time: u32,
	) -> Result<Vec<(Hash256, &'a BlockHeader, u32, U256)>> {
		if headers.is_empty() {
			return Ok(Vec::new());
		}

		// Validate intra-batch continuity: each header must chain to the previous
		// one in the message (matching C++ node behavior)
		for i in 1..headers.len() {
			#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
			// i >= 1 so i-1 is safe; i < len by loop bound
			let expected_prev = headers[i - 1].block_hash();
			#[allow(clippy::indexing_slicing)] // i < headers.len() by loop bound
			let current = &headers[i];
			if current.prev_hash() != expected_prev {
				warn!(
					index = i,
					expected = %expected_prev,
					got = %current.prev_hash(),
					"headers batch has broken chain continuity"
				);
				bail!("header at index {i} does not chain to previous header in batch");
			}
		}

		// Phase 1: Sequential validation (chain linkage, difficulty, checkpoints)
		let last_cp = self.params.last_checkpoint_height();
		let mut validated: Vec<(Hash256, &BlockHeader, u32, U256)> = Vec::new();
		let mut shadow_tip = self.tip();
		for header in headers {
			let hash = header.block_hash();
			if self.lookup(&hash).is_some() {
				trace!(block_hash = %hash, "skipping duplicate header in batch");
				continue;
			}

			let (tip_hash, tip_height) = shadow_tip;
			let height = self.validate_chains_to_tip(hash, header, tip_hash, tip_height)?;

			// Validate difficulty using overlay that sees both store and pending batch
			let lookup = BatchLookup {
				store: self,
				pending: &validated,
			};
			let expected_bits = self
				.profile
				.difficulty
				.next_work_required(height, &lookup, &self.params)?;
			if header.bits() != expected_bits {
				warn!(
					height,
					expected = format_args!("{expected_bits:#010x}"),
					got = format_args!("{:#010x}", header.bits()),
					"rejecting header with invalid difficulty"
				);
				bail!(
					"invalid difficulty at height {height}: expected {expected_bits:#010x}, got {:#010x}",
					header.bits()
				);
			}

			// Checkpoint hash verification (fast, stays in sequential phase)
			if let Some(expected) = self.params.checkpoint_hash_at(height) {
				let expected_hash = Hash256::from_bytes(expected);
				if hash != expected_hash {
					warn!(
						height,
						expected = %expected_hash,
						got = %hash,
						"block hash does not match checkpoint"
					);
					bail!("checkpoint mismatch at height {height}: expected {expected_hash}, got {hash}");
				}
			}

			// After AuxPoW activation, miners must use versioned headers with
			// a chain ID instead of legacy version==1 blocks
			if height >= self.params.auxpow_start_height && header.is_legacy() {
				bail!("legacy block at height {height} not allowed after auxpow activation");
			}
			if !header.is_legacy() && self.params.strict_chain_id && header.chain_id() != self.params.auxpow_chain_id {
				bail!(
					"block at height {height} has wrong chain ID {} (expected {})",
					header.chain_id(),
					self.params.auxpow_chain_id
				);
			}

			let parent_height = height
				.checked_sub(1)
				.ok_or_else(|| anyhow!("cannot compute parent height for header at height {height}"))?;
			let mtp = lookup
				.header_at(parent_height)
				.and_then(|_| {
					self.profile
						.block_rules
						.compute_median_time_past(&lookup, parent_height)
				})
				.ok_or_else(|| anyhow!("failed to compute MTP for parent {}", header.prev_hash()))?;
			let max_future = Self::max_future_time(height, self.params.v2_fork_height);
			Self::check_timestamp(header.timestamp(), mtp, adjusted_time, max_future)
				.with_context(|| format!("header at height {height} fails contextual time checks"))?;

			// Compute cumulative chainwork
			let prev_hash = header.prev_hash();
			let parent_chainwork = self.lookup(&prev_hash).map_or_else(
				|| {
					// Parent is in the pending batch (not yet committed)
					validated
						.iter()
						.rev()
						.find(|(h, _, _, _)| *h == prev_hash)
						.map_or_else(U256::zero, |(_, _, _, cw)| *cw)
				},
				|stored| stored.chainwork,
			);
			#[allow(clippy::arithmetic_side_effects)] // chainwork addition cannot overflow U256 in practice
			let chainwork = parent_chainwork + work_from_bits(header.bits());

			validated.push((hash, header, height, chainwork));
			shadow_tip = (hash, height);
		}

		// Phase 2: Parallel PoW and AuxPoW validation (expensive)
		// Only run for headers above the last checkpoint height
		let needs_validation = validated.iter().any(|&(_, _, h, _)| h > last_cp);
		if needs_validation {
			use rayon::prelude::*;

			let pow_failure = validated
				.par_iter()
				.filter(|(_, _, height, _)| *height > last_cp)
				.find_any(|(_, header, _, _)| self.profile.pow.check_proof_of_work(header).is_err());

			if let Some(&(hash, _, height, _)) = pow_failure {
				warn!(height, block_hash = %hash, "header fails proof-of-work validation");
				bail!("header at height {height} fails proof-of-work check");
			}

			// AuxPoW structural validation runs in parallel too -- each header's
			// merkle branch verification and coinbase commitment check is
			// independent and involves hashing
			let auxpow_failure = validated
				.par_iter()
				.filter(|(_, header, height, _)| *height > last_cp && header.is_auxpow())
				.find_any(|(hash, header, _, _)| {
					header
						.auxpow()
						.is_none_or(|auxpow| auxpow.validate(*hash, &self.params).is_err())
				});

			if let Some(&(hash, _, height, _)) = auxpow_failure {
				warn!(height, block_hash = %hash, "header fails auxpow validation");
				bail!("header at height {height} fails auxpow validation");
			}
		}

		Ok(validated)
	}

	/// Persists a batch of headers to the backend (if configured)
	///
	/// This only requires `&self` so it can be called with a read lock,
	/// allowing other readers to proceed concurrently
	pub fn persist_batch(&self, batch: &[(Hash256, BlockHeader, u32, U256)]) -> Result<()> {
		if let Some(ref be) = self.backend {
			be.persist_headers(batch).context("failed to persist header batch")?;
		}
		Ok(())
	}

	/// Looks up a stored header by its block hash
	pub fn get(&self, hash: &Hash256) -> Option<StoredHeader> {
		self.lookup(hash)
	}

	/// Returns the block hash at the given height on the active chain, if it exists
	pub fn hash_at_height(&self, height: u32) -> Option<Hash256> {
		if height > self.tip_height {
			return None;
		}
		self.active_hash_at(height)
	}

	/// Returns block hashes for a range of heights in a single call
	///
	/// Avoids per-height lock acquisition by extracting a batch of
	/// (height, hash) pairs. Heights beyond the current tip are silently skipped
	pub fn hashes_in_range(&self, start: u32, end: u32) -> Vec<(u32, Hash256)> {
		let capped_end = end.min(self.tip_height.saturating_add(1));
		if start >= capped_end {
			return Vec::new();
		}

		self.backend.as_ref().map_or_else(
			|| {
				// No backend (tests): linear scan of cache entries by height
				let cache = self.cache.lock();
				let mut result = Vec::new();
				for h in start..capped_end {
					if let Some((hash, _)) = cache.iter().find(|(_, stored)| stored.height == h) {
						result.push((h, *hash));
					}
				}
				result
			},
			|be| match be.load_active_hashes_range(start, capped_end) {
				Ok(result) => result,
				Err(e) => {
					error!(error = %e, start, end = capped_end, "failed to load active hashes range");
					Vec::new()
				}
			},
		)
	}

	/// Returns the compact target (nBits) of the current chain tip
	pub fn tip_bits(&self) -> u32 {
		self.lookup(&self.tip_hash).map_or(0, |s| s.header.bits())
	}

	/// Returns the current active chain tip as (hash, height)
	pub const fn tip(&self) -> (Hash256, u32) {
		(self.tip_hash, self.tip_height)
	}

	/// Returns the height of the current active chain tip
	pub const fn height(&self) -> u32 {
		self.tip_height
	}

	/// Returns the genesis block hash
	///
	/// The store is always initialized with genesis, so this always succeeds.
	/// If genesis is somehow missing (corrupted state), logs an error and
	/// returns `tip_hash` as a best-effort fallback rather than panicking
	pub fn genesis(&self) -> Hash256 {
		if let Some(hash) = self.active_hash_at(0) {
			return hash;
		}
		// Fallback: scan cache for height 0 (test-only without backend)
		let result = self
			.cache
			.lock()
			.iter()
			.find(|(_, stored)| stored.height == 0)
			.map(|(hash, _)| *hash);
		if let Some(hash) = result {
			return hash;
		}
		error!("genesis header missing from header store, this should never happen");
		self.tip_hash
	}

	/// Builds a block locator vector from tip back to genesis
	///
	/// The first 10 hashes step back by 1, then the step doubles each iteration.
	/// Genesis is always the last entry. The result is capped at `MAX_LOCATOR_HASHES`
	pub fn build_locator(&self) -> Vec<Hash256> {
		let tip_height = self.tip_height;
		let mut locator = Vec::new();
		let mut height = tip_height;
		let mut step: u32 = 1;
		let mut consecutive = 0u32;

		loop {
			if let Some(hash) = self.active_hash_at(height) {
				locator.push(hash);
			}

			if locator.len() >= MAX_LOCATOR_HASHES {
				break;
			}

			if height == 0 {
				break;
			}

			if consecutive < 10 {
				#[allow(clippy::arithmetic_side_effects)] // consecutive < 10, so +1 stays well within u32
				{
					consecutive += 1;
				}
				height = height.saturating_sub(1);
			} else {
				// Once we pass the first 10, start doubling step and ensure we don't go below 0
				height = height.saturating_sub(step);
				// Double step, cap at u32::MAX to avoid overflow
				step = step.saturating_mul(2);
			}
		}

		// Always include genesis if not already present
		let genesis = self.genesis();
		if locator.last().copied() != Some(genesis) && locator.len() < MAX_LOCATOR_HASHES {
			locator.push(genesis);
		}

		locator
	}

	/// Returns up to `max_count` headers starting after `start_height`
	///
	/// Iterates the height index from `start_height + 1` upward. Stops early if
	/// `stop_hash` is non-zero and a header with that hash is encountered (that
	/// header is included in the result). Returns an empty vec if `start_height`
	/// is already at or beyond the tip
	pub fn get_headers_after(&self, start_height: u32, max_count: usize, stop_hash: Hash256) -> Vec<BlockHeader> {
		let tip_height = self.tip_height;
		if start_height >= tip_height {
			return Vec::new();
		}

		let mut headers = Vec::new();
		// start_height + 1 is safe: start_height < tip_height <= u32::MAX
		#[allow(clippy::arithmetic_side_effects)] // start_height < tip_height, so +1 won't overflow
		let mut h = start_height + 1;

		while h <= tip_height && headers.len() < max_count {
			if let Some(hash) = self.active_hash_at(h)
				&& let Some(stored) = self.lookup(&hash)
			{
				headers.push(stored.header.clone());
				if stop_hash != Hash256::ZERO && hash == stop_hash {
					break;
				}
			}

			// h <= tip_height <= u32::MAX, and we break before overflow
			#[allow(clippy::arithmetic_side_effects)] // h <= tip_height < u32::MAX
			{
				h += 1;
			}
		}

		headers
	}

	/// Returns a reference to the consensus params
	pub const fn params(&self) -> &ConsensusParams {
		&self.params
	}

	/// Returns a reference to the active consensus profile
	pub fn profile(&self) -> &ConsensusProfile {
		self.profile.as_ref()
	}

	/// Accepts a single header that may create or extend a fork
	///
	/// Unlike `add_header` which only accepts headers extending the active tip,
	/// this method accepts headers extending any known block. Used post-IBD
	pub fn accept_header(&mut self, header: BlockHeader) -> Result<AcceptResult> {
		self.accept_header_with_time(header, Self::current_adjusted_time())
	}

	/// Accepts a single header using the provided adjusted time
	pub fn accept_header_with_time(&mut self, header: BlockHeader, adjusted_time: u32) -> Result<AcceptResult> {
		let hash = header.block_hash();

		// Already known?
		if self.lookup(&hash).is_some() {
			return Ok(AcceptResult::AlreadyKnown);
		}

		// Reject headers extending invalid tips
		if self.invalid_tips.contains(&header.prev_hash()) {
			bail!("header extends invalid chain");
		}

		// Get parent
		let parent = self
			.lookup(&header.prev_hash())
			.context("orphan header: unknown prev_hash")?;
		let height = parent.height.checked_add(1).context("chain height overflow")?;
		#[allow(clippy::arithmetic_side_effects)] // chainwork addition cannot overflow U256 in practice
		let chainwork = parent.chainwork + work_from_bits(header.bits());

		// Difficulty check using ForkLookup for correct ancestor traversal
		let fork_lookup = ForkLookup::build(self, header.prev_hash());
		let expected_bits = self
			.profile
			.difficulty
			.next_work_required(height, &fork_lookup, &self.params)?;
		if header.bits() != expected_bits {
			bail!("invalid difficulty on fork header at height {height}");
		}

		self.validate_header_time(&header, height, adjusted_time)
			.with_context(|| format!("fork header at height {height} fails contextual time checks"))?;

		// After AuxPoW activation, miners must use versioned headers with
		// a chain ID instead of legacy version==1 blocks
		if height >= self.params.auxpow_start_height && header.is_legacy() {
			bail!("legacy fork header at height {height} not allowed after auxpow activation");
		}
		if !header.is_legacy() && self.params.strict_chain_id && header.chain_id() != self.params.auxpow_chain_id {
			bail!(
				"fork header at height {height} has wrong chain ID {} (expected {})",
				header.chain_id(),
				self.params.auxpow_chain_id
			);
		}

		// Validate the full merge-mining proof if the AuxPoW flag is set.
		// The PoW check below will automatically use the parent header hash
		if header.is_auxpow() {
			let last_cp = self.params.last_checkpoint_height();
			if height > last_cp {
				let auxpow = header
					.auxpow()
					.ok_or_else(|| anyhow!("fork header at height {height} missing auxpow data"))?;
				auxpow
					.validate(hash, &self.params)
					.with_context(|| format!("auxpow validation failed for fork header at height {height}"))?;
			}
		}

		// Validate PoW (skip if below checkpoint)
		let last_cp = self.params.last_checkpoint_height();
		if height > last_cp {
			self.profile
				.pow
				.check_proof_of_work(&header)
				.with_context(|| format!("fork header at height {height} fails proof-of-work check"))?;
		}

		// Persist before moving header into StoredHeader
		if let Some(ref be) = self.backend {
			be.persist_header(&hash, &header, height, chainwork)?;
		}

		// Update tips: remove parent from tips (no longer a tip), add new hash
		let prev_hash = header.prev_hash();
		self.tips.remove(&prev_hash);
		self.tips.insert(hash);

		// Add to tree -- strip AuxPow to save memory (already persisted above)
		let mut stripped = header;
		stripped.strip_auxpow();
		let stored = StoredHeader {
			header: stripped,
			height,
			chainwork,
		};
		self.cache.lock().put(hash, stored);

		// Check if this creates a better chain
		if chainwork > self.best_known_tip.1 {
			self.best_known_tip = (hash, chainwork);
			// Is this NOT extending the active chain?
			if self.tip_hash != prev_hash {
				return Ok(AcceptResult::NeedReorg);
			}
			// Extends active chain directly -- just update tip and active chain
			if let Some(ref be) = self.backend
				&& let Err(e) = be.set_active_hash(height, &hash)
			{
				error!(error = %e, height, "failed to persist active chain hash for accepted header");
			}
			self.tip_height = height;
			self.tip_hash = hash;
		}

		Ok(AcceptResult::Accepted)
	}

	/// Finds the common ancestor of two blocks in the header tree
	pub fn find_fork_point(&self, hash_a: Hash256, hash_b: Hash256) -> Result<Hash256> {
		let mut a = hash_a;
		let mut b = hash_b;
		let mut height_a = self.lookup(&a).context("hash_a not found")?.height;
		let mut height_b = self.lookup(&b).context("hash_b not found")?.height;

		// Equalize heights
		while height_a > height_b {
			let stored = self.lookup(&a).context("broken chain")?;
			a = stored.header.prev_hash();
			#[allow(clippy::arithmetic_side_effects)] // height_a > height_b, so decrement is safe
			{
				height_a -= 1;
			}
		}
		while height_b > height_a {
			let stored = self.lookup(&b).context("broken chain")?;
			b = stored.header.prev_hash();
			#[allow(clippy::arithmetic_side_effects)] // height_b > height_a, so decrement is safe
			{
				height_b -= 1;
			}
		}

		// Walk both back until they meet (bounded by equalized height)
		let mut steps: u32 = 0;
		while a != b {
			if steps > height_a {
				bail!("find_fork_point exceeded depth {steps} without convergence (corrupt chain data?)");
			}
			let sa = self.lookup(&a).context("broken chain")?;
			let sb = self.lookup(&b).context("broken chain")?;
			a = sa.header.prev_hash();
			b = sb.header.prev_hash();
			steps = steps.saturating_add(1);
		}

		Ok(a)
	}

	/// Returns (hash, height) pairs from `from` (exclusive) to `to` (inclusive)
	/// in ascending height order
	pub fn get_path(&self, from: Hash256, to: Hash256) -> Result<Vec<(Hash256, u32)>> {
		let mut path = Vec::new();
		let mut current = to;
		while current != from {
			let stored = self.lookup(&current).context("broken chain in get_path")?;
			path.push((current, stored.height));
			current = stored.header.prev_hash();
		}
		path.reverse();
		Ok(path)
	}

	/// Switches the active chain to a new tip
	///
	/// Finds the fork point between the current active tip and the new tip,
	/// then rebuilds the active chain from the fork point forward
	pub fn switch_active_chain(&mut self, new_tip: Hash256) -> Result<()> {
		let old_tip = self.tip_hash;

		let fork_point = self.find_fork_point(old_tip, new_tip)?;
		let fork_stored = self.lookup(&fork_point).context("fork point not found")?;
		let fork_height = fork_stored.height;

		// Walk from new_tip back to fork point, collect new segment
		let mut new_segment = Vec::new();
		let mut current = new_tip;
		while current != fork_point {
			let stored = self.lookup(&current).context("broken chain during reorg")?;
			new_segment.push((stored.height, current));
			current = stored.header.prev_hash();
		}
		new_segment.reverse();

		// Truncate active chain at fork_height + 1, then write new segment
		if let Some(ref be) = self.backend {
			#[allow(clippy::arithmetic_side_effects)] // fork_height < tip, so +1 is safe
			be.truncate_active_chain(fork_height + 1)?;
			be.set_active_hashes(&new_segment)?;
		}

		// Update tip
		if let Some(&(last_height, last_hash)) = new_segment.last() {
			self.tip_height = last_height;
			self.tip_hash = last_hash;
		}

		// Update tips: old active tip becomes fork tip, new tip is now active
		self.tips.insert(old_tip);
		self.tips.remove(&new_tip);

		self.recompute_best_tip();

		Ok(())
	}

	/// Marks a tip as invalid, removing it and descendants from the valid tips set
	pub fn mark_invalid(&mut self, hash: Hash256) {
		self.invalid_tips.insert(hash);
		self.tips.remove(&hash);

		// Also remove any tips that descend from this hash
		let descendants: Vec<Hash256> = self
			.tips
			.iter()
			.filter(|tip| self.descends_from(**tip, hash))
			.copied()
			.collect();
		for desc in &descendants {
			self.tips.remove(desc);
			self.invalid_tips.insert(*desc);
		}

		// Persist original and all descendant invalid tips
		if let Some(ref be) = self.backend {
			if let Err(e) = be.persist_invalid_tip(&hash) {
				error!(error = %e, hash = %hash, "failed to persist invalid tip");
			}
			for desc in &descendants {
				if let Err(e) = be.persist_invalid_tip(desc) {
					error!(error = %e, hash = %desc, "failed to persist invalid tip descendant");
				}
			}
		}

		// Recompute best_known_tip
		self.recompute_best_tip();
	}

	/// Returns the best known tip as (hash, height, chainwork)
	pub fn best_tip(&self) -> (Hash256, u32, U256) {
		let (hash, chainwork) = self.best_known_tip;
		let height = self.lookup(&hash).map_or(0, |s| s.height);
		(hash, height, chainwork)
	}

	/// Returns the maximum reorg depth allowed
	pub const fn max_reorg_depth() -> u32 {
		MAX_REORG_DEPTH
	}

	/// Removes all headers above the given height from the active chain
	///
	/// Used by fork migration to discard stale headers that were accepted
	/// under old consensus rules. Headers at or below `height` are kept.
	/// No-op if `height` is at or above the current tip
	pub fn truncate_to_height(&mut self, height: u32) {
		if height >= self.tip_height {
			return;
		}

		let old_height = self.tip_height;

		// Collect hashes to remove by walking backward from tip before we pop anything
		let mut to_remove = Vec::new();
		let mut new_tip_hash = self.tip_hash;
		{
			let mut current = self.tip_hash;
			loop {
				let cache = self.cache.lock();
				let stored = match cache.peek(&current) {
					Some(s) => s.clone(),
					None => break,
				};
				drop(cache);
				if stored.height <= height {
					new_tip_hash = current;
					break;
				}
				to_remove.push(current);
				if stored.height == 0 {
					break;
				}
				current = stored.header.prev_hash();
			}
		}

		// Pop removed headers from cache
		for hash in &to_remove {
			self.cache.lock().pop(hash);
			self.tips.remove(hash);
		}

		// Truncate backend
		if let Some(ref be) = self.backend {
			#[allow(clippy::arithmetic_side_effects)] // height < old_height, so +1 is safe
			if let Err(e) = be.truncate_active_chain(height + 1) {
				error!(error = %e, height, "failed to truncate active chain in backend");
			}
		}

		// Update tip
		self.tip_hash = new_tip_hash;
		self.tip_height = height;
		self.tips.insert(new_tip_hash);

		self.recompute_best_tip();

		info!(old_height, new_height = height, "truncated header store");
	}

	/// Purges fork headers that are too old or too numerous
	pub fn purge_stale_forks(&mut self, active_tip_height: u32) {
		// Age-based: remove tips more than MAX_FORK_AGE behind
		let stale: Vec<Hash256> = self
			.tips
			.iter()
			.filter(|tip| {
				self.lookup(tip)
					.is_some_and(|s| active_tip_height.saturating_sub(s.height) > MAX_FORK_AGE)
			})
			.copied()
			.collect();
		for tip in &stale {
			self.remove_fork(*tip);
		}

		// Count-based: if too many fork tips remain, purge oldest first.
		// With LRU-backed storage we can't cheaply count non-active headers,
		// so we use tip count as the pressure signal
		if self.tips.len() > MAX_FORK_HEADERS {
			let mut fork_tips: Vec<(Hash256, u32)> = self
				.tips
				.iter()
				.filter_map(|tip| self.lookup(tip).map(|s| (*tip, s.height)))
				.collect();
			fork_tips.sort_unstable_by_key(|(_, h)| *h);
			for (tip, _) in fork_tips {
				if self.tips.len() <= MAX_FORK_HEADERS {
					break;
				}
				self.remove_fork(tip);
			}
		}

		self.recompute_best_tip();
	}

	/// Checks if `tip` descends from `ancestor` by walking `prev_hash` links
	fn descends_from(&self, tip: Hash256, ancestor: Hash256) -> bool {
		let mut current = tip;
		while current != ancestor {
			match self.lookup(&current) {
				Some(stored) if stored.height > 0 => current = stored.header.prev_hash(),
				_ => return false,
			}
		}
		true
	}

	/// Recomputes `best_known_tip` from the active chain tip and all valid tips
	fn recompute_best_tip(&mut self) {
		// Active chain tip is always a candidate
		let active_tip = self.tip_hash;
		let active_work = self.lookup(&active_tip).map_or_else(U256::zero, |s| s.chainwork);
		let mut best = (active_tip, active_work);

		for &tip in &self.tips {
			if let Some(stored) = self.lookup(&tip)
				&& stored.chainwork > best.1
			{
				best = (tip, stored.chainwork);
			}
		}
		self.best_known_tip = best;
	}

	/// Removes a fork by walking from its tip back to the active chain,
	/// deleting headers that are not shared with other forks
	fn remove_fork(&mut self, tip: Hash256) {
		self.tips.remove(&tip);
		let mut current = tip;
		while let Some(stored) = self.lookup(&current) {
			// Don't remove active chain members
			if self.active_hash_at(stored.height) == Some(current) {
				break;
			}
			let prev = stored.header.prev_hash();
			// Pop current and check for remaining children in a single lock
			let mut cache = self.cache.lock();
			cache.pop(&current);
			let has_remaining_child = cache.iter().any(|(_, s)| s.header.prev_hash() == prev);
			drop(cache);
			if has_remaining_child {
				break;
			}
			current = prev;
		}
	}

	/// Logs LRU cache hit/miss statistics
	pub fn log_cache_stats(&self) {
		let hits = self.cache_hits.load(Ordering::Relaxed);
		let misses = self.cache_misses.load(Ordering::Relaxed);
		let total = hits.saturating_add(misses);
		if total > 0 {
			// Stats logging only, precision loss and float math are acceptable
			#[allow(clippy::cast_precision_loss, clippy::float_arithmetic)]
			let hit_rate = (hits as f64) / (total as f64) * 100.0;
			info!(
				hits,
				misses,
				total,
				hit_rate = format_args!("{hit_rate:.1}%"),
				cache_size = self.cache.lock().len(),
				"header cache stats"
			);
		}
	}
}
