// SPDX-License-Identifier: Apache-2.0

mod cli;
mod ui;

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use anyhow::{Context, Result};
use clap::Parser;
use tokio::sync::mpsc;
use tracing::{error, info, warn};
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};

use i0coin_core::{
	chainstate::ChainState,
	consensus::{ConsensusParams, ConsensusProfile},
	dns,
	headers::HeaderStore,
	mempool::Mempool,
	network::{SharedTcpWriterExt, listening_start},
	nodes::{NodeManager, block_download::BlockDownloadManager},
	reorg, rpc,
	storage::{
		self, block_store::BlockStore, header_store_backend::HeaderStoreBackend, header_store_redb::RedbHeaderStore,
	},
	types::{block::BlockHeader, hash::Hash256},
};

use crate::cli::Args;
use crate::ui::tui::tui_start;
use i0coin_core::tui_layer::{TuiLayer, TuiLogEntry};

/// i0coin mainnet genesis block header
///
/// From chainparams.cpp: CreateGenesisBlock(1313457620, 2831549010, 0x1d00ffff, 1, 48 * COIN)
/// Hash: 00000000de13b7f748fb214e3f9c284fe6a57e1559fee545bfe473f72599c0d1
const GENESIS_HEADER: BlockHeader = BlockHeader::v1(
	1,
	Hash256::ZERO,
	Hash256::from_bytes([
		0x34, 0x40, 0x86, 0x68, 0xaa, 0xec, 0x36, 0x93, 0x0e, 0xe2, 0x79, 0x03, 0x80, 0x52, 0xa8, 0x80, 0x5b, 0x96,
		0x8d, 0x34, 0x15, 0xf8, 0x00, 0xfd, 0x66, 0xef, 0xc2, 0xe5, 0xf8, 0xc5, 0x4f, 0x76,
	]),
	1_313_457_620,
	0x1d00_ffff,
	2_831_549_010,
);

#[tokio::main]
async fn main() -> Result<()> {
	let args = Args::parse();

	// Configure rayon's global thread pool for parallel validation.
	// Default: CPU cores - 1 (leaves one core free for networking, I/O, SSH)
	let num_threads = args
		.threads
		.unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get().saturating_sub(1).max(1)));
	rayon::ThreadPoolBuilder::new()
		.num_threads(num_threads)
		.build_global()
		.context("failed to configure thread pool")?;

	let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));

	// Open debug.log in append mode unless --no-logfile is set.
	// The datadir must be created before opening the log file
	let file_layer = if args.no_logfile {
		None
	} else {
		std::fs::create_dir_all(&args.datadir).ok();
		let log_path = args.datadir.join("debug.log");
		match std::fs::OpenOptions::new().create(true).append(true).open(&log_path) {
			Ok(file) => Some(
				tracing_subscriber::fmt::layer()
					.with_writer(file)
					.with_ansi(false)
					.with_timer(tracing_subscriber::fmt::time::uptime()),
			),
			Err(e) => {
				// Subscriber is not initialized yet, write directly to stderr
				let _ = std::io::Write::write_fmt(
					&mut std::io::stderr(),
					format_args!("warning: failed to open {}: {e}\n", log_path.display()),
				);
				None
			}
		}
	};

	if args.daemon {
		tracing_subscriber::registry()
			.with(env_filter)
			.with(file_layer)
			.with(
				tracing_subscriber::fmt::layer()
					.with_writer(std::io::stderr)
					.with_timer(tracing_subscriber::fmt::time::uptime()),
			)
			.init();

		info!("i0coin-rs v{} - Starting in daemon mode", env!("CARGO_PKG_VERSION"));
		info!(threads = num_threads, "parallel validation threads");
		run_core(None, &args).await
	} else {
		let (log_tx, log_rx) = mpsc::channel::<TuiLogEntry>(100);
		let tui_layer = TuiLayer::new(log_tx);

		tracing_subscriber::registry()
			.with(env_filter)
			.with(file_layer)
			.with(tui_layer)
			.init();

		info!("i0coin-rs v{} - Starting ...", env!("CARGO_PKG_VERSION"));
		info!(threads = num_threads, "parallel validation threads");
		let result = run_core(Some(log_rx), &args).await;
		if let Err(ref e) = result {
			error!(error = %e, "startup failed");
			tokio::time::sleep(std::time::Duration::from_millis(500)).await;
		}
		result
	}
}

/// Opens the header persistence backend, returning None on failure
fn open_header_backend(datadir: &std::path::Path) -> Option<Arc<dyn HeaderStoreBackend>> {
	let db_path = datadir.join("headers.redb");
	match RedbHeaderStore::open(&db_path) {
		Ok(store) => Some(Arc::new(store)),
		Err(e) => {
			error!(error = %e, "failed to open header database, headers will not persist");
			None
		}
	}
}

/// Core application loop shared between TUI and daemon modes
#[allow(clippy::too_many_lines)] // sequential startup steps, splitting would obscure flow
async fn run_core(tui_rx: Option<mpsc::Receiver<TuiLogEntry>>, args: &Args) -> Result<()> {
	// Ensure data directory exists before opening any databases
	std::fs::create_dir_all(&args.datadir)
		.with_context(|| format!("failed to create data directory {}", args.datadir.display()))?;

	// Create consensus params and profile once at startup, shared across all components
	let params = ConsensusParams::mainnet();
	let profile = Arc::new(ConsensusProfile::fork(&params));

	// Create NodeManager without backend first so the TUI can start immediately
	let mut nm = NodeManager::new(GENESIS_HEADER, params.clone(), Arc::clone(&profile));
	nm.listen_port = args.port;
	let node_manager = Arc::new(nm);

	// Create mempool early so the TUI can display it from the start
	let mempool = Arc::new(tokio::sync::RwLock::new(Mempool::new(Arc::clone(&profile))));
	node_manager.set_mempool(Arc::clone(&mempool));

	// Create miner handle early so the TUI can display mining stats from the start.
	// The actual miner task is spawned later when tip_watch_rx is available
	let miner_handle = i0coin_core::miner::MinerHandle::new(args.mine);

	// Initialize wallet early so the TUI can display it from the start
	let wallet = Arc::new(i0coin_core::wallet::Wallet::open(&args.datadir)?);

	// Spawn TUI before any heavy I/O so loading progress is visible
	let ui_handle = tui_rx.map(|log_rx| {
		let nm = Arc::clone(&node_manager);
		let mp = Arc::clone(&mempool);
		let mh = miner_handle.clone();
		let wl = Arc::clone(&wallet);
		tokio::task::spawn_blocking(move || tui_start(nm, log_rx, mp, mh, wl))
	});

	// Load headers from backend (slow: reads + hashes all stored headers)
	// Runs on the blocking pool so the TUI can redraw concurrently.
	// Only the final HashMap swap briefly acquires the write lock
	node_manager.set_loading_status("Loading headers...");
	info!("loading header database...");
	let header_backend = open_header_backend(&args.datadir);
	if let Some(backend) = header_backend {
		let nm = Arc::clone(&node_manager);
		tokio::task::spawn_blocking(move || {
			nm.attach_header_backend(backend);
		})
		.await
		.context("header loading task panicked")?;
	}
	info!("header database ready");

	// Open block store for raw block data
	node_manager.set_loading_status("Loading block index...");
	info!("opening block store...");
	let block_store = Arc::new(BlockStore::open(&args.datadir).context("failed to open block store")?);

	// Open chainstate database for UTXO set management
	// Script verification is skipped for blocks at or below the last checkpoint height
	node_manager.set_loading_status("Loading chainstate...");
	info!("opening chainstate database...");
	let chainstate = Arc::new(
		ChainState::open(&args.datadir, params.last_checkpoint_height(), Arc::clone(&profile))
			.context("failed to open chainstate")?,
	);

	// Create wallet notification channel
	let (wallet_tx, mut wallet_rx) = tokio::sync::mpsc::unbounded_channel();

	// Spawn wallet notification handler
	let wallet_clone = Arc::clone(&wallet);
	tokio::spawn(async move {
		while let Some(notification) = wallet_rx.recv().await {
			if let Err(e) = wallet_clone.handle_notification(notification) {
				tracing::error!(error = %e, "wallet notification error");
			}
		}
	});

	// Wire block store and chainstate into the node manager
	node_manager.set_block_store(Arc::clone(&block_store));
	node_manager.set_chainstate(Arc::clone(&chainstate));

	// If the chainstate has blocks but the index can't find the tip,
	// the index is missing entries (common after crash during IBD when
	// pending entries hadn't been flushed). Rebuild automatically --
	// the flat files embed block hashes so reindexing is safe
	if chainstate.tip_height() > 0 && !block_store.has_block(&chainstate.tip()) {
		info!("block index missing chainstate tip, reindexing flat files");
		let bs = Arc::clone(&block_store);
		tokio::task::spawn_blocking(move || bs.reindex_flat_files())
			.await
			.context("reindex task panicked")??;
	}

	// Fork migration: detect and roll back blocks stored under the wrong
	// consensus version (e.g. V1 blocks past fork_height, or V2 blocks
	// before fork_height after the fork height was changed)
	{
		let nm = Arc::clone(&node_manager);
		let cs = Arc::clone(&chainstate);
		let bs = Arc::clone(&block_store);
		let fork_height = params.v2_fork_height;
		tokio::task::spawn_blocking(move || {
			let mut headers = nm.header_store.write();
			i0coin_core::fork_migration::check_and_migrate(&cs, &bs, &mut headers, fork_height)
		})
		.await
		.context("fork migration task panicked")??;
	}

	// Crash recovery: if the best header tip differs from the chainstate tip,
	// attempt a reorg to reconcile state from a previous unclean shutdown.
	// Uses blocking_write on the mempool lock directly -- safe because no
	// async tasks are running yet. Bypasses try_activate_best_chain to avoid
	// the try_write skip-on-contention path which could silently do nothing.
	//
	// NOTE: wallet notifications are not wired up yet at this point, so the
	// wallet will miss block disconnect/connect events from crash recovery
	// reorgs. A rescan is needed to reconcile wallet state after crashes
	{
		let nm = Arc::clone(&node_manager);
		let cs = Arc::clone(&chainstate);
		let bs = Arc::clone(&block_store);
		let mp = Arc::clone(&mempool);
		#[allow(clippy::significant_drop_tightening)] // headers write lock intentionally held through reorg + purge
		tokio::task::spawn_blocking(move || {
			let mut headers = nm.header_store.write();
			let (best_hash, best_height, _) = headers.best_tip();
			let chain_height = cs.tip_height();
			if best_hash == cs.tip() {
				return;
			}
			// If the chainstate tip is not in the header store (e.g. after a
			// header schema migration), skip reorg -- header sync will catch up
			if headers.get(&cs.tip()).is_none() {
				info!(
					chainstate_tip = %cs.tip(),
					header_tip = %best_hash,
					"chainstate tip not in header store, will catch up during sync"
				);
				return;
			}
			// During normal IBD the header tip races far ahead of the chainstate.
			// Don't attempt reorg for gaps larger than MAX_REORG_DEPTH -- the
			// block download manager will close the gap incrementally
			let gap = best_height.saturating_sub(chain_height);
			if gap > HeaderStore::max_reorg_depth() {
				info!(
					header_tip = best_height,
					chainstate_tip = chain_height,
					gap,
					"header tip ahead of chainstate by {gap} blocks, block download will catch up"
				);
				return;
			}
			let mut mempool_guard = mp.blocking_write();
			#[allow(clippy::cast_possible_truncation)] // Unix timestamp fits u32 until 2106
			let adjusted_time = i0coin_core::utils::unix_now() as u32;
			match reorg::activate_best_chain(&mut headers, &cs, &bs, &mut mempool_guard, None, adjusted_time) {
				Ok(reorg::ActivateResult::Reorganized {
					ref old_tip,
					ref new_tip,
					disconnected,
					connected,
				}) => {
					info!(
						old_tip = %old_tip,
						new_tip = %new_tip,
						disconnected,
						connected,
						"crash recovery: chain reorganization completed"
					);
					headers.purge_stale_forks(cs.tip_height());
				}
				Ok(reorg::ActivateResult::NeedBlocks(ref missing)) => {
					warn!(
						count = missing.len(),
						"crash recovery: fork blocks missing, will fetch after block download starts"
					);
				}
				Ok(reorg::ActivateResult::AlreadyBest) => {}
				Err(e) => {
					error!(error = %e, "crash recovery: chain reorganization failed");
				}
			}
		})
		.await
		.context("crash recovery reorg task panicked")?;
	}

	// Reconcile wallet UTXO state with the current chainstate.
	// Scans the in-memory UTXO set for outputs matching wallet keys.
	// This is fast (linear scan, no disk reads for blocks) and ensures
	// the wallet balance is correct even if block notifications were
	// missed (e.g. crash recovery, catch-up before wallet was wired)
	{
		let wl = Arc::clone(&wallet);
		let cs = Arc::clone(&chainstate);
		let key_count = wl.key_store.count().unwrap_or(0);
		if key_count > 0 {
			let utxo_count = tokio::task::spawn_blocking(move || {
				i0coin_core::wallet::rescan::rescan_utxo_set(&cs, &wl.key_store, &wl.tracker_store)
			})
			.await
			.context("wallet UTXO rescan task panicked")??;

			if utxo_count > 0 {
				info!(utxo_count, "wallet UTXO rescan found outputs");
			}

			// Check if transaction history is missing despite having UTXOs.
			// This happens when blocks were connected without wallet notifications
			let tx_count = wallet.tracker_store.tx_count().unwrap_or(0);
			if utxo_count > 0 && tx_count == 0 {
				warn!("wallet has UTXOs but no transaction history -- run rescanblockchain via RPC to rebuild");
			}
		}
	}

	// Create channel for forwarding received blocks to the download manager
	let (block_tx, block_rx) = tokio::sync::mpsc::channel(512);
	node_manager.set_block_sender(block_tx);

	// Create channel for locally mined blocks to flow into the download manager
	let (mined_tx, mined_rx) = tokio::sync::mpsc::channel(4);
	let rpc_mined_tx = mined_tx.clone();

	// Create channel for peer disconnect notifications so the download
	// manager can immediately reassign in-flight blocks
	let (disconnect_tx, disconnect_rx) = tokio::sync::mpsc::unbounded_channel();
	node_manager.set_disconnect_sender(disconnect_tx);

	// Create channel for reorg notifications to the download manager
	let (reorg_tx, reorg_rx) = tokio::sync::mpsc::unbounded_channel();
	node_manager.set_reorg_sender(reorg_tx);

	// Share wallet notification sender with NodeManager for reorg-time notifications
	node_manager.set_wallet_sender(wallet_tx.clone());

	node_manager.set_loading_status("");

	// Load bans first so banned IPs get rejected when loading peers
	if let Some(ban_db) = storage::load_file::<storage::bans::BanDb>(&args.datadir.join("banlist.dat")) {
		info!(count = ban_db.bans.len(), "Loaded banlist.dat");
		node_manager.load_saved_bans(&ban_db);
	}

	// Load saved peers
	let loaded_peers =
		if let Some(peer_db) = storage::load_file::<storage::peers::PeerDb>(&args.datadir.join("peers.dat")) {
			let count = peer_db.peers.len();
			if count > 0 {
				info!(count, "Loaded peers.dat");
				node_manager.load_saved_peers(&peer_db);
			}
			count
		} else {
			0
		};

	// Spawn listener
	let nm = Arc::clone(&node_manager);
	let listen_port = args.port;
	let listener_handle = tokio::spawn(async move {
		if let Err(e) = listening_start(nm, listen_port).await {
			error!("Listener failed: {e:#}");
		}
	});

	// Spawn reaper for reconnection
	let nm = Arc::clone(&node_manager);
	let reaper_handle = tokio::spawn(nm.run_reaper());

	// Spawn self-announcement task
	let nm = Arc::clone(&node_manager);
	let announce_handle = tokio::spawn(nm.run_self_announce());

	// Spawn header timeout scanner
	let nm = Arc::clone(&node_manager);
	let header_timeout_handle = tokio::spawn(nm.run_header_timeout_scanner());

	// Spawn strike decay loop
	let nm = Arc::clone(&node_manager);
	let strike_decay_handle = tokio::spawn(nm.run_strike_decay());

	// Spawn periodic persistence task
	let nm = Arc::clone(&node_manager);
	let datadir = args.datadir.clone();
	let persistence_handle = tokio::spawn(storage::persistence_task(nm, datadir));

	// Peer discovery: if we have saved peers, try them first and only
	// fall back to DNS seeds if none connect within 30 seconds
	if loaded_peers > 0 {
		let nm = Arc::clone(&node_manager);
		let seed = args.seed;
		let no_dns = args.no_dns_seed;
		tokio::spawn(async move {
			tokio::time::sleep(std::time::Duration::from_secs(30)).await;
			if nm.connected_count() > 0 {
				return;
			}
			info!("No saved peers connected after 30s, falling back to DNS seeds");
			if !no_dns {
				let dns_addrs = dns::resolve_dns_seeds().await;
				for addr in &dns_addrs {
					nm.insert_outgoing(addr.ip(), addr.port());
				}
			}
			if let Some(seed) = seed {
				nm.insert_outgoing(seed.ip(), seed.port());
			}
		});
	} else {
		if !args.no_dns_seed {
			let dns_addrs = dns::resolve_dns_seeds().await;
			for addr in &dns_addrs {
				node_manager.insert_outgoing(addr.ip(), addr.port());
			}
		}
		if let Some(seed) = args.seed {
			node_manager.insert_outgoing(seed.ip(), seed.port());
		}
	}

	// Spawn block download manager on blocking pool because the constructor
	// loads all indexed hashes from redb (can take several seconds depending on block count)
	let (block_announce_tx, mut block_announce_rx) =
		tokio::sync::broadcast::channel::<i0coin_core::types::hash::Hash256>(16);
	let (tip_watch_tx, tip_watch_rx) = tokio::sync::watch::channel(chainstate.tip_height());
	let rpc_tip_rx = tip_watch_rx.clone();
	let nm = Arc::clone(&node_manager);
	let bs = Arc::clone(&block_store);
	let cs = Arc::clone(&chainstate);
	let mp = Arc::clone(&mempool);
	let dl_profile = Arc::clone(&profile);
	let dl_last_cp = params.last_checkpoint_height();
	let dl_shutdown = Arc::new(AtomicBool::new(false));
	let dl_shutdown_flag = Arc::clone(&dl_shutdown);
	let download_handle = tokio::spawn(async move {
		let mut manager = match tokio::task::spawn_blocking({
			let nm = Arc::clone(&nm);
			let bs = Arc::clone(&bs);
			move || {
				BlockDownloadManager::new(
					nm,
					bs,
					block_rx,
					mined_rx,
					disconnect_rx,
					reorg_rx,
					cs,
					mp,
					block_announce_tx,
					tip_watch_tx,
					dl_profile,
					Some(wallet_tx),
					dl_last_cp,
					dl_shutdown_flag,
				)
			}
		})
		.await
		{
			Ok(m) => m,
			Err(e) => {
				error!("block download manager init panicked: {e}");
				return;
			}
		};
		manager.run().await;
	});

	// Resolve mining address -- required when --mine is set
	let mining_address = wallet.resolve_mining_address(args.mine_to.as_deref())?;
	if args.mine && mining_address.is_none() {
		anyhow::bail!(
			"mining enabled but no mining address available. Use --mine-to <address> or generate one via RPC getnewaddress first"
		);
	}

	// Compute coinbase script for miner
	let (coinbase_script, coinbase_output_type) = match &mining_address {
		Some(addr) => {
			let (script, ot) = addr.to_script_pubkey()?;
			(script, ot.as_u8())
		}
		// Miner disabled or address will be set later via RPC
		None => (Vec::new(), 0),
	};

	// Spawn miner (always created, --mine controls initial enabled state)
	if args.mine {
		info!("miner enabled, will start after reaching fork height");
	}
	let miner = i0coin_core::miner::Miner::new(
		Arc::clone(&node_manager),
		Arc::clone(&chainstate),
		Arc::clone(&profile),
		params.clone(),
		tip_watch_rx,
		mined_tx,
		&miner_handle,
		coinbase_script,
		coinbase_output_type,
	);
	miner.spawn();

	// Spawn tx relay task that announces new mempool txs to peers
	let nm = Arc::clone(&node_manager);
	let mp = Arc::clone(&mempool);
	let relay_handle = tokio::spawn(async move {
		let mut rx = mp.read().await.subscribe();
		loop {
			match rx.recv().await {
				Ok(txid) => {
					let inv_item = i0coin_core::network::message_inv::InvItem {
						inv_type: i0coin_core::network::message_inv::InvType::Tx,
						hash: txid,
					};
					let inv_msg = i0coin_core::network::message_inv::MessageInv::new(vec![inv_item]);
					let inv_bytes = inv_msg.to_bytes();

					let writers = nm.get_connected_writers();
					let mut sent_to = Vec::new();

					for (addr, writer) in &writers {
						if nm.peer_knows_inv(addr, &txid) {
							continue;
						}

						if let Err(e) = writer.send_message("inv", &inv_bytes).await {
							tracing::debug!(peer = %addr, error = %e, "failed to relay tx inv");
						} else {
							sent_to.push(addr);
						}
					}

					for addr in &sent_to {
						nm.mark_peer_inv_known(addr, txid);
					}

					let total = writers.len();
					let skipped = total.saturating_sub(sent_to.len());
					tracing::debug!(
						%txid,
						peers_total = total,
						peers_relayed = sent_to.len(),
						peers_skipped = skipped,
						"relayed tx inv to peers"
					);
				}
				Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
					tracing::warn!(skipped = n, "tx relay lagged, some txs not announced");
				}
				Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
			}
		}
	});

	// Spawn block relay task that announces new tip blocks to peers
	let nm = Arc::clone(&node_manager);
	let block_relay_handle = tokio::spawn(async move {
		loop {
			match block_announce_rx.recv().await {
				Ok(block_hash) => {
					let inv_item = i0coin_core::network::message_inv::InvItem {
						inv_type: i0coin_core::network::message_inv::InvType::Block,
						hash: block_hash,
					};
					let inv_msg = i0coin_core::network::message_inv::MessageInv::new(vec![inv_item]);
					let inv_bytes = inv_msg.to_bytes();

					let writers = nm.get_connected_writers();
					let mut sent_to = Vec::new();

					for (addr, writer) in &writers {
						if nm.peer_knows_inv(addr, &block_hash) {
							continue;
						}

						if let Err(e) = writer.send_message("inv", &inv_bytes).await {
							tracing::debug!(peer = %addr, error = %e, "failed to relay block inv");
						} else {
							sent_to.push(addr);
						}
					}

					for addr in &sent_to {
						nm.mark_peer_inv_known(addr, block_hash);
					}

					let total = writers.len();
					let skipped = total.saturating_sub(sent_to.len());
					tracing::info!(
						block = %block_hash,
						peers_total = total,
						peers_relayed = sent_to.len(),
						peers_skipped = skipped,
						"relayed block inv to peers"
					);
				}
				Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
					tracing::warn!(skipped = n, "block relay lagged, some blocks not announced");
				}
				Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
			}
		}
	});

	// RPC server (opt-in via --rpc flag)
	let (rpc_shutdown_tx, rpc_shutdown_rx) = tokio::sync::oneshot::channel::<()>();
	let rpc_handle = if args.rpc {
		let auth_config = rpc::auth::init(&args.datadir, args.rpcuser.as_deref(), args.rpcpassword.as_deref())?;

		let rpc_state = Arc::new(rpc::RpcState {
			node_manager: Arc::clone(&node_manager),
			chainstate: Arc::clone(&chainstate),
			mempool: Arc::clone(&mempool),
			block_store: Arc::clone(&block_store),
			shutdown_tx: tokio::sync::Mutex::new(Some(rpc_shutdown_tx)),
			datadir: args.datadir.clone(),
			wallet: Some(Arc::clone(&wallet)),
			profile: Arc::clone(&profile),
			params: params.clone(),
			tip_rx: rpc_tip_rx,
			mined_tx: Some(rpc_mined_tx),
			longpoll_semaphore: Arc::new(tokio::sync::Semaphore::new(32)),
		});

		let rpc_addr = std::net::SocketAddr::new(args.rpcbind, args.rpcport);
		let credential = auth_config.credential.clone();
		let cookie_path = auth_config.cookie_path;
		let handle = tokio::spawn(async move {
			if let Err(e) = rpc::start_rpc_server(rpc_state, rpc_addr, credential, async {
				let _ = rpc_shutdown_rx.await;
			})
			.await
			{
				error!("RPC server error: {e:#}");
			}
			// Clean up cookie file when server stops
			if let Some(path) = cookie_path {
				rpc::auth::cleanup_cookie(&path);
			}
		});
		Some(handle)
	} else {
		drop(rpc_shutdown_tx);
		None
	};

	let mut abort_handles = vec![
		listener_handle.abort_handle(),
		reaper_handle.abort_handle(),
		announce_handle.abort_handle(),
		persistence_handle.abort_handle(),
		download_handle.abort_handle(),
		relay_handle.abort_handle(),
		block_relay_handle.abort_handle(),
		header_timeout_handle.abort_handle(),
		strike_decay_handle.abort_handle(),
	];
	if let Some(ref h) = ui_handle {
		abort_handles.push(h.abort_handle());
	}
	if let Some(ref h) = rpc_handle {
		abort_handles.push(h.abort_handle());
	}

	tokio::select! {
		_ = tokio::signal::ctrl_c() => {
			info!("Received Ctrl+C, shutting down");
		}
		_ = listener_handle => {
			info!("Listening task ended, shutting down");
		}
		_ = reaper_handle => {
			info!("Reaper task ended, shutting down");
		}
		_ = announce_handle => {
			info!("Self-announce task ended, shutting down");
		}
		_ = persistence_handle => {
			info!("Persistence task ended, shutting down");
		}
		_ = download_handle => {
			info!("Download manager ended, shutting down");
		}
		_ = relay_handle => {
			info!("Tx relay task ended, shutting down");
		}
		_ = block_relay_handle => {
			info!("Block relay task ended, shutting down");
		}
		_ = header_timeout_handle => {
			info!("Header timeout scanner ended, shutting down");
		}
		_ = strike_decay_handle => {
			info!("Strike decay task ended, shutting down");
		}
		() = async {
			match ui_handle {
				Some(handle) => { let _ = handle.await; }
				None => std::future::pending::<()>().await,
			}
		} => {
			info!("UI task ended, shutting down");
		}
		() = async {
			match rpc_handle {
				Some(handle) => { let _ = handle.await; }
				None => std::future::pending::<()>().await,
			}
		} => {
			info!("RPC server ended, shutting down");
		}
	}

	// Stop blocking sync loops via cooperative flags
	dl_shutdown.store(true, std::sync::atomic::Ordering::Relaxed);
	miner_handle.stop();

	// Abort all async tasks so they stop at the next await point
	for handle in &abort_handles {
		handle.abort();
	}

	// Save state before shutting down
	storage::save_all(&node_manager, &args.datadir);

	node_manager.graceful_shutdown().await;

	Ok(())
}
