mod commands;
mod events;
mod state;

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use anyhow::{Context, Result};
use tracing::{error, info, warn};
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};

use i0coin_core::{
	chainstate::ChainState,
	consensus::{ConsensusParams, ConsensusProfile},
	dns,
	mempool::Mempool,
	network::{SharedTcpWriterExt, listening_start},
	nodes::{NodeManager, block_download::BlockDownloadManager},
	reorg, storage,
	storage::{block_store::BlockStore, header_store_backend::HeaderStoreBackend, header_store_redb::RedbHeaderStore},
	types::{block::BlockHeader, hash::Hash256},
};

use state::AppState;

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

/// Default data directory for i0coin
fn default_datadir() -> std::path::PathBuf {
	dirs::home_dir()
		.unwrap_or_else(|| std::path::PathBuf::from("."))
		.join(".i0coin")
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

/// Shutdown handles returned by [`boot_node`] for cleanup on exit
struct ShutdownHandles {
	/// Background task handles to abort
	task_handles: Vec<tokio::task::JoinHandle<()>>,
	/// Download manager shutdown flag
	dl_shutdown: Arc<AtomicBool>,
	/// Node manager for graceful shutdown and state persistence
	node_manager: Arc<i0coin_core::nodes::NodeManager>,
	/// Data directory for state persistence
	datadir: std::path::PathBuf,
}

/// Boot the full i0coin node, returning `AppState` and shutdown handles
#[allow(clippy::too_many_lines)] // sequential startup steps, splitting would obscure flow
async fn boot_node() -> Result<(AppState, ShutdownHandles)> {
	let datadir = default_datadir();

	// Ensure data directory exists before opening any databases
	std::fs::create_dir_all(&datadir)
		.with_context(|| format!("failed to create data directory {}", datadir.display()))?;

	// Create consensus params and profile once at startup, shared across all components
	let params = ConsensusParams::mainnet();
	let profile = Arc::new(ConsensusProfile::fork(&params));

	// Create NodeManager
	let nm = NodeManager::new(GENESIS_HEADER, params.clone(), Arc::clone(&profile));
	let node_manager = Arc::new(nm);

	// Create mempool
	let mempool = Arc::new(tokio::sync::RwLock::new(Mempool::new(Arc::clone(&profile))));
	node_manager.set_mempool(Arc::clone(&mempool));

	// Create miner handle (disabled by default in wallet mode)
	let miner_handle = i0coin_core::miner::MinerHandle::new(false);

	// Initialize wallet
	let wallet = Arc::new(i0coin_core::wallet::Wallet::open(&datadir)?);

	// Load headers from backend
	info!("loading header database...");
	let header_backend = open_header_backend(&datadir);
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
	info!("opening block store...");
	let block_store = Arc::new(BlockStore::open(&datadir).context("failed to open block store")?);

	// Open chainstate database for UTXO set management
	info!("opening chainstate database...");
	let chainstate = Arc::new(
		ChainState::open(&datadir, params.last_checkpoint_height(), Arc::clone(&profile))
			.context("failed to open chainstate")?,
	);

	// Create wallet notification channel
	let (wallet_tx, mut wallet_rx) = tokio::sync::mpsc::unbounded_channel();

	// Spawn wallet notification handler with event emission
	let wallet_clone = Arc::clone(&wallet);
	let cs_for_wallet = Arc::clone(&chainstate);
	tokio::spawn(async move {
		while let Some(notification) = wallet_rx.recv().await {
			let is_connect = matches!(notification, i0coin_core::wallet::WalletNotification::BlockConnected { .. });
			if let Err(e) = wallet_clone.handle_notification(notification) {
				tracing::error!(error = %e, "wallet notification error");
			}
			if is_connect {
				events::emit_block_connected(&cs_for_wallet, &wallet_clone);
			}
		}
	});

	// Wire block store and chainstate into the node manager
	node_manager.set_block_store(Arc::clone(&block_store));
	node_manager.set_chainstate(Arc::clone(&chainstate));

	// Reindex if chainstate tip is not in the block index
	if chainstate.tip_height() > 0 && !block_store.has_block(&chainstate.tip()) {
		info!("block index missing chainstate tip, reindexing flat files");
		let bs = Arc::clone(&block_store);
		tokio::task::spawn_blocking(move || bs.reindex_flat_files())
			.await
			.context("reindex task panicked")??;
	}

	// Fork migration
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

	// Crash recovery reorg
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
			if headers.get(&cs.tip()).is_none() {
				info!(
					chainstate_tip = %cs.tip(),
					header_tip = %best_hash,
					"chainstate tip not in header store, will catch up during sync"
				);
				return;
			}
			let gap = best_height.saturating_sub(chain_height);
			if gap > i0coin_core::headers::HeaderStore::max_reorg_depth() {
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

	// Wallet UTXO rescan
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

			let tx_count = wallet.tracker_store.tx_count().unwrap_or(0);
			if utxo_count > 0 && tx_count == 0 {
				warn!("wallet has UTXOs but no transaction history -- run rescanblockchain via RPC to rebuild");
			}
		}
	}

	// Set up block download channels
	let (block_tx, block_rx) = tokio::sync::mpsc::channel(512);
	node_manager.set_block_sender(block_tx);

	let (mined_tx, mined_rx) = tokio::sync::mpsc::channel(4);

	let (disconnect_tx, disconnect_rx) = tokio::sync::mpsc::unbounded_channel();
	node_manager.set_disconnect_sender(disconnect_tx);

	// Peer event broadcast for UI notifications
	let (peer_event_tx, peer_event_rx) = tokio::sync::broadcast::channel(64);
	node_manager.set_peer_event_sender(peer_event_tx);

	let (reorg_tx, reorg_rx) = tokio::sync::mpsc::unbounded_channel();
	node_manager.set_reorg_sender(reorg_tx);

	node_manager.set_wallet_sender(wallet_tx.clone());

	// Load bans
	if let Some(ban_db) = storage::load_file::<storage::bans::BanDb>(&datadir.join("banlist.dat")) {
		info!(count = ban_db.bans.len(), "Loaded banlist.dat");
		node_manager.load_saved_bans(&ban_db);
	}

	// Load saved peers
	let loaded_peers = if let Some(peer_db) = storage::load_file::<storage::peers::PeerDb>(&datadir.join("peers.dat")) {
		let count = peer_db.peers.len();
		if count > 0 {
			info!(count, "Loaded peers.dat");
			node_manager.load_saved_peers(&peer_db);
		}
		count
	} else {
		0
	};

	let mut handles = Vec::new();

	// Spawn peer event emitter for UI
	{
		let mut rx = peer_event_rx;
		handles.push(tokio::spawn(async move {
			loop {
				match rx.recv().await {
					Ok((ip, connected)) => {
						let addr = ip.to_string();
						if connected {
							events::emit_peer_connected(&addr);
						} else {
							events::emit_peer_disconnected(&addr);
						}
					}
					Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
					Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
				}
			}
		}));
	}

	// Spawn listener
	let nm = Arc::clone(&node_manager);
	let listen_port = 17717u16;
	handles.push(tokio::spawn(async move {
		if let Err(e) = listening_start(nm, listen_port).await {
			error!("Listener failed: {e:#}");
		}
	}));

	// Spawn reaper
	let nm = Arc::clone(&node_manager);
	handles.push(tokio::spawn(nm.run_reaper()));

	// Spawn self-announcement
	let nm = Arc::clone(&node_manager);
	handles.push(tokio::spawn(nm.run_self_announce()));

	// Spawn header timeout scanner
	let nm = Arc::clone(&node_manager);
	handles.push(tokio::spawn(nm.run_header_timeout_scanner()));

	// Spawn strike decay
	let nm = Arc::clone(&node_manager);
	handles.push(tokio::spawn(nm.run_strike_decay()));

	// Spawn periodic persistence
	let nm = Arc::clone(&node_manager);
	let dd = datadir.clone();
	handles.push(tokio::spawn(storage::persistence_task(nm, dd)));

	// Peer discovery
	if loaded_peers > 0 {
		let nm = Arc::clone(&node_manager);
		tokio::spawn(async move {
			tokio::time::sleep(std::time::Duration::from_secs(30)).await;
			if nm.connected_count() > 0 {
				return;
			}
			info!("No saved peers connected after 30s, falling back to DNS seeds");
			let dns_addrs = dns::resolve_dns_seeds().await;
			for addr in &dns_addrs {
				nm.insert_outgoing(addr.ip(), addr.port());
			}
		});
	} else {
		let dns_addrs = dns::resolve_dns_seeds().await;
		for addr in &dns_addrs {
			node_manager.insert_outgoing(addr.ip(), addr.port());
		}
	}

	// Spawn block download manager
	let (block_announce_tx, mut block_announce_rx) =
		tokio::sync::broadcast::channel::<i0coin_core::types::hash::Hash256>(16);
	let (tip_watch_tx, tip_watch_rx) = tokio::sync::watch::channel(chainstate.tip_height());
	let nm = Arc::clone(&node_manager);
	let bs = Arc::clone(&block_store);
	let cs = Arc::clone(&chainstate);
	let mp = Arc::clone(&mempool);
	let dl_profile = Arc::clone(&profile);
	let dl_last_cp = params.last_checkpoint_height();
	let dl_shutdown = Arc::new(AtomicBool::new(false));
	let dl_shutdown_flag = Arc::clone(&dl_shutdown);
	handles.push(tokio::spawn(async move {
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
	}));

	// Spawn miner (disabled by default)
	let miner = i0coin_core::miner::Miner::new(
		Arc::clone(&node_manager),
		Arc::clone(&chainstate),
		Arc::clone(&profile),
		params.clone(),
		tip_watch_rx,
		mined_tx,
		&miner_handle,
		Vec::new(),
		0,
	);
	miner.spawn();

	// Spawn TX relay
	let nm = Arc::clone(&node_manager);
	let mp = Arc::clone(&mempool);
	handles.push(tokio::spawn(async move {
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
	}));

	// Spawn block relay
	let nm = Arc::clone(&node_manager);
	handles.push(tokio::spawn(async move {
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
	}));

	let app_state = AppState {
		node_manager,
		chainstate,
		mempool,
		wallet,
		miner_handle,
		block_store,
		profile,
		params,
		datadir: datadir.clone(),
	};

	let shutdown = ShutdownHandles {
		task_handles: handles,
		dl_shutdown,
		node_manager: Arc::clone(&app_state.node_manager),
		datadir,
	};

	Ok((app_state, shutdown))
}

/// Run the Tauri application with full node bootstrap
///
/// # Panics
///
/// Panics if tracing initialization or the Tauri runtime fails.
/// These are unrecoverable startup failures
// Tauri's run() failing is unrecoverable, so expect/unwrap lints don't apply
#[allow(clippy::expect_used)]
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
	tracing_subscriber::registry()
		.with(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
		.with(
			tracing_subscriber::fmt::layer()
				.with_writer(std::io::stderr)
				.with_timer(tracing_subscriber::fmt::time::uptime()),
		)
		.init();

	info!("i0coin-wallet v{} starting", env!("CARGO_PKG_VERSION"));

	let (app_state, shutdown) = tauri::async_runtime::block_on(boot_node()).expect("failed to boot i0coin node");

	tauri::Builder::default()
		.plugin(tauri_plugin_shell::init())
		.manage(app_state)
		.setup(|app| {
			state::APP_HANDLE.set(app.handle().clone()).ok();
			Ok(())
		})
		.invoke_handler(tauri::generate_handler![
			commands::wallet::get_balance,
			commands::wallet::get_new_address,
			commands::wallet::list_addresses,
			commands::wallet::update_address_label,
			commands::wallet::list_transactions,
			commands::wallet::preview_send,
			commands::wallet::send_coins,
			commands::wallet::validate_address,
			commands::wallet::list_unspent,
			commands::wallet::get_wallet_info,
			commands::node::get_blockchain_info,
			commands::node::get_network_info,
			commands::node::get_mempool_info,
			commands::node::get_peer_info,
			commands::node::get_network_totals,
			commands::mining::get_mining_info,
			commands::mining::start_mining,
			commands::mining::stop_mining,
			commands::debug::execute_rpc,
		])
		.run(tauri::generate_context!())
		.expect("error while running tauri application");

	// Tauri exited -- clean shutdown
	info!("shutting down node");

	// Stop cooperative loops
	shutdown.dl_shutdown.store(true, std::sync::atomic::Ordering::Relaxed);

	// Abort all background tasks
	for handle in &shutdown.task_handles {
		handle.abort();
	}

	// Save peers and bans to disk
	storage::save_all(&shutdown.node_manager, &shutdown.datadir);

	// Graceful disconnect from peers
	tauri::async_runtime::block_on(shutdown.node_manager.graceful_shutdown());

	info!("shutdown complete");
}
