// SPDX-License-Identifier: Apache-2.0

//! JSON-RPC 1.0 server for node queries and control
//!
//! Provides HTTP-based RPC access to blockchain state, mempool,
//! network info, and node control. Disabled by default, enabled
//! with the `--rpc` CLI flag

pub mod auth;
pub mod commands;
pub mod error;
pub mod server;

pub use server::start as start_rpc_server;

use std::path::PathBuf;
use std::sync::Arc;

use tokio::sync::Mutex;

use crate::chainstate::ChainState;
use crate::mempool::Mempool;
use crate::nodes::NodeManager;
use crate::storage::block_store::BlockStore;
use crate::wallet::Wallet;

/// Shared state available to all RPC command handlers
pub struct RpcState {
	/// Node manager for peer info and header store access
	pub node_manager: Arc<NodeManager>,
	/// UTXO set and chain tip
	pub chainstate: Arc<ChainState>,
	/// Unconfirmed transaction pool
	pub mempool: Arc<tokio::sync::RwLock<Mempool>>,
	/// Raw block storage
	pub block_store: Arc<BlockStore>,
	/// Shutdown signal sender, consumed once by the `stop` command
	pub shutdown_tx: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
	/// Data directory path (for cookie file location)
	pub datadir: PathBuf,
	/// Wallet for address generation and UTXO tracking (None if disabled)
	pub wallet: Option<Arc<Wallet>>,
}
