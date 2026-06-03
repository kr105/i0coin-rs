use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use serde::Serialize;
use tokio::sync::RwLock;

use i0coin_core::chainstate::ChainState;
use i0coin_core::consensus::{ConsensusParams, ConsensusProfile};
use i0coin_core::mempool::Mempool;
use i0coin_core::miner::MinerHandle;
use i0coin_core::nodes::NodeManager;
use i0coin_core::storage::block_store::BlockStore;
use i0coin_core::wallet::Wallet;

/// Global app handle for emitting events from background tasks
pub static APP_HANDLE: OnceLock<tauri::AppHandle> = OnceLock::new();

/// App state holding Arc handles to core subsystems
pub struct AppState {
	/// Peer management and header store
	pub node_manager: Arc<NodeManager>,
	/// UTXO set and chain tip
	pub chainstate: Arc<ChainState>,
	/// Unconfirmed transaction pool
	pub mempool: Arc<RwLock<Mempool>>,
	/// Key storage, UTXO tracking, transaction history
	pub wallet: Arc<Wallet>,
	/// Mining control and stats
	pub miner_handle: MinerHandle,
	/// Raw block storage
	pub block_store: Arc<BlockStore>,
	/// Consensus rules
	pub profile: Arc<ConsensusProfile>,
	/// Consensus parameters
	pub params: ConsensusParams,
	/// Data directory path
	pub datadir: PathBuf,
}

/// Wallet balance in satoshis
#[derive(Serialize, Clone)]
pub struct Balance {
	pub confirmed: u64,
	pub unconfirmed: i64,
	pub immature: u64,
}

/// Address and its associated public key
#[derive(Serialize, Clone)]
pub struct AddressInfo {
	pub address: String,
	pub pubkey: String,
	pub label: String,
}

/// A wallet transaction record
#[derive(Serialize, Clone)]
pub struct WalletTx {
	pub txid: String,
	pub amount: i64,
	pub confirmations: u32,
	pub date: u64,
	pub label: String,
	pub tx_type: String,
	pub address: String,
}

/// Preview of a pending send operation
#[derive(Serialize, Clone)]
pub struct SendPreview {
	pub fee: u64,
	pub total: u64,
	pub change: u64,
	pub input_count: u32,
	pub utxo_snapshot_hash: String,
}

/// Result of validating a destination address
#[derive(Serialize, Clone)]
pub struct AddressValidation {
	pub valid: bool,
	pub is_mine: bool,
	pub label: String,
}

/// An unspent transaction output
#[derive(Serialize, Clone)]
pub struct Utxo {
	pub txid: String,
	pub vout: u32,
	pub amount: u64,
	pub address: String,
	pub confirmations: u32,
}

/// General wallet metadata
#[derive(Serialize, Clone)]
pub struct WalletInfo {
	pub encrypted: bool,
	pub locked: bool,
	pub address_count: u32,
	pub key_count: u32,
}

/// Current blockchain state
#[derive(Serialize, Clone)]
pub struct BlockchainInfo {
	pub blocks: u64,
	pub best_hash: String,
	pub difficulty: f64,
	pub sync_progress: f64,
	pub chain: String,
	pub version: String,
}

/// Network connectivity info
#[derive(Serialize, Clone)]
pub struct NetworkInfo {
	pub connections_in: u32,
	pub connections_out: u32,
	pub version: String,
	pub subversion: String,
}

/// Mempool statistics
#[derive(Serialize, Clone)]
pub struct MempoolInfo {
	pub size: u32,
	pub bytes: u64,
}

/// Info about a connected peer
#[derive(Serialize, Clone)]
pub struct PeerInfo {
	pub addr: String,
	pub subver: String,
	pub ping: f64,
	pub blocks: u64,
	pub inbound: bool,
}

/// Cumulative network bandwidth totals
#[derive(Serialize, Clone)]
pub struct NetworkTotals {
	pub total_bytes_in: u64,
	pub total_bytes_out: u64,
}

/// Current mining status and stats
#[derive(Serialize, Clone)]
pub struct MiningInfo {
	pub active: bool,
	pub hashrate: f64,
	pub difficulty: f64,
	pub blocks_found: u32,
}
