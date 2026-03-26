use tauri::State;

use i0coin_core::consensus::v1::difficulty::compact_to_difficulty;
use i0coin_core::nodes::{ConnectionType, NodeStateLabel};

use crate::state::{AppState, BlockchainInfo, MempoolInfo, NetworkInfo, NetworkTotals, PeerInfo};

/// Get current blockchain state
// Tauri commands require owned State
#[allow(clippy::needless_pass_by_value)]
#[tauri::command]
pub fn get_blockchain_info(state: State<'_, AppState>) -> BlockchainInfo {
	let blocks = state.chainstate.tip_height();
	let best_hash = format!("{}", state.chainstate.tip());

	let header_store = state.node_manager.header_store.read();
	let difficulty = compact_to_difficulty(header_store.tip_bits());
	let (_, best_header_height, _) = header_store.best_tip();
	drop(header_store);

	#[allow(clippy::float_arithmetic)] // sync progress is inherently fractional
	let sync_progress = if best_header_height == 0 {
		0.0
	} else {
		f64::from(blocks) / f64::from(best_header_height)
	};

	BlockchainInfo {
		blocks: u64::from(blocks),
		best_hash,
		difficulty,
		sync_progress,
		chain: "main".into(),
		version: env!("CARGO_PKG_VERSION").into(),
	}
}

/// Get network connectivity info
// Tauri commands require owned State
#[allow(clippy::needless_pass_by_value)]
#[tauri::command]
pub fn get_network_info(state: State<'_, AppState>) -> NetworkInfo {
	let (node_stats, _) = state.node_manager.get_snapshot();

	#[allow(clippy::cast_possible_truncation)] // peer counts will never exceed u32
	NetworkInfo {
		connections_in: node_stats.incoming as u32,
		connections_out: node_stats.outgoing as u32,
		version: env!("CARGO_PKG_VERSION").into(),
		subversion: format!("/i0coin-rs:{}/", env!("CARGO_PKG_VERSION")),
	}
}

/// Get mempool statistics
#[tauri::command]
pub async fn get_mempool_info(state: State<'_, AppState>) -> Result<MempoolInfo, String> {
	let mempool_stats = state.mempool.read().await.get_stats();
	#[allow(clippy::cast_possible_truncation)] // mempool count and size fit in u32/u64
	Ok(MempoolInfo {
		size: mempool_stats.count as u32,
		bytes: mempool_stats.total_size as u64,
	})
}

/// List connected peers
// Tauri commands require owned State
#[allow(clippy::needless_pass_by_value)]
#[tauri::command]
pub fn get_peer_info(state: State<'_, AppState>) -> Vec<PeerInfo> {
	let (_, snapshots) = state.node_manager.get_snapshot();

	snapshots
		.into_iter()
		.filter(|s| s.state_label == NodeStateLabel::Connected)
		.map(|s| {
			#[allow(clippy::cast_sign_loss)] // height clamped to >= 0
			let block_height = s.height.max(0) as u64;
			PeerInfo {
				addr: format!("{}:{}", s.address, s.port),
				subver: s.user_agent,
				ping: 0.0,
				blocks: block_height,
				inbound: s.connection_type == ConnectionType::Incoming,
			}
		})
		.collect()
}

/// Get cumulative network bandwidth totals
// Not tracked in core yet, return zeros
// const fn is not compatible with #[tauri::command]
#[allow(clippy::missing_const_for_fn)]
#[tauri::command]
pub fn get_network_totals(_state: State<'_, AppState>) -> NetworkTotals {
	NetworkTotals {
		total_bytes_in: 0,
		total_bytes_out: 0,
	}
}
