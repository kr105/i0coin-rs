use std::sync::atomic::Ordering;

use tauri::State;

use i0coin_core::consensus::v1::difficulty::compact_to_difficulty;
use i0coin_core::miner::now_epoch_ms;

use crate::events;
use crate::state::{AppState, MiningInfo};

/// Get current mining status and stats
// Tauri commands require owned State, and hashrate is display-only
#[allow(clippy::needless_pass_by_value, clippy::similar_names)]
#[allow(clippy::cast_precision_loss, clippy::float_arithmetic)] // hashrate display value
#[tauri::command]
pub fn get_mining_info(state: State<'_, AppState>) -> MiningInfo {
	let mining_stats = state.miner_handle.stats();
	let active = mining_stats.is_grinding.load(Ordering::Relaxed);

	let hashrate = if active {
		let hashes = mining_stats.current_hashes.load(Ordering::Relaxed);
		let start_ms = mining_stats.grind_start_ms.load(Ordering::Relaxed);
		let now_ms = now_epoch_ms();
		let elapsed_ms = now_ms.saturating_sub(start_ms);
		if elapsed_ms > 0 {
			(hashes as f64) / (elapsed_ms as f64 / 1000.0)
		} else {
			0.0
		}
	} else {
		0.0
	};

	let tip_bits = mining_stats.difficulty_bits.load(Ordering::Relaxed);
	let difficulty = compact_to_difficulty(tip_bits);
	let blocks_found = mining_stats.blocks_mined.load(Ordering::Relaxed);

	MiningInfo {
		active,
		hashrate,
		difficulty,
		blocks_found,
	}
}

/// Start the miner
///
/// Address and threads params are currently ignored -- coinbase address is set at boot
// Tauri commands require owned State/String and Result return type for IPC error handling
#[allow(clippy::needless_pass_by_value, clippy::unnecessary_wraps)]
#[tauri::command]
pub fn start_mining(state: State<'_, AppState>, _address: String, _threads: Option<u32>) -> Result<(), String> {
	state.miner_handle.start();
	events::emit_mining_status(true, "", 0);
	Ok(())
}

/// Stop the miner
// Tauri commands require owned State and Result return type for IPC error handling
#[allow(clippy::needless_pass_by_value, clippy::unnecessary_wraps)]
#[tauri::command]
pub fn stop_mining(state: State<'_, AppState>) -> Result<(), String> {
	state.miner_handle.stop();
	events::emit_mining_status(false, "", 0);
	Ok(())
}
