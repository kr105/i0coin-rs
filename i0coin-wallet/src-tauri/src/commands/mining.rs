use tauri::State;

use crate::state::{AppState, MiningInfo};

/// Get current mining status and stats
// const fn is not compatible with #[tauri::command]
#[allow(clippy::missing_const_for_fn)]
#[tauri::command]
pub fn get_mining_info(_state: State<'_, AppState>) -> MiningInfo {
    MiningInfo {
        active: true,
        hashrate: 2_450_000.0,
        difficulty: 1_234_567.89,
        blocks_found: 7,
    }
}

/// Start the miner on the given address
// Result kept: real implementation will fail (invalid address, already running, etc.)
// Tauri commands receive owned String from IPC deserialization, &str is not applicable
#[allow(clippy::unnecessary_wraps, clippy::needless_pass_by_value)]
#[tauri::command]
pub fn start_mining(
    _state: State<'_, AppState>,
    _address: String,
    _threads: Option<u32>,
) -> Result<(), String> {
    Ok(())
}

/// Stop the miner
// Result kept: real implementation will fail (not running, etc.)
// const fn is not compatible with #[tauri::command]
#[allow(clippy::unnecessary_wraps, clippy::missing_const_for_fn)]
#[tauri::command]
pub fn stop_mining(_state: State<'_, AppState>) -> Result<(), String> {
    Ok(())
}
