use tauri::State;

use crate::state::{AppState, BlockchainInfo, MempoolInfo, NetworkInfo, NetworkTotals, PeerInfo};

/// Get current blockchain state
#[tauri::command]
pub fn get_blockchain_info(_state: State<'_, AppState>) -> BlockchainInfo {
    BlockchainInfo {
        blocks: 4_695_123,
        best_hash: "0000000000000a1b2c3d4e5f6789012345678901234567890abcdef12345678".into(),
        difficulty: 1_234_567.89,
        sync_progress: 0.9847,
        chain: "main".into(),
        version: "0.1.0".into(),
    }
}

/// Get network connectivity info
#[tauri::command]
pub fn get_network_info(_state: State<'_, AppState>) -> NetworkInfo {
    NetworkInfo {
        connections_in: 3,
        connections_out: 8,
        version: "0.1.0".into(),
        subversion: "/i0coin-rs:0.1.0/".into(),
    }
}

/// Get mempool statistics
// const fn is not compatible with #[tauri::command]
#[allow(clippy::missing_const_for_fn)]
#[tauri::command]
pub fn get_mempool_info(_state: State<'_, AppState>) -> MempoolInfo {
    MempoolInfo {
        size: 42,
        bytes: 156_800,
    }
}

/// List connected peers
#[tauri::command]
pub fn get_peer_info(_state: State<'_, AppState>) -> Vec<PeerInfo> {
    vec![
        PeerInfo {
            addr: "192.168.1.100:7333".into(),
            subver: "/i0coin:0.10.4/".into(),
            ping: 0.045,
            blocks: 4_695_120,
            inbound: false,
        },
        PeerInfo {
            addr: "10.0.0.50:7333".into(),
            subver: "/i0coin:0.10.4/".into(),
            ping: 0.123,
            blocks: 4_695_123,
            inbound: true,
        },
        PeerInfo {
            addr: "203.0.113.42:7333".into(),
            subver: "/i0coin-rs:0.1.0/".into(),
            ping: 0.089,
            blocks: 4_695_122,
            inbound: false,
        },
    ]
}

/// Get cumulative network bandwidth totals
// const fn is not compatible with #[tauri::command]
#[allow(clippy::missing_const_for_fn)]
#[tauri::command]
pub fn get_network_totals(_state: State<'_, AppState>) -> NetworkTotals {
    NetworkTotals {
        total_bytes_in: 524_288_000,
        total_bytes_out: 134_217_728,
    }
}
