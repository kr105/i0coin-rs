use tauri::State;

use crate::state::{
    AddressInfo, AddressValidation, AppState, Balance, SendPreview, Utxo, WalletInfo, WalletTx,
};

/// Get the current wallet balance
// const fn is not compatible with #[tauri::command]
#[allow(clippy::missing_const_for_fn)]
#[tauri::command]
pub fn get_balance(_state: State<'_, AppState>) -> Balance {
    Balance {
        confirmed: 1_234_560_000_000,
        unconfirmed: 48_000_000_000,
        immature: 4_800_000_000,
    }
}

/// Generate a new receiving address
// const fn is not compatible with #[tauri::command]
#[allow(clippy::missing_const_for_fn)]
#[tauri::command]
pub fn get_new_address(_state: State<'_, AppState>, _label: Option<String>) -> AddressInfo {
    AddressInfo {
        address: "i0c1qz7v5xe8k9f3j2h6m4wn0p5r7t8y2u3i4o6a9s0d".to_string(),
        pubkey: "02a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2"
            .to_string(),
    }
}

/// List wallet transactions with optional filters
#[tauri::command]
pub fn list_transactions(
    _state: State<'_, AppState>,
    _filters: Option<serde_json::Value>,
) -> Vec<WalletTx> {
    vec![
        WalletTx {
            txid: "a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456".into(),
            amount: 48_000_000_000,
            confirmations: 142,
            date: 1_742_900_000,
            label: "Mining reward".into(),
            tx_type: "mined".into(),
            address: "i0c1qz7v5xe8k9f3j2h6m4wn0p5r7t8y2u3i4o6a9s0d".into(),
        },
        WalletTx {
            txid: "b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef1234567a".into(),
            amount: 100_000_000_000,
            confirmations: 89,
            date: 1_742_850_000,
            label: String::new(),
            tx_type: "received".into(),
            address: "i0c1qw3e4r5t6y7u8i9o0p1a2s3d4f5g6h7j8k9l0z1x".into(),
        },
        WalletTx {
            txid: "c3d4e5f6789012345678901234567890abcdef1234567890abcdef1234567ab2".into(),
            amount: -25_000_000_000,
            confirmations: 45,
            date: 1_742_800_000,
            label: "Payment to Alice".into(),
            tx_type: "sent".into(),
            address: "i0c1qa2b3c4d5e6f7g8h9i0j1k2l3m4n5o6p7q8r9s0t".into(),
        },
        WalletTx {
            txid: "d4e5f678901234567890abcdef1234567890abcdef1234567890abcdef12345c".into(),
            amount: 48_000_000_000,
            confirmations: 3,
            date: 1_742_750_000,
            label: "Mining reward".into(),
            tx_type: "mined".into(),
            address: "i0c1qz7v5xe8k9f3j2h6m4wn0p5r7t8y2u3i4o6a9s0d".into(),
        },
        WalletTx {
            txid: "e5f6789012345678901234567890abcdef1234567890abcdef1234567890abcd".into(),
            amount: 5_500_000_000,
            confirmations: 0,
            date: 1_742_740_000,
            label: String::new(),
            tx_type: "received".into(),
            address: "i0c1qm9n8b7v6c5x4z3a2s1d0f9g8h7j6k5l4p3o2i1u".into(),
        },
    ]
}

/// Preview a send operation without broadcasting
// Result kept: real implementation will fail (insufficient funds, invalid address, etc.)
#[allow(clippy::unnecessary_wraps)]
#[tauri::command]
pub fn preview_send(
    _state: State<'_, AppState>,
    _address: String,
    _amount: u64,
) -> Result<SendPreview, String> {
    Ok(SendPreview {
        fee: 1_000_000,
        total: 25_001_000_000,
        change: 1_209_559_000_000,
        input_count: 2,
        utxo_snapshot_hash: "mock_snapshot_hash_abc123".into(),
    })
}

/// Broadcast a send transaction
// Result kept: real implementation will fail (broadcast errors, signing errors, etc.)
#[allow(clippy::unnecessary_wraps)]
#[tauri::command]
pub fn send_coins(
    _state: State<'_, AppState>,
    _address: String,
    _amount: u64,
    _utxo_snapshot_hash: String,
) -> Result<serde_json::Value, String> {
    Ok(
        serde_json::json!({ "txid": "f1e2d3c4b5a6978800112233445566778899aabbccddeeff0011223344556677" }),
    )
}

/// Validate a destination address
// Tauri commands receive owned String from IPC deserialization, &str is not applicable
#[allow(clippy::needless_pass_by_value)]
#[tauri::command]
pub fn validate_address(_state: State<'_, AppState>, address: String) -> AddressValidation {
    let valid = address.starts_with("i0c1q") && address.len() > 10;
    AddressValidation {
        valid,
        is_mine: valid && address.contains("z7v5xe"),
        label: if valid && address.contains("z7v5xe") {
            "My main address".into()
        } else {
            String::new()
        },
    }
}

/// List all unspent outputs in the wallet
#[tauri::command]
pub fn list_unspent(_state: State<'_, AppState>) -> Vec<Utxo> {
    vec![
        Utxo {
            txid: "a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456".into(),
            vout: 0,
            amount: 48_000_000_000,
            address: "i0c1qz7v5xe8k9f3j2h6m4wn0p5r7t8y2u3i4o6a9s0d".into(),
            confirmations: 142,
        },
        Utxo {
            txid: "b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef1234567a".into(),
            vout: 1,
            amount: 100_000_000_000,
            address: "i0c1qw3e4r5t6y7u8i9o0p1a2s3d4f5g6h7j8k9l0z1x".into(),
            confirmations: 89,
        },
    ]
}

/// Get general wallet metadata
// const fn is not compatible with #[tauri::command]
#[allow(clippy::missing_const_for_fn)]
#[tauri::command]
pub fn get_wallet_info(_state: State<'_, AppState>) -> WalletInfo {
    WalletInfo {
        encrypted: false,
        locked: false,
        address_count: 5,
        key_count: 5,
    }
}
