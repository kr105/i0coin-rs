mod commands;
mod state;

use state::AppState;

/// Run the Tauri application
///
/// # Panics
///
/// Panics if the Tauri runtime fails to initialize. This is unrecoverable
// Tauri's run() failing is unrecoverable, so expect/unwrap lints don't apply
#[allow(clippy::expect_used)]
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app_state = AppState::new_mock();

    tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .manage(app_state)
        .invoke_handler(tauri::generate_handler![
            commands::wallet::get_balance,
            commands::wallet::get_new_address,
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
}
