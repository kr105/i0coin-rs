// SPDX-License-Identifier: Apache-2.0

use clap::Parser;
use std::net::SocketAddr;
use std::path::PathBuf;

/// i0coin-rs - i0coin network client
#[derive(Parser, Debug)]
#[command(version, about)]
#[allow(clippy::struct_excessive_bools)] // CLI flags are naturally boolean
pub struct Args {
	/// Run in daemon mode (no TUI, logs to stderr)
	#[arg(long)]
	pub daemon: bool,

	/// Port to listen on for incoming P2P connections
	#[arg(long, default_value_t = 7333)]
	pub port: u16,

	/// Seed node address to connect to on startup
	#[arg(long, default_value = "192.168.1.27:17717")]
	pub seed: SocketAddr,

	/// Disable DNS seed discovery
	#[arg(long)]
	pub no_dns_seed: bool,

	/// Disable writing logs to debug.log in the data directory
	#[arg(long)]
	pub no_logfile: bool,

	/// Data directory for persistent storage
	#[arg(long, default_value_os_t = default_datadir())]
	pub datadir: PathBuf,

	/// Enable the JSON-RPC server
	#[arg(long)]
	pub rpc: bool,

	/// RPC server listen port
	#[arg(long, default_value_t = 7332)]
	pub rpcport: u16,

	/// RPC server bind address
	#[arg(long, default_value = "127.0.0.1")]
	pub rpcbind: std::net::IpAddr,

	/// RPC authentication username (requires --rpcpassword)
	#[arg(long)]
	pub rpcuser: Option<String>,

	/// RPC authentication password (requires --rpcuser)
	#[arg(long)]
	pub rpcpassword: Option<String>,

	/// Enable the embedded block miner
	#[arg(long)]
	pub mine: bool,

	/// Force-rebuild the chainstate if block data is missing during fork
	/// migration. Without this flag, the node exits with an error instead of
	/// wiping the UTXO set. Requires a full re-sync of the chainstate
	#[arg(long)]
	pub force_fix_chainstate: bool,
}

fn default_datadir() -> PathBuf {
	dirs::home_dir().unwrap_or_else(|| PathBuf::from(".")).join(".i0coin")
}
