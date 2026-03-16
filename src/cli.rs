// SPDX-License-Identifier: Apache-2.0

use clap::Parser;
use std::net::SocketAddr;
use std::path::PathBuf;

/// i0coin-rs - i0coin network client
#[derive(Parser, Debug)]
#[command(version, about)]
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
}

fn default_datadir() -> PathBuf {
	dirs::home_dir().unwrap_or_else(|| PathBuf::from(".")).join(".i0coin")
}
