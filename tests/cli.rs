// SPDX-License-Identifier: Apache-2.0

// Tests use unwrap for brevity since panics are the intended failure mode
#![allow(clippy::unwrap_used)]

use clap::Parser;
use i0coin::cli::Args;

#[test]
fn default_args_no_daemon() {
	let args = Args::parse_from(["i0coin"]);
	assert!(!args.daemon);
}

#[test]
fn daemon_flag_sets_true() {
	let args = Args::parse_from(["i0coin", "--daemon"]);
	assert!(args.daemon);
}

#[test]
fn default_seed_address() {
	let args = Args::parse_from(["i0coin"]);
	assert_eq!(args.seed.to_string(), "192.168.1.27:17717");
}

#[test]
fn custom_seed_address() {
	let args = Args::parse_from(["i0coin", "--seed", "10.0.0.1:8080"]);
	assert_eq!(args.seed.to_string(), "10.0.0.1:8080");
}

#[test]
fn default_dns_seed_enabled() {
	let args = Args::parse_from(["i0coin"]);
	assert!(!args.no_dns_seed);
}

#[test]
fn no_dns_seed_flag() {
	let args = Args::parse_from(["i0coin", "--no-dns-seed"]);
	assert!(args.no_dns_seed);
}

#[test]
fn default_datadir() {
	let args = Args::parse_from(["i0coin"]);
	let expected = dirs::home_dir().unwrap().join(".i0coin");
	assert_eq!(args.datadir, expected);
}

#[test]
fn custom_datadir() {
	let args = Args::parse_from(["i0coin", "--datadir", "/tmp/test-i0coin"]);
	assert_eq!(args.datadir, std::path::PathBuf::from("/tmp/test-i0coin"));
}

#[test]
fn default_port() {
	let args = Args::parse_from(["i0coin"]);
	assert_eq!(args.port, 7333);
}

#[test]
fn custom_port() {
	let args = Args::parse_from(["i0coin", "--port", "8080"]);
	assert_eq!(args.port, 8080);
}

#[test]
fn default_logfile_enabled() {
	let args = Args::parse_from(["i0coin"]);
	assert!(!args.no_logfile);
}

#[test]
fn no_logfile_flag() {
	let args = Args::parse_from(["i0coin", "--no-logfile"]);
	assert!(args.no_logfile);
}
