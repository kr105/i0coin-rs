// SPDX-License-Identifier: Apache-2.0

use std::{
	collections::{HashMap, HashSet},
	net::{IpAddr, SocketAddr},
	time::Duration,
};

use rand::seq::SliceRandom;
use tokio::time::timeout;
use tracing::{debug, info, warn};

/// DNS seed hostnames for i0coin mainnet
const DNS_SEEDS: &[&str] = &["seed.i0coin.network", "seed.i0coin.org"];

/// Default port for i0coin mainnet P2P protocol
pub const DEFAULT_PORT: u16 = 7333;

/// Timeout applied to each individual DNS resolution attempt
const DNS_RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum addresses to accept from a single DNS seed
pub const MAX_ADDRS_PER_SEED: usize = 100;

/// Maximum addresses from the same /24 IPv4 subnet (or /48 IPv6)
pub const MAX_PER_SUBNET: usize = 2;

/// Returns a subnet key for diversity filtering.
/// IPv4: /24 prefix (first 3 octets). IPv6: /48 prefix (first 6 bytes)
pub fn subnet_key(ip: &IpAddr) -> Vec<u8> {
	match ip {
		IpAddr::V4(v4) => v4.octets()[..3].to_vec(),
		IpAddr::V6(v6) => v6.octets()[..6].to_vec(),
	}
}

/// Resolves all DNS seeds in parallel and returns a shuffled, deduplicated list of peer addresses
///
/// Enforces per-seed caps and /24 subnet diversity limits to prevent a single
/// seed or subnet from dominating the peer set
pub async fn resolve_dns_seeds() -> Vec<SocketAddr> {
	let mut join_set = tokio::task::JoinSet::new();

	for &seed in DNS_SEEDS {
		join_set.spawn(async move { (seed, resolve_single_seed(seed).await) });
	}

	let mut seen = HashSet::new();
	let mut subnet_counts: HashMap<Vec<u8>, usize> = HashMap::new();

	while let Some(result) = join_set.join_next().await {
		match result {
			Ok((seed_name, addrs)) => {
				// Cap addresses per seed
				let capped = if addrs.len() > MAX_ADDRS_PER_SEED {
					debug!(
						seed = seed_name,
						total = addrs.len(),
						cap = MAX_ADDRS_PER_SEED,
						"capping DNS seed results"
					);
					// MAX_ADDRS_PER_SEED < addrs.len() is checked above
					#[allow(clippy::indexing_slicing)]
					&addrs[..MAX_ADDRS_PER_SEED]
				} else {
					&addrs
				};

				for addr in capped {
					let key = subnet_key(&addr.ip());
					let count = subnet_counts.entry(key).or_insert(0);
					if *count >= MAX_PER_SUBNET {
						debug!(
							ip = %addr.ip(),
							"skipping address, subnet diversity limit reached"
						);
						continue;
					}
					if seen.insert(*addr) {
						// Only increment for actually-added addresses
						*count = count.saturating_add(1);
					}
				}
			}
			Err(err) => {
				warn!(error = %err, "DNS seed task panicked");
			}
		}
	}

	let mut addrs: Vec<SocketAddr> = seen.into_iter().collect();
	addrs.shuffle(&mut rand::rng());

	info!(
		count = addrs.len(),
		total_seeds = DNS_SEEDS.len(),
		"DNS seed resolution complete"
	);

	addrs
}

/// Resolves a single DNS seed hostname to a list of socket addresses
///
/// Returns an empty vec on timeout or any resolution failure
async fn resolve_single_seed(seed: &str) -> Vec<SocketAddr> {
	let host_port = format!("{seed}:{DEFAULT_PORT}");

	let result = timeout(DNS_RESOLVE_TIMEOUT, tokio::net::lookup_host(host_port)).await;

	match result {
		Ok(Ok(addrs)) => {
			let collected: Vec<SocketAddr> = addrs.collect();
			info!(seed, count = collected.len(), "Resolved DNS seed");
			collected
		}
		Ok(Err(err)) => {
			warn!(seed, error = %err, "Failed to resolve DNS seed");
			vec![]
		}
		Err(_) => {
			warn!(seed, "DNS seed resolution timed out");
			vec![]
		}
	}
}

#[cfg(test)]
// Tests use unwrap/expect for brevity since panics are the intended failure mode
#[allow(clippy::unwrap_used)]
mod tests {
	use super::*;

	#[test]
	fn dns_seeds_list_is_not_empty() {
		#[allow(clippy::const_is_empty)] // guards against accidentally emptying the list
		{
			assert!(!DNS_SEEDS.is_empty());
		}
	}

	#[test]
	fn dns_seeds_are_hostnames_not_ips() {
		for seed in DNS_SEEDS {
			assert!(
				seed.chars().any(char::is_alphabetic),
				"seed '{seed}' does not look like a hostname"
			);
		}
	}

	#[test]
	fn default_port_is_i0coin_mainnet() {
		assert_eq!(DEFAULT_PORT, 7333);
	}

	#[tokio::test]
	async fn bogus_hostname_returns_empty() {
		let result = resolve_single_seed("this.hostname.does.not.exist.invalid").await;
		assert!(result.is_empty());
	}
}
