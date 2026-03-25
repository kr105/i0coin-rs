// SPDX-License-Identifier: Apache-2.0

//! RPC authentication via cookie file or configured credentials
//!
//! When no rpcuser/rpcpassword is configured, a random cookie file is
//! generated in the data directory. Clients read this file to
//! authenticate. When explicit credentials are set, no cookie file is
//! created

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use rand::RngExt;
use tracing::info;

/// Authentication configuration produced by [`init`]
#[derive(Debug)]
pub struct AuthConfig {
	/// The credential string in "user:password" format, used for
	/// HTTP Basic auth comparison
	pub credential: String,
	/// Path to the cookie file, if one was generated. Used for
	/// cleanup on shutdown
	pub cookie_path: Option<PathBuf>,
}

/// Initializes RPC authentication
///
/// If both `rpc_user` and `rpc_password` are provided, uses those as
/// the credential. If neither is provided, generates a random cookie
/// file. Returns an error if only one of user/password is set
pub fn init(datadir: &Path, rpc_user: Option<&str>, rpc_password: Option<&str>) -> anyhow::Result<AuthConfig> {
	match (rpc_user, rpc_password) {
		(Some(user), Some(pass)) => {
			info!("RPC using configured credentials");
			Ok(AuthConfig {
				credential: format!("{user}:{pass}"),
				cookie_path: None,
			})
		}
		(Some(_), None) => {
			bail!("rpcuser is set but rpcpassword is missing -- both must be provided together");
		}
		(None, Some(_)) => {
			bail!("rpcpassword is set but rpcuser is missing -- both must be provided together");
		}
		(None, None) => {
			let cookie_path = datadir.join(".cookie");
			let credential = generate_cookie(&cookie_path).context("failed to generate RPC cookie file")?;
			info!(path = %cookie_path.display(), "RPC cookie file created");
			Ok(AuthConfig {
				credential,
				cookie_path: Some(cookie_path),
			})
		}
	}
}

/// Generates a random cookie and writes it to the given path
///
/// The cookie format is `__cookie__:<base64-encoded-random-bytes>`.
/// The file is created with mode 0o600 (owner read/write only)
fn generate_cookie(path: &Path) -> anyhow::Result<String> {
	let mut random_bytes = [0u8; 32];
	rand::rng().fill(&mut random_bytes);
	let encoded = BASE64.encode(random_bytes);
	let credential = format!("__cookie__:{encoded}");

	// Write cookie file with restricted permissions
	#[cfg(unix)]
	{
		use std::io::Write;
		use std::os::unix::fs::OpenOptionsExt;
		let file = fs::OpenOptions::new()
			.write(true)
			.create(true)
			.truncate(true)
			.mode(0o600)
			.open(path)
			.context("failed to create cookie file")?;
		let mut writer = std::io::BufWriter::new(file);
		writer
			.write_all(credential.as_bytes())
			.context("failed to write cookie file")?;
	}

	#[cfg(not(unix))]
	{
		fs::write(path, &credential).context("failed to write cookie file")?;
	}

	Ok(credential)
}

/// Removes the cookie file if it exists
///
/// Called during shutdown to clean up. Errors are logged but not
/// propagated since we are already shutting down
pub fn cleanup_cookie(path: &Path) {
	match fs::remove_file(path) {
		Ok(()) => info!(path = %path.display(), "RPC cookie file removed"),
		Err(e) => {
			// File may already be gone, only warn if it was something else
			if e.kind() != std::io::ErrorKind::NotFound {
				tracing::warn!(
					path = %path.display(),
					error = %e,
					"Failed to remove RPC cookie file"
				);
			}
		}
	}
}
