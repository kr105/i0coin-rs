// SPDX-License-Identifier: Apache-2.0

// Tests use unwrap/indexing for brevity since panics are the intended failure mode
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use i0coin_core::rpc::auth;

#[test]
fn init_with_explicit_credentials() {
	let dir = tempfile::tempdir().unwrap();
	let config = auth::init(dir.path(), Some("user"), Some("pass")).unwrap();

	assert_eq!(config.credential, "user:pass");
	assert!(config.cookie_path.is_none());
}

#[test]
fn init_with_cookie_auth() {
	let dir = tempfile::tempdir().unwrap();
	let config = auth::init(dir.path(), None, None).unwrap();

	assert!(
		config.credential.starts_with("__cookie__:"),
		"credential should start with __cookie__: prefix"
	);
	assert!(config.cookie_path.is_some());

	let cookie_path = config.cookie_path.as_ref().unwrap();
	assert!(cookie_path.exists(), "cookie file should exist on disk");

	let file_content = std::fs::read_to_string(cookie_path).unwrap();
	assert_eq!(file_content, config.credential, "file content should match credential");
}

#[test]
fn init_only_user_fails() {
	let dir = tempfile::tempdir().unwrap();
	let result = auth::init(dir.path(), Some("user"), None);

	assert!(result.is_err());
	let msg = result.unwrap_err().to_string();
	assert!(
		msg.contains("rpcpassword"),
		"error should mention missing rpcpassword, got: {msg}"
	);
}

#[test]
fn init_only_password_fails() {
	let dir = tempfile::tempdir().unwrap();
	let result = auth::init(dir.path(), None, Some("pass"));

	assert!(result.is_err());
	let msg = result.unwrap_err().to_string();
	assert!(
		msg.contains("rpcuser"),
		"error should mention missing rpcuser, got: {msg}"
	);
}

#[test]
fn cleanup_removes_cookie() {
	let dir = tempfile::tempdir().unwrap();
	let config = auth::init(dir.path(), None, None).unwrap();

	let cookie_path = config.cookie_path.as_ref().unwrap();
	assert!(cookie_path.exists(), "cookie file should exist before cleanup");

	auth::cleanup_cookie(cookie_path);
	assert!(!cookie_path.exists(), "cookie file should be gone after cleanup");
}

#[cfg(unix)]
#[test]
fn cookie_file_permissions_are_0600() {
	use std::os::unix::fs::PermissionsExt;

	let dir = tempfile::tempdir().unwrap();
	let config = auth::init(dir.path(), None, None).unwrap();

	let cookie_path = config.cookie_path.as_ref().unwrap();
	let metadata = std::fs::metadata(cookie_path).unwrap();
	let mode = metadata.permissions().mode() & 0o777;
	assert_eq!(mode, 0o600, "cookie file should have mode 0600, got {mode:o}");
}
