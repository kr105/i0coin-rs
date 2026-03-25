// SPDX-License-Identifier: Apache-2.0

// Tests use unwrap/indexing/arithmetic for brevity since panics are the intended failure mode
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

mod rpc_common;

use reqwest::Client;
use serde_json::json;

use rpc_common::{rpc_request, spawn_server};

#[tokio::test]
async fn getconnectioncount_returns_zero() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let req = json!({"jsonrpc": "1.0", "id": 1, "method": "getconnectioncount", "params": []});
	let resp = rpc_request(&client, addr, &req).await;

	assert_eq!(resp["result"], 0);
	assert!(resp["error"].is_null());
}

#[tokio::test]
async fn getpeerinfo_returns_empty_array() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let req = json!({"jsonrpc": "1.0", "id": 1, "method": "getpeerinfo", "params": []});
	let resp = rpc_request(&client, addr, &req).await;

	let result = resp["result"].as_array().unwrap();
	assert!(result.is_empty(), "fresh node should have no peers");
	assert!(resp["error"].is_null());
}

#[tokio::test]
async fn getnetworkinfo_returns_expected_fields() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let req = json!({"jsonrpc": "1.0", "id": 1, "method": "getnetworkinfo", "params": []});
	let resp = rpc_request(&client, addr, &req).await;

	let result = resp["result"].as_object().unwrap();
	assert!(result.contains_key("version"), "missing version field");
	assert!(result.contains_key("subversion"), "missing subversion field");
	assert!(result.contains_key("protocolversion"), "missing protocolversion field");
	assert!(result.contains_key("connections"), "missing connections field");
	assert!(resp["error"].is_null());
}
