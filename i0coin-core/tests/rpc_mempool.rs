// SPDX-License-Identifier: Apache-2.0

// Tests use unwrap/indexing/arithmetic for brevity since panics are the intended failure mode
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

mod rpc_common;

use reqwest::Client;
use serde_json::json;

use rpc_common::{rpc_request, spawn_server};

#[tokio::test]
async fn getmempoolinfo_returns_expected_fields() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let req = json!({"jsonrpc": "1.0", "id": 1, "method": "getmempoolinfo", "params": []});
	let resp = rpc_request(&client, addr, &req).await;

	let result = resp["result"].as_object().unwrap();
	assert!(result.contains_key("size"), "missing size field");
	assert!(result.contains_key("bytes"), "missing bytes field");
	assert!(result.contains_key("total_fee"), "missing total_fee field");
	assert!(result["size"].is_number(), "size should be a number");
	assert!(result["bytes"].is_number(), "bytes should be a number");
	assert!(result["total_fee"].is_number(), "total_fee should be a number");
	assert!(resp["error"].is_null());
}

#[tokio::test]
async fn getrawmempool_returns_empty_array() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let req = json!({"jsonrpc": "1.0", "id": 1, "method": "getrawmempool", "params": []});
	let resp = rpc_request(&client, addr, &req).await;

	let result = resp["result"].as_array().unwrap();
	assert!(result.is_empty(), "fresh mempool should be empty");
	assert!(resp["error"].is_null());
}

#[tokio::test]
async fn getrawmempool_verbose_returns_empty_object() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let req = json!({"jsonrpc": "1.0", "id": 1, "method": "getrawmempool", "params": [true]});
	let resp = rpc_request(&client, addr, &req).await;

	let result = resp["result"].as_object().unwrap();
	assert!(result.is_empty(), "fresh mempool verbose should be empty object");
	assert!(resp["error"].is_null());
}
