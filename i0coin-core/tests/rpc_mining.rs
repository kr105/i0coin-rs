// SPDX-License-Identifier: Apache-2.0

// Tests use unwrap/indexing/arithmetic for brevity since panics are the intended failure mode
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

mod rpc_common;

use reqwest::Client;
use serde_json::json;

use rpc_common::{rpc_request, spawn_server};

#[tokio::test]
async fn getmininginfo_returns_expected_fields() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let req = json!({"jsonrpc": "1.0", "id": 1, "method": "getmininginfo", "params": []});
	let resp = rpc_request(&client, addr, &req).await;

	let result = resp["result"].as_object().unwrap();
	assert!(result.contains_key("blocks"), "missing blocks");
	assert!(result.contains_key("difficulty"), "missing difficulty");
	assert!(result.contains_key("networkhashps"), "missing networkhashps");
	assert!(result.contains_key("pooledtx"), "missing pooledtx");
	assert!(result.contains_key("chain"), "missing chain");
	// networkhashps is 0.0 (float) when no blocks exist beyond genesis
	assert_eq!(result["networkhashps"], 0.0);
	assert_eq!(result["chain"], "main");
	assert!(resp["error"].is_null());
}

#[tokio::test]
async fn getblocktemplate_rejects_without_peers() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let req = json!({"jsonrpc": "1.0", "id": 1, "method": "getblocktemplate", "params": []});
	let resp = rpc_request(&client, addr, &req).await;

	// Should reject because the test server has no connected peers
	assert!(!resp["error"].is_null(), "should error without peers");
	assert_eq!(resp["error"]["code"], -9);
}

#[tokio::test]
async fn getblocktemplate_proposal_invalid_data_returns_error() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let req = json!({
		"jsonrpc": "1.0", "id": 1, "method": "getblocktemplate",
		"params": [{"mode": "proposal", "data": "deadbeef"}]
	});
	let resp = rpc_request(&client, addr, &req).await;
	// Should get a reject string or error
	let is_error = !resp["error"].is_null();
	let is_reject = resp["result"].is_string();
	assert!(is_error || is_reject, "bad proposal data should fail");
}

#[tokio::test]
async fn getblocktemplate_invalid_mode_returns_error() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let req = json!({
		"jsonrpc": "1.0", "id": 1, "method": "getblocktemplate",
		"params": [{"mode": "invalid"}]
	});
	let resp = rpc_request(&client, addr, &req).await;
	assert!(!resp["error"].is_null());
}

#[tokio::test]
async fn getblocktemplate_proposal_missing_data_returns_error() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let req = json!({
		"jsonrpc": "1.0", "id": 1, "method": "getblocktemplate",
		"params": [{"mode": "proposal"}]
	});
	let resp = rpc_request(&client, addr, &req).await;
	assert!(!resp["error"].is_null(), "missing data field should error");
}

#[tokio::test]
async fn getblocktemplate_longpoll_rejected_without_peers() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	// Even with a longpollid, should reject because no connected peers
	let req = json!({
		"jsonrpc": "1.0", "id": 1, "method": "getblocktemplate",
		"params": [{"longpollid": "0000000000000000000000000000000000000000000000000000000000000000123"}]
	});
	let resp = rpc_request(&client, addr, &req).await;
	assert!(!resp["error"].is_null(), "should error without peers");
}

#[tokio::test]
async fn submitblock_rejects_invalid_hex() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let req = json!({"jsonrpc": "1.0", "id": 1, "method": "submitblock", "params": ["xyz_not_hex"]});
	let resp = rpc_request(&client, addr, &req).await;
	assert!(!resp["error"].is_null() || resp["result"].is_string());
}

#[tokio::test]
async fn submitblock_rejects_truncated_block() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let req = json!({"jsonrpc": "1.0", "id": 1, "method": "submitblock", "params": ["deadbeef"]});
	let resp = rpc_request(&client, addr, &req).await;
	let is_error = !resp["error"].is_null();
	let is_reject = resp["result"].is_string();
	assert!(is_error || is_reject, "truncated block should be rejected");
}

#[tokio::test]
async fn submitblock_missing_param_returns_error() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let req = json!({"jsonrpc": "1.0", "id": 1, "method": "submitblock", "params": []});
	let resp = rpc_request(&client, addr, &req).await;
	assert!(!resp["error"].is_null());
}
