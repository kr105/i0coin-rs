// SPDX-License-Identifier: Apache-2.0

// Tests use unwrap/indexing/arithmetic for brevity since panics are the intended failure mode
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

mod rpc_common;

use reqwest::Client;
use serde_json::json;

use rpc_common::{rpc_request, spawn_server};

#[tokio::test]
async fn getblockcount_returns_zero_on_fresh_chain() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let req = json!({"jsonrpc": "1.0", "id": 1, "method": "getblockcount", "params": []});
	let resp = rpc_request(&client, addr, &req).await;

	assert_eq!(resp["result"], 0);
	assert!(resp["error"].is_null());
}

#[tokio::test]
async fn getbestblockhash_returns_string() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let req = json!({"jsonrpc": "1.0", "id": 1, "method": "getbestblockhash", "params": []});
	let resp = rpc_request(&client, addr, &req).await;

	let hash = resp["result"].as_str().unwrap();
	assert_eq!(hash.len(), 64, "block hash should be 64 hex chars");
	assert!(hash.chars().all(|c| c.is_ascii_hexdigit()), "block hash should be hex");
	assert!(resp["error"].is_null());
}

#[tokio::test]
async fn getblockchaininfo_returns_expected_fields() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let req = json!({"jsonrpc": "1.0", "id": 1, "method": "getblockchaininfo", "params": []});
	let resp = rpc_request(&client, addr, &req).await;

	let result = resp["result"].as_object().unwrap();
	assert!(result.contains_key("chain"), "missing chain field");
	assert!(result.contains_key("blocks"), "missing blocks field");
	assert!(result.contains_key("headers"), "missing headers field");
	assert!(result.contains_key("bestblockhash"), "missing bestblockhash field");
	assert!(result.contains_key("difficulty"), "missing difficulty field");
	assert!(result.contains_key("chainwork"), "missing chainwork field");
	assert!(resp["error"].is_null());
}

#[tokio::test]
async fn getdifficulty_returns_number() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let req = json!({"jsonrpc": "1.0", "id": 1, "method": "getdifficulty", "params": []});
	let resp = rpc_request(&client, addr, &req).await;

	assert!(resp["result"].is_number(), "difficulty should be a number");
	assert!(resp["error"].is_null());
}

#[tokio::test]
async fn getblockhash_out_of_range() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let req = json!({"jsonrpc": "1.0", "id": 1, "method": "getblockhash", "params": [999_999]});
	let resp = rpc_request(&client, addr, &req).await;

	assert_eq!(resp["error"]["code"], -8);
	assert!(resp["result"].is_null());
}

#[tokio::test]
async fn getblockhash_missing_param() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let req = json!({"jsonrpc": "1.0", "id": 1, "method": "getblockhash", "params": []});
	let resp = rpc_request(&client, addr, &req).await;

	assert_eq!(resp["error"]["code"], -8);
	assert!(resp["result"].is_null());
}

#[tokio::test]
async fn getblockheader_not_found() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let fake_hash = "0000000000000000000000000000000000000000000000000000000000000001";
	let req = json!({"jsonrpc": "1.0", "id": 1, "method": "getblockheader", "params": [fake_hash]});
	let resp = rpc_request(&client, addr, &req).await;

	assert_eq!(resp["error"]["code"], -8);
	assert!(resp["result"].is_null());
}

// -- getblockbatch tests --

#[tokio::test]
async fn getblockbatch_missing_params() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let req = json!({"jsonrpc": "1.0", "id": 1, "method": "getblockbatch", "params": []});
	let resp = rpc_request(&client, addr, &req).await;

	assert_eq!(resp["error"]["code"], -8);
	assert!(resp["result"].is_null());
}

#[tokio::test]
async fn getblockbatch_missing_count() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let req = json!({"jsonrpc": "1.0", "id": 1, "method": "getblockbatch", "params": [0]});
	let resp = rpc_request(&client, addr, &req).await;

	assert_eq!(resp["error"]["code"], -8);
	assert!(resp["result"].is_null());
}

#[tokio::test]
async fn getblockbatch_count_zero() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let req = json!({"jsonrpc": "1.0", "id": 1, "method": "getblockbatch", "params": [0, 0]});
	let resp = rpc_request(&client, addr, &req).await;

	assert_eq!(resp["error"]["code"], -8);
	assert!(resp["result"].is_null());
}

#[tokio::test]
async fn getblockbatch_count_over_1000() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let req = json!({"jsonrpc": "1.0", "id": 1, "method": "getblockbatch", "params": [0, 1001]});
	let resp = rpc_request(&client, addr, &req).await;

	assert_eq!(resp["error"]["code"], -8);
	assert!(resp["result"].is_null());
}

#[tokio::test]
async fn getblockbatch_start_height_out_of_range() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let req = json!({"jsonrpc": "1.0", "id": 1, "method": "getblockbatch", "params": [999_999, 1]});
	let resp = rpc_request(&client, addr, &req).await;

	assert_eq!(resp["error"]["code"], -8);
	assert!(resp["result"].is_null());
}

#[tokio::test]
async fn getblockbatch_invalid_verbose_type() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let req = json!({"jsonrpc": "1.0", "id": 1, "method": "getblockbatch", "params": [0, 1, "yes"]});
	let resp = rpc_request(&client, addr, &req).await;

	assert_eq!(resp["error"]["code"], -8);
	assert!(resp["result"].is_null());
}

// -- getblockfilter tests --

#[tokio::test]
async fn getblockfilter_missing_block_returns_error() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let req = json!({"jsonrpc": "1.0", "id": 1, "method": "getblockfilter", "params": [999]});
	let resp = rpc_request(&client, addr, &req).await;
	assert!(!resp["error"].is_null(), "should error for non-existent block");
}

// -- getblockfilterbatch tests --

#[tokio::test]
async fn getblockfilterbatch_invalid_count_returns_error() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let req = json!({"jsonrpc": "1.0", "id": 1, "method": "getblockfilterbatch", "params": [0, 1001]});
	let resp = rpc_request(&client, addr, &req).await;
	assert!(!resp["error"].is_null(), "should error for count > 1000");
}
