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
	assert_eq!(result["networkhashps"], 0);
	assert_eq!(result["chain"], "main");
	assert!(resp["error"].is_null());
}

#[tokio::test]
async fn getblocktemplate_returns_template_fields() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let req = json!({"jsonrpc": "1.0", "id": 1, "method": "getblocktemplate", "params": []});
	let resp = rpc_request(&client, addr, &req).await;

	let result = resp["result"].as_object().unwrap();

	// Check all required BIP 22 fields
	assert!(result.contains_key("version"));
	assert!(result.contains_key("previousblockhash"));
	assert!(result.contains_key("transactions"));
	assert!(result.contains_key("coinbasevalue"));
	assert!(result.contains_key("target"));
	assert!(result.contains_key("bits"));
	assert!(result.contains_key("height"));
	assert!(result.contains_key("curtime"));
	assert!(result.contains_key("mintime"));
	assert!(result.contains_key("mutable"));
	assert!(result.contains_key("noncerange"));
	assert!(result.contains_key("capabilities"));
	assert!(result.contains_key("sizelimit"));
	assert!(result.contains_key("sigoplimit"));
	assert!(result.contains_key("coinbaseaux"));
	assert!(result.contains_key("longpollid"));

	// coinbasevalue should be positive (at least subsidy)
	let coinbasevalue = result["coinbasevalue"].as_i64().unwrap();
	assert!(coinbasevalue > 0);

	// height should be tip + 1 (tip is 0 for genesis)
	let height = result["height"].as_u64().unwrap();
	assert_eq!(height, 1);

	// transactions should be empty (no mempool txs in test)
	let txs = result["transactions"].as_array().unwrap();
	assert!(txs.is_empty());

	// Verify constant field values
	assert_eq!(result["version"], 2);
	assert_eq!(result["noncerange"], "00000000ffffffff");
	assert_eq!(result["sigoplimit"], 20000);

	let caps = result["capabilities"].as_array().unwrap();
	assert_eq!(caps.len(), 1);
	assert_eq!(caps[0], "proposal");

	let mutable = result["mutable"].as_array().unwrap();
	assert!(mutable.contains(&json!("time")));
	assert!(mutable.contains(&json!("transactions")));
	assert!(mutable.contains(&json!("prevblock")));

	// target should be 64 hex chars, bits should be 8 hex chars
	let target = result["target"].as_str().unwrap();
	assert_eq!(target.len(), 64, "target should be 64 hex chars");
	let bits = result["bits"].as_str().unwrap();
	assert_eq!(bits.len(), 8, "bits should be 8 hex chars");

	assert!(resp["error"].is_null());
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
async fn getblocktemplate_longpoll_id_present_in_response() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let req = json!({"jsonrpc": "1.0", "id": 1, "method": "getblocktemplate", "params": []});
	let resp = rpc_request(&client, addr, &req).await;

	let longpollid = resp["result"]["longpollid"].as_str().unwrap();
	// Format: 64-char hex hash + decimal counter
	assert!(longpollid.len() > 64, "longpollid should be hash + counter");

	// The counter part should be parseable as a number
	let counter_str = &longpollid[64..];
	assert!(counter_str.parse::<u64>().is_ok(), "counter should be a number");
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
