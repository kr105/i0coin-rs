// SPDX-License-Identifier: Apache-2.0

// Tests use unwrap/indexing/arithmetic for brevity since panics are the intended failure mode
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

mod rpc_common;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use reqwest::Client;
use serde_json::{Value, json};

use rpc_common::{AUTH_CREDENTIAL, rpc_request, spawn_server};

#[tokio::test]
async fn getinfo_returns_expected_fields() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let req = json!({"jsonrpc": "1.0", "id": 1, "method": "getinfo", "params": []});
	let resp = rpc_request(&client, addr, &req).await;

	let result = resp["result"].as_object().unwrap();
	assert!(result.contains_key("version"), "missing version field");
	assert!(result.contains_key("protocolversion"), "missing protocolversion field");
	assert!(result.contains_key("blocks"), "missing blocks field");
	assert!(result.contains_key("headers"), "missing headers field");
	assert!(result.contains_key("connections"), "missing connections field");
	assert!(result.contains_key("difficulty"), "missing difficulty field");
	assert!(resp["error"].is_null());
}

#[tokio::test]
async fn stop_returns_message() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let req = json!({"jsonrpc": "1.0", "id": 1, "method": "stop", "params": []});
	let resp = rpc_request(&client, addr, &req).await;

	assert_eq!(resp["result"], "i0coin-rs server stopping");
	assert!(resp["error"].is_null());
}

#[tokio::test]
async fn stop_twice_does_not_panic() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let req = json!({"jsonrpc": "1.0", "id": 1, "method": "stop", "params": []});

	let resp1 = rpc_request(&client, addr, &req).await;
	assert_eq!(resp1["result"], "i0coin-rs server stopping");

	// The server may have already shut down after the first stop, so
	// the second request might get a connection error. Either outcome
	// is acceptable -- the important thing is no panic
	let encoded = BASE64.encode(AUTH_CREDENTIAL);
	let result = client
		.post(format!("http://{addr}/"))
		.header("Authorization", format!("Basic {encoded}"))
		.json(&req)
		.send()
		.await;

	match result {
		Ok(resp) => {
			let body: Value = resp.json().await.unwrap();
			assert_eq!(body["result"], "i0coin-rs server stopping");
		}
		Err(_) => {
			// Connection refused is expected after shutdown
		}
	}
}
