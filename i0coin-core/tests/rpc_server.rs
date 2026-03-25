// SPDX-License-Identifier: Apache-2.0

// Tests use unwrap/indexing/arithmetic for brevity since panics are the intended failure mode
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

mod rpc_common;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use reqwest::Client;
use serde_json::{Value, json};

use rpc_common::{AUTH_CREDENTIAL, spawn_server};

/// Sends a JSON-RPC request with Basic auth, returns the raw response
async fn rpc_request_raw(client: &Client, addr: std::net::SocketAddr, body: &Value) -> reqwest::Response {
	let encoded = BASE64.encode(AUTH_CREDENTIAL);
	client
		.post(format!("http://{addr}/"))
		.header("Authorization", format!("Basic {encoded}"))
		.json(body)
		.send()
		.await
		.unwrap()
}

/// Sends a raw string body with Basic auth
async fn rpc_raw(client: &Client, addr: std::net::SocketAddr, body: &str) -> reqwest::Response {
	let encoded = BASE64.encode(AUTH_CREDENTIAL);
	client
		.post(format!("http://{addr}/"))
		.header("Authorization", format!("Basic {encoded}"))
		.header("Content-Type", "application/json")
		.body(body.to_string())
		.send()
		.await
		.unwrap()
}

#[tokio::test]
async fn single_request_dispatch() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let req = json!({"jsonrpc": "1.0", "id": 42, "method": "getinfo", "params": []});
	let resp: Value = rpc_request_raw(&client, addr, &req).await.json().await.unwrap();

	assert!(resp["result"].is_object(), "result should be an object");
	assert_eq!(resp["id"], 42);
	assert!(resp["error"].is_null());
}

#[tokio::test]
async fn batch_request() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let req = json!([
		{"jsonrpc": "1.0", "id": 1, "method": "getinfo", "params": []},
		{"jsonrpc": "1.0", "id": 2, "method": "help", "params": []},
	]);
	let resp: Value = rpc_request_raw(&client, addr, &req).await.json().await.unwrap();

	let arr = resp.as_array().unwrap();
	assert_eq!(arr.len(), 2);
	assert_eq!(arr[0]["id"], 1);
	assert_eq!(arr[1]["id"], 2);
}

#[tokio::test]
async fn unknown_method() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let req = json!({"jsonrpc": "1.0", "id": 1, "method": "nonexistent", "params": []});
	let resp: Value = rpc_request_raw(&client, addr, &req).await.json().await.unwrap();

	assert_eq!(resp["error"]["code"], -32601);
	assert!(resp["result"].is_null());
}

#[tokio::test]
async fn malformed_json() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let resp: Value = rpc_raw(&client, addr, "not json{{{").await.json().await.unwrap();

	assert_eq!(resp["error"]["code"], -32700);
	assert!(resp["result"].is_null());
}

#[tokio::test]
async fn empty_body_returns_parse_error() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let resp: Value = rpc_raw(&client, addr, "").await.json().await.unwrap();

	assert_eq!(resp["error"]["code"], -32700);
	assert!(resp["result"].is_null());
}

#[tokio::test]
async fn missing_auth_returns_401() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let resp = client
		.post(format!("http://{addr}/"))
		.json(&json!({"jsonrpc": "1.0", "id": 1, "method": "getinfo", "params": []}))
		.send()
		.await
		.unwrap();

	assert_eq!(resp.status().as_u16(), 401);
}

#[tokio::test]
async fn wrong_auth_returns_401() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let bad_cred = BASE64.encode("wrong:credentials");
	let resp = client
		.post(format!("http://{addr}/"))
		.header("Authorization", format!("Basic {bad_cred}"))
		.json(&json!({"jsonrpc": "1.0", "id": 1, "method": "getinfo", "params": []}))
		.send()
		.await
		.unwrap();

	assert_eq!(resp.status().as_u16(), 401);
}

#[tokio::test]
async fn help_lists_commands() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let req = json!({"jsonrpc": "1.0", "id": 1, "method": "help", "params": []});
	let resp: Value = rpc_request_raw(&client, addr, &req).await.json().await.unwrap();

	let help_text = resp["result"].as_str().unwrap();
	assert!(help_text.contains("getinfo"), "help should list getinfo");
	assert!(help_text.contains("stop"), "help should list stop");
}

#[tokio::test]
async fn help_specific_command() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let req = json!({"jsonrpc": "1.0", "id": 1, "method": "help", "params": ["getinfo"]});
	let resp: Value = rpc_request_raw(&client, addr, &req).await.json().await.unwrap();

	let help_text = resp["result"].as_str().unwrap();
	assert!(help_text.contains("getinfo"), "help should describe getinfo");
}

#[tokio::test]
async fn help_unknown_command() {
	let dir = tempfile::tempdir().unwrap();
	let addr = spawn_server(dir.path()).await;
	let client = Client::new();

	let req = json!({"jsonrpc": "1.0", "id": 1, "method": "help", "params": ["nonexistent"]});
	let resp: Value = rpc_request_raw(&client, addr, &req).await.json().await.unwrap();

	assert_eq!(resp["error"]["code"], -32601);
	assert!(resp["result"].is_null());
}
