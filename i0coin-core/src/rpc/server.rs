// SPDX-License-Identifier: Apache-2.0

//! Axum-based JSON-RPC 1.0 HTTP server
//!
//! Handles authentication, request parsing, method dispatch, and
//! batch request support. Runs as a background task and shuts down
//! when the provided future resolves

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;
use tracing::{error, info, warn};

use super::RpcState;
use super::commands::{self, RpcCommand};
use super::error;

/// Maximum failed auth attempts before lockout activates
const AUTH_LOCKOUT_THRESHOLD: u32 = 10;

/// Duration of auth lockout in seconds
const AUTH_LOCKOUT_DURATION_SECS: u64 = 60;

/// Maximum number of requests in a JSON-RPC batch
const MAX_BATCH_SIZE: usize = 100;

/// Shared server state passed through axum extractors
struct ServerState {
	/// The RPC application state
	rpc: Arc<RpcState>,
	/// Registered commands, leaked for 'static lifetime
	commands: &'static [RpcCommand],
	/// Expected credential string for auth comparison
	auth_credential: String,
	/// Global count of recent failed auth attempts
	failed_auth_count: AtomicU32,
	/// Timestamp (unix epoch seconds) when the lockout window started
	lockout_window_start: AtomicU64,
}

/// Starts the JSON-RPC server on the given address
///
/// Blocks until the shutdown future resolves, then gracefully
/// shuts down the HTTP listener
pub async fn start(
	state: Arc<RpcState>,
	addr: SocketAddr,
	auth_credential: String,
	shutdown: impl Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
	// Leak the command vec so we get 'static references -- this runs
	// once at startup and lives for the entire process lifetime
	let cmds: &'static [RpcCommand] = Box::leak(commands::all_commands().into_boxed_slice());

	let server_state = Arc::new(ServerState {
		rpc: state,
		commands: cmds,
		auth_credential,
		failed_auth_count: AtomicU32::new(0),
		lockout_window_start: AtomicU64::new(0),
	});

	let app = Router::new()
		.route("/", post(handle_rpc))
		.layer(DefaultBodyLimit::max(4 * 1024 * 1024)) // 4 MB
		.layer(middleware::from_fn_with_state(
			Arc::clone(&server_state),
			auth_middleware,
		))
		.with_state(server_state);

	let listener = tokio::net::TcpListener::bind(addr).await?;
	info!(address = %addr, "RPC server listening");

	axum::serve(listener, app).with_graceful_shutdown(shutdown).await?;

	Ok(())
}

/// Middleware that checks HTTP Basic auth on every request
///
/// Adds a 250ms delay on failed auth attempts to slow brute-force attacks.
/// Implements a global lockout after `AUTH_LOCKOUT_THRESHOLD` failures within
/// `AUTH_LOCKOUT_DURATION_SECS` to prevent parallel brute-force across connections
async fn auth_middleware(State(state): State<Arc<ServerState>>, request: Request<Body>, next: Next) -> Response {
	// Check global lockout
	let now = std::time::SystemTime::now()
		.duration_since(std::time::UNIX_EPOCH)
		.map_or(0, |d| d.as_secs());
	let window_start = state.lockout_window_start.load(Ordering::SeqCst);
	let failures = state.failed_auth_count.load(Ordering::SeqCst);

	if failures >= AUTH_LOCKOUT_THRESHOLD && now.saturating_sub(window_start) < AUTH_LOCKOUT_DURATION_SECS {
		warn!("RPC auth locked out due to too many failed attempts");
		return (
			StatusCode::TOO_MANY_REQUESTS,
			Json(json!({"error": "too many failed auth attempts, try again later"})),
		)
			.into_response();
	}

	match check_auth(request.headers(), &state.auth_credential) {
		Ok(()) => next.run(request).await,
		Err(resp) => {
			// Reset window if it expired
			if now.saturating_sub(window_start) >= AUTH_LOCKOUT_DURATION_SECS {
				state.lockout_window_start.store(now, Ordering::SeqCst);
				state.failed_auth_count.store(1, Ordering::SeqCst);
			} else {
				state.failed_auth_count.fetch_add(1, Ordering::SeqCst);
			}
			tokio::time::sleep(std::time::Duration::from_millis(250)).await;
			*resp
		}
	}
}

/// Validates the Authorization header against the expected credential
///
/// Uses constant-time comparison to prevent timing attacks. The caller
/// is responsible for adding a delay on failure to slow brute-force
fn check_auth(headers: &HeaderMap, expected: &str) -> Result<(), Box<Response>> {
	let auth_header = headers
		.get("authorization")
		.and_then(|v| v.to_str().ok())
		.ok_or_else(|| {
			warn!("RPC request missing Authorization header");
			Box::new(
				(
					StatusCode::UNAUTHORIZED,
					Json(json!({"error": "missing authorization"})),
				)
					.into_response(),
			)
		})?;

	let encoded = auth_header.strip_prefix("Basic ").ok_or_else(|| {
		warn!("RPC request has non-Basic auth scheme");
		Box::new((StatusCode::UNAUTHORIZED, Json(json!({"error": "invalid auth scheme"}))).into_response())
	})?;

	let decoded = BASE64.decode(encoded).map_err(|_| {
		warn!("RPC request has invalid base64 in Authorization header");
		Box::new(
			(
				StatusCode::UNAUTHORIZED,
				Json(json!({"error": "invalid authorization"})),
			)
				.into_response(),
		)
	})?;

	let credential = String::from_utf8(decoded).map_err(|_| {
		warn!("RPC credential is not valid UTF-8");
		Box::new(
			(
				StatusCode::UNAUTHORIZED,
				Json(json!({"error": "invalid authorization"})),
			)
				.into_response(),
		)
	})?;

	if credential.as_bytes().ct_eq(expected.as_bytes()).into() {
		Ok(())
	} else {
		warn!("RPC authentication failed");
		Err(Box::new(
			(StatusCode::UNAUTHORIZED, Json(json!({"error": "invalid credentials"}))).into_response(),
		))
	}
}

/// Main RPC endpoint handler
async fn handle_rpc(State(state): State<Arc<ServerState>>, body: String) -> Response {
	let parsed: Value = match serde_json::from_str(&body) {
		Ok(v) => v,
		Err(e) => {
			warn!(error = %e, "RPC parse error");
			return Json(json!({
				"result": null,
				"error": {"code": error::PARSE_ERROR, "message": "parse error"},
				"id": null,
			}))
			.into_response();
		}
	};

	// Batch support: JSON array -> array of responses
	if let Value::Array(requests) = parsed {
		if requests.len() > MAX_BATCH_SIZE {
			return Json(json!({
				"result": null,
				"error": {"code": error::INVALID_REQUEST, "message": format!("batch too large: {} requests (max {MAX_BATCH_SIZE})", requests.len())},
				"id": null,
			}))
			.into_response();
		}
		let mut responses = Vec::with_capacity(requests.len());
		for req in &requests {
			responses.push(dispatch_single(&state.rpc, state.commands, req).await);
		}
		return Json(Value::Array(responses)).into_response();
	}

	// Single request
	let response = dispatch_single(&state.rpc, state.commands, &parsed).await;
	Json(response).into_response()
}

/// Dispatches a single JSON-RPC request object to the appropriate handler
async fn dispatch_single(state: &RpcState, commands: &[RpcCommand], request: &Value) -> Value {
	let id = request.get("id").cloned().unwrap_or(Value::Null);

	let Some(method) = request.get("method").and_then(Value::as_str) else {
		return json!({
			"result": null,
			"error": {"code": error::INVALID_REQUEST, "message": "missing method"},
			"id": id,
		});
	};

	// Extract params, defaulting to empty array
	let empty = Vec::new();
	let params = request.get("params").and_then(Value::as_array).unwrap_or(&empty);

	// Find matching command
	let Some(cmd) = commands.iter().find(|c| c.name == method) else {
		warn!(method, "RPC method not found");
		return json!({
			"result": null,
			"error": {"code": error::METHOD_NOT_FOUND, "message": format!("method not found: {method}")},
			"id": id,
		});
	};

	// Call the handler
	match (cmd.handler)(state, params).await {
		Ok(result) => {
			json!({
				"result": result,
				"error": null,
				"id": id,
			})
		}
		Err(e) => {
			if e.code == error::INTERNAL_ERROR {
				error!(method, code = e.code, message = %e.message, "RPC handler error");
			}
			json!({
				"result": null,
				"error": e.to_json(),
				"id": id,
			})
		}
	}
}
