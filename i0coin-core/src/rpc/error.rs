// SPDX-License-Identifier: Apache-2.0

//! JSON-RPC error codes and error type
//!
//! Error codes mirror the C++ i0coin node for client compatibility.
//! Standard JSON-RPC 2.0 codes are used for protocol-level errors,
//! application-specific codes follow Bitcoin Core conventions

use serde_json::{Value, json};

/// Standard JSON-RPC invalid request error code
pub const INVALID_REQUEST: i32 = -32600;
/// Standard JSON-RPC method not found error code
pub const METHOD_NOT_FOUND: i32 = -32601;
/// Standard JSON-RPC invalid params error code
pub const INVALID_PARAMS: i32 = -32602;
/// Standard JSON-RPC internal error code
pub const INTERNAL_ERROR: i32 = -32603;
/// Standard JSON-RPC parse error code
pub const PARSE_ERROR: i32 = -32700;

/// General application error
pub const MISC_ERROR: i32 = -1;
/// Invalid address or key
pub const INVALID_ADDRESS_OR_KEY: i32 = -5;
/// Invalid parameter value
pub const INVALID_PARAMETER: i32 = -8;
/// Client is not connected to any peers
pub const CLIENT_NOT_CONNECTED: i32 = -9;
/// Client is still in initial block download
pub const CLIENT_IN_INITIAL_DOWNLOAD: i32 = -10;
/// Node is still warming up
pub const IN_WARMUP: i32 = -28;

/// An RPC error with a code and message
#[derive(Debug)]
pub struct RpcError {
	/// JSON-RPC error code
	pub code: i32,
	/// Human-readable error message
	pub message: String,
}

impl RpcError {
	/// Creates a new RPC error
	pub fn new(code: i32, message: impl Into<String>) -> Self {
		Self {
			code,
			message: message.into(),
		}
	}

	/// Serializes this error to a JSON-RPC error object
	pub fn to_json(&self) -> Value {
		json!({
			"code": self.code,
			"message": self.message,
		})
	}
}
