// SPDX-License-Identifier: Apache-2.0

//! Mempool transaction entry with fee metadata

use std::time::Instant;

use crate::types::transaction::{Transaction, TxOut};

/// A transaction in the mempool with associated fee metadata
pub struct MempoolEntry {
	/// The transaction
	pub tx: Transaction,
	/// Absolute fee in base units (sum of input values - sum of output values)
	pub fee: u64,
	/// Serialized transaction size in bytes
	pub size: usize,
	/// Fee rate in base units per byte (fee / size)
	pub fee_rate: f64,
	/// Priority fee rate for 3D fee market ordering (V2: from tx field, V1: derived)
	pub priority_fee_rate: u64,
	/// Monotonic instant when this entry was added (for elapsed/age calculations)
	pub added_at: Instant,
	/// Unix timestamp (seconds) when this entry was added (for RPC display)
	pub added_time: u64,
	/// Resolved prevout `TxOut`s for each input (same order as vin),
	/// retained for compact block filter construction in `getblocktemplate`
	pub spent_outputs: Vec<TxOut>,
}
