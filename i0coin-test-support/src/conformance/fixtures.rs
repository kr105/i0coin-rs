// SPDX-License-Identifier: Apache-2.0

//! Fixture types for conformance tests
//!
//! Data types that represent test state: synthetic coins, spendable coins,
//! and resolved block inputs for validation

use i0coin_consensus::types::transaction::{OutPoint, TxOut};

use super::builders::SigningMaterial;

/// A synthetic UTXO created by the test harness
pub struct SyntheticCoin {
	/// Value in base units
	pub value: i64,
	/// Output type (0 = ECDSA, 1 = Schnorr)
	pub output_type: u8,
	/// Locking script (scriptPubKey)
	pub script_pubkey: Vec<u8>,
	/// Height at which this coin was created
	pub height: u32,
}

/// A coin that can be spent, with its outpoint and optional signing material
pub struct SpendableCoin {
	/// Reference to the UTXO
	pub outpoint: OutPoint,
	/// The coin data
	pub coin: SyntheticCoin,
	/// Signing material, if the harness created this coin and knows the key
	pub signer: Option<SigningMaterial>,
}

/// Pre-resolved spent outputs and data input outputs for a block's transactions
///
/// Used when the synthetic chain's internal UTXO map doesn't contain all
/// referenced inputs (e.g. when testing with externally-crafted transactions)
pub struct ResolvedBlockInputs {
	/// For each transaction, the spent outputs in input order
	pub spent_outputs_by_tx: Vec<Vec<TxOut>>,
	/// For each transaction, the data input outputs in order
	pub data_input_outputs_by_tx: Vec<Vec<TxOut>>,
}
