#![allow(
	clippy::unwrap_used,
	clippy::indexing_slicing,
	clippy::arithmetic_side_effects,
	clippy::cast_possible_truncation,
	dead_code
)]

use i0coin_core::script::opcodes::Opcode;
use i0coin_core::consensus::V2_BLOCK_VERSION;
use i0coin_core::types::block::{Block, BlockHeader};
use i0coin_core::types::hash::Hash256;
use i0coin_core::types::transaction::{OutPoint, Transaction, TxIn, TxOut, V2Transaction};

/// Builds a P2PKH script for the i0coin script engine
///
/// Pattern: `OP_DUP` `OP_BLAKE3` `PUSH32` <32-byte hash> `OP_EQUALVERIFY` `OP_CHECKSIG`
pub fn make_p2pkh_script(pubkey_hash: &[u8; 32]) -> Vec<u8> {
	let mut script = vec![Opcode::OP_DUP, Opcode::OP_BLAKE3, Opcode::PUSH32];
	script.extend_from_slice(pubkey_hash);
	script.push(Opcode::OP_EQUALVERIFY);
	script.push(Opcode::OP_CHECKSIG);
	script
}

/// Builds a 36-byte outpoint from a txid fill byte and vout index
pub fn make_outpoint(txid_byte: u8, vout: u32) -> [u8; 36] {
	let mut op = [0u8; 36];
	op[0] = txid_byte;
	op[32..36].copy_from_slice(&vout.to_le_bytes());
	op
}

/// Builds a coinbase V2 transaction at the given height
pub fn make_coinbase_tx(height: u32, value: i64, script_pubkey: Vec<u8>, output_type: u8) -> Transaction {
	Transaction::V2(V2Transaction {
		version: 2,
		max_fee_cpu: 0,
		max_fee_storage: 0,
		max_fee_bandwidth: 0,
		priority_fee_rate: 0,
		vin: vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig: height.to_le_bytes().to_vec(),
			sequence: 0xFFFF_FFFF,
		}],
		vout: vec![TxOut {
			value,
			output_type,
			script_pubkey,
		}],
		data_inputs: vec![],
		locktime: 0,
	})
}

/// Builds a V2 transaction that spends a specific outpoint
pub fn make_spending_tx(
	prev_txid: Hash256,
	prev_index: u32,
	output_value: i64,
	output_script: Vec<u8>,
	output_type: u8,
) -> Transaction {
	Transaction::V2(V2Transaction {
		version: 2,
		max_fee_cpu: 0,
		max_fee_storage: 0,
		max_fee_bandwidth: 0,
		priority_fee_rate: 0,
		vin: vec![TxIn {
			prev_output: OutPoint {
				txid: prev_txid,
				index: prev_index,
			},
			script_sig: vec![0x01],
			sequence: 0xFFFF_FFFF,
		}],
		vout: vec![TxOut {
			value: output_value,
			output_type,
			script_pubkey: output_script,
		}],
		data_inputs: vec![],
		locktime: 0,
	})
}

/// Wraps transactions into a block with a dummy V2 header at the given timestamp
pub const fn make_block(transactions: Vec<Transaction>, timestamp: u32) -> Block {
	Block {
		header: BlockHeader::v2(
			V2_BLOCK_VERSION,
			Hash256::ZERO,
			Hash256::ZERO,
			timestamp,
			0,
			0,
			1,
			Hash256::ZERO,
			Hash256::ZERO,
			Hash256::ZERO,
			0,
		),
		transactions,
	}
}
