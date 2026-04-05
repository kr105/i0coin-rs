// SPDX-License-Identifier: Apache-2.0

#![allow(
	clippy::unwrap_used,
	clippy::indexing_slicing,
	clippy::arithmetic_side_effects,
	clippy::cast_possible_truncation,
	dead_code
)]

use i0coin_consensus::consensus::V2_BLOCK_VERSION;
use i0coin_consensus::consensus::v1::subsidy;
use i0coin_consensus::consensus::v2::block_rules::encode_script_height;
use i0coin_consensus::consensus::v2::hash::V2Hasher;
use i0coin_consensus::consensus::v2::subsidy::TAIL_EMISSION;
use i0coin_consensus::script::signature::signature_hash;
use i0coin_consensus::types::block::{Block, BlockHeader, compute_merkle_root};
use i0coin_consensus::types::hash::Hash256;
use i0coin_consensus::types::transaction::{OutPoint, Transaction, TxIn, TxOut, V2Transaction};
use k256::ecdsa::{SigningKey, signature::hazmat::PrehashSigner};
use sha2::Digest;

/// Generate a keypair and return (signing key, compressed pubkey bytes)
pub fn gen_keypair(seed: &[u8; 32]) -> (SigningKey, Vec<u8>) {
	let sk = SigningKey::from_bytes(seed.into()).unwrap();
	let pk = sk.verifying_key().to_sec1_bytes().to_vec();
	(sk, pk)
}

/// Sign a sighash and return DER sig + hashtype byte
pub fn sign_tx(sk: &SigningKey, tx: &Transaction, input_idx: usize, script_code: &[u8]) -> Vec<u8> {
	let sighash = signature_hash(tx, input_idx, script_code, 0x01); // SIGHASH_ALL
	let sig: k256::ecdsa::Signature = sk.sign_prehash(sighash.as_bytes()).unwrap();
	// Explicitly normalize to low-S in case k256 defaults ever change
	let sig = sig.normalize_s().unwrap_or(sig);
	let mut der = sig.to_der().to_bytes().to_vec();
	der.push(0x01); // SIGHASH_ALL
	der
}

/// Sign a sighash and return DER sig with HIGH-S (for testing low-S rejection)
///
/// Negates the S value by computing `secp256k1_order - S` in the DER bytes
pub fn sign_tx_high_s(sk: &SigningKey, tx: &Transaction, input_idx: usize, script_code: &[u8]) -> Vec<u8> {
	let sighash = signature_hash(tx, input_idx, script_code, 0x01);
	let sig: k256::ecdsa::Signature = sk.sign_prehash(sighash.as_bytes()).unwrap();
	// Ensure we start with low-S
	let sig = sig.normalize_s().unwrap_or(sig);
	// Get fixed-size (r, s) bytes and negate S
	let bytes = sig.to_bytes();
	let r_bytes: [u8; 32] = bytes[..32].try_into().unwrap();
	let s_bytes: [u8; 32] = bytes[32..].try_into().unwrap();
	// secp256k1 order
	let order: [u8; 32] = [
		0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0xBA, 0xAE,
		0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41,
	];
	// Compute high_s = order - s (big-endian subtraction)
	let mut high_s = [0u8; 32];
	let mut borrow: i32 = 0;
	for i in (0..32).rev() {
		let diff = i32::from(order[i]) - i32::from(s_bytes[i]) - borrow;
		#[allow(clippy::cast_sign_loss)] // diff & 0xff is always positive
		{
			high_s[i] = diff as u8;
		}
		borrow = i32::from(diff < 0);
	}
	// Reconstruct signature with high-S and re-encode as DER
	let high_sig =
		k256::ecdsa::Signature::from_scalars(k256::FieldBytes::from(r_bytes), k256::FieldBytes::from(high_s)).unwrap();
	let mut der = high_sig.to_der().to_bytes().to_vec();
	der.push(0x01); // SIGHASH_ALL
	der
}

/// Compute HASH160(pubkey) = RIPEMD160(SHA256(pubkey))
pub fn pubkey_hash(pubkey: &[u8]) -> Vec<u8> {
	let sha = sha2::Sha256::digest(pubkey);
	ripemd::Ripemd160::digest(sha).to_vec()
}

/// Build a simple spending transaction with one input and one output
pub fn make_tx() -> Transaction {
	Transaction::v1(
		1,
		vec![TxIn {
			prev_output: OutPoint {
				txid: Hash256::from_bytes([0xaa; 32]),
				index: 0,
			},
			script_sig: vec![],
			sequence: 0xFFFF_FFFF,
		}],
		vec![TxOut {
			value: 49_0000_0000,
			output_type: 0,
			script_pubkey: vec![],
		}],
		0,
	)
}

/// Build a P2PKH scriptPubKey for a given public key
pub fn p2pkh_script_pubkey(pubkey: &[u8]) -> Vec<u8> {
	let pkh = pubkey_hash(pubkey);
	let mut s = vec![0x76, 0xa9, 0x14]; // OP_DUP OP_HASH160 PUSH(20)
	s.extend_from_slice(&pkh);
	s.push(0x88); // OP_EQUALVERIFY
	s.push(0xac); // OP_CHECKSIG
	s
}

/// Build a V2 transaction with one input and one Schnorr output
pub fn make_v2_tx() -> V2Transaction {
	V2Transaction {
		version: 2,
		max_fee_cpu: u32::MAX,
		max_fee_storage: u32::MAX,
		max_fee_bandwidth: u32::MAX,
		priority_fee_rate: 0,
		vin: vec![TxIn {
			prev_output: OutPoint {
				txid: Hash256::from_bytes([0xaa; 32]),
				index: 0,
			},
			script_sig: vec![],
			sequence: 0xFFFF_FFFF,
		}],
		vout: vec![TxOut {
			value: 49_0000_0000,
			output_type: 1,
			script_pubkey: vec![],
		}],
		data_inputs: vec![],
		locktime: 0,
	}
}

/// Generate a Schnorr keypair and return (signing key, x-only pubkey bytes)
pub fn gen_schnorr_keypair(seed: &[u8; 32]) -> (k256::schnorr::SigningKey, Vec<u8>) {
	let sk = k256::schnorr::SigningKey::from_bytes(seed).unwrap();
	let pk = sk.verifying_key().to_bytes().to_vec();
	(sk, pk)
}

/// Sign a sighash with Schnorr and append `SIGHASH_ALL` (0x01)
pub fn schnorr_sign_prehash(sk: &k256::schnorr::SigningKey, sighash: &Hash256) -> Vec<u8> {
	use k256::schnorr::signature::hazmat::PrehashSigner;
	let sig: k256::schnorr::Signature = sk.sign_prehash(sighash.as_bytes()).unwrap();
	let mut result = sig.to_bytes().to_vec();
	result.push(0x01); // SIGHASH_ALL
	result
}

// ---------------------------------------------------------------------------
// Fork test helpers: v1/v2 block assembly
// ---------------------------------------------------------------------------

/// Encode a block height into a v1 BIP34 coinbase scriptSig
pub fn v1_encode_script_height(height: u32) -> Vec<u8> {
	if height == 0 {
		return vec![0x00];
	}
	if height <= 16 {
		return vec![0x50 + height as u8];
	}
	let mut data = Vec::with_capacity(5);
	let mut val = height;
	while val > 0 {
		data.push((val & 0xff) as u8);
		val >>= 8;
	}
	if data.last().unwrap() & 0x80 != 0 {
		data.push(0x00);
	}
	let mut result = Vec::with_capacity(data.len() + 1);
	result.push(data.len() as u8);
	result.extend_from_slice(&data);
	result
}

/// Build a v1 coinbase transaction with BIP34 height encoding
pub fn v1_coinbase(height: u32, value: i64) -> Transaction {
	let mut script_sig = v1_encode_script_height(height);
	while script_sig.len() < 2 {
		script_sig.push(0x00);
	}
	Transaction::v1(
		1,
		vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig,
			sequence: 0xFFFF_FFFF,
		}],
		vec![TxOut {
			value,
			output_type: 0,
			script_pubkey: vec![0x76, 0xa9, 0x14, 0x01, 0x02, 0x03],
		}],
		0,
	)
}

/// Build a v1 block with coinbase at the correct subsidy for `height`
pub fn make_v1_block(height: u32, timestamp: u32) -> Block {
	let coinbase = v1_coinbase(height, subsidy::get_block_subsidy(height));
	Block {
		header: BlockHeader::v1(1, Hash256::ZERO, Hash256::ZERO, timestamp, 0x1d00_ffff, 0),
		transactions: vec![coinbase],
	}
}

/// Build a v2 coinbase transaction with tail emission reward
pub fn v2_coinbase(height: u32) -> Transaction {
	let mut script_sig = encode_script_height(height);
	while script_sig.len() < 2 {
		script_sig.push(0x00);
	}
	Transaction::V2(V2Transaction {
		version: 2,
		max_fee_cpu: u32::MAX,
		max_fee_storage: u32::MAX,
		max_fee_bandwidth: u32::MAX,
		priority_fee_rate: 0,
		vin: vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig,
			sequence: 0xFFFF_FFFF,
		}],
		vout: vec![TxOut {
			value: TAIL_EMISSION,
			output_type: 0,
			script_pubkey: vec![0x76, 0xa9, 0x14, 0x01, 0x02, 0x03],
		}],
		data_inputs: vec![],
		locktime: 0,
	})
}

/// Build a v2 coinbase transaction with a custom output value
pub fn v2_coinbase_with_value(height: u32, value: i64) -> Transaction {
	let mut script_sig = encode_script_height(height);
	while script_sig.len() < 2 {
		script_sig.push(0x00);
	}
	Transaction::V2(V2Transaction {
		version: 2,
		max_fee_cpu: u32::MAX,
		max_fee_storage: u32::MAX,
		max_fee_bandwidth: u32::MAX,
		priority_fee_rate: 0,
		vin: vec![TxIn {
			prev_output: OutPoint::COINBASE,
			script_sig,
			sequence: 0xFFFF_FFFF,
		}],
		vout: vec![TxOut {
			value,
			output_type: 0,
			script_pubkey: vec![0x76, 0xa9, 0x14, 0x01, 0x02, 0x03],
		}],
		data_inputs: vec![],
		locktime: 0,
	})
}

/// Assemble a v2 block with a coinbase of the given value
pub fn make_v2_block_with_coinbase_value(height: u32, timestamp: u32, value: i64) -> Block {
	let coinbase = v2_coinbase_with_value(height, value);
	let txids = vec![coinbase.txid()];
	let (merkle_root, _) = compute_merkle_root(&V2Hasher, &txids);

	let header = BlockHeader::v2(
		V2_BLOCK_VERSION,
		Hash256::ZERO,
		merkle_root,
		timestamp,
		0x2100_ffff,
		0,
		height,
		Hash256::ZERO,
		Hash256::ZERO,
		Hash256::ZERO,
		0,
	);

	Block {
		header,
		transactions: vec![coinbase],
	}
}

/// Assemble a v2 block with BLAKE3 merkle root at the given height
pub fn make_v2_block(height: u32, timestamp: u32) -> Block {
	let coinbase = v2_coinbase(height);
	let txids = vec![coinbase.txid()];
	let (merkle_root, _) = compute_merkle_root(&V2Hasher, &txids);

	let header = BlockHeader::v2(
		V2_BLOCK_VERSION,
		Hash256::ZERO,
		merkle_root,
		timestamp,
		0x2100_ffff,
		0,
		height,
		Hash256::ZERO,
		Hash256::ZERO,
		Hash256::ZERO,
		0,
	);

	Block {
		header,
		transactions: vec![coinbase],
	}
}
