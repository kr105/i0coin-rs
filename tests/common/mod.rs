// SPDX-License-Identifier: Apache-2.0

#![allow(
	clippy::unwrap_used,
	clippy::indexing_slicing,
	clippy::arithmetic_side_effects,
	clippy::cast_possible_truncation,
	dead_code
)]

use i0coin::script::signature::signature_hash;
use i0coin::types::hash::Hash256;
use i0coin::types::transaction::{OutPoint, Transaction, TxIn, TxOut, V2Transaction};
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
/// Negates the S value by computing secp256k1_order - S in the DER bytes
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
		let diff = order[i] as i32 - s_bytes[i] as i32 - borrow;
		high_s[i] = diff as u8;
		borrow = if diff < 0 { 1 } else { 0 };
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
