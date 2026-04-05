// SPDX-License-Identifier: Apache-2.0

#![allow(
	clippy::unwrap_used,
	clippy::indexing_slicing,
	clippy::arithmetic_side_effects,
	clippy::cast_possible_truncation
)]

use i0coin_consensus::script::signature::{
	SigHashType, check_data_low_s, check_low_s, check_pubkey_encoding, check_signature_encoding, find_and_delete,
	signature_hash, verify_ecdsa,
};

const SIGHASH_ALL: u8 = 0x01;
const SIGHASH_NONE: u8 = 0x02;
const SIGHASH_SINGLE: u8 = 0x03;
const SIGHASH_ALL_ANYONECANPAY: u8 = 0x81;
use i0coin_consensus::script::ScriptError;
use i0coin_consensus::types::hash::Hash256;
use i0coin_consensus::types::transaction::{OutPoint, Transaction, TxIn, TxOut};

fn make_test_tx() -> Transaction {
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
			value: 50_0000_0000,
			output_type: 0,
			script_pubkey: vec![0x76, 0xa9],
		}],
		0,
	)
}

#[test]
fn sighash_all_deterministic() {
	let tx = make_test_tx();
	let script_code = vec![0x76, 0xa9, 0x14];
	let hash1 = signature_hash(&tx, 0, &script_code, SIGHASH_ALL);
	let hash2 = signature_hash(&tx, 0, &script_code, SIGHASH_ALL);
	assert_eq!(hash1, hash2);
	assert_ne!(hash1, Hash256::ZERO);
}

#[test]
fn sighash_none_ignores_outputs() {
	let mut tx = make_test_tx();
	let script_code = vec![0x76, 0xa9, 0x14];
	let hash_none = signature_hash(&tx, 0, &script_code, SIGHASH_NONE);
	let hash_all = signature_hash(&tx, 0, &script_code, SIGHASH_ALL);
	// NONE and ALL must produce different hashes for the same tx
	assert_ne!(hash_none, hash_all);

	if let Transaction::V1(ref mut inner) = tx {
		inner.vout[0].value = 1;
	}
	let hash_none2 = signature_hash(&tx, 0, &script_code, SIGHASH_NONE);
	// NONE ignores outputs, so changing output value doesn't change hash
	assert_eq!(hash_none, hash_none2);
}

#[test]
fn sighash_all_depends_on_outputs() {
	let mut tx = make_test_tx();
	let script_code = vec![0x76, 0xa9, 0x14];
	let hash1 = signature_hash(&tx, 0, &script_code, SIGHASH_ALL);
	if let Transaction::V1(ref mut inner) = tx {
		inner.vout[0].value = 1;
	}
	let hash2 = signature_hash(&tx, 0, &script_code, SIGHASH_ALL);
	assert_ne!(hash1, hash2);
}

#[test]
fn sighash_single_bug() {
	let tx = Transaction::v1(
		1,
		vec![
			TxIn {
				prev_output: OutPoint {
					txid: Hash256::from_bytes([0xaa; 32]),
					index: 0,
				},
				script_sig: vec![],
				sequence: 0xFFFF_FFFF,
			},
			TxIn {
				prev_output: OutPoint {
					txid: Hash256::from_bytes([0xbb; 32]),
					index: 0,
				},
				script_sig: vec![],
				sequence: 0xFFFF_FFFF,
			},
		],
		vec![TxOut {
			value: 100,
			output_type: 0,
			script_pubkey: vec![],
		}],
		0,
	);
	let script_code = vec![0x76];
	let hash = signature_hash(&tx, 1, &script_code, SIGHASH_SINGLE);
	let mut expected = [0u8; 32];
	expected[0] = 0x01;
	assert_eq!(hash, Hash256::from_bytes(expected));
}

#[test]
fn sighash_anyonecanpay_differs_from_all() {
	let tx = Transaction::v1(
		1,
		vec![
			TxIn {
				prev_output: OutPoint {
					txid: Hash256::from_bytes([0xaa; 32]),
					index: 0,
				},
				script_sig: vec![],
				sequence: 0xFFFF_FFFF,
			},
			TxIn {
				prev_output: OutPoint {
					txid: Hash256::from_bytes([0xbb; 32]),
					index: 0,
				},
				script_sig: vec![],
				sequence: 0xFFFF_FFFF,
			},
		],
		vec![TxOut {
			value: 100,
			output_type: 0,
			script_pubkey: vec![],
		}],
		0,
	);
	let script_code = vec![0x76];
	let hash1 = signature_hash(&tx, 0, &script_code, SIGHASH_ALL_ANYONECANPAY);
	let hash2 = signature_hash(&tx, 0, &script_code, SIGHASH_ALL);
	assert_ne!(hash1, hash2);
}

#[test]
fn sighash_all_depends_on_script_code() {
	let tx = make_test_tx();
	let hash1 = signature_hash(&tx, 0, &[0x76, 0xa9], SIGHASH_ALL);
	let hash2 = signature_hash(&tx, 0, &[0x76, 0xaa], SIGHASH_ALL);
	assert_ne!(hash1, hash2);
}

#[test]
fn sighash_single_normal() {
	let tx = make_test_tx();
	let script_code = vec![0x76];
	let hash = signature_hash(&tx, 0, &script_code, SIGHASH_SINGLE);
	assert_ne!(hash, Hash256::ZERO);
	// Single with matching output should differ from All
	let hash_all = signature_hash(&tx, 0, &script_code, SIGHASH_ALL);
	assert_ne!(hash, hash_all);
}

#[test]
fn sighash_type_from_byte() {
	assert_eq!(SigHashType::from_byte(0x01), Some(SigHashType::All));
	assert_eq!(SigHashType::from_byte(0x02), Some(SigHashType::None));
	assert_eq!(SigHashType::from_byte(0x03), Some(SigHashType::Single));
	assert_eq!(SigHashType::from_byte(0x81), Some(SigHashType::AllAnyoneCanPay));
	assert_eq!(SigHashType::from_byte(0x00), Option::None);
	assert_eq!(SigHashType::from_byte(0x04), Option::None);
}

#[test]
fn empty_signature_valid_encoding() {
	assert!(check_signature_encoding(&[]).is_ok());
}

#[test]
fn reject_too_short_signature() {
	let sig = vec![0x30, 0x01, 0x01];
	assert_eq!(
		check_signature_encoding(&sig).unwrap_err(),
		ScriptError::InvalidSignatureEncoding
	);
}

#[test]
fn reject_wrong_first_byte() {
	// Valid length but wrong marker
	let sig = vec![0x31, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x01];
	assert_eq!(
		check_signature_encoding(&sig).unwrap_err(),
		ScriptError::InvalidSignatureEncoding
	);
}

#[test]
fn valid_minimal_der_signature() {
	// Minimal valid DER: 0x30 0x06 0x02 0x01 <R=1> 0x02 0x01 <S=1> <hashtype=0x01>
	let sig = vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x01];
	assert!(check_signature_encoding(&sig).is_ok());
}

#[test]
fn reject_negative_r() {
	// R starts with 0x80 (negative) without 0x00 prefix
	let sig = vec![0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01, 0x01];
	assert_eq!(
		check_signature_encoding(&sig).unwrap_err(),
		ScriptError::InvalidSignatureEncoding
	);
}

#[test]
fn reject_unnecessary_r_padding() {
	// R has 0x00 prefix but next byte doesn't have high bit -- unnecessary padding
	let sig = vec![0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x01, 0x01];
	assert_eq!(
		check_signature_encoding(&sig).unwrap_err(),
		ScriptError::InvalidSignatureEncoding
	);
}

#[test]
fn valid_compressed_pubkey() {
	let mut pubkey = vec![0x02];
	pubkey.extend_from_slice(&[0xab; 32]);
	assert!(check_pubkey_encoding(&pubkey).is_ok());
}

#[test]
fn valid_uncompressed_pubkey() {
	let mut pubkey = vec![0x04];
	pubkey.extend_from_slice(&[0xab; 64]);
	assert!(check_pubkey_encoding(&pubkey).is_ok());
}

#[test]
fn invalid_pubkey_wrong_length() {
	let pubkey = vec![0x02; 20];
	assert_eq!(check_pubkey_encoding(&pubkey).unwrap_err(), ScriptError::InvalidPubKey);
}

#[test]
fn invalid_pubkey_empty() {
	assert_eq!(check_pubkey_encoding(&[]).unwrap_err(), ScriptError::InvalidPubKey);
}

#[test]
fn invalid_pubkey_wrong_prefix() {
	let mut pubkey = vec![0x05];
	pubkey.extend_from_slice(&[0xab; 32]);
	assert_eq!(check_pubkey_encoding(&pubkey).unwrap_err(), ScriptError::InvalidPubKey);
}

#[test]
fn verify_ecdsa_with_real_key() {
	use k256::ecdsa::{SigningKey, signature::hazmat::PrehashSigner};

	// Generate a key and sign a prehashed message (Bitcoin signs raw 32-byte hashes)
	let signing_key = SigningKey::from_bytes(&[0x01; 32].into()).unwrap();
	let verifying_key = signing_key.verifying_key();
	let pubkey = verifying_key.to_sec1_bytes();

	let prehash = [0xab; 32];
	let sig: k256::ecdsa::Signature = signing_key.sign_prehash(&prehash).unwrap();
	let mut sig_der = sig.to_der().to_bytes().to_vec();
	sig_der.push(0x01); // SIGHASH_ALL

	let sighash = Hash256::from_bytes(prehash);
	assert!(verify_ecdsa(&sig_der, &pubkey, &sighash));
}

#[test]
fn verify_ecdsa_wrong_message() {
	use k256::ecdsa::{SigningKey, signature::hazmat::PrehashSigner};

	let signing_key = SigningKey::from_bytes(&[0x01; 32].into()).unwrap();
	let verifying_key = signing_key.verifying_key();
	let pubkey = verifying_key.to_sec1_bytes();

	let prehash = [0xab; 32];
	let sig: k256::ecdsa::Signature = signing_key.sign_prehash(&prehash).unwrap();
	let mut sig_der = sig.to_der().to_bytes().to_vec();
	sig_der.push(0x01);

	let wrong_hash = Hash256::from_bytes([0xcd; 32]);
	assert!(!verify_ecdsa(&sig_der, &pubkey, &wrong_hash));
}

#[test]
fn verify_ecdsa_wrong_key() {
	use k256::ecdsa::{SigningKey, signature::hazmat::PrehashSigner};

	let signing_key = SigningKey::from_bytes(&[0x01; 32].into()).unwrap();
	let wrong_key = SigningKey::from_bytes(&[0x02; 32].into()).unwrap();
	let wrong_pub = wrong_key.verifying_key().to_sec1_bytes();

	let prehash = [0xab; 32];
	let sig: k256::ecdsa::Signature = signing_key.sign_prehash(&prehash).unwrap();
	let mut sig_der = sig.to_der().to_bytes().to_vec();
	sig_der.push(0x01);

	let sighash = Hash256::from_bytes(prehash);
	assert!(!verify_ecdsa(&sig_der, &wrong_pub, &sighash));
}

#[test]
fn verify_ecdsa_empty_sig_returns_false() {
	let pubkey = vec![0x02; 33];
	let sighash = Hash256::from_bytes([0xab; 32]);
	assert!(!verify_ecdsa(&[], &pubkey, &sighash));
}

#[test]
fn check_low_s_empty_is_ok() {
	assert!(check_low_s(&[]).is_ok());
}

#[test]
fn check_low_s_valid_small_s() {
	// Minimal valid DER with S=1, which is well below half order
	let sig = vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x01];
	assert!(check_low_s(&sig).is_ok());
}

#[test]
fn check_low_s_rejects_high_s() {
	// Construct a DER sig where S equals the full order (which is > half order)
	// S = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
	let s_bytes: Vec<u8> = vec![
		0x00, // leading zero to keep it positive in DER
		0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 0xBA, 0xAE,
		0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41,
	];
	let r_bytes: Vec<u8> = vec![0x01];
	let total_len = 2 + r_bytes.len() + 2 + s_bytes.len();
	let mut sig = vec![0x30, total_len as u8];
	sig.push(0x02);
	sig.push(r_bytes.len() as u8);
	sig.extend_from_slice(&r_bytes);
	sig.push(0x02);
	sig.push(s_bytes.len() as u8);
	sig.extend_from_slice(&s_bytes);
	sig.push(0x01); // hashtype
	assert_eq!(check_low_s(&sig).unwrap_err(), ScriptError::InvalidSignatureEncoding);
}

#[test]
fn find_and_delete_removes_direct_push() {
	let data = vec![0xaa, 0xbb];
	// Script contains: [0x02 0xaa 0xbb] (push 2 bytes) then OP_DUP (0x76)
	let script = vec![0x02, 0xaa, 0xbb, 0x76];
	let result = find_and_delete(&script, &data);
	assert_eq!(result, vec![0x76]);
}

#[test]
fn find_and_delete_noop_for_empty_data() {
	let script = vec![0x02, 0xaa, 0xbb, 0x76];
	let result = find_and_delete(&script, &[]);
	assert_eq!(result, script);
}

#[test]
fn find_and_delete_removes_pushdata1() {
	// Data > 75 bytes uses PUSHDATA1 encoding and should be removed
	let data = vec![0xaa; 76];
	let mut script = vec![0x4c, 76]; // PUSHDATA1 + length
	script.extend_from_slice(&data);
	let result = find_and_delete(&script, &data);
	assert!(result.is_empty());
}

#[test]
fn find_and_delete_removes_pushdata1_with_surrounding() {
	// PUSHDATA1-encoded data surrounded by other opcodes
	let data = vec![0xbb; 80];
	let mut script = vec![0x76]; // OP_DUP before
	script.push(0x4c); // PUSHDATA1
	script.push(80);
	script.extend_from_slice(&data);
	script.push(0xa9); // OP_HASH160 after
	let result = find_and_delete(&script, &data);
	assert_eq!(result, vec![0x76, 0xa9]);
}

#[test]
fn find_and_delete_at_75_byte_boundary() {
	// Exactly 75 bytes should be handled (direct push limit)
	let data = vec![0xcc; 75];
	let mut script = vec![75]; // direct push opcode
	script.extend_from_slice(&data);
	script.push(0x76); // OP_DUP after
	let result = find_and_delete(&script, &data);
	assert_eq!(result, vec![0x76]);
}

// --- Tests moved from inline module ---

use i0coin_consensus::script::engine::{Engine, OutputType, SignatureContext};
use i0coin_consensus::script::rules::{V1Rules, V2Rules};
use i0coin_consensus::script::signature::{parse_der_lenient, remove_codeseparators, scalar_from_bytes};

#[test]
fn remove_codeseparators_standalone() {
	let script = vec![0x76, 0xab, 0xa9];
	assert_eq!(remove_codeseparators(&script), vec![0x76, 0xa9]);
}

#[test]
fn remove_codeseparators_inside_pushdata() {
	// 0x01 0xab = push 1 byte (0xab) -- should NOT be removed
	let script = vec![0x76, 0x01, 0xab, 0xa9];
	assert_eq!(remove_codeseparators(&script), vec![0x76, 0x01, 0xab, 0xa9]);
}

#[test]
fn remove_codeseparators_empty() {
	assert_eq!(remove_codeseparators(&[]), Vec::<u8>::new());
}

/// Builds a strict DER signature with the given R and S byte values
fn build_der(r: &[u8], s: &[u8]) -> Vec<u8> {
	let total_len = 2 + r.len() + 2 + s.len();
	let mut der = Vec::with_capacity(2 + total_len);
	der.push(0x30);
	der.push(total_len as u8);
	der.push(0x02);
	der.push(r.len() as u8);
	der.extend_from_slice(r);
	der.push(0x02);
	der.push(s.len() as u8);
	der.extend_from_slice(s);
	der
}

#[test]
fn lenient_der_strict_encoding() {
	let der = build_der(&[0x01], &[0x01]);
	assert!(parse_der_lenient(&der).is_some());
}

#[test]
fn lenient_der_extra_leading_zeros_in_r() {
	let der = build_der(&[0x00, 0x00, 0x01], &[0x01]);
	let sig = parse_der_lenient(&der);
	assert!(sig.is_some());

	let strict = build_der(&[0x01], &[0x01]);
	assert_eq!(parse_der_lenient(&der).unwrap(), parse_der_lenient(&strict).unwrap());
}

#[test]
fn lenient_der_extra_leading_zeros_in_s() {
	let der = build_der(&[0x01], &[0x00, 0x00, 0x01]);
	assert!(parse_der_lenient(&der).is_some());
}

#[test]
fn lenient_der_trailing_garbage() {
	let mut der = build_der(&[0x01], &[0x01]);
	der.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
	assert!(parse_der_lenient(&der).is_some());

	let clean = build_der(&[0x01], &[0x01]);
	assert_eq!(parse_der_lenient(&der).unwrap(), parse_der_lenient(&clean).unwrap());
}

#[test]
fn lenient_der_wrong_total_length() {
	let mut der = build_der(&[0x01], &[0x01]);
	der[1] = 0x04;
	assert!(parse_der_lenient(&der).is_some());
}

#[test]
fn lenient_der_rejects_missing_sequence_tag() {
	let mut der = build_der(&[0x01], &[0x01]);
	der[0] = 0x31;
	assert!(parse_der_lenient(&der).is_none());
}

#[test]
fn lenient_der_rejects_missing_integer_tag() {
	let mut der = build_der(&[0x01], &[0x01]);
	der[2] = 0x03;
	assert!(parse_der_lenient(&der).is_none());
}

#[test]
fn lenient_der_rejects_empty_input() {
	assert!(parse_der_lenient(&[]).is_none());
}

#[test]
fn lenient_der_rejects_zero_length_r() {
	let der = vec![0x30, 0x04, 0x02, 0x00, 0x02, 0x01, 0x01];
	assert!(parse_der_lenient(&der).is_none());
}

#[test]
fn lenient_der_rejects_r_exceeding_scalar_size() {
	let r = vec![0x01; 33];
	let der = build_der(&r, &[0x01]);
	assert!(parse_der_lenient(&der).is_none());
}

#[test]
fn scalar_from_all_zeros() {
	let result = scalar_from_bytes(&[0x00, 0x00, 0x00]);
	assert!(result.is_some());
	assert_eq!(result.unwrap(), [0u8; 32]);
}

// ---------------------------------------------------------------------------
// check_low_s_inner bounds check tests (H7 fix)
// ---------------------------------------------------------------------------

#[test]
fn check_low_s_empty_returns_ok() {
	assert!(check_low_s(&[]).is_ok());
	assert!(check_data_low_s(&[]).is_ok());
}

#[test]
fn check_low_s_1_byte_returns_error() {
	assert_eq!(check_low_s(&[0x30]).unwrap_err(), ScriptError::InvalidSignatureEncoding);
}

#[test]
fn check_low_s_7_bytes_returns_error() {
	// 7 bytes is below the 8-byte minimum for a valid DER signature
	let sig = vec![0x30, 0x04, 0x02, 0x01, 0x01, 0x02, 0x01];
	assert_eq!(check_low_s(&sig).unwrap_err(), ScriptError::InvalidSignatureEncoding);
}

#[test]
fn check_low_s_r_len_past_end_returns_error() {
	// r_len = 0xFF, pointing way past the end of the signature
	let sig = vec![0x30, 0x06, 0x02, 0xFF, 0x01, 0x02, 0x01, 0x01];
	assert_eq!(check_low_s(&sig).unwrap_err(), ScriptError::InvalidSignatureEncoding);
}

#[test]
fn check_low_s_s_len_past_end_returns_error() {
	// Valid R section but s_len points past end
	// 0x30 <len> 0x02 <r_len=1> <R=0x01> 0x02 <s_len=0xFF> <S=0x01>
	let sig = vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0xFF, 0x01];
	assert_eq!(check_low_s(&sig).unwrap_err(), ScriptError::InvalidSignatureEncoding);
}

#[test]
fn check_low_s_valid_der_still_passes() {
	// Minimal valid DER with low S value
	let sig = vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x01];
	assert!(check_low_s(&sig).is_ok());
}

#[test]
fn check_data_low_s_malformed_returns_error() {
	// 1-byte input through check_data_low_s
	assert_eq!(
		check_data_low_s(&[0x30]).unwrap_err(),
		ScriptError::InvalidSignatureEncoding
	);
}

// ---------------------------------------------------------------------------
// M2 fix: V2 tx without sighash_ctx must fail ECDSA checksig
// ---------------------------------------------------------------------------

#[test]
fn v2_tx_without_sighash_ctx_fails_ecdsa_checksig() {
	use k256::ecdsa::{SigningKey, signature::hazmat::PrehashSigner};

	// Build a V2 transaction
	let tx = Transaction::v2(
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
	);

	// Generate a valid keypair and signature (using v1 sighash, which is
	// what the engine would have fallen back to before the fix)
	let sk = SigningKey::from_bytes(&[0x42; 32].into()).unwrap();
	let pk = sk.verifying_key().to_sec1_bytes().to_vec();
	let script_code = vec![0x76, 0xa9, 0x14]; // dummy script code
	let sighash = i0coin_consensus::script::signature::signature_hash(&tx, 0, &script_code, 0x01);
	let sig: k256::ecdsa::Signature = sk.sign_prehash(sighash.as_bytes()).unwrap();
	let sig = sig.normalize_s().unwrap_or(sig);
	let mut sig_der = sig.to_der().to_bytes().to_vec();
	sig_der.push(0x01); // SIGHASH_ALL

	// Build P2PK script: <pubkey> OP_CHECKSIG
	let mut script_pubkey = vec![pk.len() as u8];
	script_pubkey.extend_from_slice(&pk);
	script_pubkey.push(0xac); // OP_CHECKSIG

	// Build scriptSig: <sig>
	let mut script_sig = vec![sig_der.len() as u8];
	script_sig.extend_from_slice(&sig_der);

	// Execute with V2 tx but no sighash_ctx -- must fail with CheckSigFailed
	let sig_ctx = SignatureContext {
		tx: &tx,
		input_idx: 0,
		output_type: OutputType::Ecdsa,
		sighash_ctx: None, // deliberately missing for V2 tx
	};
	let mut engine = Engine::<V2Rules>::with_sig_context(&script_sig, sig_ctx);
	let sig_stack = engine.execute().unwrap();

	let sig_ctx2 = SignatureContext {
		tx: &tx,
		input_idx: 0,
		output_type: OutputType::Ecdsa,
		sighash_ctx: None,
	};
	let mut engine2 = Engine::<V2Rules>::with_stack_and_sig_context(&script_pubkey, sig_stack, sig_ctx2);
	let result = engine2.execute();

	assert!(
		result.is_err(),
		"V2 tx without sighash_ctx must fail ECDSA checksig, not fall back to v1 sighash"
	);
	assert_eq!(result.unwrap_err(), ScriptError::CheckSigFailed);
}

#[test]
fn v1_tx_without_sighash_ctx_still_works() {
	use k256::ecdsa::{SigningKey, signature::hazmat::PrehashSigner};

	// V1 transactions without sighash_ctx should still use legacy sighash
	let tx = make_test_tx();

	let sk = SigningKey::from_bytes(&[0x42; 32].into()).unwrap();
	let pk = sk.verifying_key().to_sec1_bytes().to_vec();

	// P2PK script
	let mut script_pubkey = vec![pk.len() as u8];
	script_pubkey.extend_from_slice(&pk);
	script_pubkey.push(0xac); // OP_CHECKSIG

	let sighash = i0coin_consensus::script::signature::signature_hash(&tx, 0, &script_pubkey, 0x01);
	let sig: k256::ecdsa::Signature = sk.sign_prehash(sighash.as_bytes()).unwrap();
	let sig = sig.normalize_s().unwrap_or(sig);
	let mut sig_der = sig.to_der().to_bytes().to_vec();
	sig_der.push(0x01);

	let mut script_sig = vec![sig_der.len() as u8];
	script_sig.extend_from_slice(&sig_der);

	// Execute with V1 tx and no sighash_ctx -- should succeed (legacy path)
	let sig_ctx = SignatureContext {
		tx: &tx,
		input_idx: 0,
		output_type: OutputType::Ecdsa,
		sighash_ctx: None,
	};
	let mut engine = Engine::<V1Rules>::with_sig_context(&script_sig, sig_ctx);
	let sig_stack = engine.execute().unwrap();

	let sig_ctx2 = SignatureContext {
		tx: &tx,
		input_idx: 0,
		output_type: OutputType::Ecdsa,
		sighash_ctx: None,
	};
	let mut engine2 = Engine::<V1Rules>::with_stack_and_sig_context(&script_pubkey, sig_stack, sig_ctx2);
	let final_stack = engine2.execute().unwrap();

	assert!(!final_stack.is_empty());
	let top = final_stack.last().unwrap();
	assert!(
		!top.is_empty() && top.iter().any(|&b| b != 0),
		"V1 tx without sighash_ctx should succeed using legacy sighash"
	);
}
