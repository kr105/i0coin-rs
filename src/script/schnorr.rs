// SPDX-License-Identifier: Apache-2.0

use k256::schnorr::signature::hazmat::PrehashVerifier;
use k256::schnorr::{Signature, VerifyingKey};

use crate::script::ScriptError;
use crate::script::signature::SigHashType;
use crate::types::hash::Hash256;

/// Verifies a BIP-340 Schnorr signature against an x-only public key and sighash
///
/// `sig` must be exactly 64 bytes (R || s, no `hash_type` suffix).
/// `pubkey` must be exactly 32 bytes (x-only).
/// Returns false for wrong lengths, invalid keys, or invalid signatures
pub fn verify_schnorr(sig: &[u8], pubkey: &[u8], sighash: &Hash256) -> bool {
	if sig.len() != 64 || pubkey.len() != 32 {
		return false;
	}

	let Ok(signature) = Signature::try_from(sig) else {
		return false;
	};

	// try_from requires exactly 32 bytes, already checked above
	let Ok(vk) = VerifyingKey::from_bytes(pubkey) else {
		return false;
	};

	// Use verify_prehash because sighash is already a hash digest.
	// The regular verify() would SHA-256 hash it again, producing a wrong digest
	vk.verify_prehash(sighash.as_bytes(), &signature).is_ok()
}

/// Validates Schnorr signature encoding for script execution
///
/// - Empty signature is valid (no-op in `OP_CHECKSIG`)
/// - Must be exactly 65 bytes (64 bytes R||s + 1 byte `hash_type`)
/// - Last byte must be a valid [`SigHashType`]
// Not const because SigHashType::from_byte uses match which is const, but
// slice indexing in const context requires nightly
#[allow(clippy::missing_const_for_fn)]
pub fn check_schnorr_signature_encoding(sig: &[u8]) -> Result<(), ScriptError> {
	if sig.is_empty() {
		return Ok(());
	}

	if sig.len() != 65 {
		return Err(ScriptError::InvalidSignatureEncoding);
	}

	// Last byte is the sighash type -- length is checked above
	#[allow(clippy::indexing_slicing)]
	let hashtype_byte = sig[64];

	if SigHashType::from_byte(hashtype_byte).is_none() {
		return Err(ScriptError::InvalidSignatureEncoding);
	}

	Ok(())
}

/// Validates Schnorr public key encoding for script execution
///
/// Must be exactly 32 bytes (x-only format)
#[allow(clippy::missing_const_for_fn)] // slice len() in const context requires nightly
pub fn check_schnorr_pubkey_encoding(pubkey: &[u8]) -> Result<(), ScriptError> {
	if pubkey.len() != 32 {
		return Err(ScriptError::InvalidPubKey);
	}
	Ok(())
}
