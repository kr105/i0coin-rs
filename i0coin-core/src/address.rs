// SPDX-License-Identifier: Apache-2.0

//! v2 address encoding and decoding (bech32m)
//!
//! Pure wallet-layer encoding. No consensus validation. The address
//! encodes two orthogonal pieces of information:
//!
//! - **`output_type`** (signature algorithm): `version >> 1`
//! - **`is_p2sh`** (script execution model): `version & 1`
//!
//! See `docs/address_versioning.md` for the full design

use anyhow::{Context, Result, ensure};
use bech32::{Bech32m, Hrp};

use crate::base58;
use crate::script::engine::OutputType;
use crate::script::opcodes::Opcode;

/// Parsed human-readable part for i0coin v2 bech32m addresses
const HRP: Hrp = Hrp::parse_unchecked("i0c");

/// Highest defined address version (versions 0-3, 4-31 reserved)
const MAX_VERSION: u8 = 3;

/// Length of the BLAKE3 hash in an address
const HASH_LEN: usize = 32;

/// Expected data length after bech32m decoding: 1 version byte + 32 hash bytes
const DATA_LEN: usize = 1 + HASH_LEN;

/// i0coin mainnet base58check version byte for P2PKH addresses
pub const V1_PUBKEY_ADDRESS: u8 = 0x69;
/// i0coin mainnet base58check version byte for P2SH addresses
pub const V1_SCRIPT_ADDRESS: u8 = 0x05;

/// A v2 bech32m address encoding a version byte and a 32-byte BLAKE3 hash
///
/// The version byte encodes both the signature scheme (ECDSA or Schnorr)
/// and the script pattern (P2PKH or P2SH):
///
/// | Version | `output_type` | Script  |
/// |---------|-------------|---------|
/// | 0       | ECDSA       | P2PKH   |
/// | 1       | ECDSA       | P2SH    |
/// | 2       | Schnorr     | P2PKH   |
/// | 3       | Schnorr     | P2SH    |
///
/// Versions 4-31 are reserved. Construct via [`Address::from_pubkey`],
/// [`Address::from_script`], or [`Address::decode`] to guarantee validity.
/// [`Address::new`] is available for testing but does not validate the version
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Address {
	/// Address version (0-3 defined, 4-31 reserved)
	pub version: u8,
	/// 32-byte BLAKE3 hash of the public key or redeem script
	pub hash: [u8; HASH_LEN],
}

// OutputType has only 2 variants (0 and 1), so max version is 1*2+1 = 3.
// These assertions guarantee the arithmetic in from_pubkey/from_script
// cannot overflow u8. Max version = output_type * 2 + 1 for P2SH
#[allow(clippy::int_plus_one)] // clearer than < MAX_VERSION + 1 here
const _: () = assert!(OutputType::Ecdsa.as_u8() * 2 + 1 <= MAX_VERSION);
// same rationale as above
#[allow(clippy::int_plus_one)]
const _: () = assert!(OutputType::Schnorr.as_u8() * 2 + 1 <= MAX_VERSION);

impl Address {
	/// Creates an address from a version byte and hash
	///
	/// Does not validate that the version is within the defined range.
	/// Prefer [`Address::from_pubkey`], [`Address::from_script`], or
	/// [`Address::decode`] for guaranteed-valid construction
	pub const fn new(version: u8, hash: [u8; HASH_LEN]) -> Self {
		Self { version, hash }
	}

	/// Returns the address version byte
	pub const fn version(&self) -> u8 {
		self.version
	}

	/// Returns the 32-byte BLAKE3 hash
	pub const fn hash(&self) -> &[u8; HASH_LEN] {
		&self.hash
	}

	/// Returns the output type index derived from the version
	///
	/// This is `version >> 1`, mapping versions 0-1 to ECDSA (0) and
	/// versions 2-3 to Schnorr (1)
	pub const fn output_type(&self) -> u8 {
		self.version >> 1
	}

	/// Returns true if this is a pay-to-script-hash address (odd version)
	pub const fn is_p2sh(&self) -> bool {
		self.version & 1 == 1
	}

	/// Creates a P2PKH address by hashing a public key with BLAKE3
	///
	/// The version is `output_type * 2` (even = P2PKH).
	/// For ECDSA, pass the 33-byte compressed key.
	/// For Schnorr, pass the 32-byte x-only key.
	/// The `OutputType` determines the version, not the key length
	// Version arithmetic is bounded by const assertions above
	#[allow(clippy::arithmetic_side_effects)]
	pub fn from_pubkey(pubkey: &[u8], output_type: OutputType) -> Self {
		let hash: [u8; HASH_LEN] = blake3::hash(pubkey).into();
		Self {
			version: output_type.as_u8() * 2,
			hash,
		}
	}

	/// Creates a P2SH address by hashing a redeem script with BLAKE3
	///
	/// The version is `output_type * 2 + 1` (odd = P2SH).
	/// The `OutputType` determines which signature rules apply inside
	/// the redeem script
	// Version arithmetic is bounded by const assertions above
	#[allow(clippy::arithmetic_side_effects)]
	pub fn from_script(redeem_script: &[u8], output_type: OutputType) -> Self {
		let hash: [u8; HASH_LEN] = blake3::hash(redeem_script).into();
		Self {
			version: output_type.as_u8() * 2 + 1,
			hash,
		}
	}

	/// Encodes the address as a bech32m string with HRP `i0c`
	///
	/// Fails if the version exceeds `MAX_VERSION`
	pub fn encode(&self) -> Result<String> {
		ensure!(
			self.version <= MAX_VERSION,
			"address version {} exceeds maximum {MAX_VERSION}",
			self.version,
		);

		let mut data = Vec::with_capacity(DATA_LEN);
		data.push(self.version);
		data.extend_from_slice(&self.hash);

		bech32::encode::<Bech32m>(HRP, &data).context("bech32m encoding failed")
	}

	/// Decodes a bech32m string into an `Address`
	///
	/// Validates that the HRP is `i0c`, data length is 33 bytes, and
	/// version does not exceed `MAX_VERSION`
	// Length is validated before indexing; slice bounds follow from the length check
	#[allow(clippy::indexing_slicing)]
	pub fn decode(s: &str) -> Result<Self> {
		let (hrp, data) = bech32::decode(s).context("invalid bech32m encoding")?;

		ensure!(hrp == HRP, "wrong HRP: expected '{HRP}', got '{hrp}'");
		ensure!(
			data.len() == DATA_LEN,
			"invalid data length: expected {DATA_LEN}, got {}",
			data.len()
		);

		let version = data[0];
		ensure!(
			version <= MAX_VERSION,
			"address version {version} exceeds maximum {MAX_VERSION}"
		);

		let mut hash = [0u8; HASH_LEN];
		hash.copy_from_slice(&data[1..]);

		Ok(Self { version, hash })
	}

	/// Constructs the script pubkey and output type for this address
	///
	/// P2PKH (even version): `OP_DUP OP_BLAKE3 PUSH32 <hash> OP_EQUALVERIFY OP_CHECKSIG` (37 bytes)
	/// P2SH (odd version): `OP_BLAKE3 PUSH32 <hash> OP_EQUAL` (35 bytes)
	///
	/// Returns an error if the version maps to an unrecognized output type
	pub fn to_script_pubkey(&self) -> Result<(Vec<u8>, OutputType)> {
		let output_type = OutputType::from_byte(self.output_type())
			.ok_or_else(|| anyhow::anyhow!("unrecognized output type for version {}", self.version))?;

		let script = if self.is_p2sh() {
			// OP_BLAKE3 PUSH32 <hash> OP_EQUAL
			let mut s = Vec::with_capacity(35);
			s.push(Opcode::OP_BLAKE3);
			s.push(Opcode::PUSH32);
			s.extend_from_slice(&self.hash);
			s.push(Opcode::OP_EQUAL);
			s
		} else {
			// OP_DUP OP_BLAKE3 PUSH32 <hash> OP_EQUALVERIFY OP_CHECKSIG
			let mut s = Vec::with_capacity(37);
			s.push(Opcode::OP_DUP);
			s.push(Opcode::OP_BLAKE3);
			s.push(Opcode::PUSH32);
			s.extend_from_slice(&self.hash);
			s.push(Opcode::OP_EQUALVERIFY);
			s.push(Opcode::OP_CHECKSIG);
			s
		};

		Ok((script, output_type))
	}

	/// Create a v1 P2PKH address from a `RIPEMD160(SHA256(pubkey))` hash
	///
	/// The 20-byte hash is stored in the first 20 bytes of the 32-byte
	/// hash field, with the remaining 12 bytes zeroed
	pub fn from_v1_pubkey_hash(hash20: &[u8; 20]) -> Self {
		let mut hash = [0u8; 32];
		hash[..20].copy_from_slice(hash20);
		Self { version: 0, hash }
	}

	/// Create a v1 P2SH address from a `RIPEMD160(SHA256(redeem_script))` hash
	pub fn from_v1_script_hash(hash20: &[u8; 20]) -> Self {
		let mut hash = [0u8; 32];
		hash[..20].copy_from_slice(hash20);
		Self { version: 1, hash }
	}

	/// Encode as base58check v1 address
	///
	/// Returns None if this address uses a non-ECDSA output type
	/// (v1 only supports ECDSA P2PKH and P2SH), or if the hash
	/// was not constructed from a 20-byte v1 hash (bytes 20..32
	/// must be zero)
	#[allow(clippy::indexing_slicing)] // hash is [u8; 32], 20..32 is always valid
	pub fn encode_v1(&self) -> Option<String> {
		let version_byte = match self.version {
			0 => V1_PUBKEY_ADDRESS,
			1 => V1_SCRIPT_ADDRESS,
			_ => return None,
		};
		// Guard against encoding a v2 address (32-byte BLAKE3 hash) as v1
		if self.hash[20..] != [0u8; 12] {
			return None;
		}
		Some(base58::check_encode(version_byte, &self.hash[..20]))
	}

	/// Decode a base58check v1 address
	pub fn decode_v1(s: &str) -> Result<Self> {
		let (version_byte, payload) = base58::check_decode(s)?;
		if payload.len() != 20 {
			anyhow::bail!("v1 address payload must be 20 bytes, got {}", payload.len());
		}

		let version = match version_byte {
			V1_PUBKEY_ADDRESS => 0,
			V1_SCRIPT_ADDRESS => 1,
			_ => anyhow::bail!("unknown v1 address version byte: 0x{version_byte:02x}"),
		};

		let mut hash = [0u8; 32];
		hash[..20].copy_from_slice(&payload);
		Ok(Self { version, hash })
	}
}
