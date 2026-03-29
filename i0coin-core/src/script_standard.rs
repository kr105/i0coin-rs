// SPDX-License-Identifier: Apache-2.0

//! Script classification, ASM disassembly, and address extraction
//!
//! Handles both v1 (base58check) and v2 (bech32m) script patterns.
//! Used by the RPC layer to populate `type`, `asm`, `reqSigs`, and `addresses`
//! in `scriptPubKey` objects

use ripemd::Ripemd160;
use sha2::{Digest, Sha256};

use crate::address::{Address, V1_PUBKEY_ADDRESS, V1_SCRIPT_ADDRESS};
use crate::base58;

/// Standard script output types
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptType {
	/// `OP_DUP` `OP_HASH160` <20> `OP_EQUALVERIFY` `OP_CHECKSIG` (v1)
	/// or `OP_DUP` `OP_BLAKE3` `PUSH32` <32> `OP_EQUALVERIFY` `OP_CHECKSIG` (v2)
	PubKeyHash,
	/// `OP_HASH160` <20> `OP_EQUAL` (v1)
	/// or `OP_BLAKE3` `PUSH32` <32> `OP_EQUAL` (v2)
	ScriptHash,
	/// <pubkey> `OP_CHECKSIG`
	PubKey,
	/// `OP_N` <pubkeys> `OP_N` `OP_CHECKMULTISIG`
	Multisig,
	/// `OP_RETURN` <data>
	NullData,
	/// Anything that doesn't match a known pattern
	NonStandard,
}

impl ScriptType {
	/// Returns the string name matching Bitcoin Core's `GetTxnOutputType`
	pub const fn as_str(self) -> &'static str {
		match self {
			Self::PubKeyHash => "pubkeyhash",
			Self::ScriptHash => "scripthash",
			Self::PubKey => "pubkey",
			Self::Multisig => "multisig",
			Self::NullData => "nulldata",
			Self::NonStandard => "nonstandard",
		}
	}
}

/// Result of classifying a scriptPubKey
pub struct ScriptClassification {
	/// The detected script type
	pub script_type: ScriptType,
	/// Number of required signatures (0 for nulldata/nonstandard)
	pub req_sigs: usize,
	/// Extracted addresses (base58check for v1, bech32m for v2)
	pub addresses: Vec<String>,
}

/// Classify a scriptPubKey and extract addresses
///
/// Handles both v1 (base58check with `OP_HASH160`) and v2 (bech32m with
/// `OP_BLAKE3`) script patterns. The `output_type` byte from the `TxOut`
/// determines the v2 address version: 0 = ECDSA, 1 = Schnorr. Values
/// outside this range cause v2 patterns to fall through to `NonStandard`
// Pattern matching against fixed-length script templates with known offsets
#[allow(clippy::indexing_slicing)]
pub fn classify(script: &[u8], output_type: u8) -> ScriptClassification {
	// Clamp to known range so arithmetic on output_type is always safe
	let output_type = if output_type <= 1 {
		output_type
	} else {
		return non_standard();
	};
	// === V1 patterns ===

	// P2PKH v1: 76 a9 14 <20 bytes> 88 ac (25 bytes)
	if script.len() == 25
		&& script[0] == 0x76
		&& script[1] == 0xa9
		&& script[2] == 0x14
		&& script[23] == 0x88
		&& script[24] == 0xac
	{
		let addr = base58::check_encode(V1_PUBKEY_ADDRESS, &script[3..23]);
		return ScriptClassification {
			script_type: ScriptType::PubKeyHash,
			req_sigs: 1,
			addresses: vec![addr],
		};
	}

	// P2SH v1: a9 14 <20 bytes> 87 (23 bytes)
	if script.len() == 23 && script[0] == 0xa9 && script[1] == 0x14 && script[22] == 0x87 {
		let addr = base58::check_encode(V1_SCRIPT_ADDRESS, &script[2..22]);
		return ScriptClassification {
			script_type: ScriptType::ScriptHash,
			req_sigs: 1,
			addresses: vec![addr],
		};
	}

	// === V2 patterns (OP_BLAKE3 = 0xb3, PUSH32 = 0x20) ===

	// P2PKH v2: 76 b3 20 <32 bytes> 88 ac (37 bytes)
	if script.len() == 37
		&& script[0] == 0x76
		&& script[1] == 0xb3
		&& script[2] == 0x20
		&& script[35] == 0x88
		&& script[36] == 0xac
	{
		let mut hash = [0u8; 32];
		hash.copy_from_slice(&script[3..35]);
		// version = output_type * 2 (even = P2PKH)
		#[allow(clippy::arithmetic_side_effects)] // output_type is 0 or 1
		let addr = Address::new(output_type * 2, hash);
		if let Ok(encoded) = addr.encode() {
			return ScriptClassification {
				script_type: ScriptType::PubKeyHash,
				req_sigs: 1,
				addresses: vec![encoded],
			};
		}
	}

	// P2SH v2: b3 20 <32 bytes> 87 (35 bytes)
	if script.len() == 35 && script[0] == 0xb3 && script[1] == 0x20 && script[34] == 0x87 {
		let mut hash = [0u8; 32];
		hash.copy_from_slice(&script[2..34]);
		// version = output_type * 2 + 1 (odd = P2SH)
		#[allow(clippy::arithmetic_side_effects)] // output_type is 0 or 1
		let addr = Address::new(output_type * 2 + 1, hash);
		if let Ok(encoded) = addr.encode() {
			return ScriptClassification {
				script_type: ScriptType::ScriptHash,
				req_sigs: 1,
				addresses: vec![encoded],
			};
		}
	}

	// === V1-only patterns ===

	// P2PK: <push> <pubkey> ac
	// Compressed: 21 <33 bytes> ac (35 bytes)
	// Uncompressed: 41 <65 bytes> ac (67 bytes)
	#[allow(clippy::arithmetic_side_effects)] // push_len is 33 or 65, +2 can't overflow
	if (script.len() == 35 || script.len() == 67) && script[script.len() - 1] == 0xac {
		let push_len = script[0] as usize;
		if push_len + 2 == script.len() {
			let pubkey = &script[1..=push_len];
			if let Some(addr) = pubkey_to_p2pkh_address(pubkey) {
				return ScriptClassification {
					script_type: ScriptType::PubKey,
					req_sigs: 1,
					addresses: vec![addr],
				};
			}
		}
	}

	// Multisig: OP_N <pubkeys> OP_N OP_CHECKMULTISIG
	#[allow(clippy::arithmetic_side_effects)] // len >= 3 guaranteed by check
	if script.len() >= 3
		&& script[script.len() - 1] == 0xae
		&& let Some(class) = try_classify_multisig(script)
	{
		return class;
	}

	// NullData: OP_RETURN followed by push-only data
	if !script.is_empty() && script[0] == 0x6a {
		return ScriptClassification {
			script_type: ScriptType::NullData,
			req_sigs: 0,
			addresses: vec![],
		};
	}

	non_standard()
}

/// Constructs a `NonStandard` classification with no addresses
const fn non_standard() -> ScriptClassification {
	ScriptClassification {
		script_type: ScriptType::NonStandard,
		req_sigs: 0,
		addresses: vec![],
	}
}

/// Try to classify a script as multisig
///
/// Pattern: `OP_N` <pubkey1> <pubkey2> ... `OP_N` `OP_CHECKMULTISIG`
// Bounds checks are done explicitly before each access
#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
fn try_classify_multisig(script: &[u8]) -> Option<ScriptClassification> {
	let first = script[0];
	let last_before_checkmultisig = script[script.len() - 2];

	// First and second-to-last bytes must be OP_1..OP_16
	let m = small_int(first)?;
	let n = small_int(last_before_checkmultisig)?;

	if m < 1 || n < 1 || m > n {
		return None;
	}

	// Walk through the pubkeys
	let mut pos = 1;
	let mut pubkey_count = 0u8;
	let mut addresses = Vec::new();
	let end = script.len() - 2; // before OP_N OP_CHECKMULTISIG

	while pos < end {
		let push_len = script[pos] as usize;
		if !(33..=65).contains(&push_len) {
			return None;
		}
		pos += 1;
		if pos + push_len > end {
			return None;
		}
		let pubkey = &script[pos..pos + push_len];
		if let Some(addr) = pubkey_to_p2pkh_address(pubkey) {
			addresses.push(addr);
		}
		pos += push_len;
		pubkey_count += 1;
	}

	if pubkey_count != n || pos != end {
		return None;
	}

	Some(ScriptClassification {
		script_type: ScriptType::Multisig,
		req_sigs: m as usize,
		addresses,
	})
}

/// Extract an `OP_N` value (`OP_1` through `OP_16`) from an opcode byte
fn small_int(byte: u8) -> Option<u8> {
	if (0x51..=0x60).contains(&byte) {
		// Subtraction is safe: byte >= 0x51
		#[allow(clippy::arithmetic_side_effects)]
		Some(byte - 0x50)
	} else {
		None
	}
}

/// Convert a public key to a v1 P2PKH address via `RIPEMD160(SHA256(pubkey))`
fn pubkey_to_p2pkh_address(pubkey: &[u8]) -> Option<String> {
	// Compressed keys start with 0x02 or 0x03 (33 bytes)
	// Uncompressed keys start with 0x04 (65 bytes)
	match pubkey.first()? {
		0x02 | 0x03 if pubkey.len() == 33 => {}
		0x04 if pubkey.len() == 65 => {}
		_ => return None,
	}

	let sha = Sha256::digest(pubkey);
	let hash160 = Ripemd160::digest(sha);
	Some(base58::check_encode(V1_PUBKEY_ADDRESS, &hash160))
}

/// Disassemble a script into its ASM string representation
///
/// Matches Bitcoin Core's `ScriptToAsmStr` output format:
/// - Opcodes rendered as their canonical names
/// - Push data rendered as hex
/// - Small numbers (`OP_0`..`OP_16`) rendered as their numeric value
// Walking through arbitrary script bytes with bounds-checked access
#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
pub fn script_to_asm(script: &[u8]) -> String {
	let mut parts: Vec<String> = Vec::new();
	let mut pos = 0;

	while pos < script.len() {
		let byte = script[pos];
		pos += 1;

		match byte {
			// OP_0
			0x00 => parts.push("0".to_string()),

			// Direct push: 1..75 bytes
			0x01..=0x4b => {
				let len = byte as usize;
				if pos + len <= script.len() {
					parts.push(hex_encode(&script[pos..pos + len]));
					pos += len;
				} else {
					parts.push("[error]".to_string());
					break;
				}
			}

			// OP_PUSHDATA1: next byte is length
			0x4c => {
				if pos >= script.len() {
					parts.push("[error]".to_string());
					break;
				}
				let len = script[pos] as usize;
				pos += 1;
				if pos + len <= script.len() {
					parts.push(hex_encode(&script[pos..pos + len]));
					pos += len;
				} else {
					parts.push("[error]".to_string());
					break;
				}
			}

			// OP_PUSHDATA2: next 2 bytes (LE) are length
			0x4d => {
				if pos + 2 > script.len() {
					parts.push("[error]".to_string());
					break;
				}
				let len = u16::from_le_bytes([script[pos], script[pos + 1]]) as usize;
				pos += 2;
				if pos + len <= script.len() {
					parts.push(hex_encode(&script[pos..pos + len]));
					pos += len;
				} else {
					parts.push("[error]".to_string());
					break;
				}
			}

			// OP_PUSHDATA4: next 4 bytes (LE) are length
			0x4e => {
				if pos + 4 > script.len() {
					parts.push("[error]".to_string());
					break;
				}
				let len = u32::from_le_bytes([script[pos], script[pos + 1], script[pos + 2], script[pos + 3]]) as usize;
				pos += 4;
				if pos + len <= script.len() {
					parts.push(hex_encode(&script[pos..pos + len]));
					pos += len;
				} else {
					parts.push("[error]".to_string());
					break;
				}
			}

			// OP_1NEGATE
			0x4f => parts.push("-1".to_string()),

			// OP_1..OP_16
			0x51..=0x60 => parts.push((byte - 0x50).to_string()),

			// All other opcodes
			_ => parts.push(opcode_name(byte).to_string()),
		}
	}

	parts.join(" ")
}

/// Returns the canonical name of an opcode byte
///
/// Uses Bitcoin Core naming conventions
const fn opcode_name(byte: u8) -> &'static str {
	match byte {
		0x50 => "OP_RESERVED",
		0x61 => "OP_NOP",
		0x62 => "OP_VER",
		0x63 => "OP_IF",
		0x64 => "OP_NOTIF",
		0x65 => "OP_VERIF",
		0x66 => "OP_VERNOTIF",
		0x67 => "OP_ELSE",
		0x68 => "OP_ENDIF",
		0x69 => "OP_VERIFY",
		0x6a => "OP_RETURN",
		0x6b => "OP_TOALTSTACK",
		0x6c => "OP_FROMALTSTACK",
		0x6d => "OP_2DROP",
		0x6e => "OP_2DUP",
		0x6f => "OP_3DUP",
		0x70 => "OP_2OVER",
		0x71 => "OP_2ROT",
		0x72 => "OP_2SWAP",
		0x73 => "OP_IFDUP",
		0x74 => "OP_DEPTH",
		0x75 => "OP_DROP",
		0x76 => "OP_DUP",
		0x77 => "OP_NIP",
		0x78 => "OP_OVER",
		0x79 => "OP_PICK",
		0x7a => "OP_ROLL",
		0x7b => "OP_ROT",
		0x7c => "OP_SWAP",
		0x7d => "OP_TUCK",
		0x7e => "OP_CAT",
		0x7f => "OP_SUBSTR",
		0x80 => "OP_LEFT",
		0x81 => "OP_RIGHT",
		0x82 => "OP_SIZE",
		0x83 => "OP_INVERT",
		0x84 => "OP_AND",
		0x85 => "OP_OR",
		0x86 => "OP_XOR",
		0x87 => "OP_EQUAL",
		0x88 => "OP_EQUALVERIFY",
		0x89 => "OP_RESERVED1",
		0x8a => "OP_RESERVED2",
		0x8b => "OP_1ADD",
		0x8c => "OP_1SUB",
		0x8d => "OP_2MUL",
		0x8e => "OP_2DIV",
		0x8f => "OP_NEGATE",
		0x90 => "OP_ABS",
		0x91 => "OP_NOT",
		0x92 => "OP_0NOTEQUAL",
		0x93 => "OP_ADD",
		0x94 => "OP_SUB",
		0x95 => "OP_MUL",
		0x96 => "OP_DIV",
		0x97 => "OP_MOD",
		0x98 => "OP_LSHIFT",
		0x99 => "OP_RSHIFT",
		0x9a => "OP_BOOLAND",
		0x9b => "OP_BOOLOR",
		0x9c => "OP_NUMEQUAL",
		0x9d => "OP_NUMEQUALVERIFY",
		0x9e => "OP_NUMNOTEQUAL",
		0x9f => "OP_LESSTHAN",
		0xa0 => "OP_GREATERTHAN",
		0xa1 => "OP_LESSTHANOREQUAL",
		0xa2 => "OP_GREATERTHANOREQUAL",
		0xa3 => "OP_MIN",
		0xa4 => "OP_MAX",
		0xa5 => "OP_WITHIN",
		0xa6 => "OP_RIPEMD160",
		0xa7 => "OP_SHA1",
		0xa8 => "OP_SHA256",
		0xa9 => "OP_HASH160",
		0xaa => "OP_HASH256",
		0xab => "OP_CODESEPARATOR",
		0xac => "OP_CHECKSIG",
		0xad => "OP_CHECKSIGVERIFY",
		0xae => "OP_CHECKMULTISIG",
		0xaf => "OP_CHECKMULTISIGVERIFY",
		0xb0 => "OP_NOP1",
		0xb1 => "OP_CHECKLOCKTIMEVERIFY",
		0xb2 => "OP_CHECKSEQUENCEVERIFY",
		0xb3 => "OP_NOP4",
		0xb4 => "OP_NOP5",
		0xb5 => "OP_NOP6",
		0xb6 => "OP_NOP7",
		0xb7 => "OP_NOP8",
		0xb8 => "OP_NOP9",
		0xb9 => "OP_NOP10",
		_ => "OP_UNKNOWN",
	}
}

/// Encode bytes as lowercase hex
fn hex_encode(bytes: &[u8]) -> String {
	let mut s = String::with_capacity(bytes.len().saturating_mul(2));
	for b in bytes {
		use std::fmt::Write;
		let _ = write!(s, "{b:02x}");
	}
	s
}
