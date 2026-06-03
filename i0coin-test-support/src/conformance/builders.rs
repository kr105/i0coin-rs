// SPDX-License-Identifier: Apache-2.0

//! Transaction builders and key management for conformance tests
//!
//! Deterministic key generation, script helpers, and a fluent transaction
//! builder that handles signing for both V1 and V2 formats

use k256::ecdsa::SigningKey;
use ripemd::Ripemd160;
use sha2::{Digest, Sha256};

use i0coin_consensus::script::sighash_v2::{SighashContext, SpentUtxo};
use i0coin_consensus::script::signature::signature_hash;
use i0coin_consensus::types::hash::Hash256;
use i0coin_consensus::types::transaction::{OutPoint, Transaction, TxIn, TxOut, V2Transaction};

/// Signing material for a test keypair
#[derive(Clone)]
pub enum SigningMaterial {
	/// ECDSA signing key (compressed public key)
	Ecdsa(SigningKey),
	/// BIP-340 Schnorr signing key (x-only public key)
	Schnorr(k256::schnorr::SigningKey),
}

impl SigningMaterial {
	/// Returns the compressed public key bytes for ECDSA, or x-only bytes for Schnorr
	pub fn public_key_bytes(&self) -> Vec<u8> {
		match self {
			Self::Ecdsa(sk) => {
				let vk = sk.verifying_key();
				vk.to_encoded_point(true).as_bytes().to_vec()
			}
			Self::Schnorr(sk) => {
				let vk = sk.verifying_key();
				vk.to_bytes().to_vec()
			}
		}
	}
}

/// Deterministic pool of test keypairs
///
/// Uses SHA-256(seed || counter) to derive each key's 32-byte secret
pub struct KeyStore {
	seed: u64,
	counter: u64,
}

impl KeyStore {
	/// Creates a new key store with the given seed
	pub fn new(seed: u64) -> Self {
		Self { seed, counter: 0 }
	}

	/// Derives the next 32-byte secret from seed and counter
	fn next_secret(&mut self) -> [u8; 32] {
		let mut hasher = Sha256::new();
		hasher.update(self.seed.to_le_bytes());
		hasher.update(self.counter.to_le_bytes());
		self.counter += 1;
		let result: [u8; 32] = hasher.finalize().into();
		result
	}

	/// Returns the next ECDSA keypair: (signing_key, compressed_pubkey_bytes)
	pub fn next_keypair(&mut self) -> (SigningKey, Vec<u8>) {
		let secret = self.next_secret();
		let sk = SigningKey::from_bytes(&secret.into()).unwrap();
		let pubkey = sk.verifying_key().to_encoded_point(true).as_bytes().to_vec();
		(sk, pubkey)
	}

	/// Returns the next Schnorr keypair: (signing_key, x_only_pubkey_bytes)
	pub fn next_schnorr_keypair(&mut self) -> (k256::schnorr::SigningKey, Vec<u8>) {
		let secret = self.next_secret();
		let sk = k256::schnorr::SigningKey::from_bytes(&secret).unwrap();
		let pubkey = sk.verifying_key().to_bytes().to_vec();
		(sk, pubkey)
	}

	/// Returns the next ECDSA signing material
	pub fn next_ecdsa(&mut self) -> SigningMaterial {
		let (sk, _) = self.next_keypair();
		SigningMaterial::Ecdsa(sk)
	}

	/// Returns the next Schnorr signing material
	pub fn next_schnorr(&mut self) -> SigningMaterial {
		let (sk, _) = self.next_schnorr_keypair();
		SigningMaterial::Schnorr(sk)
	}
}

impl Default for KeyStore {
	fn default() -> Self {
		Self::new(0xDEAD_BEEF)
	}
}

impl KeyStore {
	/// Derives a deterministic ECDSA keypair for a coinbase at the given height
	///
	/// This does NOT advance the counter. It uses a separate derivation domain
	/// so coinbase keys are reproducible without depending on key generation order
	pub fn coinbase_keypair(&self, height: u32) -> (SigningKey, Vec<u8>) {
		let mut hasher = Sha256::new();
		hasher.update(self.seed.to_le_bytes());
		hasher.update(b"coinbase");
		hasher.update(height.to_le_bytes());
		let secret: [u8; 32] = hasher.finalize().into();
		let sk = SigningKey::from_bytes(&secret.into()).unwrap();
		let pubkey = sk.verifying_key().to_encoded_point(true).as_bytes().to_vec();
		(sk, pubkey)
	}

	/// Derives a deterministic Schnorr keypair for a coinbase at the given height
	pub fn coinbase_schnorr_keypair(&self, height: u32) -> (k256::schnorr::SigningKey, Vec<u8>) {
		let mut hasher = Sha256::new();
		hasher.update(self.seed.to_le_bytes());
		hasher.update(b"coinbase-schnorr");
		hasher.update(height.to_le_bytes());
		let secret: [u8; 32] = hasher.finalize().into();
		let sk = k256::schnorr::SigningKey::from_bytes(&secret).unwrap();
		let pubkey = sk.verifying_key().to_bytes().to_vec();
		(sk, pubkey)
	}
}

// ---------------------------------------------------------------------------
// Script helpers
// ---------------------------------------------------------------------------

/// RIPEMD160(SHA256(data))
pub fn hash160(data: &[u8]) -> Vec<u8> {
	let sha = Sha256::digest(data);
	let rip = Ripemd160::digest(sha);
	rip.to_vec()
}

/// OP_DUP OP_HASH160 <hash160(pubkey)> OP_EQUALVERIFY OP_CHECKSIG
pub fn p2pkh_script(pubkey: &[u8]) -> Vec<u8> {
	let h = hash160(pubkey);
	let mut s = Vec::with_capacity(25);
	s.push(0x76); // OP_DUP
	s.push(0xa9); // OP_HASH160
	s.push(0x14); // push 20 bytes
	s.extend_from_slice(&h);
	s.push(0x88); // OP_EQUALVERIFY
	s.push(0xac); // OP_CHECKSIG
	s
}

/// P2PKH script for Schnorr keys (same structure, used with output_type=1)
pub fn p2pkh_schnorr_script(x_only_key: &[u8]) -> Vec<u8> {
	let h = hash160(x_only_key);
	let mut s = Vec::with_capacity(25);
	s.push(0x76); // OP_DUP
	s.push(0xa9); // OP_HASH160
	s.push(0x14); // push 20 bytes
	s.extend_from_slice(&h);
	s.push(0x88); // OP_EQUALVERIFY
	s.push(0xac); // OP_CHECKSIG
	s
}

/// OP_HASH160 <hash160(redeem_script)> OP_EQUAL
pub fn p2sh_script(redeem_script: &[u8]) -> Vec<u8> {
	let h = hash160(redeem_script);
	let mut s = Vec::with_capacity(23);
	s.push(0xa9); // OP_HASH160
	s.push(0x14); // push 20 bytes
	s.extend_from_slice(&h);
	s.push(0x87); // OP_EQUAL
	s
}

// ---------------------------------------------------------------------------
// Script push helpers
// ---------------------------------------------------------------------------

/// Builds a script push of `data` using minimal encoding
fn push_data(data: &[u8]) -> Vec<u8> {
	let len = data.len();
	let mut out = Vec::with_capacity(len + 5);
	if len <= 75 {
		out.push(len as u8);
	} else if len <= 255 {
		out.push(0x4c); // OP_PUSHDATA1
		out.push(len as u8);
	} else if len <= 65535 {
		out.push(0x4d); // OP_PUSHDATA2
		out.extend_from_slice(&(len as u16).to_le_bytes());
	} else {
		out.push(0x4e); // OP_PUSHDATA4
		out.extend_from_slice(&(len as u32).to_le_bytes());
	}
	out.extend_from_slice(data);
	out
}

// ---------------------------------------------------------------------------
// Input plan types
// ---------------------------------------------------------------------------

/// Describes how to sign a single input
pub struct InputPlan {
	/// The outpoint being spent
	pub outpoint: OutPoint,
	/// The previous output (value + script)
	pub prev_output: TxOut,
	/// How to produce the scriptSig
	pub witness: InputWitness,
}

/// How to produce the unlocking script for an input
pub enum InputWitness {
	/// Single key spend (ECDSA or Schnorr)
	Key(SigningMaterial),
	/// P2SH multisig spend
	P2sh {
		/// The redeem script
		redeem_script: Vec<u8>,
		/// Signing keys for the required signatures
		signers: Vec<SigningMaterial>,
	},
	/// Pre-built scriptSig (no signing needed)
	Custom {
		/// The raw scriptSig bytes
		script_sig: Vec<u8>,
		/// Override the spent outputs for sighash computation
		spent_outputs_override: Option<Vec<TxOut>>,
	},
}

// ---------------------------------------------------------------------------
// Transaction version tag
// ---------------------------------------------------------------------------

/// Which transaction format to build
enum TxVersion {
	V1,
	V2,
}

// ---------------------------------------------------------------------------
// TxBuilder
// ---------------------------------------------------------------------------

/// Fluent builder for signed transactions
///
/// Supports both V1 (legacy sighash) and V2 (BLAKE3 sighash) formats
pub struct TxBuilder {
	version: TxVersion,
	inputs: Vec<InputPlan>,
	outputs: Vec<TxOut>,
	data_inputs: Vec<OutPoint>,
	locktime: u32,
	sequences: Vec<Option<u32>>,
	max_fee_cpu: u32,
	max_fee_storage: u32,
	max_fee_bandwidth: u32,
	priority_fee_rate: u32,
}

impl TxBuilder {
	/// Creates a V1 transaction builder
	pub fn v1() -> Self {
		Self {
			version: TxVersion::V1,
			inputs: Vec::new(),
			outputs: Vec::new(),
			data_inputs: Vec::new(),
			locktime: 0,
			sequences: Vec::new(),
			max_fee_cpu: u32::MAX,
			max_fee_storage: u32::MAX,
			max_fee_bandwidth: u32::MAX,
			priority_fee_rate: 0,
		}
	}

	/// Creates a V2 transaction builder
	pub fn v2() -> Self {
		Self {
			version: TxVersion::V2,
			inputs: Vec::new(),
			outputs: Vec::new(),
			data_inputs: Vec::new(),
			locktime: 0,
			sequences: Vec::new(),
			max_fee_cpu: u32::MAX,
			max_fee_storage: u32::MAX,
			max_fee_bandwidth: u32::MAX,
			priority_fee_rate: 0,
		}
	}

	/// Adds a simple key-signed input
	pub fn add_input(mut self, outpoint: OutPoint, prev_output: TxOut, signer: SigningMaterial) -> Self {
		self.sequences.push(None);
		self.inputs.push(InputPlan {
			outpoint,
			prev_output,
			witness: InputWitness::Key(signer),
		});
		self
	}

	/// Adds a fully specified input plan
	pub fn add_input_plan(mut self, plan: InputPlan) -> Self {
		self.sequences.push(None);
		self.inputs.push(plan);
		self
	}

	/// Adds an output with output_type=0
	pub fn add_output(mut self, value: i64, script_pubkey: Vec<u8>) -> Self {
		self.outputs.push(TxOut {
			value,
			output_type: 0,
			script_pubkey,
		});
		self
	}

	/// Adds an output with an explicit output_type
	pub fn add_typed_output(mut self, value: i64, output_type: u8, script_pubkey: Vec<u8>) -> Self {
		self.outputs.push(TxOut {
			value,
			output_type,
			script_pubkey,
		});
		self
	}

	/// Adds a data input (V2 only, ignored for V1)
	pub fn add_data_input(mut self, outpoint: OutPoint) -> Self {
		self.data_inputs.push(outpoint);
		self
	}

	/// Sets the transaction locktime
	pub fn with_locktime(mut self, n: u32) -> Self {
		self.locktime = n;
		self
	}

	/// Sets the sequence number for a specific input
	pub fn with_sequence(mut self, input_idx: usize, seq: u32) -> Self {
		// Extend sequences vec if needed
		while self.sequences.len() <= input_idx {
			self.sequences.push(None);
		}
		self.sequences[input_idx] = Some(seq);
		self
	}

	/// Sets max_fee_cpu (V2 only)
	pub fn with_max_fee_cpu(mut self, n: u32) -> Self {
		self.max_fee_cpu = n;
		self
	}

	/// Sets max_fee_storage (V2 only)
	pub fn with_max_fee_storage(mut self, n: u32) -> Self {
		self.max_fee_storage = n;
		self
	}

	/// Sets max_fee_bandwidth (V2 only)
	pub fn with_max_fee_bandwidth(mut self, n: u32) -> Self {
		self.max_fee_bandwidth = n;
		self
	}

	/// Sets priority_fee_rate (V2 only)
	pub fn with_priority_fee_rate(mut self, n: u32) -> Self {
		self.priority_fee_rate = n;
		self
	}

	/// Signs all inputs and builds the final transaction
	pub fn sign_and_build(self) -> Transaction {
		match self.version {
			TxVersion::V1 => self.build_v1(),
			TxVersion::V2 => self.build_v2(),
		}
	}

	fn build_unsigned_vin(&self) -> Vec<TxIn> {
		self.inputs
			.iter()
			.enumerate()
			.map(|(i, plan)| TxIn {
				prev_output: plan.outpoint.clone(),
				script_sig: Vec::new(),
				sequence: self.sequences.get(i).copied().flatten().unwrap_or(0xFFFF_FFFF),
			})
			.collect()
	}

	fn build_v1(self) -> Transaction {
		let vin = self.build_unsigned_vin();
		let tx = Transaction::v1(1, vin, self.outputs.clone(), self.locktime);

		// Sign each input
		let mut signed_vin: Vec<TxIn> = Vec::with_capacity(self.inputs.len());
		for (idx, plan) in self.inputs.iter().enumerate() {
			let script_sig = self.sign_v1_input(&tx, idx, plan);
			let seq = self.sequences.get(idx).copied().flatten().unwrap_or(0xFFFF_FFFF);
			signed_vin.push(TxIn {
				prev_output: plan.outpoint.clone(),
				script_sig,
				sequence: seq,
			});
		}

		// Rebuild with signed inputs
		Transaction::v1(1, signed_vin, self.outputs, self.locktime)
	}

	fn sign_v1_input(&self, tx: &Transaction, idx: usize, plan: &InputPlan) -> Vec<u8> {
		match &plan.witness {
			InputWitness::Key(material) => {
				let script_code = &plan.prev_output.script_pubkey;
				let sighash = signature_hash(tx, idx, script_code, 0x01);
				sign_and_build_script_sig(material, &sighash)
			}
			InputWitness::P2sh { redeem_script, signers } => {
				let sighash = signature_hash(tx, idx, redeem_script, 0x01);
				build_p2sh_script_sig(signers, &sighash, redeem_script)
			}
			InputWitness::Custom { script_sig, .. } => script_sig.clone(),
		}
	}

	fn build_v2(self) -> Transaction {
		let vin = self.build_unsigned_vin();

		let v2_tx = V2Transaction {
			version: 2,
			max_fee_cpu: self.max_fee_cpu,
			max_fee_storage: self.max_fee_storage,
			max_fee_bandwidth: self.max_fee_bandwidth,
			priority_fee_rate: self.priority_fee_rate,
			vin,
			vout: self.outputs.clone(),
			data_inputs: self.data_inputs.clone(),
			locktime: self.locktime,
		};

		// Build spent UTXOs for sighash context
		let spent_utxos: Vec<SpentUtxo<'_>> = self
			.inputs
			.iter()
			.map(|plan| SpentUtxo {
				value: plan.prev_output.value,
				script_pubkey: &plan.prev_output.script_pubkey,
			})
			.collect();

		let ctx = SighashContext::new(&v2_tx, &spent_utxos).unwrap();

		let mut signed_vin: Vec<TxIn> = Vec::with_capacity(self.inputs.len());
		for (idx, plan) in self.inputs.iter().enumerate() {
			let script_sig = self.sign_v2_input(&ctx, idx, plan);
			let seq = self.sequences.get(idx).copied().flatten().unwrap_or(0xFFFF_FFFF);
			signed_vin.push(TxIn {
				prev_output: plan.outpoint.clone(),
				script_sig,
				sequence: seq,
			});
		}

		Transaction::V2(V2Transaction {
			version: 2,
			max_fee_cpu: self.max_fee_cpu,
			max_fee_storage: self.max_fee_storage,
			max_fee_bandwidth: self.max_fee_bandwidth,
			priority_fee_rate: self.priority_fee_rate,
			vin: signed_vin,
			vout: self.outputs,
			data_inputs: self.data_inputs,
			locktime: self.locktime,
		})
	}

	fn sign_v2_input(&self, ctx: &SighashContext<'_>, idx: usize, plan: &InputPlan) -> Vec<u8> {
		match &plan.witness {
			InputWitness::Key(material) => {
				let script_code = &plan.prev_output.script_pubkey;
				let sighash = ctx.signature_hash(idx, script_code, 0x01).unwrap();
				sign_and_build_script_sig(material, &sighash)
			}
			InputWitness::P2sh { redeem_script, signers } => {
				let sighash = ctx.signature_hash(idx, redeem_script, 0x01).unwrap();
				build_p2sh_script_sig(signers, &sighash, redeem_script)
			}
			InputWitness::Custom { script_sig, .. } => script_sig.clone(),
		}
	}
}

// ---------------------------------------------------------------------------
// Signing helpers
// ---------------------------------------------------------------------------

/// Signs a sighash and builds `<push sig> <push pubkey>` scriptSig
fn sign_and_build_script_sig(material: &SigningMaterial, sighash: &Hash256) -> Vec<u8> {
	match material {
		SigningMaterial::Ecdsa(sk) => {
			let sig_bytes = ecdsa_sign(sk, sighash);
			let pubkey = sk.verifying_key().to_encoded_point(true).as_bytes().to_vec();
			let mut script_sig = push_data(&sig_bytes);
			script_sig.extend_from_slice(&push_data(&pubkey));
			script_sig
		}
		SigningMaterial::Schnorr(sk) => {
			let sig_bytes = schnorr_sign(sk, sighash);
			let pubkey = sk.verifying_key().to_bytes().to_vec();
			let mut script_sig = push_data(&sig_bytes);
			script_sig.extend_from_slice(&push_data(&pubkey));
			script_sig
		}
	}
}

/// Builds `OP_0 <push sig1> ... <push sigN> <push redeem_script>` scriptSig
fn build_p2sh_script_sig(signers: &[SigningMaterial], sighash: &Hash256, redeem_script: &[u8]) -> Vec<u8> {
	let mut script_sig = vec![0x00]; // OP_0 (dummy for CHECKMULTISIG bug)
	for signer in signers {
		let sig = match signer {
			SigningMaterial::Ecdsa(sk) => ecdsa_sign(sk, sighash),
			SigningMaterial::Schnorr(sk) => schnorr_sign(sk, sighash),
		};
		script_sig.extend_from_slice(&push_data(&sig));
	}
	script_sig.extend_from_slice(&push_data(redeem_script));
	script_sig
}

/// ECDSA sign, normalize to low-S, DER encode, append 0x01 hashtype
fn ecdsa_sign(sk: &SigningKey, sighash: &Hash256) -> Vec<u8> {
	use k256::ecdsa::signature::hazmat::PrehashSigner;

	let sig: k256::ecdsa::Signature = sk.sign_prehash(sighash.as_bytes()).unwrap();
	// Normalize to low-S
	let sig = sig.normalize_s().unwrap_or(sig);
	let mut der = sig.to_der().as_bytes().to_vec();
	der.push(0x01); // SIGHASH_ALL
	der
}

/// Schnorr sign, raw 64 bytes, append 0x01 hashtype
fn schnorr_sign(sk: &k256::schnorr::SigningKey, sighash: &Hash256) -> Vec<u8> {
	use k256::schnorr::signature::hazmat::PrehashSigner;

	let sig: k256::schnorr::Signature = sk.sign_prehash(sighash.as_bytes()).unwrap();
	let mut bytes = sig.to_bytes().to_vec();
	bytes.push(0x01); // SIGHASH_ALL
	bytes
}
