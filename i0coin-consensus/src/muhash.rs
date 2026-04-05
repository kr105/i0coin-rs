// SPDX-License-Identifier: Apache-2.0

//! `MuHash3072` accumulator for UTXO set commitments
//!
//! Implements a multiplicative hash accumulator over the group (Z/pZ)*
//! where p = 2^3072 - 1103717. Each UTXO is mapped to a group element
//! via BLAKE3-XOF, and the accumulator state is the product of all
//! elements. Adding a UTXO multiplies, removing divides (multiply by
//! modular inverse). The final commitment is `blake3(state_bytes)`

/// Number of u64 limbs in a 3072-bit integer
const LIMBS: usize = 48;

/// The prime p = 2^3072 - 1103717. Represented as a negative offset
/// from 2^3072 for efficient reduction: p = 2^3072 - `PRIME_DIFF`
///
/// Used by modular reduction (multiply, inverse)
const PRIME_DIFF: u64 = 1_103_717;

/// A 3072-bit unsigned integer stored as 48 little-endian u64 limbs
///
/// Used for modular arithmetic in the `MuHash` accumulator. The value
/// is always in range [0, p) after reduction
#[derive(Clone)]
pub struct Num3072 {
	limbs: [u64; LIMBS],
}

impl PartialEq for Num3072 {
	fn eq(&self, other: &Self) -> bool {
		self.limbs == other.limbs
	}
}

impl Eq for Num3072 {}

impl std::fmt::Debug for Num3072 {
	#[allow(clippy::indexing_slicing)] // LIMBS is 48, indices 0 and 47 are always valid
	fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
		write!(f, "Num3072({:016x}...{:016x})", self.limbs[47], self.limbs[0])
	}
}

impl Num3072 {
	/// The multiplicative identity (1)
	pub const ONE: Self = {
		let mut limbs = [0u64; LIMBS];
		limbs[0] = 1;
		Self { limbs }
	};

	/// Serializes to 384 bytes in little-endian order
	// Dense limb serialization -- bounds are statically guaranteed by LIMBS * 8 == 384
	#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
	pub fn to_bytes(&self) -> [u8; 384] {
		let mut out = [0u8; 384];
		for (i, &limb) in self.limbs.iter().enumerate() {
			let base = i * 8;
			out[base..base + 8].copy_from_slice(&limb.to_le_bytes());
		}
		out
	}

	/// Deserializes from 384 bytes in little-endian order
	// Dense limb deserialization -- bounds are statically guaranteed by LIMBS * 8 == 384
	#[allow(clippy::indexing_slicing, clippy::arithmetic_side_effects)]
	pub fn from_bytes(bytes: &[u8; 384]) -> Self {
		let mut limbs = [0u64; LIMBS];
		for (i, limb) in limbs.iter_mut().enumerate() {
			let base = i * 8;
			*limb = u64::from_le_bytes([
				bytes[base],
				bytes[base + 1],
				bytes[base + 2],
				bytes[base + 3],
				bytes[base + 4],
				bytes[base + 5],
				bytes[base + 6],
				bytes[base + 7],
			]);
		}
		Self { limbs }
	}

	/// Returns true if the value is >= p (overflow)
	// Dense numerical code with bounded indices (LIMBS=48) and known constant arithmetic
	#[allow(clippy::indexing_slicing, clippy::int_plus_one)]
	fn is_overflow(&self) -> bool {
		// p = 2^3072 - PRIME_DIFF
		// All limbs except limb[0] must be u64::MAX,
		// and limb[0] must be >= u64::MAX - PRIME_DIFF + 1
		if self.limbs[LIMBS - 1] < u64::MAX {
			return false;
		}
		for i in (1..LIMBS - 1).rev() {
			if self.limbs[i] < u64::MAX {
				return false;
			}
		}
		self.limbs[0] >= u64::MAX - PRIME_DIFF + 1
	}

	/// Reduces self modulo p if self >= p
	///
	/// Since p = 2^3072 - `PRIME_DIFF`, reduction when self >= p means
	/// adding `PRIME_DIFF` (wrapping around 2^3072)
	fn reduce(&mut self) {
		if self.is_overflow() {
			let mut carry: u64 = PRIME_DIFF;
			for limb in &mut self.limbs {
				let (sum, c) = limb.overflowing_add(carry);
				*limb = sum;
				carry = u64::from(c);
			}
		}
	}

	/// Modular multiplication: self * other mod p
	///
	/// Uses schoolbook multiplication into a double-width intermediate
	/// (96 u64 limbs), then reduces modulo p = 2^3072 - `PRIME_DIFF`.
	///
	/// The reduction exploits p's structure: for a 6144-bit product
	/// split as (high * 2^3072 + low), the result is
	/// low + high * `PRIME_DIFF` (mod p), since 2^3072 = `PRIME_DIFF` (mod p)
	// Dense numerical/crypto code -- bounded indices, intentional truncation, modular arithmetic
	#[must_use]
	#[allow(
		clippy::arithmetic_side_effects,
		clippy::cast_possible_truncation,
		clippy::indexing_slicing,
		clippy::missing_panics_doc // panic is astronomically unlikely (~2^-3029), not a usage concern
	)]
	pub fn mul_mod(&self, other: &Self) -> Self {
		let mut product = [0u64; LIMBS * 2];

		// Schoolbook multiplication
		for i in 0..LIMBS {
			let mut carry: u128 = 0;
			for j in 0..LIMBS {
				let wide = u128::from(self.limbs[i]) * u128::from(other.limbs[j]) + u128::from(product[i + j]) + carry;
				product[i + j] = wide as u64;
				carry = wide >> 64;
			}
			let mut k = i + LIMBS;
			while carry > 0 && k < LIMBS * 2 {
				let wide = u128::from(product[k]) + carry;
				product[k] = wide as u64;
				carry = wide >> 64;
				k += 1;
			}
		}

		// Reduce: result = low + high * PRIME_DIFF (mod p)
		let mut result = [0u64; LIMBS];
		let mut carry: u128 = 0;

		for i in 0..LIMBS {
			let low = u128::from(product[i]);
			let high = u128::from(product[i + LIMBS]);
			let sum = low + high * u128::from(PRIME_DIFF) + carry;
			result[i] = sum as u64;
			carry = sum >> 64;
		}

		// Carry from reduction can overflow 2^3072, apply another round.
		// Since 2^3072 = PRIME_DIFF (mod p), multiply carry by PRIME_DIFF.
		// Max carry after the first pass is ~2^22, so carry*PRIME_DIFF < 2^43,
		// which cannot overflow a second time in practice (probability ~2^-3029)
		if carry > 0 {
			let mut extra_carry: u128 = carry * u128::from(PRIME_DIFF);
			for limb in &mut result {
				let sum = u128::from(*limb) + extra_carry;
				*limb = sum as u64;
				extra_carry = sum >> 64;
			}
			// Third-level overflow is astronomically unlikely (~2^-3029) but
			// would silently produce wrong results. Hard assert so we crash
			// rather than compute incorrect UTXO commitments in release builds
			assert!(extra_carry == 0, "mul_mod: third-level carry overflow");
		}

		let mut out = Self { limbs: result };
		out.reduce();
		out
	}

	/// Squares self modulo p (self * self mod p)
	#[must_use]
	pub fn square(&self) -> Self {
		self.mul_mod(self)
	}

	/// Computes modular inverse via Fermat's little theorem: a^(p-2) mod p
	///
	/// Uses right-to-left binary exponentiation with exponent p-2.
	/// p - 2 = 2^3072 - 1103719. This has 3072 bits, nearly all ones,
	/// so this does ~3072 squares and ~3060 multiplies
	#[must_use]
	#[allow(clippy::arithmetic_side_effects)] // bit manipulation on loop counter
	pub fn inverse(&self) -> Self {
		// p - 2: all limbs are u64::MAX except limb[0] = u64::MAX - PRIME_DIFF - 1
		let mut exp = [u64::MAX; LIMBS];
		exp[0] = u64::MAX - PRIME_DIFF - 1;

		// Right-to-left binary exponentiation
		let mut result = Self::ONE;
		let mut base = self.clone();

		for &exp_word in &exp {
			let mut word = exp_word;
			for _ in 0..64 {
				if word & 1 == 1 {
					result = result.mul_mod(&base);
				}
				base = base.square();
				word >>= 1;
			}
		}

		result
	}

	/// The additive identity (zero). Used only for defensive checks --
	/// zero is the multiplicative annihilator and must never enter the
	/// accumulator
	pub const ZERO: Self = Self { limbs: [0u64; LIMBS] };
}

use crate::types::hash::Hash256;

/// Maps arbitrary data to a `Num3072` group element via BLAKE3-XOF
///
/// Hashes the input with BLAKE3, then extends the output to 384 bytes
/// using XOF mode. The result is interpreted as a little-endian integer
/// and reduced mod p.
///
/// If the result is zero (multiplicative annihilator), the input is
/// rehashed with a `\x00` prefix. Probability of hitting zero is
/// ~1/2^3072 so this branch is never taken in practice, but it
/// prevents a single pathological input from collapsing the accumulator
pub fn hash_to_element(data: &[u8]) -> Num3072 {
	let mut attempt_data: Option<Vec<u8>> = None;
	loop {
		let input = attempt_data.as_deref().unwrap_or(data);
		let mut hasher = blake3::Hasher::new();
		hasher.update(input);
		let mut xof = hasher.finalize_xof();
		let mut bytes = [0u8; 384];
		xof.fill(&mut bytes);
		let mut n = Num3072::from_bytes(&bytes);
		n.reduce();
		if n != Num3072::ZERO {
			return n;
		}
		// Rehash with \x00 prefix to escape zero
		#[allow(clippy::arithmetic_side_effects)] // 1 + input.len() cannot overflow on any real platform
		let mut prefixed = Vec::with_capacity(1 + input.len());
		prefixed.push(0x00);
		prefixed.extend_from_slice(input);
		attempt_data = Some(prefixed);
	}
}

/// `MuHash` accumulator for UTXO set commitments
///
/// Maintains a running numerator and denominator of group elements.
/// Insert multiplies the numerator by the element, remove multiplies
/// the denominator. The final state is `numerator * denominator^(-1)`,
/// computed lazily when the commitment is needed. This amortizes the
/// expensive modular inverse (one per finalize instead of one per
/// removal)
pub struct MuHash {
	/// Product of all inserted elements
	numerator: Num3072,
	/// Product of all removed elements (inverted on finalize)
	denominator: Num3072,
}

impl Default for MuHash {
	fn default() -> Self {
		Self::new()
	}
}

impl MuHash {
	/// Creates a new empty accumulator (identity element)
	pub const fn new() -> Self {
		Self {
			numerator: Num3072::ONE,
			denominator: Num3072::ONE,
		}
	}

	/// Adds an element to the accumulator
	pub fn insert(&mut self, data: &[u8]) {
		let element = hash_to_element(data);
		self.numerator = self.numerator.mul_mod(&element);
	}

	/// Removes an element from the accumulator
	///
	/// Accumulates into the denominator (cheap multiplication). The
	/// expensive inverse is deferred until `finalize()` or `commitment()`
	pub fn remove(&mut self, data: &[u8]) {
		let element = hash_to_element(data);
		self.denominator = self.denominator.mul_mod(&element);
	}

	/// Collapses numerator/denominator into a single reduced state.
	/// Computes one modular inverse regardless of how many removals
	/// were batched
	fn finalize(&self) -> Num3072 {
		if self.denominator == Num3072::ONE {
			return self.numerator.clone();
		}
		self.numerator.mul_mod(&self.denominator.inverse())
	}

	/// Computes the 32-byte commitment (BLAKE3 of the 384-byte state)
	pub fn commitment(&self) -> Hash256 {
		let state = self.finalize();
		Hash256::from_bytes(*blake3::hash(&state.to_bytes()).as_bytes())
	}

	/// Serializes the accumulator state to 384 bytes
	///
	/// Finalizes (collapses numerator/denominator) before serializing so
	/// the persisted form is always a single reduced element
	pub fn to_bytes(&self) -> [u8; 384] {
		self.finalize().to_bytes()
	}

	/// Deserializes the accumulator state from 384 bytes
	///
	/// The stored value is always finalized, so it goes into the
	/// numerator with a fresh identity denominator. Reduces mod p
	/// defensively in case of corrupted input
	pub fn from_bytes(bytes: &[u8; 384]) -> Self {
		let mut state = Num3072::from_bytes(bytes);
		state.reduce();
		Self {
			numerator: state,
			denominator: Num3072::ONE,
		}
	}
}
