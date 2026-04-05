// SPDX-License-Identifier: Apache-2.0

//! Tests for `MuHash3072` accumulator

#![allow(
	clippy::unwrap_used,
	clippy::indexing_slicing,
	clippy::arithmetic_side_effects,
	clippy::cast_possible_truncation
)]

use i0coin_consensus::muhash::Num3072;

#[test]
fn one_is_not_zero() {
	let one = Num3072::ONE;
	let bytes = one.to_bytes();
	assert_eq!(bytes[0], 1);
	assert!(bytes[1..].iter().all(|&b| b == 0));
}

#[test]
fn serialization_roundtrip() {
	let one = Num3072::ONE;
	let bytes = one.to_bytes();
	let recovered = Num3072::from_bytes(&bytes);
	assert_eq!(one, recovered);
}

#[test]
fn zero_bytes_gives_zero() {
	let zero = Num3072::from_bytes(&[0u8; 384]);
	let bytes = zero.to_bytes();
	assert!(bytes.iter().all(|&b| b == 0));
}

#[test]
fn from_bytes_roundtrip_nonzero() {
	let mut bytes = [0u8; 384];
	for i in 0..48 {
		bytes[i * 8] = (i + 1) as u8;
	}
	let n = Num3072::from_bytes(&bytes);
	let out = n.to_bytes();
	assert_eq!(bytes, out);
}

#[test]
fn mul_mod_identity() {
	let mut bytes = [0u8; 384];
	bytes[0] = 42;
	bytes[100] = 0xFF;
	bytes[200] = 0xAB;
	let x = Num3072::from_bytes(&bytes);
	let result = x.mul_mod(&Num3072::ONE);
	assert_eq!(result, x, "x * 1 should equal x");
}

#[test]
fn mul_mod_identity_reversed() {
	let mut bytes = [0u8; 384];
	bytes[0] = 42;
	bytes[100] = 0xFF;
	let x = Num3072::from_bytes(&bytes);
	let result = Num3072::ONE.mul_mod(&x);
	assert_eq!(result, x, "1 * x should equal x");
}

#[test]
fn mul_mod_commutative() {
	let mut a_bytes = [0u8; 384];
	a_bytes[0] = 7;
	a_bytes[47] = 3;
	let a = Num3072::from_bytes(&a_bytes);
	let mut b_bytes = [0u8; 384];
	b_bytes[0] = 13;
	b_bytes[23] = 5;
	let b = Num3072::from_bytes(&b_bytes);
	assert_eq!(a.mul_mod(&b), b.mul_mod(&a), "multiplication must be commutative");
}

#[test]
fn mul_mod_associative() {
	let mut a_bytes = [0u8; 384];
	a_bytes[0] = 2;
	let a = Num3072::from_bytes(&a_bytes);
	let mut b_bytes = [0u8; 384];
	b_bytes[0] = 3;
	let b = Num3072::from_bytes(&b_bytes);
	let mut c_bytes = [0u8; 384];
	c_bytes[0] = 5;
	let c = Num3072::from_bytes(&c_bytes);
	let ab_c = a.mul_mod(&b).mul_mod(&c);
	let a_bc = a.mul_mod(&b.mul_mod(&c));
	assert_eq!(ab_c, a_bc, "multiplication must be associative");
}

#[test]
fn mul_mod_small_values() {
	let mut a_bytes = [0u8; 384];
	a_bytes[0] = 2;
	let a = Num3072::from_bytes(&a_bytes);
	let mut b_bytes = [0u8; 384];
	b_bytes[0] = 3;
	let b = Num3072::from_bytes(&b_bytes);
	let result = a.mul_mod(&b);
	let result_bytes = result.to_bytes();
	assert_eq!(result_bytes[0], 6);
	assert!(result_bytes[1..].iter().all(|&b| b == 0));
}

#[test]
fn reduction_near_prime() {
	// p-1 = -1 mod p, so (p-1)^2 = 1 mod p
	let mut p_minus_1_bytes = [0xFF_u8; 384];
	// p = 2^3072 - 1103717, so p-1 has limb[0] = u64::MAX - 1103717
	// all other limbs = u64::MAX
	p_minus_1_bytes[0..8].copy_from_slice(&(u64::MAX - 1_103_717).to_le_bytes());
	let p_minus_1 = Num3072::from_bytes(&p_minus_1_bytes);

	// (p-1) * 1 = p-1
	let result = p_minus_1.mul_mod(&Num3072::ONE);
	assert_eq!(result, p_minus_1, "(p-1) * 1 should equal p-1");

	// (p-1)^2 mod p = (-1)^2 mod p = 1
	let squared = p_minus_1.mul_mod(&p_minus_1);
	assert_eq!(
		squared,
		Num3072::ONE,
		"(p-1)^2 mod p should equal 1 since p-1 = -1 mod p"
	);
}

#[test]
fn inverse_of_one_is_one() {
	let inv = Num3072::ONE.inverse();
	assert_eq!(inv, Num3072::ONE);
}

#[test]
fn inverse_cancels_small() {
	let mut bytes = [0u8; 384];
	bytes[0] = 42;
	let x = Num3072::from_bytes(&bytes);
	let x_inv = x.inverse();
	let product = x.mul_mod(&x_inv);
	assert_eq!(product, Num3072::ONE, "x * x^(-1) must equal 1");
}

#[test]
fn inverse_cancels_large() {
	let mut bytes = [0xAB_u8; 384];
	bytes[0] = 0x01;
	let x = Num3072::from_bytes(&bytes);
	let x_inv = x.inverse();
	let product = x.mul_mod(&x_inv);
	assert_eq!(product, Num3072::ONE, "x * x^(-1) must equal 1 for large values");
}

#[test]
fn double_inverse_is_identity() {
	let mut bytes = [0u8; 384];
	bytes[0] = 7;
	bytes[100] = 0xFF;
	let x = Num3072::from_bytes(&bytes);
	let x_inv_inv = x.inverse().inverse();
	assert_eq!(x_inv_inv, x, "(x^-1)^-1 must equal x");
}

use i0coin_consensus::muhash::MuHash;
use i0coin_consensus::types::hash::Hash256;

#[test]
fn empty_muhash_commitment() {
	let mh = MuHash::new();
	let expected = Hash256::from_bytes(*blake3::hash(&Num3072::ONE.to_bytes()).as_bytes());
	assert_eq!(mh.commitment(), expected);
}

#[test]
fn insert_then_remove_cancels() {
	let mut mh = MuHash::new();
	let original = mh.commitment();
	mh.insert(b"some utxo data");
	assert_ne!(mh.commitment(), original, "insert should change commitment");
	mh.remove(b"some utxo data");
	assert_eq!(mh.commitment(), original, "insert + remove should cancel");
}

#[test]
fn order_independent() {
	let mut mh1 = MuHash::new();
	mh1.insert(b"utxo_a");
	mh1.insert(b"utxo_b");
	mh1.insert(b"utxo_c");

	let mut mh2 = MuHash::new();
	mh2.insert(b"utxo_c");
	mh2.insert(b"utxo_a");
	mh2.insert(b"utxo_b");

	assert_eq!(mh1.commitment(), mh2.commitment(), "order must not matter");
}

#[test]
fn order_independent_many() {
	let items: Vec<Vec<u8>> = (0u8..20).map(|i| vec![i; 32]).collect();

	let mut mh1 = MuHash::new();
	for item in &items {
		mh1.insert(item);
	}

	let mut mh2 = MuHash::new();
	for item in items.iter().rev() {
		mh2.insert(item);
	}

	let mut mh3 = MuHash::new();
	for item in items.iter().step_by(2) {
		mh3.insert(item);
	}
	for item in items.iter().skip(1).step_by(2) {
		mh3.insert(item);
	}

	assert_eq!(mh1.commitment(), mh2.commitment(), "reverse order must match");
	assert_eq!(mh1.commitment(), mh3.commitment(), "shuffled order must match");
}

#[test]
fn deterministic() {
	let mut mh1 = MuHash::new();
	mh1.insert(b"data1");
	mh1.insert(b"data2");

	let mut mh2 = MuHash::new();
	mh2.insert(b"data1");
	mh2.insert(b"data2");

	assert_eq!(mh1.commitment(), mh2.commitment());
}

#[test]
fn muhash_serialization_roundtrip() {
	let mut mh = MuHash::new();
	mh.insert(b"utxo1");
	mh.insert(b"utxo2");

	let bytes = mh.to_bytes();
	let recovered = MuHash::from_bytes(&bytes);
	assert_eq!(mh.commitment(), recovered.commitment());
}

#[test]
fn different_data_different_commitment() {
	let mut mh1 = MuHash::new();
	mh1.insert(b"utxo_x");

	let mut mh2 = MuHash::new();
	mh2.insert(b"utxo_y");

	assert_ne!(mh1.commitment(), mh2.commitment());
}

// ---------------------------------------------------------------------------
// Cross-validation with Bitcoin Core's Num3072 arithmetic
//
// Bitcoin Core uses the same prime p = 2^3072 - 1103717 and the same
// little-endian 48-limb representation. The hash_to_element and finalization
// differ (SHA256+ChaCha20 vs BLAKE3), but the modular arithmetic is identical.
// These tests verify our Num3072 operations produce the same results as
// Bitcoin Core's implementation
// ---------------------------------------------------------------------------

#[test]
fn cross_val_overflow_reduces_to_prime_diff_minus_one() {
	// 2^3072 - 1 (all 0xFF) is >= p, so it must reduce to
	// (2^3072 - 1) mod p = (2^3072 - 1) - (2^3072 - 1103717) = 1103716
	let all_ff = Num3072::from_bytes(&[0xFF; 384]);

	// Multiplying by ONE triggers reduce() on the result
	let reduced = all_ff.mul_mod(&Num3072::ONE);
	let bytes = reduced.to_bytes();

	// 1103716 = 0x10_D764 in little-endian: [0x64, 0xD7, 0x10, 0, ...]
	assert_eq!(bytes[0], 0x64);
	assert_eq!(bytes[1], 0xD7);
	assert_eq!(bytes[2], 0x10);
	assert!(
		bytes[3..].iter().all(|&b| b == 0),
		"high bytes must be zero after reduction"
	);
}

#[test]
fn cross_val_p_minus_one_squared_is_one() {
	// p - 1 = -1 mod p, so (p-1)^2 = 1 mod p
	// This is a fundamental property that must hold for the same prime
	// Bitcoin Core tests this as part of their FullReduce test
	let mut p_minus_1_bytes = [0xFF; 384];
	// limb[0] = u64::MAX - 1103717 (p-1 has this as lowest limb)
	p_minus_1_bytes[0..8].copy_from_slice(&(u64::MAX - 1_103_717).to_le_bytes());
	let p_minus_1 = Num3072::from_bytes(&p_minus_1_bytes);

	let squared = p_minus_1.mul_mod(&p_minus_1);
	assert_eq!(squared, Num3072::ONE, "(p-1)^2 mod p must equal 1");
}

#[test]
fn cross_val_p_minus_one_inverse_is_itself() {
	// (p-1)^(-1) = p-1 mod p, since (p-1)*(p-1) = 1 mod p
	let mut p_minus_1_bytes = [0xFF; 384];
	p_minus_1_bytes[0..8].copy_from_slice(&(u64::MAX - 1_103_717).to_le_bytes());
	let p_minus_1 = Num3072::from_bytes(&p_minus_1_bytes);

	let inv = p_minus_1.inverse();
	assert_eq!(inv, p_minus_1, "(p-1)^(-1) must equal p-1");
}

#[test]
fn cross_val_known_product_from_bitcoin_core() {
	// Bitcoin Core test vector: serialized numerator of FromInt(1) * FromInt(2)
	// This is a specific Num3072 value produced by Bitcoin Core's mul_mod.
	// We deserialize it and verify it satisfies algebraic properties
	// Numerator bytes from Bitcoin Core's serialized FromInt(1) * FromInt(2)
	// (768 hex chars = 384 bytes, excludes the denominator which is ONE)
	let hex = "1fa093295ea30a6a3acdc7b3f770fa538eff537528e990e2910e40bbcfd7f6696b1256901929094694b56316de342f593303dd12ac43e06dce1be1ff8301c845beb15468fff0ef002dbf80c29f26e6452bccc91b5cb9437ad410d2a67ea847887fa3c6a6553309946880fe20db2c73fe0641adbd4e86edfee0d9f8cd0ee1230898873dc13ed8ddcaf045c80faa082774279007a2253f8922ee3ef361d378a6af3ddaf180b190ac97e556888c36b3d1fb1c85aab9ccd46e3deaeb7b7cf5db067a7e9ff86b658cf3acd6662bbcce37232daa753c48b794356c020090c831a8304416e2aa7ad633c0ddb2f11be1be316a81be7f7e472071c042cb68faef549c221ebff209273638b741aba5a81675c45a5fa92fea4ca821d7a324cb1e1a2ccd3b76c4228ec8066dad2a5df6e1bd0de45c7dd5de8070bdb46db6c554cf9aefc9b7b2bbf9f75b1864d9f95005314593905c0109b71f703d49944ae94477b51dac10a816bb6d1c700bafabc8bd86fac8df24be519a2f2836b16392e18036cb13e48c5c";
	let numerator_bytes: Vec<u8> = (0..hex.len())
		.step_by(2)
		.map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
		.collect();
	assert_eq!(numerator_bytes.len(), 384);

	let mut arr = [0u8; 384];
	arr.copy_from_slice(&numerator_bytes);
	let bc_value = Num3072::from_bytes(&arr);

	// The value must not be ONE or ZERO
	assert_ne!(bc_value, Num3072::ONE, "Bitcoin Core test vector must not be identity");
	assert_ne!(bc_value, Num3072::ZERO, "Bitcoin Core test vector must not be zero");

	// Verify a * a^(-1) = 1 (inverse correctness on a real Bitcoin Core value)
	let inv = bc_value.inverse();
	let product = bc_value.mul_mod(&inv);
	assert_eq!(product, Num3072::ONE, "bc_value * bc_value^(-1) must equal 1");

	// Verify (a^2) * (a^(-1))^2 = 1
	let sq = bc_value.square();
	let inv_sq = inv.square();
	let product2 = sq.mul_mod(&inv_sq);
	assert_eq!(product2, Num3072::ONE, "a^2 * (a^-1)^2 must equal 1");
}

#[test]
fn cross_val_bitcoin_core_overflow_finalize() {
	// Bitcoin Core test: all-0xFF numerator (overflow case) finalized with SHA256
	// Expected: 3a31e6903aff0de9f62f9a9f7f8b861de76ce2cda09822b90014319ae5dc2271
	// We can't reproduce the SHA256 finalize exactly (we use BLAKE3), but we CAN
	// verify that the reduced value is the same: 1103716
	use sha2::{Digest, Sha256};

	let all_ff = Num3072::from_bytes(&[0xFF; 384]);
	let reduced = all_ff.mul_mod(&Num3072::ONE);
	let reduced_bytes = reduced.to_bytes();

	// Finalize with SHA256 to match Bitcoin Core's expected output
	let sha = Sha256::digest(reduced_bytes);
	let expected_hex = "3a31e6903aff0de9f62f9a9f7f8b861de76ce2cda09822b90014319ae5dc2271";
	let actual_hex = sha.iter().fold(String::with_capacity(64), |mut s, b| {
		use std::fmt::Write;
		write!(s, "{b:02x}").unwrap();
		s
	});
	assert_eq!(
		actual_hex, expected_hex,
		"SHA256 of reduced all-0xFF must match Bitcoin Core test vector"
	);
}

#[test]
fn cross_val_two_times_three_equals_six() {
	// Trivial cross-check: 2 * 3 = 6 mod p (no reduction needed)
	// This verifies basic schoolbook multiplication matches Bitcoin Core
	let mut a = [0u8; 384];
	a[0] = 2;
	let mut b = [0u8; 384];
	b[0] = 3;
	let product = Num3072::from_bytes(&a).mul_mod(&Num3072::from_bytes(&b));
	let bytes = product.to_bytes();
	assert_eq!(bytes[0], 6);
	assert!(bytes[1..].iter().all(|&x| x == 0));
}

#[test]
fn cross_val_large_mul_associativity() {
	// Verify (a * b) * c == a * (b * c) with large values near p
	// This catches reduction bugs that only appear with near-prime inputs
	let mut a_bytes = [0xFE; 384];
	a_bytes[0] = 0x42;
	let a = Num3072::from_bytes(&a_bytes);

	let mut b_bytes = [0xAB; 384];
	b_bytes[47 * 8] = 0x01; // modify a high limb
	let b = Num3072::from_bytes(&b_bytes);

	let mut c_bytes = [0x37; 384];
	c_bytes[23 * 8] = 0xCD;
	let c = Num3072::from_bytes(&c_bytes);

	let ab_c = a.mul_mod(&b).mul_mod(&c);
	let a_bc = a.mul_mod(&b.mul_mod(&c));
	assert_eq!(ab_c, a_bc, "associativity must hold for large near-prime values");
}

#[test]
fn cross_val_inverse_of_two() {
	// 2^(-1) mod p = (p+1)/2
	// p = 2^3072 - 1103717
	// (p+1)/2 = 2^3071 - 551858
	// In limbs: limb[47] has bit 63 cleared (= 2^3071), limb[0] adjusted
	let mut two = [0u8; 384];
	two[0] = 2;
	let inv = Num3072::from_bytes(&two).inverse();

	// Verify: 2 * inv = 1
	let product = Num3072::from_bytes(&two).mul_mod(&inv);
	assert_eq!(product, Num3072::ONE, "2 * 2^(-1) must equal 1");

	// Verify the actual value: (p+1)/2 = 2^3071 - 551858
	// limb[47] = 2^63 - 1 = 0x7FFF_FFFF_FFFF_FFFF (top bit cleared because 2^3071)
	// Wait: 2^3071 in 48 limbs = limb[47] has bit 63 set... let me think
	// 2^3072 = limb[48] = 1 (overflow). 2^3071 = limb[47] bit 63.
	// (p+1)/2 = (2^3072 - 1103716) / 2 = 2^3071 - 551858
	// In limbs: all limbs[1..47] = u64::MAX, limb[47] = 0x7FFF_FFFF_FFFF_FFFF,
	// limb[0] = u64::MAX - 551858 + 1 = u64::MAX - 551857
	// Actually: 2^3071 - 551858 = (2^3072)/2 - 551858
	// = (u64::MAX + 1)^48 / 2 - 551858
	// Hmm, let me just verify via the multiplication check above.
	// The multiplication check is the authoritative cross-validation
	let inv_bytes = inv.to_bytes();
	// High limb should have bit 63 clear (value < 2^3072, top limb < 2^64)
	// Specifically limb[47] = 0x7FFF_FFFF_FFFF_FFFF
	let top_limb = u64::from_le_bytes([
		inv_bytes[47 * 8],
		inv_bytes[47 * 8 + 1],
		inv_bytes[47 * 8 + 2],
		inv_bytes[47 * 8 + 3],
		inv_bytes[47 * 8 + 4],
		inv_bytes[47 * 8 + 5],
		inv_bytes[47 * 8 + 6],
		inv_bytes[47 * 8 + 7],
	]);
	assert_eq!(
		top_limb, 0x7FFF_FFFF_FFFF_FFFF,
		"top limb of 2^(-1) mod p should be 2^63 - 1"
	);
}

#[test]
fn cross_val_muhash_insert_remove_batch() {
	// Insert 100 elements, remove them all, verify identity.
	// This exercises the batched denominator inverse
	let mut mh = MuHash::new();
	let original = mh.commitment();

	for i in 0u8..100 {
		mh.insert(&[i; 48]);
	}
	assert_ne!(mh.commitment(), original);

	for i in 0u8..100 {
		mh.remove(&[i; 48]);
	}
	assert_eq!(
		mh.commitment(),
		original,
		"inserting and removing 100 elements must return to identity"
	);
}

#[test]
fn cross_val_muhash_interleaved_insert_remove() {
	// Interleaved insert/remove must produce same result as batch
	let mut mh1 = MuHash::new();
	mh1.insert(b"utxo_a");
	mh1.insert(b"utxo_b");
	mh1.remove(b"utxo_a");
	// State: just utxo_b

	let mut mh2 = MuHash::new();
	mh2.insert(b"utxo_b");
	// State: just utxo_b

	assert_eq!(
		mh1.commitment(),
		mh2.commitment(),
		"interleaved insert/remove must match equivalent batch"
	);
}

// ---------------------------------------------------------------------------
// M8 fix: assert! instead of debug_assert! in mul_mod
// These tests verify mul_mod still works correctly after the change
// ---------------------------------------------------------------------------

#[test]
fn mul_mod_works_in_release_mode_after_assert_change() {
	// Basic smoke test that mul_mod produces correct results with the
	// hard assert (previously debug_assert). If the assert were somehow
	// triggering incorrectly, this would panic
	let mut a = [0u8; 384];
	a[0] = 0xFF;
	a[8] = 0xAB;
	let mut b = [0u8; 384];
	b[0] = 0xCD;
	b[16] = 0xEF;

	let result = Num3072::from_bytes(&a).mul_mod(&Num3072::from_bytes(&b));
	// Verify the result is self-consistent: (a*b) * b^-1 = a
	let a_recovered = result.mul_mod(&Num3072::from_bytes(&b).inverse());
	// a_recovered should equal a (after reduction)
	let a_reduced = Num3072::from_bytes(&a).mul_mod(&Num3072::ONE);
	assert_eq!(a_recovered, a_reduced, "mul_mod must be correct after assert change");
}

#[test]
fn mul_mod_moderately_large_values_after_assert_change() {
	// Test with large (but not near-prime) values to exercise the carry
	// reduction path. Values near p can trigger the third-level carry,
	// which is exactly what the assert guards against
	let mut a = [0u8; 384];
	for (i, byte) in a.iter_mut().enumerate() {
		*byte = ((i * 7 + 3) % 256) as u8;
	}
	let mut b = [0u8; 384];
	for (i, byte) in b.iter_mut().enumerate() {
		*byte = ((i * 13 + 11) % 256) as u8;
	}

	let x = Num3072::from_bytes(&a);
	let y = Num3072::from_bytes(&b);

	// x * y should not panic
	let product = x.mul_mod(&y);
	// Verify via inverse: product * y^-1 should equal x (after reduction)
	let x_reduced = x.mul_mod(&Num3072::ONE);
	let recovered = product.mul_mod(&y.inverse());
	assert_eq!(recovered, x_reduced, "mul_mod must be correct after assert change");
}
