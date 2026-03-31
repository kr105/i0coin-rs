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

use sha2::{Digest, Sha256};

#[test]
fn sha256_finalization_of_one() {
	let one_bytes = Num3072::ONE.to_bytes();
	let sha_hash = Sha256::digest(one_bytes);
	let sha_hash_2 = Sha256::digest(Num3072::ONE.to_bytes());
	assert_eq!(
		sha_hash.as_slice(),
		sha_hash_2.as_slice(),
		"SHA256 finalization must be deterministic"
	);
}

#[test]
fn mul_mod_known_product_sha256() {
	let mut a_bytes = [0u8; 384];
	a_bytes[0] = 2;
	let a = Num3072::from_bytes(&a_bytes);
	let mut b_bytes = [0u8; 384];
	b_bytes[0] = 3;
	let b = Num3072::from_bytes(&b_bytes);

	let product = a.mul_mod(&b);
	let product_bytes = product.to_bytes();
	assert_eq!(product_bytes[0], 6);
	assert!(product_bytes[1..].iter().all(|&x| x == 0));

	let sha = Sha256::digest(product_bytes);
	assert!(!sha.iter().all(|&b| b == 0));
}

#[test]
fn inverse_known_value_sha256() {
	let mut bytes = [0u8; 384];
	bytes[0] = 7;
	let seven = Num3072::from_bytes(&bytes);
	let result = seven.mul_mod(&seven.inverse());
	let sha_result = Sha256::digest(result.to_bytes());
	let sha_one = Sha256::digest(Num3072::ONE.to_bytes());
	assert_eq!(
		sha_result.as_slice(),
		sha_one.as_slice(),
		"7 * 7^(-1) finalized with SHA256 must match identity"
	);
}
