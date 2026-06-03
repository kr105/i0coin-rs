// SPDX-License-Identifier: Apache-2.0

#![allow(
	clippy::unwrap_used,
	clippy::indexing_slicing,
	clippy::arithmetic_side_effects,
	clippy::cast_possible_truncation
)]

use i0coin_consensus::consensus::ChainLookup;
use i0coin_consensus::types::transaction::{OutPoint, TxOut};
use i0coin_test_support::conformance::builders::{KeyStore, TxBuilder, hash160, p2pkh_script, p2sh_script};
use i0coin_test_support::conformance::synthetic_chain::{SyntheticChain, SyntheticChainParams};

// ---------------------------------------------------------------------------
// KeyStore tests
// ---------------------------------------------------------------------------

#[test]
fn keystore_produces_deterministic_keypairs() {
	let mut ks1 = KeyStore::new(42);
	let mut ks2 = KeyStore::new(42);

	let (_, pk1) = ks1.next_keypair();
	let (_, pk2) = ks2.next_keypair();

	assert_eq!(pk1, pk2, "same seed must produce same keypair");
}

#[test]
fn keystore_schnorr_deterministic() {
	let mut ks1 = KeyStore::new(99);
	let mut ks2 = KeyStore::new(99);

	let (_, pk1) = ks1.next_schnorr_keypair();
	let (_, pk2) = ks2.next_schnorr_keypair();

	assert_eq!(pk1, pk2, "same seed must produce same Schnorr keypair");
}

#[test]
fn keystore_sequential_keys_differ() {
	let mut ks = KeyStore::new(7);

	let (_, pk0) = ks.next_keypair();
	let (_, pk1) = ks.next_keypair();

	assert_ne!(pk0, pk1, "sequential calls must produce different keys");
}

// ---------------------------------------------------------------------------
// Script helper tests
// ---------------------------------------------------------------------------

#[test]
fn p2pkh_script_has_correct_structure() {
	let pubkey = [0x02u8; 33];
	let script = p2pkh_script(&pubkey);

	assert_eq!(script.len(), 25, "P2PKH script must be 25 bytes");
	assert_eq!(script[0], 0x76, "first byte must be OP_DUP");
	assert_eq!(script[1], 0xa9, "second byte must be OP_HASH160");
	assert_eq!(script[2], 0x14, "third byte must be push-20");
	// bytes 3..23 are the hash160
	assert_eq!(script[3..23], hash160(&pubkey)[..], "hash160 payload must match");
	assert_eq!(script[23], 0x88, "byte 23 must be OP_EQUALVERIFY");
	assert_eq!(script[24], 0xac, "byte 24 must be OP_CHECKSIG");
}

#[test]
fn p2sh_script_has_correct_structure() {
	let redeem_script = [0x51u8]; // OP_1
	let script = p2sh_script(&redeem_script);

	assert_eq!(script.len(), 23, "P2SH script must be 23 bytes");
	assert_eq!(script[0], 0xa9, "first byte must be OP_HASH160");
	assert_eq!(script[1], 0x14, "second byte must be push-20");
	// bytes 2..22 are hash160
	assert_eq!(script[2..22], hash160(&redeem_script)[..], "hash160 payload must match");
	assert_eq!(script[22], 0x87, "byte 22 must be OP_EQUAL");
}

// ---------------------------------------------------------------------------
// TxBuilder tests
// ---------------------------------------------------------------------------

fn make_dummy_coin(value: i64, script_pubkey: Vec<u8>) -> TxOut {
	TxOut {
		value,
		output_type: 0,
		script_pubkey,
	}
}

#[test]
fn tx_builder_v1_produces_signed_transaction() {
	let mut ks = KeyStore::new(1);
	let (sk, pk) = ks.next_keypair();
	let script = p2pkh_script(&pk);

	let prev_out = make_dummy_coin(5_000_000, script.clone());
	let outpoint = OutPoint {
		txid: Default::default(),
		index: 0,
	};

	let signer = i0coin_test_support::conformance::builders::SigningMaterial::Ecdsa(sk);

	let (_, dest_pk) = ks.next_keypair();
	let dest_script = p2pkh_script(&dest_pk);

	let tx = TxBuilder::v1()
		.add_input(outpoint, prev_out, signer)
		.add_output(4_900_000, dest_script)
		.sign_and_build();

	assert!(
		!tx.vin()[0].script_sig.is_empty(),
		"V1 ECDSA input must have non-empty script_sig"
	);
}

#[test]
fn tx_builder_v2_produces_signed_transaction() {
	let mut ks = KeyStore::new(2);
	let (sk, pk) = ks.next_schnorr_keypair();
	let script = i0coin_test_support::conformance::builders::p2pkh_schnorr_script(&pk);

	let prev_out = TxOut {
		value: 5_000_000,
		output_type: 1,
		script_pubkey: script.clone(),
	};
	let outpoint = OutPoint {
		txid: Default::default(),
		index: 0,
	};

	let signer = i0coin_test_support::conformance::builders::SigningMaterial::Schnorr(sk);

	let dest_script = p2pkh_script(&[0x03u8; 33]);

	let tx = TxBuilder::v2()
		.add_input(outpoint, prev_out, signer)
		.add_output(4_900_000, dest_script)
		.sign_and_build();

	assert!(
		!tx.vin()[0].script_sig.is_empty(),
		"V2 Schnorr input must have non-empty script_sig"
	);
}

// ---------------------------------------------------------------------------
// SyntheticChain tests
// ---------------------------------------------------------------------------

#[test]
fn synthetic_chain_starts_at_genesis() {
	let chain = SyntheticChain::new(SyntheticChainParams::test());
	assert_eq!(chain.height(), 0, "new chain must start at height 0");
}

#[test]
fn synthetic_chain_builds_and_accepts_block() {
	// Start at height 16 so the first accepted block is height 17,
	// where the coinbase scriptsig encoding produces >= 2 bytes
	let mut chain = SyntheticChain::new_at_height(SyntheticChainParams::test(), 16);
	let block = chain.build_block().build();
	chain.accept_block_for_test(&block).unwrap();
	assert_eq!(chain.height(), 17, "accepting one block must bring height to 17");
}

#[test]
fn synthetic_chain_extends_multiple_blocks() {
	// Start at height 16 so all blocks are at height >= 17 (valid scriptsig encoding)
	let mut chain = SyntheticChain::new_at_height(SyntheticChainParams::test(), 16);
	for _ in 0..10 {
		let block = chain.build_block().build();
		chain.accept_block_for_test(&block).unwrap();
	}
	assert_eq!(chain.height(), 26, "accepting 10 blocks must bring height to 26");
}

#[test]
fn synthetic_chain_at_height() {
	let chain = SyntheticChain::new_at_height(SyntheticChainParams::test(), 1000);
	assert_eq!(chain.height(), 1000, "new_at_height(1000) must produce height 1000");
}

#[test]
fn synthetic_chain_push_header_sample() {
	let mut chain = SyntheticChain::new(SyntheticChainParams::test());
	let ts = chain.tip().timestamp() + 60;
	chain.push_header_sample(ts, 0x1d00_ffff);
	assert_eq!(chain.height(), 1, "push_header_sample must increment height to 1");
}

#[test]
fn synthetic_chain_extend_headers_with() {
	let mut chain = SyntheticChain::new(SyntheticChainParams::test());
	let base_ts = chain.tip().timestamp();
	chain.extend_headers_with(5, |_h, prev_ts| (prev_ts + 120, 0x207f_ffff));
	assert_eq!(chain.height(), 5, "extend_headers_with(5) must produce height 5");
	// Tip timestamp should be base + 5*120
	assert_eq!(
		chain.tip().timestamp(),
		base_ts + 5 * 120,
		"timestamps must accumulate correctly"
	);
}

#[test]
fn synthetic_chain_chain_lookup_works() {
	// Start at height 16 so the first accepted block is at height 17 (valid scriptsig)
	let mut chain = SyntheticChain::new_at_height(SyntheticChainParams::test(), 16);
	let block = chain.build_block().build();
	chain.accept_block_for_test(&block).unwrap();

	// Height 0 (genesis) must be accessible
	let genesis_entry = chain.header_at(0);
	assert!(genesis_entry.is_some(), "ChainLookup must return genesis at height 0");

	// Height 17 must be accessible after accepting a block
	let h17_entry = chain.header_at(17);
	assert!(
		h17_entry.is_some(),
		"ChainLookup must return height 17 after accepting a block"
	);

	// Out-of-range height must return None
	assert!(
		chain.header_at(9999).is_none(),
		"ChainLookup must return None for out-of-range height"
	);
}

#[test]
fn synthetic_chain_coinbase_outputs_are_spendable() {
	// Start at height 16 so block at height 17 has a valid 2-byte scriptsig
	let mut chain = SyntheticChain::new_at_height(SyntheticChainParams::v1_only(), 16);
	let block = chain.build_block().build();
	chain.accept_block_for_test(&block).unwrap();

	let coins = chain.available_coins();
	// There must be at least one coin with known signing material (the coinbase output)
	let spendable: Vec<_> = coins.iter().filter(|c| c.signer.is_some()).collect();
	assert!(
		!spendable.is_empty(),
		"coinbase output must be trackable with signing material"
	);

	// The coin must have a positive value
	for c in &spendable {
		assert!(c.coin.value > 0, "coinbase output value must be positive");
	}
}
