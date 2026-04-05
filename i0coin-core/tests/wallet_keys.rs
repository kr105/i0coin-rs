// Tests use unwrap/panic for brevity since panics are the intended failure mode
#![allow(clippy::unwrap_used, clippy::panic, clippy::match_wildcard_for_single_variants)]

use i0coin_core::address::Address;
use i0coin_core::script::engine::OutputType;
use i0coin_core::wallet::Wallet;
use i0coin_core::wallet::keys::{KeyStore, WalletKey, WalletPublicKey, generate_keypair, generate_keypair_raw};
use tempfile::TempDir;

#[test]
fn generate_schnorr_keypair() {
	let (secret_key, public_key, pubkey_hash) = generate_keypair(OutputType::Schnorr).unwrap();
	assert_eq!(secret_key.len(), 32);
	match &public_key {
		WalletPublicKey::Schnorr(pk) => assert_eq!(pk.len(), 32),
		_ => panic!("expected Schnorr key"),
	}
	assert_eq!(pubkey_hash.len(), 32);
}

#[test]
fn generate_ecdsa_keypair() {
	let (secret_key, public_key, pubkey_hash) = generate_keypair(OutputType::Ecdsa).unwrap();
	assert_eq!(secret_key.len(), 32);
	match &public_key {
		WalletPublicKey::Ecdsa(pk) => assert_eq!(pk.len(), 33),
		_ => panic!("expected ECDSA key"),
	}
	assert_eq!(pubkey_hash.len(), 32);
}

#[test]
fn different_keypairs_produce_different_hashes() {
	let (_, _, hash1) = generate_keypair(OutputType::Schnorr).unwrap();
	let (_, _, hash2) = generate_keypair(OutputType::Schnorr).unwrap();
	assert_ne!(hash1, hash2);
}

#[test]
fn pubkey_hash_matches_address_module() {
	let (_, public_key, pubkey_hash) = generate_keypair(OutputType::Schnorr).unwrap();
	let pk_bytes = match &public_key {
		WalletPublicKey::Schnorr(pk) => pk.as_slice(),
		WalletPublicKey::Ecdsa(pk) => pk.as_slice(),
	};
	let expected = blake3::hash(pk_bytes);
	assert_eq!(pubkey_hash, *expected.as_bytes());
}

#[test]
fn wallet_key_to_address_roundtrip() {
	let (_, public_key, pubkey_hash) = generate_keypair(OutputType::Schnorr).unwrap();
	let pk_bytes = match &public_key {
		WalletPublicKey::Schnorr(pk) => pk.as_slice(),
		WalletPublicKey::Ecdsa(pk) => pk.as_slice(),
	};
	let addr = Address::from_pubkey(pk_bytes, OutputType::Schnorr);
	assert_eq!(addr.hash, pubkey_hash);

	let encoded = addr.encode().unwrap();
	let decoded = Address::decode(&encoded).unwrap();
	assert_eq!(decoded.hash, pubkey_hash);
}

#[test]
fn key_store_roundtrip() {
	let tmp = TempDir::new().unwrap();
	let store = KeyStore::open(tmp.path().join("wallet.redb")).unwrap();

	let (secret, pubkey, hash) = generate_keypair(OutputType::Schnorr).unwrap();
	let key = WalletKey {
		secret_key: Some(*secret),
		public_key: Some(pubkey),
		output_type: OutputType::Schnorr,
		tracked_since: 100,
		label: "test".to_string(),
	};

	store.insert(&hash, &key).unwrap();
	let loaded = store.get(&hash).unwrap().unwrap();

	assert_eq!(loaded.secret_key, key.secret_key);
	assert_eq!(loaded.public_key, key.public_key);
	assert_eq!(loaded.output_type, key.output_type);
	assert_eq!(loaded.tracked_since, key.tracked_since);
	assert_eq!(loaded.label, key.label);
}

#[test]
fn key_store_watch_only() {
	let tmp = TempDir::new().unwrap();
	let store = KeyStore::open(tmp.path().join("wallet.redb")).unwrap();

	let hash = [0xABu8; 32];
	let key = WalletKey {
		secret_key: None,
		public_key: None,
		output_type: OutputType::Schnorr,
		tracked_since: 50,
		label: "watch".to_string(),
	};

	store.insert(&hash, &key).unwrap();
	let loaded = store.get(&hash).unwrap().unwrap();

	assert!(loaded.secret_key.is_none());
	assert!(loaded.public_key.is_none());
}

#[test]
fn key_store_get_nonexistent() {
	let tmp = TempDir::new().unwrap();
	let store = KeyStore::open(tmp.path().join("wallet.redb")).unwrap();

	let hash = [0x00u8; 32];
	assert!(store.get(&hash).unwrap().is_none());
}

#[test]
fn key_store_contains() {
	let tmp = TempDir::new().unwrap();
	let store = KeyStore::open(tmp.path().join("wallet.redb")).unwrap();

	let (secret, pubkey, hash) = generate_keypair(OutputType::Ecdsa).unwrap();
	let key = WalletKey {
		secret_key: Some(*secret),
		public_key: Some(pubkey),
		output_type: OutputType::Ecdsa,
		tracked_since: 0,
		label: String::new(),
	};

	assert!(!store.contains(&hash).unwrap());
	store.insert(&hash, &key).unwrap();
	assert!(store.contains(&hash).unwrap());
}

#[test]
fn key_store_list_all() {
	let tmp = TempDir::new().unwrap();
	let store = KeyStore::open(tmp.path().join("wallet.redb")).unwrap();

	let (s1, p1, h1) = generate_keypair(OutputType::Schnorr).unwrap();
	let (s2, p2, h2) = generate_keypair(OutputType::Ecdsa).unwrap();

	store
		.insert(
			&h1,
			&WalletKey {
				secret_key: Some(*s1),
				public_key: Some(p1),
				output_type: OutputType::Schnorr,
				tracked_since: 10,
				label: "first".into(),
			},
		)
		.unwrap();
	store
		.insert(
			&h2,
			&WalletKey {
				secret_key: Some(*s2),
				public_key: Some(p2),
				output_type: OutputType::Ecdsa,
				tracked_since: 20,
				label: "second".into(),
			},
		)
		.unwrap();

	let all = store.list_all().unwrap();
	assert_eq!(all.len(), 2);
}

#[test]
fn key_store_first_key() {
	let tmp = TempDir::new().unwrap();
	let store = KeyStore::open(tmp.path().join("wallet.redb")).unwrap();

	assert!(store.first_key().unwrap().is_none());

	let (s1, p1, h1) = generate_keypair(OutputType::Schnorr).unwrap();
	store
		.insert(
			&h1,
			&WalletKey {
				secret_key: Some(*s1),
				public_key: Some(p1),
				output_type: OutputType::Schnorr,
				tracked_since: 10,
				label: String::new(),
			},
		)
		.unwrap();

	let (hash, key) = store.first_key().unwrap().unwrap();
	assert_eq!(hash, h1);
	assert_eq!(key.tracked_since, 10);
}

#[test]
fn key_store_count_and_watch_only_count() {
	let tmp = TempDir::new().unwrap();
	let store = KeyStore::open(tmp.path().join("wallet.redb")).unwrap();

	assert_eq!(store.count().unwrap(), 0);
	assert_eq!(store.watch_only_count().unwrap(), 0);

	let (s, p, h) = generate_keypair(OutputType::Schnorr).unwrap();
	store
		.insert(
			&h,
			&WalletKey {
				secret_key: Some(*s),
				public_key: Some(p),
				output_type: OutputType::Schnorr,
				tracked_since: 0,
				label: String::new(),
			},
		)
		.unwrap();

	let h2 = [0xBBu8; 32];
	store
		.insert(
			&h2,
			&WalletKey {
				secret_key: None,
				public_key: None,
				output_type: OutputType::Schnorr,
				tracked_since: 0,
				label: String::new(),
			},
		)
		.unwrap();

	assert_eq!(store.count().unwrap(), 2);
	assert_eq!(store.watch_only_count().unwrap(), 1);
}

#[test]
fn wallet_generate_address_schnorr() {
	let tmp = TempDir::new().unwrap();
	let wallet = Wallet::open(tmp.path()).unwrap();
	let addr = wallet.generate_address(None, None, 0).unwrap();
	assert!(addr.starts_with("i0c1"));
}

#[test]
fn wallet_generate_address_ecdsa() {
	let tmp = TempDir::new().unwrap();
	let wallet = Wallet::open(tmp.path()).unwrap();
	let addr = wallet.generate_address(Some("ecdsa"), None, 0).unwrap();
	assert!(addr.starts_with("i0c1"));
}

#[test]
fn wallet_import_address() {
	let tmp = TempDir::new().unwrap();
	let wallet = Wallet::open(tmp.path()).unwrap();
	let addr = wallet.generate_address(None, None, 0).unwrap();
	let tmp2 = TempDir::new().unwrap();
	let wallet2 = Wallet::open(tmp2.path()).unwrap();
	wallet2.import_address(&addr, "imported", 50).unwrap();
	let info = wallet2.get_info(100).unwrap();
	assert_eq!(info.watch_only_keys, 1);
}

#[test]
fn wallet_validate_address() {
	let tmp = TempDir::new().unwrap();
	let wallet = Wallet::open(tmp.path()).unwrap();
	let addr = wallet.generate_address(None, None, 0).unwrap();
	let validation = wallet.validate_address(&addr).unwrap();
	assert!(validation.is_valid);
	assert!(validation.is_mine);
	assert!(!validation.is_watch_only);
}

#[test]
fn wallet_mining_address_from_flag() {
	let tmp = TempDir::new().unwrap();
	let wallet = Wallet::open(tmp.path()).unwrap();
	let addr_str = wallet.generate_address(None, None, 0).unwrap();
	let resolved = wallet.resolve_mining_address(Some(&addr_str)).unwrap();
	assert!(resolved.is_some());
}

#[test]
fn wallet_mining_address_from_first_key() {
	let tmp = TempDir::new().unwrap();
	let wallet = Wallet::open(tmp.path()).unwrap();
	assert!(wallet.resolve_mining_address(None).unwrap().is_none());
	wallet.generate_address(None, None, 0).unwrap();
	assert!(wallet.resolve_mining_address(None).unwrap().is_some());
}

#[test]
fn wallet_get_balance_empty() {
	let tmp = TempDir::new().unwrap();
	let wallet = Wallet::open(tmp.path()).unwrap();
	assert_eq!(wallet.get_balance(1, 100).unwrap(), 0);
}

// ---------------------------------------------------------------------------
// L2 fix: generate_keypair returns Zeroizing<[u8; 32]>
// ---------------------------------------------------------------------------

#[test]
fn generate_keypair_returns_zeroizing_secret() {
	// Verify generate_keypair returns a valid secret key wrapped in Zeroizing
	let (secret, pubkey, hash) = generate_keypair(OutputType::Schnorr).unwrap();

	// The Zeroizing wrapper should dereference to [u8; 32]
	assert_eq!(secret.len(), 32);
	// Secret key bytes should not be all zeros (that would be invalid)
	assert!(secret.iter().any(|&b| b != 0), "secret key should not be all zeros");

	// Public key and hash should still be valid
	match &pubkey {
		WalletPublicKey::Schnorr(pk) => assert_eq!(pk.len(), 32),
		_ => panic!("expected Schnorr key"),
	}
	assert_eq!(hash.len(), 32);
}

#[test]
fn generate_keypair_raw_returns_plain_bytes() {
	// generate_keypair_raw should unwrap the Zeroizing and return plain bytes
	let (secret, _pubkey, _hash) = generate_keypair_raw(OutputType::Ecdsa).unwrap();
	assert_eq!(secret.len(), 32);
	assert!(secret.iter().any(|&b| b != 0));
}

#[test]
fn generate_keypair_zeroizing_deref_matches_raw() {
	// Both functions should produce independent keys, but the mechanism should
	// be the same. Just verify they both produce valid non-zero keys
	let (zeroized, _, _) = generate_keypair(OutputType::Schnorr).unwrap();
	let (raw, _, _) = generate_keypair_raw(OutputType::Schnorr).unwrap();

	// Both should be 32 bytes and non-zero
	assert_eq!(zeroized.len(), 32);
	assert_eq!(raw.len(), 32);
	// They should be different keys (random generation)
	assert_ne!(*zeroized, raw, "two random keys should differ");
}
