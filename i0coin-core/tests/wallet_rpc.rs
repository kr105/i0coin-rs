// Tests use unwrap for brevity since panics are the intended failure mode
#![allow(clippy::unwrap_used)]

use i0coin_core::address::Address;
use i0coin_core::wallet::Wallet;
use tempfile::TempDir;

#[test]
fn getnewaddress_returns_valid_bech32m() {
	let tmp = TempDir::new().unwrap();
	let wallet = Wallet::open(tmp.path()).unwrap();
	let addr_str = wallet.generate_address(None, None, 0).unwrap();
	assert!(addr_str.starts_with("i0c1"));
	let addr = Address::decode(&addr_str).unwrap();
	assert_eq!(addr.encode().unwrap(), addr_str);
}

#[test]
fn getnewaddress_ecdsa_type() {
	let tmp = TempDir::new().unwrap();
	let wallet = Wallet::open(tmp.path()).unwrap();
	let addr_str = wallet.generate_address(Some("ecdsa"), None, 0).unwrap();
	let addr = Address::decode(&addr_str).unwrap();
	assert_eq!(addr.version, 0);
}

#[test]
fn getnewaddress_invalid_type_errors() {
	let tmp = TempDir::new().unwrap();
	let wallet = Wallet::open(tmp.path()).unwrap();
	assert!(wallet.generate_address(Some("taproot"), None, 0).is_err());
}

#[test]
fn getbalance_empty_wallet() {
	let tmp = TempDir::new().unwrap();
	let wallet = Wallet::open(tmp.path()).unwrap();
	assert_eq!(wallet.get_balance(1, 100).unwrap(), 0);
}

#[test]
fn getwalletinfo_counts() {
	let tmp = TempDir::new().unwrap();
	let wallet = Wallet::open(tmp.path()).unwrap();
	wallet.generate_address(None, None, 0).unwrap();
	wallet.generate_address(None, None, 0).unwrap();
	let addr = wallet.generate_address(None, None, 0).unwrap();

	let tmp2 = TempDir::new().unwrap();
	let wallet2 = Wallet::open(tmp2.path()).unwrap();
	wallet2.import_address(&addr, "watch", 0).unwrap();

	let info = wallet.get_info(100).unwrap();
	assert_eq!(info.total_keys, 3);
	assert_eq!(info.watch_only_keys, 0);

	let info2 = wallet2.get_info(100).unwrap();
	assert_eq!(info2.total_keys, 1);
	assert_eq!(info2.watch_only_keys, 1);
}

#[test]
fn validateaddress_own_key() {
	let tmp = TempDir::new().unwrap();
	let wallet = Wallet::open(tmp.path()).unwrap();
	let addr = wallet.generate_address(None, None, 0).unwrap();
	let v = wallet.validate_address(&addr).unwrap();
	assert!(v.is_valid);
	assert!(v.is_mine);
	assert!(!v.is_watch_only);
}

#[test]
fn validateaddress_unknown() {
	let tmp = TempDir::new().unwrap();
	let wallet = Wallet::open(tmp.path()).unwrap();
	let tmp2 = TempDir::new().unwrap();
	let other = Wallet::open(tmp2.path()).unwrap();
	let addr = other.generate_address(None, None, 0).unwrap();
	let v = wallet.validate_address(&addr).unwrap();
	assert!(v.is_valid);
	assert!(!v.is_mine);
}

#[test]
fn validateaddress_invalid_string() {
	let tmp = TempDir::new().unwrap();
	let wallet = Wallet::open(tmp.path()).unwrap();
	let v = wallet.validate_address("not_an_address").unwrap();
	assert!(!v.is_valid);
}

#[test]
fn importaddress_then_validate_watch_only() {
	let tmp = TempDir::new().unwrap();
	let wallet = Wallet::open(tmp.path()).unwrap();
	let tmp2 = TempDir::new().unwrap();
	let other = Wallet::open(tmp2.path()).unwrap();
	let addr = other.generate_address(None, None, 0).unwrap();
	wallet.import_address(&addr, "imported", 50).unwrap();
	let v = wallet.validate_address(&addr).unwrap();
	assert!(v.is_valid);
	assert!(v.is_mine);
	assert!(v.is_watch_only);
}

#[test]
fn importaddress_p2sh_rejected() {
	let tmp = TempDir::new().unwrap();
	let wallet = Wallet::open(tmp.path()).unwrap();
	let addr = Address {
		version: 1,
		hash: [0xAA; 32],
	};
	let encoded = addr.encode().unwrap();
	assert!(wallet.import_address(&encoded, "p2sh", 0).is_err());
}
