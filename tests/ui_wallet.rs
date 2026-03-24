use i0coin::address::Address;
use i0coin::script::engine::OutputType;
use i0coin::ui::tab_wallet::{WalletSubTab, format_i0c, format_net_amount, resolve_utxo_address};

#[test]
fn format_i0c_zero() {
	assert_eq!(format_i0c(0), "0.00000000 I0C");
}

#[test]
fn format_i0c_one_coin() {
	assert_eq!(format_i0c(100_000_000), "1.00000000 I0C");
}

#[test]
fn format_i0c_fractional() {
	assert_eq!(format_i0c(123_456_789), "1.23456789 I0C");
}

#[test]
fn format_i0c_large() {
	assert_eq!(format_i0c(5_000_000_000_000), "50000.00000000 I0C");
}

#[test]
fn resolve_utxo_address_schnorr() {
	let hash = [0xABu8; 32];
	let expected = Address::new(OutputType::Schnorr.as_u8() * 2, hash).encode().unwrap();
	let result = resolve_utxo_address(&hash, OutputType::Schnorr);
	assert_eq!(result, expected);
}

#[test]
fn resolve_utxo_address_ecdsa() {
	let hash = [0xCDu8; 32];
	let expected = Address::new(OutputType::Ecdsa.as_u8() * 2, hash).encode().unwrap();
	let result = resolve_utxo_address(&hash, OutputType::Ecdsa);
	assert_eq!(result, expected);
}

#[test]
fn format_net_amount_positive() {
	let (s, _color) = format_net_amount(250_000_000);
	assert_eq!(s, "+2.50000000 I0C");
}

#[test]
fn format_net_amount_negative() {
	let (s, _color) = format_net_amount(-100_000_000);
	assert_eq!(s, "-1.00000000 I0C");
}

#[test]
fn format_net_amount_zero() {
	let (s, _color) = format_net_amount(0);
	assert_eq!(s, "+0.00000000 I0C");
}

#[test]
fn wallet_subtab_variants_are_distinct() {
	assert_ne!(WalletSubTab::Utxos, WalletSubTab::Transactions);
}
