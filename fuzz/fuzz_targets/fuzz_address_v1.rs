#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

use i0coin_core::address::Address;
use i0coin_core::base58;

/// Structured input to exercise v1 address paths
#[derive(Arbitrary, Debug)]
enum AddressV1Input {
	/// Decode an arbitrary string as v1 address (must never panic)
	DecodeString(String),
	/// Construct from a 20-byte hash, encode, and verify roundtrip
	P2pkhRoundtrip([u8; 20]),
	/// Construct P2SH from a 20-byte hash, encode, and verify roundtrip
	P2shRoundtrip([u8; 20]),
	/// WIF roundtrip: encode a secret key, decode, verify
	WifRoundtrip { secret: [u8; 32], compressed: bool },
	/// Decode arbitrary string as WIF (must never panic)
	WifDecodeString(String),
}

fuzz_target!(|input: AddressV1Input| {
	match input {
		AddressV1Input::DecodeString(s) => {
			// Must never panic on arbitrary input
			if let Ok(addr) = Address::decode_v1(&s) {
				// If decode succeeds, re-encoding must roundtrip
				if let Some(encoded) = addr.encode_v1() {
					let decoded = Address::decode_v1(&encoded).expect("roundtrip decode_v1 failed");
					assert_eq!(decoded.version(), addr.version());
					assert_eq!(decoded.hash(), addr.hash());
				}
			}
		}
		AddressV1Input::P2pkhRoundtrip(hash) => {
			let addr = Address::from_v1_pubkey_hash(&hash);
			let encoded = addr.encode_v1().expect("P2PKH encode_v1 should succeed");
			let decoded = Address::decode_v1(&encoded).expect("P2PKH roundtrip failed");
			assert_eq!(decoded.version(), 0);
			assert_eq!(&decoded.hash()[..20], &hash);
		}
		AddressV1Input::P2shRoundtrip(hash) => {
			let addr = Address::from_v1_script_hash(&hash);
			let encoded = addr.encode_v1().expect("P2SH encode_v1 should succeed");
			let decoded = Address::decode_v1(&encoded).expect("P2SH roundtrip failed");
			assert_eq!(decoded.version(), 1);
			assert_eq!(&decoded.hash()[..20], &hash);
		}
		AddressV1Input::WifRoundtrip { secret, compressed } => {
			let wif = base58::wif_encode(&secret, compressed);
			let (dec_secret, dec_compressed) =
				base58::wif_decode(&wif).expect("WIF roundtrip failed");
			assert_eq!(dec_secret, secret);
			assert_eq!(dec_compressed, compressed);
		}
		AddressV1Input::WifDecodeString(s) => {
			// Must never panic on arbitrary input
			if let Ok((secret, compressed)) = base58::wif_decode(&s) {
				let reencoded = base58::wif_encode(&secret, compressed);
				let (s2, c2) = base58::wif_decode(&reencoded).expect("WIF re-decode failed");
				assert_eq!(s2, secret);
				assert_eq!(c2, compressed);
			}
		}
	}
});
