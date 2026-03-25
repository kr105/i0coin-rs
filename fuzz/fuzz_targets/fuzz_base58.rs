#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

use i0coin_core::base58;

/// Structured input to test both raw bytes and string decoding paths
#[derive(Arbitrary, Debug)]
enum Base58Input {
	/// Encode raw bytes, then decode and verify roundtrip
	RawBytes(Vec<u8>),
	/// Decode an arbitrary string (must never panic)
	DecodeString(String),
	/// Encode with checksum, then decode and verify roundtrip
	CheckEncode { version: u8, payload: Vec<u8> },
	/// Decode a string as base58check (must never panic)
	CheckDecode(String),
}

fuzz_target!(|input: Base58Input| {
	match input {
		Base58Input::RawBytes(data) => {
			let encoded = base58::encode(&data);
			// Roundtrip: decode must recover the original bytes
			let decoded = base58::decode(&encoded).expect("roundtrip decode failed");
			assert_eq!(decoded, data);
		}
		Base58Input::DecodeString(s) => {
			// Must never panic on arbitrary input
			if let Ok(decoded) = base58::decode(&s) {
				// If decode succeeds, re-encoding must roundtrip
				let reencoded = base58::encode(&decoded);
				let redecoded = base58::decode(&reencoded).expect("re-decode failed");
				assert_eq!(redecoded, decoded);
			}
		}
		Base58Input::CheckEncode { version, payload } => {
			let encoded = base58::check_encode(version, &payload);
			// Roundtrip: check_decode must recover version and payload
			let (dec_version, dec_payload) =
				base58::check_decode(&encoded).expect("roundtrip check_decode failed");
			assert_eq!(dec_version, version);
			assert_eq!(dec_payload, payload);
		}
		Base58Input::CheckDecode(s) => {
			// Must never panic on arbitrary input
			if let Ok((version, payload)) = base58::check_decode(&s) {
				// If decode succeeds, re-encoding must roundtrip
				let reencoded = base58::check_encode(version, &payload);
				let (v2, p2) = base58::check_decode(&reencoded).expect("re-check_decode failed");
				assert_eq!(v2, version);
				assert_eq!(p2, payload);
			}
		}
	}
});
