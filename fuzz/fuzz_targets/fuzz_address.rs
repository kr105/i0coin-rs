#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

use i0coin_core::address::Address;

/// Structured input to avoid wasting cycles on non-UTF-8 bytes
#[derive(Arbitrary, Debug)]
struct AddressInput {
    s: String,
}

fuzz_target!(|input: AddressInput| {
    if let Ok(addr) = Address::decode(&input.s) {
        // If decoding succeeds, re-encoding must not panic
        if let Ok(encoded) = addr.encode() {
            // Roundtrip: re-decode the encoded address
            let _ = Address::decode(&encoded);
        }
    }
});
