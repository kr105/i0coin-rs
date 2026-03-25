#![no_main]

use libfuzzer_sys::fuzz_target;

use i0coin_core::types::transaction::Transaction;

fuzz_target!(|data: &[u8]| {
    // Parse a v1 transaction from arbitrary bytes -- must never panic
    if let Ok(tx) = Transaction::from_bytes(data) {
        // If parsing succeeds, serialization roundtrip must not panic
        let reserialized = tx.to_bytes();
        // Roundtrip: re-parse the serialized bytes
        let _ = Transaction::from_bytes(&reserialized);
    }
});
