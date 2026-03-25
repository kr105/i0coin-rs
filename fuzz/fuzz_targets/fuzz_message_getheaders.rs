#![no_main]

use libfuzzer_sys::fuzz_target;

use i0coin_core::network::message_getheaders::MessageGetHeaders;

fuzz_target!(|data: &[u8]| {
    if let Ok(msg) = MessageGetHeaders::from_bytes(data) {
        // Serialization roundtrip must not panic
        let reserialized = msg.to_bytes();
        let _ = MessageGetHeaders::from_bytes(&reserialized);
    }
});
