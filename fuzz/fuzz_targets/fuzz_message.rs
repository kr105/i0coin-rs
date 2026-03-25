#![no_main]

use libfuzzer_sys::fuzz_target;

use i0coin_core::network::Message;

fuzz_target!(|data: &[u8]| {
    // Parse a network message from arbitrary bytes -- must never panic
    // This is the main network entry point: raw TCP bytes -> parsed message
    let _ = Message::from_bytes(data);
});
