#![no_main]

use libfuzzer_sys::fuzz_target;

use i0coin_core::network::message_headers::MessageHeaders;

fuzz_target!(|data: &[u8]| {
    let _ = MessageHeaders::from_bytes(data);
});
