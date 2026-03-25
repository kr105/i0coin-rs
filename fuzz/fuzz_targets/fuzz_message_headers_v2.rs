#![no_main]

use libfuzzer_sys::fuzz_target;

use i0coin_core::network::message_headers_v2::MessageHeadersV2;

fuzz_target!(|data: &[u8]| {
    let _ = MessageHeadersV2::from_bytes(data);
});
