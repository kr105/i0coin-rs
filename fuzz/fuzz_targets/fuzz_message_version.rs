#![no_main]

use libfuzzer_sys::fuzz_target;

use i0coin_core::network::message_version::MessageVersion;

fuzz_target!(|data: &[u8]| {
    let _ = MessageVersion::from_bytes(data);
});
