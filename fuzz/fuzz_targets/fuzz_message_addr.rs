#![no_main]

use libfuzzer_sys::fuzz_target;

use i0coin_core::network::message_addr::MessageAddr;

fuzz_target!(|data: &[u8]| {
    let _ = MessageAddr::from_bytes(data);
});
