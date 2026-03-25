#![no_main]

use libfuzzer_sys::fuzz_target;

use i0coin::network::message_inv::MessageInv;

fuzz_target!(|data: &[u8]| {
    let _ = MessageInv::from_bytes(data);
});
