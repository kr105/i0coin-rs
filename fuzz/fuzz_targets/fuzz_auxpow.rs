#![no_main]

use std::io::Cursor;

use libfuzzer_sys::fuzz_target;

use i0coin_core::auxpow::AuxPow;

fuzz_target!(|data: &[u8]| {
    let mut cursor = Cursor::new(data);
    let _ = AuxPow::from_cursor(&mut cursor);
});
