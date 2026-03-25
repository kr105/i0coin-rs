#![no_main]

use std::io::Cursor;

use libfuzzer_sys::fuzz_target;

use i0coin_core::network::{decode_varint, write_varint};

fuzz_target!(|data: &[u8]| {
    // Test decoding arbitrary bytes -- must never panic
    let mut cursor = Cursor::new(data);
    if let Ok(value) = decode_varint(&mut cursor) {
        // Roundtrip: encode then decode must produce the same value
        let mut buf = Vec::new();
        write_varint(&mut buf, value);
        let mut cursor2 = Cursor::new(buf.as_slice());
        // Canonical encoding must always decode successfully
        let roundtripped = decode_varint(&mut cursor2);
        assert_eq!(roundtripped.unwrap(), value);
    }
});
