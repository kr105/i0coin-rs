#![no_main]

use libfuzzer_sys::fuzz_target;

use i0coin_core::types::block::Block;

fuzz_target!(|data: &[u8]| {
    // Parse a v2 block from arbitrary bytes -- must never panic
    if let Ok(block) = Block::from_v2_bytes(data) {
        // Serialization roundtrip must not panic or lose data
        let reserialized = block.to_bytes();
        let _ = Block::from_bytes(&reserialized);
    }
    let _ = Block::from_v2_bytes_and_validate(data);

    // Also test height-aware parsing with various fork heights
    let _ = Block::from_bytes_and_validate_at_height(data, 0, 100_000);
    let _ = Block::from_bytes_and_validate_at_height(data, 200_000, 100_000);
});
