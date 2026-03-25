#![no_main]

use libfuzzer_sys::fuzz_target;

use i0coin_core::consensus::compact::{compact_to_target, target_to_compact, work_from_bits};

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }

    let compact = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);

    // Expand compact to target -- must never panic
    let (target, negative, overflow) = compact_to_target(compact);

    // For valid (non-negative, non-overflow) targets, roundtrip must be stable
    if !negative && !overflow {
        let recompacted = target_to_compact(target);
        let (target2, neg2, ovf2) = compact_to_target(recompacted);
        // Roundtrip target must match (compact form may differ due to
        // non-canonical inputs, but the expanded target must be identical)
        assert!(!neg2);
        assert!(!ovf2);
        assert_eq!(target, target2);
    }

    // work_from_bits must never panic for any input
    let _ = work_from_bits(compact);
});
