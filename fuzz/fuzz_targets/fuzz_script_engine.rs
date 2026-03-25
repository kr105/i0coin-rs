#![no_main]

use libfuzzer_sys::fuzz_target;

use i0coin_core::script::engine::Engine;
use i0coin_core::script::rules::{V1Rules, V2Rules};

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }

    // Use the first byte as a split point to create scriptSig + scriptPubKey
    // This exercises the two-phase execution path where scriptSig builds the
    // stack and scriptPubKey consumes it
    let split = data[0] as usize % data.len();
    let (script_sig, script_pubkey) = data.split_at(split);

    // Phase 1: Execute scriptSig to build the stack
    let mut engine_v1 = Engine::<V1Rules>::new(script_sig);
    if let Ok(stack) = engine_v1.execute() {
        // Phase 2: Execute scriptPubKey with the resulting stack
        let mut engine_v1 = Engine::<V1Rules>::with_stack(script_pubkey, stack);
        let _ = engine_v1.execute();
    }

    let mut engine_v2 = Engine::<V2Rules>::new(script_sig);
    if let Ok(stack) = engine_v2.execute() {
        let mut engine_v2 = Engine::<V2Rules>::with_stack(script_pubkey, stack);
        let _ = engine_v2.execute();
    }

    // Also test single-script execution for opcodes that don't need stack setup
    let mut engine_v1 = Engine::<V1Rules>::new(data);
    let _ = engine_v1.execute();

    let mut engine_v2 = Engine::<V2Rules>::new(data);
    let _ = engine_v2.execute();
});
