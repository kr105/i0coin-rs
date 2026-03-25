#![no_main]

use libfuzzer_sys::fuzz_target;

use i0coin_core::script::engine::Engine;
use i0coin_core::script::rules::{V1Rules, V2Rules};
use i0coin_core::script::verify::is_p2sh_for_rules;

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 {
        return;
    }

    // Split input into scriptSig and scriptPubKey using first byte as offset
    let split = (data[0] as usize % (data.len() - 1)) + 1;
    let script_sig = &data[1..split];
    let script_pubkey = &data[split..];

    // Exercise the full two-phase verify_script flow without signature context.
    // This covers: scriptSig execution, stack transfer, scriptPubKey execution,
    // P2SH detection, is_push_only check, and redeem script extraction

    // V1 rules
    {
        // Phase 1: scriptSig
        let mut engine = Engine::<V1Rules>::new(script_sig);
        if let Ok(sig_stack) = engine.execute() {
            let p2sh_stack = sig_stack.clone();

            // Phase 2: scriptPubKey with carried stack
            let mut engine = Engine::<V1Rules>::with_stack(script_pubkey, sig_stack);
            let _ = engine.execute();

            // Phase 3: P2SH detection (exercises the pattern matcher)
            if is_p2sh_for_rules::<V1Rules>(script_pubkey)
                && let Some(redeem_script) = p2sh_stack.last()
            {
                let remaining: Vec<Vec<u8>> = p2sh_stack[..p2sh_stack.len() - 1].to_vec();
                let mut engine = Engine::<V1Rules>::with_stack(redeem_script, remaining);
                let _ = engine.execute();
            }
        }
    }

    // V2 rules
    {
        let mut engine = Engine::<V2Rules>::new(script_sig);
        if let Ok(sig_stack) = engine.execute() {
            let p2sh_stack = sig_stack.clone();

            let mut engine = Engine::<V2Rules>::with_stack(script_pubkey, sig_stack);
            let _ = engine.execute();

            if is_p2sh_for_rules::<V2Rules>(script_pubkey)
                && let Some(redeem_script) = p2sh_stack.last()
            {
                let remaining: Vec<Vec<u8>> = p2sh_stack[..p2sh_stack.len() - 1].to_vec();
                let mut engine = Engine::<V2Rules>::with_stack(redeem_script, remaining);
                let _ = engine.execute();
            }
        }
    }
});
