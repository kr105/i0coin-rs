# ECDSA Canonicalization (Step 8)

V2 consensus rules for ECDSA signature validation. These rules are enforced at
the script engine level for all v2 transactions. V1 transactions are unaffected

## Rules

### Strict DER (BIP-66)

Every non-empty ECDSA signature must follow strict DER encoding:

- Outer SEQUENCE tag (0x30) with correct total length
- R and S are INTEGER (0x02) with correct individual lengths
- No extra leading zeros (0x00 prefix only when the high bit is set)
- No negative values (high bit set without 0x00 prefix)
- No trailing garbage after S
- Total signature length 9-73 bytes (including hashtype)
- Last byte must be a valid hashtype (0x01-0x03, 0x81-0x83)

The existing `check_signature_encoding()` in `src/script/signature.rs` implements
this. Currently not called in the consensus path -- this step wires it up for v2

### Low-S (BIP-146)

The S value must be <= secp256k1 curve order / 2:

```
half_order = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0
```

Signatures with S > half_order are rejected at consensus level. V1 handles this
differently: `verify_ecdsa()` silently normalizes high-S via `normalize_s()`
before verification. V2 rejects before verification

The existing `check_low_s()` in `src/script/signature.rs` implements this.
Currently not called in the consensus path -- this step wires it up for v2

### NULLFAIL (BIP-146)

If a signature check operation (`OP_CHECKSIG`, `OP_CHECKSIGVERIFY`,
`OP_CHECKMULTISIG`, `OP_CHECKMULTISIGVERIFY`) produces a false result, **every
signature element** that was consumed from the stack must be the empty byte
vector. This applies to all signatures in the input vector -- not just the ones
the verification loop happened to reach before breaking. A non-empty signature
in a failed signature check is a consensus error

This prevents third-party malleability where an attacker replaces a valid
signature with a different invalid signature. With NULLFAIL, the only way to
"fail" a signature check is with an explicitly empty signature

### NULLDUMMY (BIP-147)

The dummy element consumed by `OP_CHECKMULTISIG` (Bitcoin's historical
off-by-one bug) must be the empty byte vector. A non-empty dummy is a
consensus error in v2

This closes a minor malleability vector where miners could replace the dummy
with arbitrary data

## Architecture: Compile-Time Rule Dispatch

### Problem

The script engine needs to enforce different validation rules for v1 and v2
transactions. The existing `ConsensusProfile` uses trait objects
(`Box<dyn ScriptConfig>`) for version dispatch, but individual rules within
the engine should not rely on runtime flags

### Solution: `ScriptRules` trait with associated constants

```rust
pub trait ScriptRules {
    const STRICT_DER: bool;
    const LOW_S: bool;
    const NULLFAIL: bool;
    const NULLDUMMY: bool;
}
```

**Invariant:** `LOW_S` must only be `true` when `STRICT_DER` is also `true`.
`check_low_s()` indexes into the DER structure without bounds checking,
relying on `check_signature_encoding()` having validated the structure first.
This is enforced with per-implementation const assertions:

```rust
const _: () = assert!(!V1Rules::LOW_S || V1Rules::STRICT_DER);
const _: () = assert!(!V2Rules::LOW_S || V2Rules::STRICT_DER);
```

These fire at compile time. A trait-level constraint is not possible (Rust
has no syntax for constraining relationships between associated consts),
but per-implementation asserts cover all cases since we only have two
implementations. The invariant is also documented on the trait and in
`check_low_s()`

Two zero-sized marker types implement this trait:

- `V1Rules` -- all `false` (permissive, pre-fork compatibility)
- `V2Rules` -- all `true` (strict, post-fork consensus)

`Engine<R: ScriptRules>` is monomorphized by the compiler into two
specialized versions. Rule checks like `if R::STRICT_DER { ... }` compile
to unconditional code in each version -- no branching, no runtime cost

### Containment

The generic does not leak beyond `verify_script`. Each `ScriptConfig`
implementation constructs the appropriate engine internally:

```
ConsensusProfile
  -> Box<dyn ScriptConfig>       (trait object, runtime dispatch)
      -> V1ScriptConfig::verify_script()
          -> Engine<V1Rules>     (compile-time, all checks off)
      -> V2ScriptConfig::verify_script()
          -> Engine<V2Rules>     (compile-time, all checks on)
```

`ConsensusProfile`, the chainstate layer, and everything above remain
completely unaware of `ScriptRules`. The generic is an implementation
detail of the script engine

### Why not runtime flags?

This project favors compile-time guarantees over runtime checks. Associated
constants let the compiler eliminate dead branches entirely. There is no
`ScriptFlags` bitfield to misconfigure, no default value to get wrong, and
no way to accidentally mix v1 and v2 rules. The cost is two monomorphized
copies of the engine, which is negligible

### Extending for Phase 2

Phase 2 adds ~10 more rules (CLEANSTACK, SIGPUSHONLY, MINIMALDATA, new
opcode sets, density limits, etc). Each becomes a new associated constant
on `ScriptRules`. The pattern scales linearly -- one const per rule, zero
runtime overhead per rule

## Engine integration

### Empty signature handling

Empty signatures bypass DER and low-S checks entirely. This is correct:
an empty signature is the canonical way to express "I'm not signing" and
is the required sentinel for NULLFAIL. The existing empty-sig short-circuit
in `op_checksig()` (before dispatching to `checksig_ecdsa`) and in the
`op_checkmultisig` loop (before verification) remain unchanged

### checksig_ecdsa()

Before computing the sighash (sig is guaranteed non-empty at this point):

1. If `R::STRICT_DER`: call `check_signature_encoding(sig)` -- rejects
   non-canonical DER
2. If `R::LOW_S`: call `check_low_s(sig)` -- rejects high-S (safe because
   STRICT_DER validated the structure first; see invariant above)

These run before sighash computation. A rejected signature never reaches
`verify_ecdsa()`.

Note: `verify_ecdsa()` itself still uses `parse_der_lenient()` and
`normalize_s()` internally. For v2 this is harmless -- if strict DER
and low-S checks passed, the lenient parser produces the same result
and `normalize_s()` is a no-op. We do not fork `verify_ecdsa()` into
v1/v2 variants; the pre-verification checks are sufficient

### push_checksig_result() / NULLFAIL for checksig

NULLFAIL is checked in `push_checksig_result()`. When `valid` is false:

- If `R::NULLFAIL`: return `ScriptError::NullFailViolation`

No empty-sig guard is needed here. The empty-sig short-circuit in
`op_checksig()` returns before dispatching to `checksig_ecdsa()` or
`checksig_schnorr()`, so any signature reaching `push_checksig_result`
with `valid=false` is guaranteed non-empty. The NULLFAIL check fires
unconditionally on verification failure.

**Precedence over VERIFY errors:** For `OP_CHECKSIGVERIFY`, the existing
code returns `CheckSigFailed` when `valid=false` and `verify=true`. With
NULLFAIL active, `NullFailViolation` fires first (before the verify branch),
matching Bitcoin Core's behavior where NULLFAIL takes priority. Tests for
CHECKSIGVERIFY with a non-empty failing signature should expect
`NullFailViolation`, not `CheckSigFailed`. Same applies to
`OP_CHECKMULTISIGVERIFY` -- `NullFailViolation` over `CheckMultiSigFailed`

**Applies to both ECDSA and Schnorr.** `push_checksig_result` is the shared
result handler called from both `checksig_ecdsa()` and `checksig_schnorr()`.
While BIP-146 was written for ECDSA, NULLFAIL applies to all signature types
in v2 -- the malleability concern (non-empty failing signatures) is the same
regardless of signature scheme. Strict DER and Low-S are ECDSA-specific
concepts and remain in `checksig_ecdsa()` only; Schnorr already validates
encoding strictly via `check_schnorr_signature_encoding()`

Note: `op_checksig(verify=true)` with an empty sig returns `CheckSigFailed`
directly (engine.rs:757-758). This is correct -- NULLFAIL is satisfied (the
sig is empty), and CHECKSIGVERIFY's "must be true" semantics produce the
right error

### op_checkmultisig() / op_checkmultisigverify()

**NULLDUMMY check** (before verification loop):
- If `R::NULLDUMMY`: the dummy element must be empty. A non-empty dummy
  returns `NullDummyViolation`

**DER and low-S checks** (inside the verification loop):
- The multisig loop does not call `checksig_ecdsa()` -- it inlines sighash
  computation and calls `verify_ecdsa()` directly. The DER and low-S checks
  must be added inline in the loop, before the `verify_ecdsa()` call, for
  each non-empty signature. They return `InvalidSignatureEncoding` (same
  error as in the checksig path -- the signature itself is malformed,
  distinct from a multisig verification failure)

**NULLFAIL check** (after the multisig result is determined):
- If `R::NULLFAIL` and the result is false: check **every signature element**
  that was popped from the stack (the entire `sigs` vector), not just the
  ones the loop iterated over. Any non-empty signature returns
  `NullFailViolation`. This catches signatures the loop never reached due
  to early `break` on an empty sig or exhausted keys

### New ScriptError variants

- `NullFailViolation` -- non-empty signature failed verification (NULLFAIL)
- `NullDummyViolation` -- non-empty dummy in checkmultisig (NULLDUMMY)

## V1 behavior preservation

V1Rules has all constants set to `false`. The v1 engine path is identical
to current behavior:

- `parse_der_lenient()` handles non-strict DER (OpenSSL compatibility)
- `normalize_s()` silently fixes high-S signatures
- Failed checksig pushes false regardless of signature content
- Non-empty checkmultisig dummy is accepted

No existing v1 test should change runtime behavior. The only change to
existing test files is mechanical: adding the `V1Rules` type parameter
to `Engine` construction sites (see files table below)

## Files to create or modify

| File | Status | Change |
|---|---|---|
| `src/script/rules.rs` | Create | `ScriptRules` trait, `V1Rules`, `V2Rules` |
| `src/script/mod.rs` | Modify | Add `pub mod rules`, add `NullFailViolation` and `NullDummyViolation` to `ScriptError` |
| `src/script/engine.rs` | Modify | `Engine<R: ScriptRules>`, wire up DER/low-S/NULLFAIL/NULLDUMMY checks |
| `src/script/verify.rs` | Modify | Make `verify_script` generic: `verify_script<R: ScriptRules>(...)`. Add optional `output_type` and `sighash_ctx` parameters for v2 callers (v1 callers pass `OutputType::Ecdsa` and `None` as today). V1ScriptConfig calls `verify_script::<V1Rules>`, V2ScriptConfig calls `verify_script::<V2Rules>` with the UTXO's output type and a pre-built sighash context |
| `src/consensus/v1/script_config.rs` | Modify | Call verify with `V1Rules` explicitly |
| `src/consensus/v2/script_config.rs` | Create | `V2ScriptConfig` calling verify with `V2Rules`. Note: the current `verify_script` hardcodes `OutputType::Ecdsa` -- the v2 version must accept the output type from the UTXO being spent (needed for Schnorr dispatch). This is new plumbing, not just a generic parameter change |
| `tests/script_engine.rs` | Modify | Update 100 `Engine::new`/`with_*` call sites to specify `V1Rules` type parameter |
| `tests/script_schnorr.rs` | Modify | Update 12 `Engine::with_*` call sites to specify type parameter (V1Rules or V2Rules as appropriate) |
| `tests/script_ecdsa_canon.rs` | Create | All tests for this step |
