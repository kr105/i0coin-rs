# Address Versioning (Step 9)

v2 address encoding and the consensus changes that support it. v1 addresses
(base58check, RIPEMD160(SHA256)) are unchanged. Everything here applies only
to v2

## Design Principles

Two orthogonal dimensions determine how a UTXO is spent:

- **output_type** (wire format, on the TxOut): signature algorithm.
  0=ECDSA, 1=Schnorr, 2-255=reserved
- **Script pattern** (script_pubkey content): execution semantics.
  P2PKH or P2SH, detected by pattern matching

These are independent. output_type says *how to verify signatures*. The
script pattern says *how to execute the script*. Combining them in one field
(e.g. output_type=2 for P2SH) would create a combinatorial explosion: every
new signature algorithm would need both a P2PKH entry and a P2SH entry, plus
a dispatch mechanism inside P2SH redeem scripts. Keeping them orthogonal
means adding a new algorithm is a single new output_type value that works
with both P2PKH and P2SH automatically

P2SH redeem scripts inherit the output_type of the UTXO being spent. If an
output has output_type=1 (Schnorr) and a P2SH script pattern, OP_CHECKSIG
inside the redeem script uses Schnorr verification

## Hashing

v2 uses BLAKE3 for all address hashing. No RIPEMD160 anywhere in v2

- **Pubkey hash:** BLAKE3(compressed_pubkey), 32 bytes
- **Script hash:** BLAKE3(redeem_script), 32 bytes

v1 continues using RIPEMD160(SHA256(x)) with 20-byte hashes. The RIPEMD160
dependency stays in the project for historical chain validation

## Script Patterns

v2 uses OP_BLAKE3 (0xb3) instead of OP_HASH160. The opcode name reflects
the operation: OP_HASH160 literally means "hash to 160 bits" via
RIPEMD160(SHA256). Using it for BLAKE3 would be misleading

**P2PKH v2:** 37 bytes
```
OP_DUP OP_BLAKE3 PUSH(32) <32-byte pubkey hash> OP_EQUALVERIFY OP_CHECKSIG
0x76   0xb3    0x20     <hash>                  0x88            0xac
```

**P2SH v2:** 35 bytes
```
OP_BLAKE3 PUSH(32) <32-byte script hash> OP_EQUAL
0xb3    0x20     <hash>                  0x87
```

**V1 patterns are unchanged:**

- P2PKH v1: `OP_DUP OP_HASH160 PUSH(20) <20 bytes> OP_EQUALVERIFY OP_CHECKSIG` (25 bytes)
- P2SH v1: `OP_HASH160 PUSH(20) <20 bytes> OP_EQUAL` (23 bytes)

## OP_BLAKE3

Opcode `0xb3`. Pops the top stack element, pushes BLAKE3(element) (32 bytes).
Only enabled under V2Rules. Under V1Rules 0xb3 remains NOP4 (a no-op)

This opcode is pulled forward from Phase 2 (where it was planned as a general
script opcode) because v2 addresses need it for P2PKH and P2SH pattern
matching. The opcode itself is simple -- no special modes, no key derivation,
just a hash

**Opcode assignment:** The original spec assigned OP_BLAKE3 to 0xb1, but
that byte is OP_CHECKLOCKTIMEVERIFY (BIP-65) in the existing script engine.
0xb2 is OP_CHECKSEQUENCEVERIFY (BIP-112). OP_BLAKE3 uses 0xb3 instead,
which is OP_NOP4 in v1 (unused reserved NOP). Under V1Rules 0xb3 remains
a no-op. Under V2Rules it becomes OP_BLAKE3

## P2SH v2 Detection

Pattern matching for v2 P2SH:

```
length == 35 && script[0] == 0xb3 && script[1] == 0x20 && script[34] == 0x87
```

The detection function is version-aware. Under V1Rules, only the v1 pattern
(23 bytes, OP_HASH160) matches. Under V2Rules, only the v2 pattern (35 bytes,
OP_BLAKE3) matches. A v1 P2SH output cannot be confused with a v2 P2SH
output

## P2SH v2 Execution

Current behavior (`verify.rs`): P2SH redeem script executes with hardcoded
`OutputType::Ecdsa` and `sighash_ctx: None`. This is correct for v1 where
P2SH always uses ECDSA with legacy sighash

v2 change: the redeem script inherits the UTXO's output_type and receives
the v2 sighash context. If output_type=1, OP_CHECKSIG inside the redeem
script uses Schnorr. The sighash_ctx enables v2 sighash computation

P2SH is not recursive. A redeem script that itself matches the P2SH pattern
is not re-evaluated as P2SH. Same as Bitcoin

## Cross-Version Spending

Post-fork blocks accept both v1 and v2 transactions. A v2 transaction can
spend a v1 P2SH UTXO (needed for migration). The P2SH detection must handle
both patterns depending on the UTXO being spent:

- **v1 UTXO (output_type=0, v1 tx):** detected by v1 pattern (23 bytes,
  OP_HASH160). Redeem script executes with ECDSA and legacy sighash. This
  is the existing behavior
- **v2 UTXO (any output_type, v2 tx):** detected by v2 pattern (35 bytes,
  OP_BLAKE3). Redeem script inherits output_type and v2 sighash

The version of the UTXO determines which P2SH pattern applies, not the
version of the spending transaction. This is already how the codebase works:
v1 UTXOs are validated under V1Rules and v2 UTXOs under V2Rules, regardless
of the spending tx version

## Address Encoding (bech32m)

Format: `i0c1<version><32-byte-hash><checksum>`

- **HRP:** `i0c`
- **Separator:** `1` (bech32 standard)
- **Version:** first data character (5 bits, 0-31)
- **Data:** 32 bytes (pubkey hash or script hash)
- **Checksum:** bech32m (BIP-350), not bech32 original. bech32 has a known
  weakness with witness version > 0 where inserting/deleting `q` characters
  before the checksum can produce valid encodings

### Version mapping

| Version | output_type | Script pattern | Use |
|---------|-------------|----------------|-----|
| 0       | 0           | P2PKH          | ECDSA |
| 1       | 0           | P2SH           | ECDSA rules in redeem |
| 2       | 1           | P2PKH          | Schnorr |
| 3       | 1           | P2SH           | Schnorr rules in redeem |
| 4-31    | --          | --             | Reserved |

The mapping is systematic:
- `output_type = version >> 1`
- `is_p2sh = version & 1`

Even versions are P2PKH, odd versions are P2SH. Each pair of consecutive
versions shares the same signature algorithm

### Wallet decode flow

1. Decode bech32m string, validate HRP = `i0c`
2. Extract version (first 5-bit group)
3. Extract 32-byte hash (remaining data)
4. Compute output_type and is_p2sh from version
5. Build script_pubkey:
   - P2PKH: `OP_DUP OP_BLAKE3 PUSH(32) <hash> OP_EQUALVERIFY OP_CHECKSIG`
   - P2SH: `OP_BLAKE3 PUSH(32) <hash> OP_EQUAL`
6. Create TxOut with the computed script_pubkey and output_type

### Address construction

Both functions take `OutputType` explicitly. Key format is not inferred from
length (avoids ambiguity if a future algorithm also uses 32-byte keys)

- **From pubkey:** `BLAKE3(pubkey_bytes)`, version = `output_type as u8 * 2`.
  Pubkey is 33-byte compressed for ECDSA, 32-byte x-only for Schnorr
- **From redeem script:** `BLAKE3(redeem_script)`, version = `(output_type as u8 * 2) | 1`

## Implementation

### New files

- `src/address.rs` -- Address struct, encode/decode, to_script_pubkey,
  from_pubkey, from_script. Pure encoding/decoding for wallets, no consensus
  validation

### Modified files

- `src/script/engine.rs` -- Add OP_BLAKE3 execution (V2Rules only)
- `src/script/verify.rs` -- Version-aware P2SH detection, propagate
  output_type and sighash_ctx to redeem script under V2Rules
- `src/script/opcodes.rs` -- Register OP_BLAKE3 at 0xb3 (repurposed from OP_NOP4)

### Unchanged

- All v1 code paths
- output_type semantics (still means signature algorithm)
- Wire format (no changes to transaction serialization)

## Spec Changes

This design diverges from the original spec (which defined output_type 0x02
as P2SH):

**Old spec:** output_type 0=ECDSA, 1=Schnorr, 2=P2SH. P2SH as an
output_type means adding a new signature algorithm requires a new P2PKH
output_type AND a dispatch mechanism inside P2SH (version byte in redeem
script, signature length heuristic, or dedicated opcode)

**New design:** output_type is purely the signature algorithm. P2SH is
orthogonal, detected by script pattern. Adding a new algorithm (e.g.
Ed25519 as output_type=2) automatically works for both P2PKH and P2SH with
zero additional mechanism

The `whitepaper_updates.md` entry about output_type values should be updated
to reflect this change

## Testing

### Address encoding/decoding
- Encode/decode roundtrip for each version (0-3)
- Decode with corrupted checksum (1 bit flip) -> error
- Decode with wrong HRP (`btc1...`, `i0c0...`) -> error
- Decode with invalid version (4, 31) -> error
- Decode with wrong hash length (20 bytes, 31 bytes, 33 bytes) -> error
- Decode empty string -> error
- Decode without separator `1` -> error
- Decode with characters outside bech32 charset (1, b, i, o) -> error
- Mixed case -> error (bech32 rejects mixed case)
- Encode with invalid output_type (2+) -> error
- Pinned vectors: known key -> known address (at least one per version)

### from_pubkey / from_script
- from_pubkey with 33-byte compressed pubkey -> correct hash
- from_pubkey with 32-byte x-only pubkey (Schnorr) -> correct hash
- from_script with redeem script -> correct hash
- Verify BLAKE3(pubkey) matches manual vector

### to_script_pubkey
- Version 0 -> P2PKH with OP_BLAKE3, output_type=0 (ECDSA)
- Version 1 -> P2SH with OP_BLAKE3, output_type=0 (ECDSA)
- Version 2 -> P2PKH with OP_BLAKE3, output_type=1 (Schnorr)
- Version 3 -> P2SH with OP_BLAKE3, output_type=1 (Schnorr)
- Script length correct (37 bytes P2PKH, 35 bytes P2SH)
- Generated script detected by is_p2sh correctly (true for v1/v3, false for v0/v2)

### OP_BLAKE3
- Empty input -> BLAKE3 of empty bytes (known vector)
- 1-byte input -> correct hash
- 520-byte input (MAX_PUSH_SIZE) -> correct hash
- Output always 32 bytes
- V1Rules -> NOP (no error, no stack change)
- V2Rules -> works
- Double OP_BLAKE3 (BLAKE3(BLAKE3(x))) -> correct vector

### P2SH v2 detection
- is_p2sh_v2 matches exact OP_BLAKE3 pattern (35 bytes)
- 34 bytes -> false
- 36 bytes -> false
- 35 bytes with wrong first byte -> false
- 35 bytes with wrong last byte -> false
- is_p2sh (v1) does NOT match v2 pattern and vice versa

### P2SH v2 execution
- P2SH with output_type=0: redeem OP_CHECKSIG uses ECDSA
- P2SH with output_type=1: redeem OP_CHECKSIG uses Schnorr
- P2SH v2: sighash_ctx propagated to redeem script (not None)
- P2SH v2 with non-push-only scriptSig -> error
- P2SH v2 with empty redeem script -> error (FalseReturned)
- P2SH v2 with failing redeem script -> error propagated correctly
- P2SH v1 still works exactly the same (regression)

### Edge cases
- Address with all-zero hash -> valid encoding (not consensus)
- Address with all-0xFF hash -> valid encoding
- Nested P2SH (P2SH inside P2SH) -> not supported (redeem script not re-evaluated)
