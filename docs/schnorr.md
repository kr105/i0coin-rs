# Schnorr Signatures (i0coin v2)

## Overview

i0coin v2 supports two signature algorithms: the existing ECDSA (secp256k1) and BIP-340
Schnorr. Both are used within the same script system. The algorithm is selected per
input based on the `output_type` field of the UTXO being spent, not by inspecting the
key or signature bytes.

Schnorr is available only in v2 transactions. V1 transactions always use ECDSA with
legacy double-SHA256 sighash regardless of any field values.

## Signature Format

Schnorr signatures in scriptSig are always exactly 65 bytes:

| Offset | Size     | Field      | Notes                          |
|--------|----------|------------|--------------------------------|
| 0      | 32 bytes | R          | x-coordinate of nonce point    |
| 32     | 32 bytes | s          | scalar                         |
| 64     | 1 byte   | hash_type  | sighash type, see table below  |

There is no DER encoding. There is no length prefix on R or s. The hash_type byte is
always present; there is no implicit default value.

An empty signature (0 bytes) is valid as a script element and causes OP_CHECKSIG to
push false without attempting verification. This matches the ECDSA no-op behavior.

## Public Key Format

Schnorr public keys are 32 bytes: the x-coordinate only (BIP-340 x-only format). The
y-coordinate is implicitly the one with even parity. This differs from ECDSA compressed
keys, which are 33 bytes with a 0x02 or 0x03 parity prefix.

Content validity (whether the x-coordinate corresponds to a point on secp256k1) is
checked during signature verification, not during encoding validation.

## Verification Algorithm

Standard BIP-340 verification over secp256k1:

1. Parse R (bytes 0-31) and s (bytes 32-63) from the 64-byte signature
2. Lift the public key P from its 32-byte x-only encoding (even y parity)
3. Compute the challenge scalar:
   `e = int(tagged_hash("BIP0340/challenge", bytes(R) || bytes(P) || message)) mod n`
4. Compute R' = s*G - e*P
5. Verification succeeds if and only if R'.y is even and R'.x == R

The tagged hashes inside the BIP-340 challenge computation use SHA-256, as specified by
BIP-340. This does not change in i0coin.

The `message` input to BIP-340 is the 32-byte sighash digest (see Sighash section
below). Because the sighash digest is already a hash, it is fed directly into the BIP-340
challenge tagged hash without additional hashing. Using `verify` instead of
`verify_prehash` would SHA-256 the digest a second time before the challenge computation,
producing wrong results.

## Dispatch by output_type

The script engine reads `output_type` from the UTXO being spent and selects the
signature algorithm accordingly:

| output_type | Algorithm | Pubkey format                  | Sig format          |
|-------------|-----------|--------------------------------|---------------------|
| 0           | ECDSA     | 33 bytes (compressed) or 65 bytes (uncompressed) | DER + hash_type |
| 1           | Schnorr   | 32 bytes (x-only)              | 64 bytes + hash_type |
| 2-255       | Error     | --                             | --                  |

output_type 2 and above are reserved and cause script execution to fail immediately.

The dispatch is done on `output_type`, not on pubkey length. This avoids ambiguity if
a future algorithm also uses 32-byte keys.

## Sighash

Both ECDSA (output_type 0) and Schnorr (output_type 1) in v2 transactions use the
same sighash v2 algorithm. The preimage construction and BLAKE3 digest are identical;
only the signature verification step differs.

V1 transactions always use the legacy sighash (double-SHA256 over the serialized
transaction) regardless of output_type.

Valid hash_type values (shared between ECDSA and Schnorr):

| Value  | Name                | Meaning                                              |
|--------|---------------------|------------------------------------------------------|
| `0x01` | ALL                 | Signs all inputs and all outputs                     |
| `0x02` | NONE                | Signs all inputs, no outputs                         |
| `0x03` | SINGLE              | Signs all inputs and the output at the same index    |
| `0x81` | ALL\|ANYONECANPAY   | Signs current input only and all outputs             |
| `0x82` | NONE\|ANYONECANPAY  | Signs current input only, no outputs                 |
| `0x83` | SINGLE\|ANYONECANPAY| Signs current input only and the matching output     |

Any other hash_type byte is invalid and causes a script encoding error.

V2 OP_CHECKSIG does not call find_and_delete on the script_code. Sighash v2 commits to
the script_code explicitly, so signature malleability via code removal is not possible.
OP_CODESEPARATOR is invalid in v2 scripts.

## OP_CHECKMULTISIG

OP_CHECKMULTISIG and OP_CHECKMULTISIGVERIFY are rejected for output_type 1. Attempting
either opcode when output_type is 1 fails immediately with a disabled opcode error.

Schnorr multisig is achieved via key aggregation (MuSig2) or introspection scripts, not
via the legacy m-of-n multisig opcode.

OP_CHECKMULTISIG continues to function normally for output_type 0 (ECDSA).

## Encoding Rules

**Signature encoding:**
- Empty (0 bytes): valid, treated as no-op in OP_CHECKSIG (pushes false)
- Non-empty: must be exactly 65 bytes
- Byte 64 (hash_type) must be one of the 6 valid values listed above
- Any other length is an encoding error
- There is no low-s requirement for Schnorr

**Public key encoding:**
- Must be exactly 32 bytes
- No prefix byte
- 0 bytes, 33 bytes, or any other length is an encoding error
- An empty pubkey paired with a non-empty signature is an encoding error

## Batch Verification (planned)

Block validators will collect all Schnorr (sig, pubkey, sighash) triples from a block
and verify them in a single batch call rather than one call per input. The batch verifier
returns success if all entries are valid, or the index of a failing entry on error.

The initial implementation will be naive sequential verification: each entry verified
individually in order, with the index of the first failure returned. This produces
deterministic error indices.

A future optimized implementation can use randomized linear combination (with bisection
fallback to identify the failing entry) to verify large batches faster. The interface
is the same either way; callers do not change

## Differences from Bitcoin Taproot

i0coin Schnorr is not taproot. The key differences:

- **Sighash digest:** i0coin uses BLAKE3; taproot uses SHA-256 (BIP-341 tagged hash)
- **hash_type:** Always explicitly present as the 65th byte; taproot allows omitting
  `0x00` (SIGHASH_DEFAULT) for a 64-byte signature
- **Dispatch:** i0coin selects Schnorr via output_type on the UTXO; taproot uses
  witness version and output script structure
- **No witness:** i0coin does not use the segwit/witness transaction format; signatures
  remain in scriptSig
- **No tapscript:** i0coin has no MAST, taptree, or tapscript; scripts are plain
  stack-based scripts with the existing opcode set
- **BIP-340 internals unchanged:** The curve (secp256k1), the tagged hashes inside
  the challenge computation (SHA-256), and the verification equation are identical
  to BIP-340
