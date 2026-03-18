# i0coin Sighash V2

## Overview

Sighash v2 is the signature hashing algorithm used for all i0coin v2 transactions. It replaces the legacy double-SHA256 sighash used in v1.

The algorithm is BIP-143 style: instead of re-serializing the full transaction for each input, it constructs a fixed preimage from sub-hashes that are computed once per transaction and reused across all inputs.

Changes relative to BIP-143:
- All hashing uses BLAKE3, not double-SHA256
- Fork ID is a dedicated 4-byte field in the preimage, not embedded in the hash type byte
- `hash_utxos` commits to all spent UTXO values and scriptPubKeys (hardware wallet protection)
- `hash_data_inputs` commits to all data input outpoints (introspection commitment)
- Three fee cap fields (`max_fee_cpu`, `max_fee_storage`, `max_fee_bandwidth`) and `priority_fee_rate` are committed
- SIGHASH_SINGLE with `input_idx >= outputs.len()` is an error, not a silent fallback
- `OP_CODESEPARATOR` is invalid in v2 scripts; subscript splitting does not apply

The v1 sighash algorithm is frozen and unmodified. V2 transactions always use v2 sighash.

---

## Preimage Layout

The sighash digest is `BLAKE3(preimage)` where `preimage` is the concatenation of the following fields in order. All integer fields are little-endian.

| # | Field | Type | Size | Description |
|---|-------|------|------|-------------|
| 1 | version | i32 | 4 bytes | Transaction version |
| 2 | fork_id | u32 | 4 bytes | `0x49304332` ("I0C2" in ASCII), replay protection |
| 3 | hash_prevouts | bytes | 32 bytes | BLAKE3 of all input outpoints; zeros if ANYONECANPAY |
| 4 | hash_sequence | bytes | 32 bytes | BLAKE3 of all input sequence numbers; zeros if ANYONECANPAY, NONE, or SINGLE |
| 5 | hash_utxos | bytes | 32 bytes | BLAKE3 of all spent UTXOs; zeros if ANYONECANPAY |
| 6 | hash_data_inputs | bytes | 32 bytes | BLAKE3 of all data input outpoints; zeros if no data inputs |
| 7 | outpoint | bytes | 36 bytes | Outpoint of the input being signed: txid (32 bytes) + vout (4 LE) |
| 8 | script_code | bytes | varint + N bytes | Script being evaluated (varint length prefix followed by script bytes) |
| 9 | value | i64 | 8 bytes | Value in satoshis of the UTXO being spent |
| 10 | sequence | u32 | 4 bytes | Sequence number of the input being signed |
| 11 | hash_outputs | bytes | 32 bytes | BLAKE3 of outputs; depends on sighash type (see below) |
| 12 | max_fee_cpu | u32 | 4 bytes | Fee cap: CPU dimension |
| 13 | max_fee_storage | u32 | 4 bytes | Fee cap: storage dimension |
| 14 | max_fee_bandwidth | u32 | 4 bytes | Fee cap: bandwidth dimension |
| 15 | priority_fee_rate | u32 | 4 bytes | Tip rate for mempool ordering |
| 16 | locktime | u32 | 4 bytes | Transaction locktime |
| 17 | hash_type | u8 | 1 byte | Sighash type byte |

Total size excluding script_code: 237 bytes + varint(len(script_code)) + len(script_code).

---

## Sub-hash Computation

### hash_prevouts

BLAKE3 of the concatenation of all input outpoints:

```
for each input in vin:
    txid (32 bytes, raw hash) || vout (u32, 4 LE)
```

Set to 32 zero bytes when ANYONECANPAY is set.

### hash_sequence

BLAKE3 of the concatenation of all input sequence numbers:

```
for each input in vin:
    sequence (u32, 4 LE)
```

Set to 32 zero bytes when ANYONECANPAY, SIGHASH_NONE, or SIGHASH_SINGLE is set. NONE and SINGLE allow other participants to modify outputs, which means the transaction's finality semantics are intentionally open; committing to sequence numbers would over-constrain it.

### hash_utxos

BLAKE3 of the concatenation of all spent UTXOs:

```
for each UTXO in spent_utxos (same order as vin):
    value (i64, 8 LE) || varint(len(scriptPubKey)) || scriptPubKey
```

`output_type` is not included because spent UTXOs may come from V1 transactions, which have no `output_type` field. The script content already encodes the spending type. This field allows a signing device to verify the total input value and compute the real fee without trusting the host.

Set to 32 zero bytes when ANYONECANPAY is set.

### hash_data_inputs

BLAKE3 of the concatenation of all data input outpoints:

```
for each outpoint in data_inputs:
    txid (32 bytes, raw hash) || vout (u32, 4 LE)
```

Set to 32 zero bytes when `data_inputs` is empty.

This field is never zeroed by sighash type flags. Data inputs are read by introspection opcodes, so allowing them to change after signing would let an attacker substitute different data inputs and alter what the script sees.

### hash_outputs

Depends on the sighash type base value:

- **SIGHASH_ALL (0x01):** BLAKE3 of all outputs concatenated:
  ```
  for each output in vout:
      value (i64, 8 LE) || output_type (u8, 1) || varint(len(scriptPubKey)) || scriptPubKey
  ```
- **SIGHASH_SINGLE (0x03):** BLAKE3 of the single output at `input_idx`, using the same per-output format as ALL. Returns an error if `input_idx >= len(vout)`.
- **SIGHASH_NONE (0x02):** 32 zero bytes.

Note that `hash_outputs` includes `output_type` for V2 outputs, while `hash_utxos` does not include `output_type` for spent UTXOs. This asymmetry is intentional: V2 outputs always have `output_type`; V1 UTXOs do not.

---

## Sighash Types

Exactly six values are valid. Any other value is an error.

| Value | Name | Inputs committed | Outputs committed |
|-------|------|-----------------|-------------------|
| 0x01 | SIGHASH_ALL | All | All |
| 0x02 | SIGHASH_NONE | All | None |
| 0x03 | SIGHASH_SINGLE | All | Output at same index only |
| 0x81 | SIGHASH_ALL\|ANYONECANPAY | Current input only | All |
| 0x82 | SIGHASH_NONE\|ANYONECANPAY | Current input only | None |
| 0x83 | SIGHASH_SINGLE\|ANYONECANPAY | Current input only | Output at same index only |

The ANYONECANPAY flag (0x80) zeroes `hash_prevouts`, `hash_sequence`, and `hash_utxos`. When only the current input is committed, the signer cannot know what other inputs will be present, so committing to their data would make the signature invalid if any are added.

---

## Fork ID

The fork ID value is `0x49304332`, the ASCII encoding of "I0C2". It is serialized as field #2 in the preimage as a u32 in little-endian byte order.

Placing the fork ID as a standalone preimage field (rather than encoding it in the hash type byte as BCH does) ensures it cannot be confused with or masked by the hash type value, and makes replay protection explicit rather than implicit.

A valid i0coin v2 signature is invalid on any other chain that uses a different fork ID.

---

## Script Code Derivation

The `script_code` field (preimage field #8) is the script against which the signature is being evaluated. The correct script depends on the type of UTXO being spent:

- **P2PKH (V1 UTXO):** The full scriptPubKey of the UTXO: `OP_DUP OP_HASH160 <hash160> OP_EQUALVERIFY OP_CHECKSIG`
- **P2SH (V1 UTXO):** The deserialized redeem script (the script pushed last in scriptSig whose hash matches the P2SH scriptPubKey)
- **V2 native (V2 UTXO):** The full scriptPubKey of the UTXO being spent

A single V2 transaction may spend UTXOs from both V1 and V2 outputs. Each input's script_code is derived independently based on the UTXO it references. The sighash algorithm is the same for all inputs regardless of UTXO origin; only the script_code value differs.

V2 eliminates `OP_CODESEPARATOR`. Any V2 script containing `OP_CODESEPARATOR` is invalid under v2 consensus rules. There is no subscript splitting and no need to strip or trim the script before use as script_code.

---

## Key Differences from V1

- **Hash function:** BLAKE3 everywhere, replacing double-SHA256
- **Preimage structure:** Fixed per-transaction sub-hashes replace full transaction re-serialization per input; signing N inputs requires N+1 hash operations instead of O(N*M) where M is input count
- **Fork ID:** Explicit 4-byte field in the preimage; not embedded in hash type
- **hash_utxos:** Commits to all spent UTXO values and scriptPubKeys; not present in BIP-143 or v1
- **hash_data_inputs:** Commits to all data input outpoints; not present in v1
- **Fee fields:** `max_fee_cpu`, `max_fee_storage`, `max_fee_bandwidth`, and `priority_fee_rate` are committed in the preimage
- **SIGHASH_SINGLE out-of-range:** Returns an error; the Bitcoin/v1 behavior of returning a hardcoded hash for this case is eliminated
- **OP_CODESEPARATOR:** Invalid in v2 scripts; subscript derivation is not part of the algorithm
