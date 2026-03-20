# i0coin v2 Transaction Format

## Wire Format

V2 transactions are identified by `version = 2` in the version field. The format extends v1 with fee caps, data inputs, and BLAKE3 txid.

```
version:            i32 (4 bytes LE) -- must be 2
max_fee_cpu:        u32 (4 bytes LE) -- max base fee for CPU dimension
max_fee_storage:    u32 (4 bytes LE) -- max base fee for storage dimension
max_fee_bandwidth:  u32 (4 bytes LE) -- max base fee for bandwidth dimension
priority_fee_rate:  u32 (4 bytes LE) -- tip rate for miner ordering
vin_count:          varint
vin[]:
  prev_output:      OutPoint (36 bytes: txid 32 + index 4 LE)
  script_sig:       varint length + bytes
  sequence:         u32 (4 bytes LE)
vout_count:         varint
vout[]:
  value:            i64 (8 bytes LE)
  output_type:      u8 (1 byte) -- 0 = ECDSA, 1 = Schnorr, 2-255 reserved
  script_pubkey:    varint length + bytes
data_in_count:      varint
data_inputs[]:
  outpoint:         OutPoint (36 bytes: txid 32 + index 4 LE)
locktime:           u32 (4 bytes LE)
```

The first 20 bytes (version + 3 fee caps + priority fee rate) can be read before parsing any variable-length data, allowing nodes to reject ineligible transactions and rank by priority without verifying signatures.

## Minimum serialized size

A v2 transaction with 1 input, 1 output, empty scripts, and 0 data inputs serializes to exactly 78 bytes:

| Field | Bytes |
|-------|-------|
| version | 4 |
| max_fee_cpu | 4 |
| max_fee_storage | 4 |
| max_fee_bandwidth | 4 |
| priority_fee_rate | 4 |
| vin_count (varint 1) | 1 |
| outpoint | 36 |
| script_sig_len (varint 0) | 1 |
| sequence | 4 |
| vout_count (varint 1) | 1 |
| value | 8 |
| output_type | 1 |
| script_pubkey_len (varint 0) | 1 |
| data_in_count (varint 0) | 1 |
| locktime | 4 |
| **Total** | **78** |

The minimum valid V2 transaction is 78 bytes, above the 65-byte Merkle ambiguity threshold.

## Differences from V1

| Aspect | V1 | V2 |
|--------|----|----|
| Version field | 1 | 2 |
| Fee caps | Not present | 3x u32 after version (CPU, storage, bandwidth) + priority_fee_rate u32 |
| Data inputs | Not present | varint count + OutPoint[] between vout and locktime |
| Minimum size | Not enforced (historical) | 78 bytes (naturally exceeds 65-byte Merkle threshold) |
| Output type byte | Not present | 1 byte per output (0=ECDSA, 1=Schnorr, 2-255 reserved) |
| txid hash | SHA-256d of full serialized tx | BLAKE3 of full serialized tx |
| Sighash | Legacy | BIP-143 style with fork ID `0x49304332` (Step 6) |
| Max size | 1MB | Constrained by block size and fees |
| Max inputs/outputs | 25,000 each | Constrained by block size and fees |
| Max data inputs | N/A | 256 |

## Version Rules

**Pre-fork blocks:** Only v1 transactions are valid. The version field is accepted as-is (i0coin v1 historically does not reject based on version number, matching Bitcoin behavior). Version 2 transactions in pre-fork blocks are a consensus error.

**Post-fork blocks:** Both v1 and v2 transactions are valid. This allows spending pre-fork UTXOs without migration.

- `version = 1`: V1 format. No data inputs field. Validated under v1 rules
- `version = 2`: V2 format. Data inputs field present. Validated under v2 rules
- Any other version value: consensus error in post-fork blocks

V1 transactions in post-fork blocks use v1 validation rules (SHA-256d txid, legacy sighash, lenient DER). This preserves backward compatibility for existing UTXOs.

## Data Inputs

Data inputs reference existing UTXOs without spending them. They allow scripts to read external UTXO data for introspection (e.g., checking another output's value or script without consuming it).

All v2 features activate at the same fork height.

**Validation rules** (when activated in Step 13):

- Each referenced UTXO must exist in the block's **pre-state** (the UTXO set before any transaction in the block is connected). This means a data input can reference a UTXO that is spent by another transaction in the same block, regardless of transaction ordering
- A data input MAY reference the same outpoint as a regular input in the same transaction (read + spend is valid)
- Duplicate outpoints within `data_inputs` are rejected
- Data inputs do NOT consume the UTXO -- the referenced output remains spendable
- `data_in_count` is capped at 256

**Fee treatment (Step 18):** Data inputs have no UTXO set impact (they neither create nor destroy entries), so they contribute 0 to the storage fee dimension. They contribute only to bandwidth (36 bytes per outpoint) and CPU (introspection opcodes executed against them). Referencing shared code UTXOs is cheap, which supports the pattern of permanent library UTXOs referenced by many transactions

**Effect on txid:** Data inputs are included in the serialized bytes hashed for the txid. Changing data inputs changes the txid.

**Effect on sighash:** Data inputs are committed via `hashDataInputs` in the v2 sighash preimage (Step 6). Signatures bind to the external data they depend on.

## Coinbase Rules

- Post-fork coinbase transactions MUST be v2
- Coinbase must have exactly 1 input with the null outpoint (txid=0, index=0xFFFFFFFF), same as v1
- Coinbase `data_inputs` count must be 0
- Block height commitment in coinbase script_sig continues to be enforced (first bytes encode the block height per BIP-34 convention)
- Coinbase txid is BLAKE3 of the full V2 serialization, including the `data_in_count = 0` varint byte between vout and locktime. The BIP-34 height prefix in script_sig guarantees uniqueness per block

## Signature Algorithm

The signature algorithm (ECDSA vs Schnorr) is NOT a field in the transaction. It is determined by the `output_type` field on the UTXO being spent:

- `output_type` 0: ECDSA (secp256k1)
- `output_type` 1: Schnorr (BIP-340)

This is orthogonal to the script pattern (P2PKH vs P2SH). P2SH is detected by script pattern matching, not by output_type. P2SH redeem scripts inherit the output_type of the UTXO being spent. See `docs/address_versioning.md` for the full design

## Fork ID

The fork ID `0x49304332` ("I0C2" in ASCII) does NOT appear in the transaction wire format. It is included only in the v2 sighash preimage (Step 6) to provide replay protection.

## Fee Fields (Step 18)

The four fee fields after version serve two purposes:

**Base fee caps** (`max_fee_cpu`, `max_fee_storage`, `max_fee_bandwidth`): Protect users from unexpected fee burns. At validation time, if `block.base_fee[dim] > tx.max_fee[dim]` for any dimension, the transaction is invalid for that block but remains valid for future blocks where base fees drop. `u32::MAX` (`0xFFFFFFFF`) disables the cap, making the transaction valid at any fee level. This is the default for simple wallets.

**Priority fee rate** (`priority_fee_rate`): The tip rate offered to the miner. Miners use this to rank transactions in the mempool without executing scripts or computing base fees. The total miner tip is `priority_fee_rate * tx_weight` where weight is defined by the fee market (Step 18). Higher rate = higher priority for block inclusion.

All four fields are in the wire format so nodes can read the first 20 bytes (version + 4 fee fields) to determine eligibility and priority without parsing inputs, outputs, or verifying signatures. The sighash preimage covers these fields, so signatures commit to them.

## Structural Validation (consensus)

These rules apply to v2 transactions at the structural level (no UTXO context needed):

1. `version` must be exactly 2
2. `vin_count` must be >= 1
3. `vout_count` must be >= 1
4. `vin_count` and `vout_count` are constrained by block size and fee market (no per-tx hardcap; parser implementations use a sanity cap to prevent OOM)
5. `data_in_count` must be <= 256
6. No duplicate outpoints within `data_inputs`
7. No per-tx size upper bound (constrained by block size and bandwidth fees). Minimum V2 tx is 78 bytes, above the 65-byte Merkle ambiguity threshold
8. `output_type` must be 0 or 1 (values 2-255 are reserved and rejected until a future fork defines them)
9. `script_pubkey` must be <= 10,000 bytes (UTXO set storage protection)
10. `script_sig` has no per-script size limit -- controlled by max TX size (1MB) and the density budget (Step 15)
11. Output values must be non-negative (>= 0) and <= MAX_MONEY

Duplicate outpoints within `vin` are not checked at the structural level. Contextual validation (UTXO set check) rejects them when the second spend fails to find the consumed output.

Data inputs ordering is significant: the serialized bytes (including data_inputs in wire order) determine the txid. Implementations must NOT sort or deduplicate data_inputs during parsing.

## Rust Implementation

The `Transaction` type becomes an enum:

```rust
pub enum Transaction {
    V1(V1Transaction),
    V2(V2Transaction),
}
```

`V1Transaction` is the existing struct, unchanged. `V2Transaction` adds `data_inputs: Vec<OutPoint>`.

**Parsing dispatch:** Two parser entry points exist:
- `from_cursor` / `from_bytes`: Always parse as V1 regardless of the version field. Used for all pre-fork data and for the default code path. This prevents breaking sync on the existing chain where BIP-68 version=2 transactions use V1 wire format
- `from_v2_cursor` / `from_v2_bytes`: Read the version field and dispatch -- version 2 goes to the V2 path (reads `data_inputs` between vout and locktime), all other versions go to V1. Only used for post-fork block parsing

Post-fork version validation (reject version != 1 and != 2) happens at the consensus layer, not the parser.

**Shared accessors** on the enum: `txid()`, `is_coinbase()`, `version()`, `vin()`, `vout()`, `locktime()`, `to_bytes()`. V2 also exposes `data_inputs()`.
