# UTXO Set Commitments and Fastsync

i0coin v2 commits to the UTXO set state in every block header via `hash_utxo_commitment`. This enables trustless fast sync for new nodes and provides a consensus-level guarantee of UTXO set integrity.

## Header commitment

The `hash_utxo_commitment` field (32 bytes at offset 116 in the V2 header) contains a commitment to the UTXO set as it exists before the block's transactions are applied (pre-state). This is a consensus rule: the commitment must match the independently computed value or the block is invalid.

Unlike BCH's CHIP-2021-07 which places commitments in the coinbase transaction, i0coin commits directly in the header. This allows validation without parsing any transactions and simplifies light client verification.

## UTXO set definition

The UTXO set for block N contains all transaction outputs that are unspent before processing block N, excluding:
- Outputs with `script_pubkey` starting with `OP_RETURN` (0x6a) -- provably unspendable
- Outputs with `script_pubkey` starting with `OP_FALSE OP_RETURN` (0x00 0x6a) -- data carrier
- Outputs with `script_pubkey` longer than 10,000 bytes -- exceeds script size limit

Each UTXO is serialized in canonical leaf format:

| Field | Bytes | Description |
|-------|-------|-------------|
| txid | 32 | Transaction hash (LE) |
| output_index | 4 | Output index within the transaction (LE) |
| height_and_coinbase | 4 | Block height (low 31 bits) + coinbase flag (high bit) (LE) |
| value | 8 | Amount in base units (LE) |
| script_pubkey_len | varint | Length of the locking script |
| script_pubkey | variable | The locking script bytes |

## Commitment hash

The commitment uses MuHash3072, a multiplicative hash accumulator over the group (Z/pZ)* where p = 2^3072 - 1103717 (same prime as Bitcoin Core's MuHash).

Each serialized UTXO leaf is mapped to a group element via BLAKE3-XOF (384-byte extended output interpreted as a little-endian integer mod p). The accumulator state is the product of all elements. The 32-byte commitment stored in the header is `blake3(state_bytes)`, compressing the 384-byte internal state.

Properties:
- **O(1) per add/remove**: one 3072-bit modular multiplication per UTXO change
- **Order-independent**: multiplication is commutative, so insertion order does not matter
- **Incrementally reversible**: removing a UTXO multiplies by its modular inverse

This replaces the earlier sorted Merkle tree design. The tradeoff:

| Property | MuHash | Sorted Merkle tree |
|----------|--------|-------------------|
| Update cost | O(1) per UTXO | O(log n) per UTXO |
| Storage overhead | 384 bytes (accumulator state) | ~2N * 32 bytes (tree nodes) |
| Order independence | Yes (commutative) | No (requires canonical sort) |
| Proof of inclusion | No | Yes |
| Implementation complexity | Low (~300 lines) | Medium-high |

MuHash was chosen because the UTXO set commitment primarily serves fast sync validation (verifying a complete UTXO snapshot), not individual UTXO proofs. For fast sync, the full set is downloaded and the commitment is recomputed -- individual inclusion proofs are not needed.

## Fast sync protocol

New nodes can sync to the current chain state without processing the full block history:

1. **Download headers** -- Verify PoW and header chain from genesis (lightweight, ~256 bytes per block)
2. **Choose a snapshot height** -- Pick a recent height with sufficient confirmations
3. **Download UTXO snapshot** -- Request the serialized UTXO set from peers
4. **Validate commitment** -- Compute the MuHash of the downloaded set (insert each UTXO) and verify the commitment matches `hash_utxo_commitment` in the header at the snapshot height
5. **Process remaining blocks** -- Apply blocks from the snapshot height to the tip normally

## Trust model

Because the UTXO commitment is in the header and validated by consensus, fast sync is fully trustless: the commitment is backed by the same PoW that secures the chain. A malicious peer cannot serve a fake UTXO set because its MuHash commitment would not match the header committed to by the longest chain.

## Implementation notes

- The MuHash state (384 bytes) is persisted in the chainstate META table under key `muhash_state`
- During `connect_block`: spent outputs are removed from the accumulator, new outputs are inserted
- During `disconnect_block`: the operations are reversed (removed outputs are re-inserted, added outputs are removed)
- The state update is atomic with the UTXO table changes (same redb write transaction)
- `utxo_commitment()` reads the persisted state and returns `blake3(state_bytes)`

## References

- Pieter Wuille, "MuHash", Bitcoin Core PR #19055. Multiplicative hash for UTXO set integrity
- Josh Green, "CHIP 2021-07 UTXO Fastsync" (2021). BCH proposal for P2P UTXO snapshot distribution
