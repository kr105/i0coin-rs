# UTXO Set Commitments and Fastsync

i0coin v2 commits to the UTXO set state in every block header via `hash_utxo_commitment`. This enables trustless fast sync for new nodes and provides a consensus-level guarantee of UTXO set integrity.

## Header commitment

The `hash_utxo_commitment` field (32 bytes at offset 116 in the V2 header) contains a commitment to the UTXO set as it exists before the block's transactions are applied (pre-state). This is a consensus rule: the commitment must match the independently computed value or the block is invalid.

Unlike BCH's CHIP-2021-07 which places commitments in the coinbase transaction, i0coin commits directly in the header. This allows validation without parsing any transactions and simplifies light client verification.

## UTXO set definition

The UTXO set for block N contains all transaction outputs that are unspent before processing block N, excluding:
- Outputs with `script_pubkey` starting with `OP_RETURN` (0x6A) -- provably unspendable
- Outputs with `script_pubkey` longer than 10,000 bytes -- exceeds script size limit

Each UTXO is serialized as:

| Field | Bytes | Description |
|-------|-------|-------------|
| txid | 32 | Transaction hash (LE) |
| output_index | 4 | Output index within the transaction (LE) |
| height_and_coinbase | 4 | Block height (low 31 bits) + coinbase flag (high bit) (LE) |
| value | 8 | Amount in base units (LE) |
| script_pubkey_len | varint | Length of the locking script |
| script_pubkey | variable | The locking script bytes |

## Commitment hash

The commitment is computed as a BLAKE3 Merkle root over the sorted serialized UTXOs. The UTXOs are sorted by (txid, output_index) in lexicographic order to ensure a canonical ordering.

An alternative is using an EC Multiset accumulator (as in BCH's proposal), which allows O(1) add/remove and is order-independent. The tradeoff:

| Property | Sorted Merkle tree | EC Multiset |
|----------|-------------------|-------------|
| Proof of inclusion | Yes (Merkle proof) | No |
| Order independence | No (requires sort) | Yes |
| Incremental update | O(log n) per UTXO | O(1) per UTXO |
| Hash function | BLAKE3 | EC point operations on secp256k1 |
| Proof of non-inclusion | Yes (with sorted leaves) | No |

The sorted Merkle tree is preferred because it supports inclusion proofs -- a light client can verify that a specific UTXO exists (or does not exist) without downloading the entire set. EC Multisets cannot prove individual membership.

## Fast sync protocol

New nodes can sync to the current chain state without processing the full block history:

1. **Download headers** -- Verify PoW and header chain from genesis (lightweight, ~256 bytes per block)
2. **Choose a snapshot height** -- Pick a recent height with sufficient confirmations
3. **Download UTXO snapshot** -- Request the serialized UTXO set from peers
4. **Validate commitment** -- Compute the Merkle root of the downloaded set and verify it matches `hash_utxo_commitment` in the header at the snapshot height
5. **Process remaining blocks** -- Apply blocks from the snapshot height to the tip normally

The snapshot can be distributed in fragments (similar to torrents) for parallel download and resumability. Each fragment's Merkle subtree root can be verified independently.

## Trust model

Because the UTXO commitment is in the header and validated by consensus, fast sync is fully trustless: the commitment is backed by the same PoW that secures the chain. A malicious peer cannot serve a fake UTXO set because its Merkle root would not match the header committed to by the longest chain.

This is strictly stronger than BCH's current approach where commitment hashes are hardcoded in the node software and verified against a trusted release.

## Implementation notes

- The UTXO commitment is computed incrementally during `connect_block`: add new outputs, remove spent outputs, recompute the Merkle root
- For the sorted Merkle tree, a balanced tree over the sorted entries can be maintained as an index alongside the UTXO database
- The `hash_utxo_commitment` in the header commits to the pre-state (before the block's transactions), matching BCH's convention
- During reorgs, the UTXO set is restored via undo data (already implemented in v1), and the commitment is recomputed

## References

- Josh Green, "CHIP 2021-07 UTXO Fastsync" (2021). BCH proposal for P2P UTXO snapshot distribution. https://bitcoincashresearch.org/t/chip-2021-07-utxo-fastsync/502
- Tomas van der Wansem, EC Multiset specification for UTXO commitments
- Bitcoin Verde, reference implementation in Java
