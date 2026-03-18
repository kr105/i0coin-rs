# Balanced Merkle Forest (Header Accumulator)

i0coin v2 uses a Balanced Merkle Forest (BMF) to commit to the full header history in each block. The root is stored in the `hash_history_root` field of the V2 header.

## What it is

A BMF is an append-only cryptographic accumulator over block headers. Instead of storing one Merkle root, it stores log2(N) roots, where root[i] is either empty or the root of a balanced binary tree containing 2^i items. The structure corresponds to the binary representation of N: set bits represent subtrees.

```
Example with 11 headers (binary 1011):

         (peak2)                    (peak1)   (peak0)
        _ /   \ _                   / \
      /           \                /   \
     .             .              .     .
    / \           / \            / \
   .   .         .   .          8   9      10
  / \   / \     / \   / \
 0   1 2   3   4   5 6   7

Peaks: [peak2 (8 items), peak1 (2 items), peak0 (1 item)]
```

The number of peaks equals `popcount(N)`. For i0coin at height 1,000,000 that is about 14 peaks.

## Why not NiPoPoW

The original plan used NiPoPoW (Non-Interactive Proofs of Proof-of-Work) interlinks. BMF is strictly better for our use case:

| Property | NiPoPoW | BMF |
|----------|---------|-----|
| Proof size | O(log^2 n) | O(log n) |
| Header commitment | Variable-length vector | Single 32-byte root |
| Incremental update | Recompute interlink vector | ~2 hash ops average |
| Light client storage | O(log n) + interlink vector | O(log n) peaks |
| Supports rewind | No | Yes (for reorgs) |
| Implementation complexity | High | Low (~100 lines) |

## How it works

### Extend

Adding a header is like binary addition. The number of merges equals `countr_one(leaf_count)` (trailing ones in the binary representation of the current count).

```
leaf_count = 11 (1011) -> 12 (1100)
Trailing ones in 11 = 2, so merge 2 peaks with the new leaf
```

Average cost: ~2 hash operations per header. Worst case: log2(N) hashes (when N is all 1s in binary, like 2^k - 1).

### Root

To produce a single root from the peaks, "bag" them from smallest to largest, duplicating to match heights. This produces a root compatible with Bitcoin's Merkle tree construction. Every Bitcoin Merkle tree contains a BMF as a substructure.

### Proofs

An inclusion proof for any header is O(log n) hashes. The proof has two parts:
1. Path from the leaf to its covering peak (within one balanced subtree)
2. Path from the peak to the root (bagging the other peaks)

Proofs to a peak are smaller than proofs to the root, and get smaller the closer the header is to the tip.

### Rewind

For chain reorgs, the BMF can be rewound to any previous leaf count by truncating the internal node array. The number of internal nodes for N leaves is exactly `N - popcount(N)`.

## Security

### CVE-2012-2459 (duplicate subtree ambiguity)

Bitcoin's Merkle tree duplicates the last element when the count is odd, creating multiple leaf sequences that produce the same root. An attacker could forge proofs for phantom positions. Defense: during proof verification, check that duplicate siblings only appear as right siblings (legitimate duplicates from bagging are always right siblings).

### Domain separation (CVE-2017-12842)

Bitcoin's Merkle tree lacks explicit domain separation between leaf and internal nodes. For header accumulators this is not a problem: leaves are 256 bytes (V2 headers) while internal nodes are 64 bytes (two concatenated hashes). The length difference provides implicit domain separation.

## i0coin integration

- Each V2 block header contains `hash_history_root` (32 bytes at offset 84)
- The root commits to all headers from genesis through the parent block
- Block validation: compute the BMF root incrementally during `connect_block` and verify it matches the header field
- The BMF state (peaks array) is maintained alongside the chain state
- BLAKE3 is used for all internal hashing (instead of SHA-256d)

## Light client usage

A light client can:
1. Obtain a trusted root (embedded checkpoint or from multiple peers)
2. Bootstrap the accumulator from a proof-to-root for the last header (~20 hashes of state)
3. Extend the accumulator with new headers as they arrive
4. Verify any historical header on demand using an inclusion proof from a server
5. Prune verified headers, keeping only the ~20-hash accumulator state

Storage: O(log n) hashes. For 1M headers at 90s blocks (~2.8 years), that is ~20 hashes = 640 bytes.

## References

- Gavin Andresen, "Balanced Merkle Forest design" (2019). https://gist.github.com/gavinandresen/639ffe092de1a65de755add226c1dfe4
- Crosby and Wallach, "Efficient Data Structures for Tamper-Evident Logging" (2009). History Trees
- Peter Todd, "Merkle Mountain Ranges" (2012). Open Timestamps specification
- Dryja, "Utreexo: A dynamic hash-based accumulator optimized for the Bitcoin UTXO set" (2019). Uses the same primitive
