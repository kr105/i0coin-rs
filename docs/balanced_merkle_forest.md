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

For chain reorgs, the BMF state is restored from per-height snapshots. Each time a block is connected, the resulting peaks array is stored in a `bmf_snapshots` redb table keyed by block height. On disconnect, the previous height's snapshot is loaded and set as the current state. This avoids needing to reverse hash operations (which is impossible) or store internal nodes (which is only needed for proof generation, deferred to a later step).

## Security

### CVE-2012-2459 (duplicate subtree ambiguity)

Bitcoin's Merkle tree duplicates the last element when the count is odd, creating multiple leaf sequences that produce the same root. An attacker could forge proofs for phantom positions. Defense: during proof verification, check that duplicate siblings only appear as right siblings (legitimate duplicates from bagging are always right siblings).

### Domain separation (CVE-2017-12842)

Bitcoin's Merkle tree lacks explicit domain separation between leaf and internal nodes. The BMF uses explicit prefix-based domain separation: leaves are hashed as `BLAKE3(0x00 || data)` and internal nodes as `BLAKE3(0x01 || left || right)`. This prevents second-preimage attacks on the tree structure where a crafted leaf could be confused with an internal node.

## i0coin integration

- Each V2 block header contains `hash_history_root` (32 bytes at offset 84)
- The root commits to all post-fork headers through the parent block (pre-state commitment)
- The BMF starts at fork height -- only V2 headers are accumulated (no V1 headers)
- Block validation: verify the BMF root matches the header field before processing, then extend with the block's header hash after successful processing
- State persistence: the peaks array (~640 bytes max) is stored in the chainstate META table under key `bmf_state`. Per-height snapshots are stored in the `bmf_snapshots` redb table for disconnect support
- BLAKE3 is used for all internal hashing with domain-separated prefixes: `0x00` for leaves, `0x01` for internal nodes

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
