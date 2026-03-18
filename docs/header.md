# i0coin v2 Block Header

The V2 block header is a fixed 256-byte structure. Every byte is covered by the PoW hash.

## Size rationale

256 bytes = exactly 4 BLAKE3 compression blocks (64 bytes each). The PoW hash processes the header with no padding waste and no partial blocks. This is not a coincidence -- the header size was chosen to align with BLAKE3's internal block size for maximum hashing efficiency.

For the Balanced Merkle Forest, V2 headers as 256-byte leaves provide implicit domain separation from internal nodes (64 bytes each). No explicit tagging is needed to distinguish leaves from nodes.

## Layout

| Field | Type | Size | Offset | Description |
|-------|------|------|--------|-------------|
| version | i32 | 4 | 0 | Block version |
| prev_hash | Hash256 | 32 | 4 | BLAKE3 hash of previous block header |
| merkle_root | Hash256 | 32 | 36 | BLAKE3 Merkle root of transactions |
| timestamp | u32 | 4 | 68 | Block creation time (Unix seconds) |
| bits | u32 | 4 | 72 | Compact difficulty target |
| nonce | u32 | 4 | 76 | Miner nonce for PoW search |
| height | u32 | 4 | 80 | Block height |
| hash_history_root | Hash256 | 32 | 84 | Balanced Merkle Forest root over all historical headers |
| hash_utxo_commitment | Hash256 | 32 | 116 | BLAKE3 sorted Merkle root of the UTXO set (pre-state) |
| hash_filter_root | Hash256 | 32 | 148 | Compact block filter commitment |
| signal_bits | u32 | 4 | 180 | Soft fork signaling (BIP-9 style) |
| reserved | [u8; 72] | 72 | 184 | Must be all zeros |
| **Total** | | **256** | | |

## Fields

**Core (bytes 0-79):** The first 80 bytes are the same 6 fields as V1 (version, prev_hash, merkle_root, timestamp, bits, nonce). This is the `HeaderCore` struct shared by both versions. V1 headers are just these 80 bytes plus optional AuxPoW data.

**height (offset 80):** Block height encoded directly in the header. V1 headers don't carry height -- you need the full chain to know a header's height. With height in the header, light clients can verify subsidies and timelocks without chain context, and P2P messages can include height without extra lookups.

**hash_history_root (offset 84):** Root of the Balanced Merkle Forest (Andresen, 2019) over all block hashes from genesis through the parent. Enables light clients to verify any historical header with an O(log n) proof using ~20 hashes of state. See `docs/balanced_merkle_forest.md`.

**hash_utxo_commitment (offset 116):** BLAKE3 sorted Merkle root of the UTXO set before the block's transactions are applied (pre-state). Enables trustless fast sync -- a new node downloads the UTXO set, verifies it against the header commitment, and starts validating from there. See `docs/utxo_commitments.md`.

**hash_filter_root (offset 148):** Commitment to the compact block filter (BIP-157/158 with BLAKE3). Allows light clients to request filters and verify them trustlessly against the header, without trusting the server.

**signal_bits (offset 180):** 32 bits for soft fork signaling, similar to BIP-9. Any value is valid -- interpretation is defined by specific soft fork proposals. This allows coordinating upgrades without hard forks.

**reserved (offset 184):** 72 bytes that must be all zeros. Consensus rule: blocks with non-zero reserved bytes are invalid. This reserves space for future header fields (e.g., post-quantum commitments, additional accumulator roots) that can be activated via soft fork by defining meaning for specific bytes within the reserved space.

## Hashing

**Block hash (identity):** `BLAKE3(header[0..256])`. Used to reference blocks, build the chain, and populate `prev_hash` in the next block.

**PoW hash:** `BLAKE3_derive_key("i0coin-pow-v1", header[0..256])`. Domain-separated from block hash. Both cover the full 256 bytes -- every field in the header is committed by the PoW.

## Comparison with V1

| Property | V1 | V2 |
|----------|----|----|
| Size | 80 bytes + variable AuxPoW | 256 bytes fixed |
| Hash function | SHA-256d | BLAKE3 |
| Height in header | No | Yes |
| UTXO commitment | No | Yes (every block) |
| History accumulator | No | Yes |
| Filter commitment | No | Yes |
| Signaling bits | No (via version field hack) | Yes (dedicated field) |
| Reserved space | No | 72 bytes |
| Merge mining (AuxPoW) | Yes (heights >= 160,000) | No |
| BLAKE3 alignment | N/A | 4 compression blocks, zero padding |

## Serialization

V2 headers are always exactly 256 bytes on the wire. No variable-length fields, no optional data. This simplifies parsing, storage, and bandwidth calculations. At 90-second blocks, header storage grows at ~86 MB/year.
