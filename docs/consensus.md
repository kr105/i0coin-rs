# Consensus Layer

## Overview

The consensus layer determines whether blocks and transactions are valid. It covers difficulty adjustment, AuxPoW (merge mining), structural and contextual block validation, transaction checks, script execution, UTXO management, and proof-of-work verification.

Key modules:
- `auxpow` -- AuxPoW (merge mining) parsing, serialization, and validation
- `difficulty` -- difficulty adjustment algorithms, `ChainLookup` trait, `ConsensusParams`
- `validation` -- block structure, transaction rules, subsidy calculation
- `script` -- stack-based VM, opcodes, ECDSA signature verification
- `chainstate` -- UTXO set, block connection/disconnection, undo data
- `pow` -- hash computation and target comparison
- `headers` -- header tree with batch validation, fork tracking, and `BatchLookup`/`ForkLookup` overlays
- `reorg` -- chain reorganization coordinator

## Difficulty Algorithms

i0coin has four difficulty adjustment phases, each activated at a specific block height:

| Height Range | Algorithm | Description |
|-------------|-----------|-------------|
| 0 -- 14639 | Old/Bitcoin-2016 | Original Bitcoin-style 2016-block retarget with 0.25x--4x clamping |
| 14640 | Reset | Hardcoded difficulty reset (nBits = `0x1C00FFFF`) |
| 14641 -- 894999 | Asymmetric/120-block | 120-block retarget with asymmetric clamping |
| 895000+ | Symmetric/120-block | 120-block retarget with symmetric clamping (max +/-8.6%) |

The old algorithm targets 5-minute block intervals (TARGET_SPACING = 300s). The new algorithms target 90-second block intervals (TARGET_SPACING = 90s). At height 150,000, the lookback calculation changes from `nInterval-1` to `nInterval` blocks.

### ChainLookup Trait

Difficulty algorithms need historical headers (timestamp and nBits) by height. The `ChainLookup` trait abstracts this so algorithms don't depend on any specific storage implementation. `HeaderStore` implements it for committed chain state.

### Batch Validation

When validating a batch of up to 2000 headers, header N may depend on headers 0..N-1 from the same batch that aren't committed to storage yet. `BatchLookup` overlays the pending validated headers on top of the store's `ChainLookup`, using O(1) indexed access since batch heights are sequential. If any header fails, the entire batch is rejected atomically.

Validation runs in two phases:
1. **Sequential:** Chain continuity (each `prev_hash` connects to the previous), difficulty target (nBits matches expected), checkpoint hash verification, header timestamp rules (`timestamp > MTP`, future-time limit), chain ID enforcement for versioned headers, AuxPoW version flag enforcement (required at height >= 160,000, forbidden below)
2. **Parallel:** Proof-of-work via rayon for headers above the last checkpoint height, plus AuxPoW structural validation (merkle branches, coinbase commitment, chain ID). Headers at or below the last checkpoint skip PoW (their hashes are trusted)

### ConsensusParams

All activation heights, algorithm constants, checkpoint data, and AuxPoW parameters (chain ID, start height, strict chain ID enforcement) are captured in `ConsensusParams`, parameterized for future testnet support.

## AuxPoW (Merge Mining)

At height 160,000 i0coin activates auxiliary proof-of-work, allowing blocks to be mined alongside a parent chain (typically Bitcoin). The `nVersion` field encodes three values:

| Bits | Meaning |
|------|---------|
| 0-7 | Base version |
| 8 | AuxPoW flag (0x100) -- when set, AuxPoW data follows the 80-byte header |
| 16-31 | Chain ID (0x0002 for i0coin mainnet) |

### AuxPoW Data

When the AuxPoW flag is set, the following data is appended to the 80-byte header (matching the C++ `CAuxPow` serialization):

1. **Coinbase transaction** -- the parent block's coinbase, serialized as a standard `CTransaction`
2. **Parent block hash** -- 32 bytes (uint256), the `CMerkleTx::hashBlock` field
3. **Coinbase merkle branch** -- varint count + N * 32-byte hashes, proving the coinbase is in the parent block
4. **Coinbase index** -- i32, must be 0 (coinbase is always first)
5. **Chain merkle branch** -- varint count + N * 32-byte hashes, proving the aux block hash is committed in the coinbase
6. **Chain index** -- i32, deterministic slot in the chain merkle tree
7. **Parent block header** -- 80 bytes, the parent chain's block header (carries the actual PoW)

### Validation Rules

All checks from `CAuxPow::check()` in the C++ reference:

1. Coinbase index must be 0
2. Parent block's chain ID must not equal ours (prevents self-mining, `fStrictChainId`)
3. Chain merkle branch depth must be <= 30
4. The chain merkle root (computed from `aux_block_hash` via the chain branch) must appear in the coinbase scriptSig, byte-reversed (big-endian)
5. If the merged mining header (`0xfabe6d6d`) is present in the scriptSig, it must appear exactly once and directly before the chain merkle root
6. If no merged mining header is found, the chain merkle root must start within the first 20 bytes (legacy compatibility)
7. After the chain merkle root in the scriptSig: 4 bytes `nSize` (LE) must equal `2^(chain branch length)`, 4 bytes `nNonce` (LE)
8. Chain index must match `get_expected_index(nNonce, chain_id, branch_length)` -- an LCG-based deterministic slot assignment
9. The coinbase transaction's merkle root (computed via the coinbase branch) must equal the parent header's `hashMerkleRoot`
10. The parent header must not itself have the AuxPoW flag set

### PoW for AuxPoW Blocks

For AuxPoW blocks, `pow_hash()` returns `sha256d(parent_header)` instead of `sha256d(header)`. The target (nBits) still comes from the i0coin header. The identity hash (`block_hash()`) always uses the i0coin header's 80 bytes regardless of AuxPoW.

## Block Validation

### Structural Checks (`check_block`)

- Transaction count > 0
- First transaction must be coinbase; no other transaction may be coinbase
- Block weight <= 4,000,000

### Merkle Root

The merkle root is computed from double-SHA256 of transaction IDs. It must match `header.merkle_root`. Blocks with duplicate trailing transactions are rejected (CVE-2012-2459 merkle tree malleability protection).

### Contextual Checks (`check_block_context`)

- Block timestamp must strictly exceed the median-time-past (median of the previous 11 block timestamps)
- Block timestamp must not exceed `adjusted_time + 150 seconds`
- BIP34 (height in coinbase): the coinbase scriptSig must encode the block height using CScript serialization (OP_0 for height 0, OP_1--OP_16 for 1--16, then minimal-length LE push for larger heights)
- Coinbase output value must not exceed `subsidy + total_fees`

## Transaction Validation

### Context-Free Checks (`check_transaction`)

- At least one input and one output
- All output values non-negative and within MAX_MONEY
- Sum of outputs within MAX_MONEY
- No duplicate inputs (same outpoint)
- Coinbase scriptSig must be 2--100 bytes
- Non-coinbase transactions must not have null outpoints

### Coinbase Maturity

Coinbase outputs cannot be spent until 100 blocks after the block they appear in.

### Fees

Fee = sum of input values - sum of output values. Checked for arithmetic overflow.

## Subsidy

Block subsidy starts at 48 I0C and halves every 218,750 blocks. After 64 halvings the subsidy is zero.

| Constant | Value |
|----------|-------|
| COIN | 100,000,000 (base units per I0C) |
| Initial subsidy | 48 * COIN |
| Halving interval | 218,750 blocks |
| MAX_MONEY | 21,000,000 * COIN |

Note: the codebase uses raw `i64` values for amounts. Base units are the smallest denomination (1 I0C = 100M base units), analogous to satoshi in Bitcoin.

## Script Engine

i0coin-rs includes a stack-based script VM for transaction validation.

### Limits

| Parameter | Value |
|-----------|-------|
| Max script size | 10,000 bytes |
| Max operations | 201 (push ops excluded) |
| Max stack size | 1,000 elements (main + alt combined) |
| Max push size | 520 bytes |
| Max multisig keys | 20 |

### Execution Model

Script verification runs in two phases:

1. Execute `scriptSig` -- leaves data on the stack
2. Execute `scriptPubKey` -- consumes the stack; transaction is valid if the top element is truthy

### P2SH (Pay-to-Script-Hash)

If `scriptPubKey` matches the pattern `OP_HASH160 PUSH(20) <hash> OP_EQUAL` (exactly 23 bytes), P2SH rules apply:

1. `scriptSig` must be push-only (no opcodes other than data pushes)
2. The serialized redeem script (top stack element after executing `scriptSig`) is hashed and compared to `<hash>`
3. If it matches, the redeem script is deserialized and executed with the remaining stack

### Opcodes

45+ opcodes are implemented, including:

- **Stack:** OP_DUP, OP_DROP, OP_SWAP, OP_OVER, OP_ROT, OP_PICK, OP_ROLL, etc.
- **Arithmetic:** OP_ADD, OP_SUB, OP_NEGATE, OP_ABS, OP_MIN, OP_MAX, OP_WITHIN, etc. (using i64 script numbers)
- **Crypto:** OP_SHA256, OP_HASH160, OP_HASH256, OP_RIPEMD160, OP_SHA1
- **Signature:** OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY
- **Control flow:** OP_IF, OP_ELSE, OP_ENDIF, OP_VERIFY, OP_RETURN
- **Disabled:** Several opcodes (0x7e--0x81, 0x83--0x86, etc.) cause immediate script failure

### Signature Verification

- ECDSA via the `k256` crate (secp256k1)
- Lenient DER parsing that tolerates pre-BIP66 encoding quirks (extra leading zeros, wrong total length, trailing garbage)
- SigHash types: ALL, NONE, SINGLE, each with optional ANYONECANPAY flag
- Legacy sighash algorithm: hash type appended as u32 LE to the serialized transaction before double-SHA256

## Chainstate

The chainstate module manages the UTXO (unspent transaction output) set and handles block connection and disconnection.

### Block Connection (`connect_block`)

1. For each non-coinbase transaction input: look up the UTXO, check coinbase maturity, remove from the set, record in undo data
2. Verify scripts for all non-coinbase inputs in parallel via rayon
3. Calculate fees (input sum - output sum for each transaction)
4. Verify coinbase value <= subsidy + total fees
5. Insert all new outputs into the UTXO set
6. Store undo data to flat file, update undo index in chainstate.redb
7. Update chain tip

### Block Disconnection (`disconnect_block`)

Reverses a connected block using stored undo data: removes the block's outputs from the UTXO set and restores the inputs that were spent.

### Storage

UTXO set and undo index are stored in `chainstate.redb`. See [storage.md](storage.md) for details on the database schema, undo flat files, and data formats.

## Chain Reorganization

When a fork accumulates more proof-of-work than the active chain, i0coin switches to it.

### Chainwork

Each block contributes `work = 2^256 / (target + 1)` where `target` is derived from the header's compact nBits. Cumulative chainwork for a block is the sum of work for all blocks from genesis to that block. The chain with the highest cumulative chainwork is considered best.

### Header Tree

The header store maintains a tree of all known valid headers, not just the active chain. Fork headers are accepted via `accept_header` (post-IBD) and tracked with their cumulative chainwork. Header timestamp validation uses the ancestry of the fork being extended, not the active chain. The `tips` set tracks all chain tips, and `best_known_tip` caches the tip with the highest chainwork.

`ForkLookup` enables difficulty validation for fork headers by walking `prev_hash` links for headers not on the active chain, falling back to the active chain for shared ancestry.

### Reorg Execution

When `accept_header` detects a fork with more chainwork than the active chain (`NeedReorg`), the reorg coordinator (`activate_best_chain`) orchestrates the switch:

1. **Fork point:** `find_fork_point` walks both chains backward until they meet
2. **Availability check:** All blocks on the new chain must be in the block store. Missing blocks return `NeedBlocks` for the caller to fetch
3. **Disconnect:** Old chain blocks are disconnected in reverse order via `chainstate.disconnect_block`, collecting non-coinbase transactions for mempool re-addition
4. **Connect:** New chain blocks are context-validated again against the fork ancestry, then connected in forward order via `chainstate.connect_block`. Confirmed transactions are removed from the mempool
5. **Update:** The header store's `active_chain` is rebuilt from the new tip
6. **Mempool:** Disconnected transactions are re-validated and re-added to the mempool via `readd_disconnected_txs` (multi-pass for dependency ordering)

### Rollback on Failure

If `connect_block` fails during the connect phase, the coordinator rolls back: disconnects the newly-connected blocks, re-connects the original chain, and marks the failing fork tip as invalid. If rollback itself fails (node state inconsistent), the process exits immediately.

### Constants

| Constant | Value | Purpose |
|----------|-------|---------|
| `MAX_REORG_DEPTH` | 1,000 | Maximum blocks that can be disconnected |
| `MAX_FORK_HEADERS` | 10,000 | Maximum non-active headers in memory |
| `MAX_FORK_AGE` | 1,000 | Fork tips this far behind the active tip are purged |

### IBD Suppression

Reorg attempts are suppressed during initial block download (chainstate tip more than 1,000 blocks behind the header tip). Fork headers are still stored and evaluated once the node catches up.

### Crash Recovery

On startup, `try_activate_best_chain` is called to reconcile any inconsistency between the header store's best tip and the chainstate tip from a previous unclean shutdown.

## Proof of Work

i0coin uses SHA-256d (double SHA-256) as its proof-of-work hash function, identical to Bitcoin.

### Implementation

`pow_hash()` computes `SHA256(SHA256(header_bytes))` over the 80-byte serialized header. For AuxPoW blocks, the hash is computed over the parent block's header instead. The target (nBits) always comes from the i0coin header regardless of AuxPoW.

`check_proof_of_work()` converts the header's nBits to a 256-bit target via `compact_to_target()` and checks `pow_hash <= target`. Returns false if the target is invalid (negative, overflow, or zero).
