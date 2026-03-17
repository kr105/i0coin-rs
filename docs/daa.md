# i0coin v2 Difficulty Adjustment Algorithm (DAA)

i0coin v2 uses **ASERT** (Absolutely Scheduled Exponentially Rising Targets) for difficulty adjustment. This document covers the algorithm, parameter choices, attack mitigations, and design rationale.

## Algorithm

ASERT computes the target for each new block using a single formula anchored to a fixed reference point:

```
next_target = anchor_target * 2^((time_delta - target_spacing * height_delta) / halflife)
```

Where:
- `anchor_target`: the target (from nBits) of the last pre-fork block
- `time_delta`: `parent_timestamp - anchor_timestamp` (seconds elapsed since anchor)
- `height_delta`: `block_height - anchor_height - 1` (blocks between anchor and parent)
- `target_spacing`: 90 seconds (the desired block interval)
- `halflife`: 21,600 seconds (6 hours)

### Key properties

**Per-block adjustment.** Every block gets its own target. There are no retarget intervals. The chain responds to hashrate changes immediately.

**Path independence.** The target for any block depends only on (1) the fixed anchor block and (2) the parent block's timestamp and height. The intermediate chain history is irrelevant. Two different chains that arrive at the same height with the same parent timestamp will compute the same target. This eliminates accumulated rounding error and makes the algorithm deterministic regardless of block timing variance.

**Exponential response.** For every `halflife` seconds the chain falls behind schedule, the target doubles (difficulty halves). For every `halflife` seconds ahead of schedule, the target halves (difficulty doubles). This is the mathematically optimal response for estimating hashrate from a Poisson process.

## Fixed-point arithmetic

The exponentiation `2^x` is computed using integer-only arithmetic with 16-bit fixed-point precision (radix = 65536). The exponent is split into integer and fractional parts:

```
2^(n + f) = 2^n * 2^f
```

- `2^n` is applied as a bit shift (left for positive, right for negative)
- `2^f` for `0 <= f < 1` is approximated with Mark Lundeberg's cubic polynomial:

```
factor = ((C0 * f + C1 * f^2 + C2 * f^3 + 2^47) >> 48) + 65536
```

Where `C0 = 195,766,423,245,049`, `C1 = 971,821,376`, `C2 = 5,127`.

This cubic has error < 0.013% across the entire range and produces exact values at the endpoints: `f(0) = 1.0` and `f(65535) -> 2.0`. The intermediate computation uses i128 arithmetic to prevent overflow.

No floating-point arithmetic is used anywhere in the algorithm, ensuring deterministic results across all platforms and compilers.

## Parameters

| Parameter | Value | Rationale |
|-----------|-------|-----------|
| Target spacing | 90 seconds | Same as v1 post-reset |
| Halflife | 21,600 seconds (6 hours) | ~240 blocks. Within jtoomim's optimal range of 208-576 blocks. More responsive than BCH's 2-day halflife, appropriate for a minority chain with elastic miners |
| Anchor block | Last pre-fork block | Fixed for the lifetime of v2. Height and nBits will be hardcoded after fork activation |
| `pow_limit` | `0x1D00FFFF` | Same as v1, maximum target (minimum difficulty) |

### Why 6-hour halflife?

BCH uses a 2-day halflife with 10-minute blocks (~415 blocks). That works for a chain with significant hashrate and relatively inelastic miners.

i0coin is a minority chain. Post-fork, it uses BLAKE3 for PoW, so it does not share hashrate with any other chain. The miner population will be small and potentially volatile. A shorter halflife means the difficulty responds faster to hashrate changes, keeping block times closer to the 90-second target. The tradeoff is slightly higher block time variance, but simulations show this is minimal within the 208-576 block range.

6 hours (240 blocks at 90s) sits comfortably in the optimal range and is easy to reason about: if hashrate drops to zero, difficulty halves every 6 hours. If hashrate doubles, difficulty doubles in about 6 hours of wall clock time.

## Attack mitigations

### Future Time Limit (FTL)

**`MAX_FUTURE_BLOCK_TIME = 300 seconds`** (5 minutes)

A block's timestamp must not exceed `adjusted_time + MAX_FUTURE_BLOCK_TIME`, where `adjusted_time` is the node's local time adjusted by the median offset of connected peers.

With ASERT, a timestamp further in the future directly lowers the difficulty of the next block. Bitcoin's default FTL of 7200 seconds (2 hours) is far too permissive. 5 minutes is generous enough to tolerate normal clock drift but limits the maximum difficulty manipulation per block to `300 / 21600 = 1.4%`.

### Reorg hysteresis

**`REORG_CHAINWORK_HYSTERESIS_PERCENT = 10`** (10% of one block's chainwork)

Nodes should only switch to a competing chain tip if the new chain has at least 10% more chainwork (of one block's worth) than the current tip beyond the fork point.

This mitigates a selfish mining attack where a miner creates a block with an artificially early timestamp (e.g., 1 second early), gaining a ~0.24% chainwork advantage. Without hysteresis, this tiny advantage could cause the network to reorg to the attacker's chain. With 10% hysteresis, the attacker would need to be ~10% ahead, requiring significant real hashrate rather than timestamp tricks.

This is a **node policy**, not a consensus rule. It does not affect block validity, only chain selection behavior.

### No MTP prefilter

Unlike some DAA designs, ASERT does **not** use a median-of-three timestamp prefilter. jtoomim and zawy12 demonstrated that MTP prefilters add 1 block of delay to the difficulty response, which tends to cause oscillations even in otherwise-stable algorithms. ASERT uses the raw block timestamp directly.

The Median Time Past (MTP) rule still applies as a consensus rule for block validity (`timestamp > MTP`), but it is not used as an input to the difficulty calculation.

## Implementation

The implementation is in `src/consensus/v2/difficulty.rs`. Key types:

- `AsertParams`: halflife, target_spacing, and anchor_height
- `V2Difficulty`: implements the `DifficultyPolicy` trait
- `MAX_FUTURE_BLOCK_TIME`: exported constant for block validation rules
- `REORG_CHAINWORK_HYSTERESIS_PERCENT`: exported constant for chain selection policy

## References

- jtoomim, "BCH upgrade proposal: Use ASERT as the new DAA" (2020). Comprehensive analysis with simulations comparing ASERT, WTEMA, LWMA, and CW-144
- Mark Lundeberg, "ASERT: Absolutely Scheduled Exponentially Rising Targets" (2020). The cubic approximation and mathematical foundations
- reference.cash, "ASERT DAA specification" (2020). BCH CHIP-2020-07 formal specification
- Kawaguchi et al., "Security-Cost Efficiency of Competing Proof-of-Work Cryptocurrencies" (2021). Empirical analysis showing ASERT outperforms CW-144 and BTC's original DAA
- freetrader, "ASERT: Before and After" (2021). Real-world performance data from BCH mainnet post-activation
