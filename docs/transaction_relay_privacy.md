# Transaction Relay Privacy

i0coin v2 uses Dandelion++ for transaction relay privacy. This document explains the choice and why Clover was evaluated but discarded.

## The problem

When a node broadcasts a transaction, an eavesdropper connected to many peers can identify the originating node by observing which peer announces the transaction first (first-spy estimator). The Diffusion protocol used in Bitcoin provides no protection against this.

## Dandelion++ (chosen)

Dandelion++ (Fanti et al., 2018) breaks propagation symmetry using a two-phase approach:

1. **Stem phase:** The transaction is forwarded along a pre-constructed anonymous graph (4-regular) for a random number of hops. Each node in the path sees the transaction but does not know if the sender created it or is relaying it
2. **Fluff phase:** After the stem, the transaction is broadcast using standard Diffusion

The graph is rebuilt every epoch (~10 minutes) so the adversary cannot learn the topology over time.

### Why it works for i0coin

- Security does not depend on transaction volume. A single transaction per minute gets the same protection as a thousand
- The 4-regular graph provides anonymity even with few nodes (50-200), though with shorter paths
- Well-studied with formal proofs. Multiple implementations exist (Bitcoin, Monero)
- Embargo timer provides fallback if stem delivery fails

### Honest limitations

- With ~50-200 nodes, an adversary controlling 10-20% of nodes has a reasonable chance of being on any stem path
- The 4-regular graph over 50 nodes yields short paths (2-4 hops average). Fewer hops = less anonymity
- Epoch-based graph reconstruction is a timing side channel if the adversary can observe graph transitions
- Does not protect against an adversary that controls the majority of the network

## Clover (evaluated, discarded)

Clover (Franzoni and Daza, 2021) is an alternative that uses a simpler design without pre-constructed graphs.

### How it works

- Separates inbound and outbound connections in the relay pattern
- Proxy transactions from outbound peers are re-proxied to other outbound peers
- Proxy transactions from inbound peers are either diffused (with probability p) or re-proxied to other inbound peers
- Uses a "mixing set": nodes accumulate proxy transactions and forward them together, making it impossible for the adversary to distinguish new transactions from relayed ones
- New PTX message type marks proxy-phase transactions

### Why it was discarded

**The mixing set is useless with low transaction volume.** Clover's primary advantage over Dandelion++ is that nodes mix their own transactions with proxy transactions from other nodes. This requires a steady flow of proxy transactions to accumulate a meaningful mixing set. In a network with ~10-50 transactions per 90-second block:

- A typical node sees very few proxy transactions in any time window
- With 0-1 other proxy transactions in the mixing set, the adversary trivially identifies the new transaction
- Clover degenerates to a simple proxy-to-one-peer relay with no mixing, which is strictly worse than Dandelion++'s graph-based approach

**i0coin will be a small network with low transaction volume for the foreseeable future.** The mixing set property that makes Clover superior on high-traffic networks (BCH, BTC) is exactly the property that fails on low-traffic networks.

**The multi-connection resistance is less relevant for us.** Clover's defense against adversaries filling inbound slots is valuable on networks with thousands of nodes where the adversary can open hundreds of connections. On a 50-200 node network, the adversary can just run 10-20 full nodes and be directly connected to most of the network regardless of inbound/outbound separation.

### Honest comparison

| Scenario | Dandelion++ | Clover |
|----------|-------------|--------|
| High traffic, many nodes | Good | Excellent |
| Low traffic, many nodes | Good | Poor (empty mixing set) |
| Low traffic, few nodes (i0coin) | Weak but functional | Worse (no mixing + short paths) |

Neither protocol provides strong privacy guarantees on a 50-200 node network with low transaction volume. An adversary controlling 10-20% of nodes will have significant deanonymization capability regardless of the relay protocol. The honest conclusion is that P2P-level privacy on a small network is inherently limited. Dandelion++ is the better of two imperfect options because its security does not degrade with transaction volume.

## References

- Fanti et al., "Dandelion++: Lightweight Cryptocurrency Networking with Formal Anonymity Guarantees" (2018). ACM SIGMETRICS
- Franzoni and Daza, "Clover: an Anonymous Transaction Relay Protocol for the Bitcoin P2P Network" (2021). https://arxiv.org/abs/2109.00376
