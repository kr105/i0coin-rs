# i0coin-rs

A i0coin full node written from scratch in Rust.

## What is this

i0coin is a SHA-256d cryptocurrency launched on January 14, 2012 as one of the earliest Bitcoin forks. It uses Bitcoin's core protocol with its own parameters: 48 coins per block, 218,750-block halving interval, 90-second block targets, and a 21 million supply cap. Starting at block 160,000, i0coin adopted AuxPoW merge mining, allowing it to be mined alongside Bitcoin and other SHA-256d chains. Over its history, i0coin has gone through 4 difficulty adjustment algorithms, including a symmetric dampened adjustment active since block 895,000.

i0coin-rs is an independent full node implementation that doesn't share code with i0coin Core. It implements the i0coin P2P protocol from scratch, including header synchronization, block download and validation, a script engine, UTXO management, a mempool, and a JSON-RPC server. The goals are a clean Rust implementation with memory safety guarantees, and a deep understanding of the protocol by building it from the ground up.

## Current status

**Working:**
- Full P2P networking (handshake, peer discovery via DNS seeds and addr gossip, connection management)
- Headers-first chain synchronization with difficulty validation across all 4 adjustment algorithms
- AuxPoW merge mining validation from block 160,000
- Block download via sliding-window manager with parallel peer fetching
- Block and transaction validation (structural, contextual, and script verification)
- Script engine with P2SH support, 45+ opcodes, ECDSA and BIP-340 Schnorr signature verification
- Chainstate with UTXO tracking, coinbase maturity, and undo data for reorg support
- Compact block filters (BIP-158 variant with BLAKE3) for light wallet scanning via RPC
- Chain reorganization with cumulative chainwork tracking, fork detection, and atomic disconnect/connect
- Transaction mempool with fee-based eviction, script verification, and parent chain resolution
- Persistent storage for headers, blocks, peers, bans, and chainstate across restarts
- JSON-RPC server with authentication (cookie and username/password)
- Read-only wallet with key generation, UTXO tracking, and Bitcoin Core-compatible RPC
- Embedded v2 block miner with BLAKE3 PoW and configurable mining address
- TUI mode with live stats, peer table, mempool view, mining tab, wallet tab, and log panel
- Daemon mode for headless servers

**Not yet implemented:**
- Raw transaction RPCs (getrawtransaction, sendrawtransaction, decoderawtransaction)
- Transaction relay (accepts transactions from peers but doesn't relay them)
- Transaction creation and signing (wallet is read-only)
- Private key encryption

## Workspace structure

The project is organized as a Cargo workspace with isolated crates:

| Crate | Purpose |
|-------|---------|
| **i0coin-consensus** | Pure consensus logic: types, script engine, difficulty, validation, auxpow. Zero IO dependencies (no tokio, no filesystem, no network). This isolation guarantees consensus code cannot accidentally depend on infrastructure concerns |
| **i0coin-core** | Node infrastructure: networking, storage, chainstate, mempool, RPC, wallet. Depends on `i0coin-consensus` and re-exports its modules for convenience |
| **i0coin-node** | Binary entry point for the full node |
| **i0coin-wallet** | Tauri-based GUI wallet (WIP) |

## Architecture

```
+------------------------------------------------------+
|                     Networking                        |
|  Peer management, message dispatch, block download    |
|  docs/networking.md                                   |
+------------------------------------------------------+
|                     Consensus                         |
|  Difficulty, validation, script engine, chainstate    |
|  docs/consensus.md                                    |
+------------------------------------------------------+
|                      Storage                          |
|  Headers (redb), blocks (flat files), peers (bincode) |
|  docs/storage.md                                      |
+------------------------------------------------------+
|                     Protocol                          |
|  Wire format, messages, handshake, state machine      |
|  docs/protocol.md                                     |
+------------------------------------------------------+
|                       RPC                             |
|  JSON-RPC 1.0 server, authentication, commands        |
|  docs/rpc.md                                          |
+------------------------------------------------------+
```

## Building and running

Requires Rust (stable). No C/C++ dependencies.

```bash
cargo build --release
cp target/release/i0coin-rs .
```

### CLI options

```
./i0coin-rs                                    # TUI mode (default)
./i0coin-rs --daemon                           # Daemon mode, logs to stderr
./i0coin-rs --seed 10.0.0.1:7333              # Custom seed node
./i0coin-rs --no-dns-seed                     # Disable DNS peer discovery
./i0coin-rs --datadir /path/to/data           # Custom data directory
./i0coin-rs --no-logfile                      # Disable debug.log file output
./i0coin-rs --rpc                             # Enable JSON-RPC server
./i0coin-rs --rpcport 7332                    # RPC port (default: 7332)
./i0coin-rs --rpcbind 127.0.0.1              # RPC bind address (default: 127.0.0.1)
./i0coin-rs --rpcuser user --rpcpassword pass # RPC authentication
./i0coin-rs --mine                           # Enable embedded miner
./i0coin-rs --mine-to i0c1...               # Mine to specific address
./i0coin-rs --help                            # Show all options
```

### TUI mode

The default mode launches a terminal UI with tabs for node overview, mempool stats, connected peers, logs, mining, and wallet. The wallet tab shows balance, unspent UTXOs, and transaction history with subtab switching via `1`/`2` keys. Press `q` to quit.

### Daemon mode

Use `--daemon` to run without a TUI. All logs go to stderr with timestamps. Suitable for headless servers and background operation.

## Configuration

### Data directory

Default: `~/.i0coin/`. Override with `--datadir`. Contains all persistent state (headers, blocks, chainstate, peers, bans, logs). See [docs/storage.md](docs/storage.md) for the full directory layout.

### Log levels

Controlled via the `RUST_LOG` environment variable (powered by `tracing-subscriber`):

```bash
RUST_LOG=info ./i0coin-rs --daemon    # Info and above (default)
RUST_LOG=debug ./i0coin-rs            # Debug and above
RUST_LOG=trace ./i0coin-rs            # Everything
```

All logs are also written to `debug.log` in the data directory (append mode, persists across restarts). Disable with `--no-logfile`.

### Seed nodes

DNS seeds are resolved on startup unless `--no-dns-seed` is passed.

### JSON-RPC server

Disabled by default. Enable with `--rpc`. Supports cookie-based authentication (auto-generated in the data directory) or explicit credentials via `--rpcuser` and `--rpcpassword`. See [docs/rpc.md](docs/rpc.md) for the full command reference.

Wallet commands (Bitcoin Core-compatible): `getnewaddress`, `getbalance`, `listunspent`, `listtransactions`, `importaddress`, `getwalletinfo`, `validateaddress`.

### Wallet

The wallet generates and stores keypairs (Schnorr by default, ECDSA optional), tracks UTXOs and transaction history for owned addresses, and exposes state via RPC. Keys are stored unencrypted in `wallet.redb` in the data directory. The wallet is read-only -- it cannot create or sign transactions.

To mine to a wallet-generated address:
```bash
# Generate an address via RPC
curl -s --user user:pass -d '{"method":"getnewaddress"}' http://127.0.0.1:7332 | jq -r .result

# Start mining to it
./i0coin-rs --mine --mine-to i0c1... --rpc
```

Without `--mine-to`, the miner uses the first key in the wallet. If no keys exist and no `--mine-to` is provided, the miner will not start.

## Web UI

A browser-based dashboard that displays node status in real time by polling the JSON-RPC server every 5 seconds. Shows node info, blockchain state, mempool stats, and connected peers.

Requires Python 3.12+ and the RPC server to be enabled on the node.

```bash
cd webui
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Run with cookie auth (reads credentials from the data directory automatically):

```bash
python app.py
```

Run with explicit credentials:

```bash
python app.py --rpcuser user --rpcpassword pass
```

Options: `--rpchost`, `--rpcport`, `--datadir`, `--host`, `--port`. Defaults to `http://127.0.0.1:7332` for the node and `http://127.0.0.1:5000` for the dashboard.

## Known limitations

- **Single-core machines**: On systems with only 1 CPU core, block and header download timeouts may fire prematurely. The async runtime shares the core with block validation and processing, so under load the timeout timers can expire even though peers responded in time. Minimum 2 cores recommended
- **Slow peer handling**: Peers that consistently time out are automatically excluded from block and header requests (5 strikes = exclusion), but remain connected for other protocol traffic. Recovery is automatic via 5-minute strike decay. On single-core machines, this may exclude peers that are responding in time but losing the race against block processing for CPU time

## Notable dependencies

- **redb** -- Pure Rust embedded key-value database for persistent header, block index, and chainstate storage. ACID transactions, zero C/C++ linkage
- **k256** -- secp256k1 elliptic curve for ECDSA and BIP-340 Schnorr signature verification in the script engine
- **rkyv** -- Zero-copy serialization for efficient block storage
- **siphasher** -- Keyed SipHash for deterministic addr relay peer selection
- **axum** -- HTTP server powering the JSON-RPC interface
- **ratatui** -- Terminal UI framework for the interactive node dashboard
- **rayon** -- Data parallelism for script verification during block connection
- **tokio** -- Async runtime for all networking and I/O
- **dashmap** -- Concurrent hash map for lock-free peer state access

## Contributing

```bash
cargo test              # Run all tests
cargo clippy            # No warnings allowed
cargo fmt --check       # Must pass
```

Follow the coding standards in [CLAUDE.md](CLAUDE.md). Key points: TDD methodology, no `unwrap`/`expect` in production code, `anyhow` for errors with `.context()` at module boundaries, structured logging via `tracing`.

AI-assisted contributions are encouraged, but PRs that don't meet minimum quality standards won't be reviewed. At minimum, all contributions must follow CLAUDE.md. All merged PRs are reviewed and approved by a human and by Claude.

## License

Apache-2.0. See [LICENSE](LICENSE).
