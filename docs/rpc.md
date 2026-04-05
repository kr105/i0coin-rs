# RPC Interface

## Enabling

The RPC server is disabled by default. Enable with `--rpc`:

    i0coin-rs --rpc --daemon

The server listens on `127.0.0.1:7332` by default.

## CLI Options

| Option | Default | Description |
|---|---|---|
| `--rpc` | off | Enable the JSON-RPC server |
| `--rpcport` | 7332 | Listen port |
| `--rpcbind` | 127.0.0.1 | Bind address |
| `--rpcuser` | none | Auth username (requires `--rpcpassword`) |
| `--rpcpassword` | none | Auth password (requires `--rpcuser`) |

## Authentication

Every request must include HTTP Basic authentication.

**Cookie auth (default):** When `--rpcuser` and `--rpcpassword` are not set, the server generates a random cookie file at `<datadir>/.cookie` containing `__cookie__:<base64-random>`. Clients read this file to authenticate. The cookie file is created with mode 0600 on Unix. It is deleted on clean shutdown.

**Explicit credentials:** Set both `--rpcuser` and `--rpcpassword`. No cookie file is created. Setting only one of the two is an error.

Credential comparison uses constant-time equality to prevent timing attacks.
Failed authentication is tracked per source IP. After 10 failed attempts within 60 seconds, further invalid auth from that source is rate limited for 60 seconds. Successful authentication bypasses the lockout and clears that source's failure window.

## Protocol

JSON-RPC 1.0 over HTTP POST to `/`.

### Request format

```json
{"jsonrpc": "1.0", "id": 1, "method": "getinfo", "params": []}
```

- `method` -- command name (string, required)
- `params` -- positional arguments (array, defaults to `[]` if omitted)
- `id` -- caller-chosen identifier, echoed in the response

### Batch requests

Send a JSON array of request objects. The response is a JSON array of the same length, in the same order.

```json
[
  {"jsonrpc": "1.0", "id": 1, "method": "getblockcount", "params": []},
  {"jsonrpc": "1.0", "id": 2, "method": "getdifficulty", "params": []}
]
```

### Response format

```json
{"result": <value>, "error": null, "id": 1}
```

On error, `result` is `null` and `error` is `{"code": <int>, "message": <string>}`.

## Commands

### Blockchain

| Command | Parameters | Description |
|---|---|---|
| `getblockchaininfo` | | Chain name, block/header heights, best hash, difficulty, chainwork |
| `getbestblockhash` | | Hash of the tip block |
| `getblockcount` | | Height of the tip block |
| `getdifficulty` | | Current proof-of-work difficulty |
| `getblockhash` | `height` | Hash of the block at the given height |
| `getblockheader` | `"hash"` `(verbose)` | Header data. Verbose (default true) returns JSON object; false returns hex |
| `getblock` | `"hash"` `(verbosity)` | Block data. 0 = raw hex, 1 (default) = JSON with txids, 2 = JSON with full transactions |
| `getblockfilter` | `hash_or_height` | Compact block filter for the specified V2 block |
| `getblockfilterbatch` | `startheight` `count` | Batch of compact block filters (max 1000) for light wallet sync |

### Mempool

| Command | Parameters | Description |
|---|---|---|
| `getmempoolinfo` | | Transaction count, total size in bytes, total fees |
| `getrawmempool` | `(verbose)` | Array of txids, or object mapping txid to size/fee/time if verbose. The `time` field is the Unix timestamp when the transaction was added to the mempool |

### Mining

| Command | Parameters | Description |
|---|---|---|
| `getblocktemplate` | `(request)` | Block template for mining. See below for modes |
| `submitblock` | `"hexdata"` | Submit a solved block as hex-encoded v2 block data. Returns null on success, or a reject reason string ("duplicate", "inconclusive", or validation failure) |
| `getmininginfo` | | Current mining state: blocks, difficulty, networkhashps (always 0), pooledtx, chain |

#### getblocktemplate modes

**Template mode (default):** Call with no parameters or `{"capabilities":["coinbasetxn","workid","coinbase/append"]}`. Returns a template object with fields: `version`, `previousblockhash`, `transactions` (array), `coinbaseaux` (flags object), `coinbasevalue` (satoshis), `longpollid`, `target`, `mintime`, `mutable`, `noncerange`, `sigoplimit`, `sizelimit`, `curtime`, `bits`, `height`, `capabilities`.

Each entry in `transactions` contains: `data` (hex-encoded raw tx), `hash` (txid), `fee` (satoshis), `depends` (empty array), `sigops` (0).

**Longpoll:** Pass the `longpollid` from a previous response in the request object. The server blocks until the chain tip or mempool changes, or until a 60-second timeout expires, then returns a fresh template.

**Proposal mode:** Pass `{"mode":"proposal","data":"<hex-encoded block>"}`. Returns null if the block is valid, or a reject reason string if not.

### Network

| Command | Parameters | Description |
|---|---|---|
| `getpeerinfo` | | Array of connected peers with addr, services, version, subver, inbound flag, ping (placeholder, always 0 -- latency tracking not yet implemented) |
| `getconnectioncount` | | Number of connected peers |
| `getnetworkinfo` | | Node version, subversion, protocol version, connection count |

### Control

| Command | Parameters | Description |
|---|---|---|
| `getinfo` | | Version, protocol version, block/header heights, connections, difficulty |
| `help` | `("command")` | List all commands, or show help for a specific command |
| `stop` | | Initiate clean shutdown |

## Error Codes

| Code | Constant | Meaning |
|---|---|---|
| -32700 | `PARSE_ERROR` | Request body is not valid JSON |
| -32600 | `INVALID_REQUEST` | Missing required fields (e.g. `method`) |
| -32601 | `METHOD_NOT_FOUND` | Unknown command name |
| -32602 | `INVALID_PARAMS` | Wrong parameter types or count |
| -32603 | `INTERNAL_ERROR` | Server-side failure |
| -1 | `MISC_ERROR` | General application error |
| -5 | `INVALID_ADDRESS_OR_KEY` | Invalid address or key |
| -8 | `INVALID_PARAMETER` | Invalid parameter value (wrong type, out of range, etc.) |
| -28 | `IN_WARMUP` | Node is still warming up |

## Examples

Get block count:

    curl -s --user "__cookie__:$(cat ~/.i0coin/.cookie | cut -d: -f2-)" \
         --data-binary '{"jsonrpc":"1.0","id":1,"method":"getblockcount","params":[]}' \
         -H 'Content-Type: application/json' \
         http://127.0.0.1:7332/

With explicit credentials:

    curl -s --user "myuser:mypassword" \
         --data-binary '{"jsonrpc":"1.0","id":1,"method":"getblockchaininfo","params":[]}' \
         -H 'Content-Type: application/json' \
         http://127.0.0.1:7332/

Get a specific block header:

    curl -s --user "myuser:mypassword" \
         --data-binary '{"jsonrpc":"1.0","id":1,"method":"getblockheader","params":["<blockhash>"]}' \
         -H 'Content-Type: application/json' \
         http://127.0.0.1:7332/

Stop the node:

    curl -s --user "myuser:mypassword" \
         --data-binary '{"jsonrpc":"1.0","id":1,"method":"stop","params":[]}' \
         -H 'Content-Type: application/json' \
         http://127.0.0.1:7332/
