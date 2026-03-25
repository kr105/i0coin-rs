#!/usr/bin/env bash
# Runs all fuzz targets with appropriate max_len and duration
# Usage: ./fuzz_all.sh [seconds_per_target]
#   Default: 300 seconds (5 minutes) per target

set -euo pipefail

DURATION="${1:-300}"

# target -> max_len mapping based on protocol limits:
#   MAX_MESSAGE_SIZE = 32MB (but we cap fuzzing at reasonable sizes)
#   MAX_BLOCK_SIZE   = 1MB
#   MAX_SCRIPT_SIZE  = 10KB
#   Varint           = 9 bytes
#   Compact nBits    = 4 bytes
declare -A TARGETS=(
    # Blocks: up to MAX_BLOCK_SIZE (1MB), 256KB is practical for fuzzing
    [fuzz_block_v1]=262144
    [fuzz_block_v2]=262144

    # Transactions: typical max is bounded by block size, 64KB covers large txs
    [fuzz_transaction_v1]=65536
    [fuzz_transaction_v2]=65536

    # Network framing: header (24 bytes) + payload, 65KB covers most messages
    [fuzz_message]=65536

    # Network queue: streaming buffer, test with multiple messages worth of data
    [fuzz_network_queue]=131072

    # Message subtypes: version (~100B), addr (~30KB), inv (~50KB), headers (~160KB)
    [fuzz_message_version]=512
    [fuzz_message_addr]=32768
    [fuzz_message_inv]=65536
    [fuzz_message_headers]=262144
    [fuzz_message_headers_v2]=262144
    [fuzz_message_getheaders]=4096

    # Address: bech32m strings, ~100 chars is plenty
    [fuzz_address]=256

    # Script engine: MAX_SCRIPT_SIZE is 10KB, double for sig+pubkey split
    [fuzz_script_engine]=20000
    [fuzz_verify_script]=20000

    # AuxPoW: coinbase tx + 2 merkle branches + parent header, 64KB is generous
    [fuzz_auxpow]=65536

    # Compact target: exactly 4 bytes input
    [fuzz_compact_target]=4

    # Varint: 1 prefix byte + up to 8 data bytes
    [fuzz_varint]=9
)

FAILED=()

for target in "${!TARGETS[@]}"; do
    max_len="${TARGETS[$target]}"
    echo "=== Running $target (max_len=$max_len, ${DURATION}s) ==="
    if ! cargo +nightly fuzz run "$target" -- \
        -max_len="$max_len" \
        -max_total_time="$DURATION"; then
        FAILED+=("$target")
    fi
    echo ""
done

if [ ${#FAILED[@]} -gt 0 ]; then
    echo "=== FAILED TARGETS ==="
    printf '  %s\n' "${FAILED[@]}"
    exit 1
else
    echo "=== All targets passed ==="
fi
