#!/bin/sh
# Run the third-party primitive KATs in both language stacks. Exits non-zero on any failure.
set -e
cd "$(dirname "$0")"
(cd rust && cargo run --release --quiet)
(cd ts && npm ci --ignore-scripts --no-audit --no-fund --silent && node kat.mjs)
