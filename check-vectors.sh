#!/bin/sh
# Checks that vectors/ is up to date with the reference, and that every implementation
# reproduces every vector. Run from anywhere; exits non-zero on the first failure.
set -eu
root=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

echo "== primitive KATs"
"$root/kat/run.sh"

echo "== vectors are up to date"
(cd "$root/rust" && cargo run -q --release --bin gen-vectors -- "$tmp" >/dev/null)
diff -r -x README.md "$root/vectors" "$tmp"

echo "== rust reproduces vectors"
(cd "$root/rust" && cargo test -q --release --test vectors)

if [ -f "$root/ts/package.json" ]; then
  echo "== typescript reproduces vectors"
  (cd "$root/ts" && npm test --silent)
fi
echo "all vectors reproduced"
