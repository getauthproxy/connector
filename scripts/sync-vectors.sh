#!/bin/sh
# Vendor the authproxy-tunnel.v1 shared test vectors (the protocol contract the relay and this
# connector both run) from the AuthProxy source tree, or check that the vendored copy is current.
#
#   scripts/sync-vectors.sh <authproxy-source-dir>           copy them, rewrite SHA256SUMS + SOURCE
#   scripts/sync-vectors.sh --check <authproxy-source-dir>   exit 1 if vectors/ differs from the source
#
# CI can't see the (private) source, so it checks the other half: vectors/ must match SHA256SUMS,
# which only this script writes. A hand edit fails CI; a re-sync is a reviewable diff.
set -eu

check=0
if [ "${1:-}" = "--check" ]; then
  check=1
  shift
fi
src="${1:?usage: $0 [--check] <authproxy-source-dir>}"
from="$src/packages/tunnel-protocol/vectors"
here="$(cd "$(dirname "$0")/.." && pwd)/vectors"
[ -d "$from" ] || { echo "error: $from not found" >&2; exit 1; }

files="README.md clamp.json frames.json headers.json notice.json sanitize.json scenarios.json tables.json"

if [ "$check" = 1 ]; then
  status=0
  for f in $files; do
    if ! cmp -s "$from/$f" "$here/$f"; then
      echo "vectors/$f differs from $from/$f" >&2
      status=1
    fi
  done
  extra="$(cd "$from" && ls -1 | grep -E '\.(json|md)$' || true)"
  for f in $extra; do
    case " $files " in *" $f "*) ;; *) echo "new upstream vector file not vendored: $f" >&2; status=1 ;; esac
  done
  [ "$status" = 0 ] && echo "vectors are current"
  exit "$status"
fi

for f in $files; do cp "$from/$f" "$here/$f"; done
sum() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }
(cd "$here" && sum $files > SHA256SUMS)
rev="$(git -C "$src" rev-parse --short=12 HEAD 2>/dev/null || echo unknown)"
printf 'authproxy-tunnel.v1 vectors, from the AuthProxy source at %s (packages/tunnel-protocol/vectors)\n' "$rev" > "$here/SOURCE"
echo "vendored $(echo $files | wc -w | tr -d ' ') files from $rev; run: cargo test --test vectors"
