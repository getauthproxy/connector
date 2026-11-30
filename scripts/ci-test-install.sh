#!/bin/sh
# CI only: test install.sh against a dry-run release served from localhost.
# Usage: scripts/ci-test-install.sh <dist-dir>   (the dir holds the archives and SHA256SUMS)
# It installs and runs the binary, then checks that a tampered archive is refused.
set -eu
dist="$1"
tmp="${RUNNER_TEMP:-$(mktemp -d)}"

python3 -m http.server 8765 --bind 127.0.0.1 --directory "$dist" >/dev/null 2>&1 &
server=$!
trap 'kill "$server" 2>/dev/null || true' EXIT
sleep 2

# The real script only accepts https; the test server is plain http on loopback.
sed "s/--proto '=https' --tlsv1.2 //" install.sh > "$tmp/install.sh"
AUTHPROXY_CONNECTOR_DOWNLOAD_URL=http://127.0.0.1:8765 AUTHPROXY_CONNECTOR_INSTALL_DIR="$tmp/bin" \
  sh "$tmp/install.sh"
"$tmp/bin/authproxy-connector" --version

# A tampered archive must be refused.
for f in "$dist"/authproxy-connector-*.tar.gz; do printf 'x' >> "$f"; done
if AUTHPROXY_CONNECTOR_DOWNLOAD_URL=http://127.0.0.1:8765 AUTHPROXY_CONNECTOR_INSTALL_DIR="$tmp/bin2" \
  sh "$tmp/install.sh"; then
  echo "::error::install.sh accepted a tampered archive"
  exit 1
fi
