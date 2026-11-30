#!/bin/sh
# Install the AuthProxy connector (authproxy-connector) from its GitHub releases (Linux and macOS).
#
#   curl -fsSL https://github.com/getauthproxy/connector/releases/latest/download/install.sh | sh
#
# Environment:
#   AUTHPROXY_CONNECTOR_VERSION      version to install, e.g. 0.1.0 (default: the latest release)
#   AUTHPROXY_CONNECTOR_INSTALL_DIR  where to put the binary (default: $HOME/.local/bin)
#   AUTHPROXY_CONNECTOR_DOWNLOAD_URL base URL of the release files (default: GitHub releases; for mirrors)
#
# The archive is checked against the release's SHA256SUMS before anything is installed.
set -eu

repo="getauthproxy/connector"
bin="authproxy-connector"

say() { printf '%s\n' "$*" >&2; }
fail() { say "error: $*"; exit 1; }

detect_target() {
  os="$(uname -s)"
  arch="$(uname -m)"
  if [ "$os" = "Darwin" ] && [ "$arch" = "x86_64" ] &&
    [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || echo 0)" = "1" ]; then
    arch="arm64" # an Intel shell under Rosetta on Apple silicon: install the native build
  fi
  case "$os/$arch" in
    Linux/x86_64 | Linux/amd64) echo "x86_64-unknown-linux-musl" ;;
    Linux/aarch64 | Linux/arm64) echo "aarch64-unknown-linux-musl" ;;
    Darwin/x86_64) echo "x86_64-apple-darwin" ;;
    Darwin/arm64 | Darwin/aarch64) echo "aarch64-apple-darwin" ;;
    *) fail "no release build for $os/$arch; see https://github.com/$repo#install" ;;
  esac
}

download() {
  if command -v curl >/dev/null 2>&1; then
    curl --proto '=https' --tlsv1.2 -fsSL -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then
    wget --https-only -q -O "$2" "$1"
  else
    fail "curl or wget is required"
  fi
}

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    fail "sha256sum or shasum is required to verify the download"
  fi
}

main() {
  target="$(detect_target)"
  version="${AUTHPROXY_CONNECTOR_VERSION:-}"
  version="${version#v}"
  if [ -n "${AUTHPROXY_CONNECTOR_DOWNLOAD_URL:-}" ]; then
    base="${AUTHPROXY_CONNECTOR_DOWNLOAD_URL%/}"
  elif [ -n "$version" ]; then
    base="https://github.com/$repo/releases/download/v$version"
  else
    base="https://github.com/$repo/releases/latest/download"
  fi
  dir="${AUTHPROXY_CONNECTOR_INSTALL_DIR:-$HOME/.local/bin}"
  asset="$bin-$target.tar.gz"

  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT INT TERM

  say "Downloading $asset (${version:-latest})"
  download "$base/$asset" "$tmp/$asset"
  download "$base/SHA256SUMS" "$tmp/SHA256SUMS"

  expected="$(awk -v f="$asset" '$2 == f || $2 == "*" f {print $1}' "$tmp/SHA256SUMS")"
  [ -n "$expected" ] || fail "$asset is not listed in SHA256SUMS"
  actual="$(sha256 "$tmp/$asset")"
  [ "$expected" = "$actual" ] || fail "checksum mismatch for $asset (expected $expected, got $actual)"
  say "Checksum OK"

  tar -xzf "$tmp/$asset" -C "$tmp"
  mkdir -p "$dir"
  cp "$tmp/$bin-$target/$bin" "$tmp/$bin.new"
  chmod 0755 "$tmp/$bin.new"
  mv -f "$tmp/$bin.new" "$dir/$bin"
  say "Installed $("$dir/$bin" --version) to $dir/$bin"

  case ":$PATH:" in
    *":$dir:"*) ;;
    *) say "Note: $dir is not in your PATH. Add it, for example: export PATH=\"$dir:\$PATH\"" ;;
  esac
}

main "$@"
