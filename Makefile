# authproxy-connector: build and test helpers.
# TLS is pure Rust (rustls + ring) with CA roots embedded; no OpenSSL.

TARGET ?= x86_64-unknown-linux-musl
BIN := authproxy-connector

.PHONY: build build-static test fmt fmt-check clippy deny msrv check run vectors-check clean

## Native release binary (links only the OS libc).
build:
	cargo build --release --locked

## Fully static Linux binary: no system packages at all (what the container image ships).
## Needs the musl target and a C toolchain for `ring` (see CONTRIBUTING.md).
build-static:
	rustup target add $(TARGET)
	cargo build --release --locked --target $(TARGET)
	@echo "built: target/$(TARGET)/release/$(BIN)"

## Unit tests + the shared protocol vectors (no network).
test:
	cargo test --locked

fmt:
	cargo fmt --all

fmt-check:
	cargo fmt --all --check

clippy:
	cargo clippy --all-targets --locked -- -D warnings

## Licenses, advisories, bans and sources (needs cargo-deny).
deny:
	cargo deny --locked check

## Tests on the minimum supported Rust version (rust-version in Cargo.toml).
MSRV := $(shell sed -n 's/^rust-version = "\(.*\)"$$/\1/p' Cargo.toml)
msrv:
	rustup toolchain install $(MSRV) --profile minimal
	cargo +$(MSRV) test --locked

## The vendored vectors match their checksums (what CI checks).
vectors-check:
	cd vectors && (sha256sum --check --strict SHA256SUMS 2>/dev/null || shasum -a 256 --check --strict SHA256SUMS)

## The core of what CI runs (CI adds the OS matrix, MSRV, deny, release build, image and secret scan).
check: fmt-check clippy test vectors-check

run:
	cargo run --release -- $(ARGS)

clean:
	cargo clean
