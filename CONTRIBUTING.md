# Contributing to authproxy-connector

Thanks for your interest. The organization-wide rules (Conventional Commit pull request titles,
squash merges, the Code of Conduct, licensing of contributions, security reports) are in
[getauthproxy/.github](https://github.com/getauthproxy/.github/blob/main/CONTRIBUTING.md). This
file covers this repository.

## Ground rules

- **No new dependencies without a strong reason.** The connector is hand-written on the Rust
  standard library: the WebSocket client, HTTP/1.1, JSON, the protocol engine and the login. The
  only crates are the TLS stack (`rustls` with `ring`, `webpki-roots`, and `rustls-native-certs` for
  `--system-ca`), `ctrlc` for a graceful Ctrl-C / SIGTERM, and `nix`, which `ctrlc` already links, to
  signal a process group. Discuss a new crate in an issue first. `deny.toml` bans OpenSSL, native-tls
  and aws-lc outright.
- **No `unsafe`.** The crate sets `unsafe_code = "forbid"`.
- **The protocol is a contract.** `src/protocol/` must pass every vector in `vectors/`, the same
  files the relay runs. Never edit `vectors/` by hand: they are vendored from the relay's source by
  `scripts/sync-vectors.sh`, and CI checks them against `vectors/SHA256SUMS`. A protocol change
  starts in the relay, as a new vector.
- **Security invariants stay intact:**
  - credentials come from the environment, a file or the 0600 login store, never from argv, and
    are never printed, logged or put in a URL;
  - TLS to AuthProxy is always verified (only the local leg has `--local-insecure-tls`), against the
    built-in roots unless the operator passes `--system-ca`, and never by any other CA for `update`
    (`src/trust.rs`);
  - the connector connects only to its `--to` target, never to a host named by the relay, and never
    through an outbound proxy (`src/proxy.rs` is for AuthProxy and `update` only);
  - `--mcp` opens no port, and runs only the program on the command line, never through a shell of ours;
  - every head is validated before a byte reaches the local socket;
  - nothing from the network reaches the terminal without the sanitizer.

## Development

You need Rust 1.85 or newer (the MSRV, checked in CI) and, for `make deny`,
[cargo-deny](https://github.com/EmbarkStudios/cargo-deny).

```bash
make check       # fmt --check, clippy -D warnings, tests (incl. the protocol vectors)
make test        # unit tests + vectors, no network
make deny        # licenses, advisories, bans, sources
make msrv        # tests on the MSRV toolchain (rustup installs it)
make build       # release build for this machine
```

`AUTHPROXY_CONNECTOR_DEBUG=1` prints a trace of stream events (ids, codes and sizes, never
contents) to stderr.

### Fuzzing

`fuzz/` is a [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) package of its own (the
connector gains no dependency from it): `ws_reassembly` drives WebSocket message reassembly in the
engine with hostile frames and checks the credit invariant, the 1 MiB cap and the UTF-8 check.

```bash
cargo +nightly fuzz run ws_reassembly
```

### Interop with the relay

The relay is not open source. Its maintainers run this binary against the real relay under local
`workerd` before every protocol-relevant change (connect, round trips, uploads, SSE, the 1012
drain, Ctrl-C, refused keys, interactive tickets).

### Static Linux builds

```bash
make build-static TARGET=x86_64-unknown-linux-musl    # or aarch64-unknown-linux-musl
```

`musl` targets link statically by default. `ring` needs a C compiler for the target: on Linux
install `musl-tools`; from macOS use a musl cross toolchain or [`cross`](https://github.com/cross-rs/cross).

## CI

On every pull request (`.github/workflows/`):

- `ci.yml`: fmt, clippy `-D warnings`, tests on Linux/macOS/Windows, the MSRV, cargo-deny, a
  static musl build, a TruffleHog secret scan of the whole history, the vendored vectors against
  their checksums, the release build for all five targets as a dry run, and the installers run
  against that dry-run release;
- `docker.yml`: the container image for linux/amd64 and linux/arm64, built without pushing,
  smoke-run, and scanned with Trivy (image and Dockerfile);
- `pr-title.yml`: the title is a Conventional Commit.

Most Rust jobs are reusable workflows from
[getauthproxy/.github](https://github.com/getauthproxy/.github), pinned by commit SHA.
`scorecard.yml` runs OpenSSF Scorecard on `main`. Renovate keeps dependencies, action pins and
images current (preset in getauthproxy/.github).

## Releases

Don't bump the version or edit `CHANGELOG.md` yourself: release-plz does it in the release pull
request, from the Conventional Commit titles (see "Releases" in the README).

A release is published only once CI's `installer (macos-15)` job has passed on its commit. GitHub may have no macOS machine in
time, or a later push to `main` may cancel that CI run: the release run then stops, with the tag and a draft release. To finish it:

1. Run the CI workflow on the tag (`gh workflow run ci.yml --ref vX.Y.Z`), and its failed jobs again until `installer (macos-15)` passes.
   Not the old run on `main`: it and the current one would cancel each other.
2. In the release run, choose **Re-run failed jobs**, within 7 days: the binaries it built are kept no longer. Not "Re-run all jobs": the tag
   exists by then, so that run would publish nothing and still be green.

Version bumps here, including while the version is `0.x` (`features_always_increment_minor` in
`release-plz.toml`):

- `fix:` / `perf:` → patch (`0.2.0` → `0.2.1`);
- `feat:` → minor (`0.2.1` → `0.3.0`);
- a breaking change (`!`) → minor while at `0.x`, major from `1.0`.

The binaries and the container image always share one version.
