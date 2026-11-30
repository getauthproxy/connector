Test-only TLS identity for `localhost` / 127.0.0.1, used by the TLS unit tests in `src/net.rs`
to run a local rustls server: a throwaway CA certificate (its key was discarded) and a leaf
certificate + key (ECDSA P-256, DER). It protects nothing and nothing outside these tests trusts it.
