Test-only TLS identities, used by the TLS unit tests to run local rustls servers. Both CA keys were
discarded. They protect nothing and nothing outside these tests trusts them.

- `test-only-ca`, `test-only-localhost`: a throwaway CA certificate and a leaf certificate + key for
  `localhost` / 127.0.0.1 (ECDSA P-256, DER), for `src/net.rs`.
- `test-only-resigning-ca.pem`, `test-only-resigned-*`: what a proxy that re-signs TLS presents, for
  `src/trust.rs`: its CA (PEM, as in `SSL_CERT_FILE`), and three leaves with one key: for `localhost`,
  for another host, and for `localhost` but expired in 2020.
