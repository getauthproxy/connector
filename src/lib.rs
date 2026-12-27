//! The AuthProxy Tunnel connector (`authproxy-connector`).
//!
//! It holds one outbound WebSocket to AuthProxy's relay and serves each request the relay opens
//! from a local app over HTTP/1.1, so the app needs no public URL (ADR-040). Everything is
//! hand-written on the standard library except TLS and crypto (rustls + ring, with Mozilla's CA
//! roots compiled in, and rustls-native-certs for `--system-ca`) and signal handling (ctrlc). See `README.md`.
//!
//! | Module | Role |
//! |---|---|
//! | [`protocol`] | `authproxy-tunnel.v1`: frames, heads, flow control (sans-IO), shared vectors |
//! | [`ws`] | RFC 6455 client |
//! | [`wsleg`] | the local leg of a tunnelled WebSocket (ADR-052) |
//! | [`net`] | TCP/TLS streams a reader and a writer thread share |
//! | [`proxy`] | `HTTPS_PROXY` and friends: `CONNECT`, never for the local leg |
//! | [`trust`] | which CAs may vouch for AuthProxy: the built-in roots, `--system-ca` |
//! | [`tunnel`] | one relay connection: the session thread and the stream workers |
//! | [`http1`] | the local leg: HTTP/1.1 to the `--to` target |
//! | [`supervisor`] | reconnects, back-off, close codes |
//! | [`api`] | credentials, connect tickets, the 0.2.0 `<port>` calls |
//! | [`share`] | `<port>`'s site through `sites_share` (ADR-063), `--allow` |
//! | [`cli_store`] | shared sign-in: the `authproxy` CLI's session, read-only |
//! | [`mcp`] | `--mcp`: a stdio MCP server served over the tunnel |
//! | [`apps`] | several apps: the list on this machine that says where each one runs |
//! | [`several`] | several apps: which ones, asked once a minute, and one connection for each |
//! | [`cli`] | the command line |

pub mod api;
pub mod apps;
pub mod cli;
pub mod cli_store;
pub mod config;
pub mod error;
pub mod http1;
pub mod httpcore;
pub mod json;
pub mod log;
pub mod mcp;
pub mod net;
pub mod notice;
pub mod oauth;
pub mod protocol;
pub mod proxy;
pub mod session;
pub mod several;
pub mod share;
pub mod store;
pub mod supervisor;
pub mod tls;
pub mod trust;
pub mod tunnel;
pub mod update;
pub mod urlenc;
pub mod ws;
pub mod wsleg;

#[cfg(test)]
pub mod testutil;

use std::time::{SystemTime, UNIX_EPOCH};

/// Wall-clock milliseconds since the Unix epoch.
pub fn clock_now_ms() -> i128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i128)
        .unwrap_or(0)
}

/// Ends the process when the thread that holds it panics: for the few threads whose silent end would leave the program half alive.
pub(crate) struct EndOnFault;

impl Drop for EndOnFault {
    fn drop(&mut self) {
        if std::thread::panicking() {
            log::error("An internal fault ended the connector. Please report it.");
            mcp::kill_all();
            std::process::exit(supervisor::exit::ERROR);
        }
    }
}
