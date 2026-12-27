//! Which certificate authorities may vouch for AuthProxy: the relay, the dashboard API, and GitHub
//! for `update`.
//!
//! TLS is all that authenticates the relay to the connector (its bearer only goes the other way),
//! so a CA accepted here can read and change everything in the tunnel. Hence:
//!
//! - By default, only the Mozilla roots compiled into the binary.
//! - With `--system-ca` (or `AUTHPROXY_CONNECTOR_SYSTEM_CA=1`), for networks whose proxy re-signs
//!   TLS: still the built-in roots first, and **only** when they don't know the issuer, a second
//!   connection that accepts the system's roots too. `SSL_CERT_FILE` and `SSL_CERT_DIR` replace the
//!   system's store. An expired certificate or one for another host is refused either way.
//! - `AUTHPROXY_BUILTIN_CA_ONLY=1` wins over the opt-in.
//! - `update` never accepts another CA: it would replace the program over that connection.
//!
//! Every connection applies the rule from the start and reads the store again, so a tunnel that
//! reconnects after months behaves like a new one. Nothing turns verification off.

use crate::error::AppError;
use crate::log;
use crate::net::{self, ConnectError};
use rustls::pki_types::CertificateDer;
use rustls::ClientConfig;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const ENV_SYSTEM_CA: &str = "AUTHPROXY_CONNECTOR_SYSTEM_CA";
pub const ENV_BUILTIN_ONLY: &str = "AUTHPROXY_BUILTIN_CA_ONLY";
const CERT_FILE: &str = "SSL_CERT_FILE";
const CERT_DIR: &str = "SSL_CERT_DIR";
/// The full explanation of a refusal is given again after this long (logs rotate).
const EXPLAIN_EVERY: Duration = Duration::from_secs(24 * 3600);

/// The rule for one run of the program. Built-in roots only until [`Trust::configure`] says more.
#[derive(Default)]
pub struct Trust {
    system: AtomicBool,
    for_update: bool,
    warned: AtomicBool,
    explained: Mutex<HashMap<String, Instant>>,
}

/// The opt-in counts only when it is unmistakable.
pub fn opted_in(value: Option<&str>) -> bool {
    value.is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

/// The restriction counts unless it is clearly off.
fn restricted(value: Option<&str>) -> bool {
    value.is_some_and(|v| !matches!(v.to_ascii_lowercase().as_str(), "" | "0" | "false"))
}

fn env_restricted() -> bool {
    restricted(std::env::var(ENV_BUILTIN_ONLY).ok().as_deref())
}

impl Trust {
    pub fn new() -> Trust {
        Trust::default()
    }

    /// For `authproxy-connector update`: the built-in roots, whatever the environment says.
    pub fn for_update() -> Trust {
        Trust {
            for_update: true,
            ..Trust::default()
        }
    }

    /// Applies `--system-ca` and the environment.
    pub fn configure(&self, flag: bool) {
        let wanted = flag || opted_in(std::env::var(ENV_SYSTEM_CA).ok().as_deref());
        let forbidden = env_restricted();
        if wanted && forbidden {
            log::warn(&format!(
                "{ENV_BUILTIN_ONLY} is set: --system-ca is ignored, only the built-in CA roots are accepted."
            ));
        }
        self.system
            .store(wanted && !forbidden && !self.for_update, Ordering::Relaxed);
    }

    /// With the opt-in, checks at start that the roots can be read (a usage error otherwise),
    /// rather than at some reconnect.
    pub fn check(&self) -> Result<(), AppError> {
        if self.system() {
            extra_roots().map_err(AppError::Usage)?;
        }
        Ok(())
    }

    fn system(&self) -> bool {
        self.system.load(Ordering::Relaxed)
    }

    /// Runs `attempt` (a new TCP connection and its TLS handshake with `host`) under the rule.
    /// `attempt` must send nothing but the handshake.
    pub fn connect<T>(
        &self,
        host: &str,
        attempt: impl Fn(Arc<ClientConfig>) -> Result<T, ConnectError>,
    ) -> Result<T, ConnectError> {
        match attempt(net::verified_config(false)) {
            Err(ConnectError::UnknownIssuer) => {}
            other => return other,
        }
        if !self.system() {
            return Err(ConnectError::Untrusted(self.refusal(host)));
        }
        let roots = extra_roots().map_err(ConnectError::Untrusted)?;
        match attempt(net::config_with_extra_roots(roots)) {
            Err(ConnectError::UnknownIssuer) => Err(ConnectError::Untrusted(self.refusal(host))),
            Ok(t) => {
                if !self.warned.swap(true, Ordering::Relaxed) {
                    log::warn(&format!(
                        "This network re-signs TLS: {host}'s certificate comes from a CA in {}, accepted because of --system-ca. Whoever runs that proxy can read and change this tunnel's traffic and use its credentials.",
                        source()
                    ));
                }
                Ok(t)
            }
            Err(e) => Err(e),
        }
    }

    /// Why `host` was refused and what to do, in two lines; then one short line per attempt.
    fn refusal(&self, host: &str) -> String {
        let mut seen = self.explained.lock().unwrap_or_else(|e| e.into_inner());
        if seen.get(host).is_some_and(|t| t.elapsed() < EXPLAIN_EVERY) {
            return format!(
                "{host}'s certificate is from an unknown issuer (re-signed TLS? see the first message about it)"
            );
        }
        seen.insert(host.to_string(), Instant::now());
        drop(seen);
        if self.system() {
            return format!(
                "{host}'s certificate is from an issuer that neither the built-in CA roots nor {0} know.\n  Add the CA that re-signs this network's TLS to {0}, or ask your network team to exempt {host} from TLS inspection",
                source()
            );
        }
        let cause = format!(
            "{host}'s certificate is from an unknown issuer: a company proxy or antivirus is probably re-signing TLS.\n  Ask your network team to exempt {host} from TLS inspection"
        );
        if self.for_update {
            return format!(
                "{cause}, or update with Homebrew or the installer script: `update` never replaces the program over a connection that someone else could rewrite"
            );
        }
        let how = if env_restricted() {
            format!("unset {ENV_BUILTIN_ONLY} and run with --system-ca")
        } else {
            format!("run with --system-ca (or {ENV_SYSTEM_CA}=1)")
        };
        let ignored = match [CERT_FILE, CERT_DIR]
            .into_iter()
            .find(|v| std::env::var_os(v).is_some())
        {
            Some(v) => format!("; {v} is ignored without it"),
            None => String::new(),
        };
        format!(
            "{cause}, or, if you accept that whoever runs that proxy can read and change this tunnel's traffic and use its credentials, {how}{ignored}"
        )
    }
}

/// `SSL_CERT_FILE`, and the directories in `SSL_CERT_DIR`.
fn cert_paths() -> (Option<PathBuf>, Vec<PathBuf>) {
    let dirs = std::env::var_os(CERT_DIR)
        .map(|v| {
            std::env::split_paths(&v)
                .filter(|p| !p.as_os_str().is_empty())
                .collect()
        })
        .unwrap_or_default();
    (std::env::var_os(CERT_FILE).map(PathBuf::from), dirs)
}

/// Where the extra roots come from, for messages.
fn source() -> &'static str {
    match cert_paths() {
        (Some(_), _) => CERT_FILE,
        (None, dirs) if !dirs.is_empty() => CERT_DIR,
        _ => "the system's trust store",
    }
}

/// The roots the opt-in adds. A file or directory that was named must be usable: falling back to
/// something else would hide the mistake.
fn extra_roots() -> Result<Vec<CertificateDer<'static>>, String> {
    let (file, dirs) = cert_paths();
    let mut certs = Vec::new();
    if let Some(f) = &file {
        certs.extend(load_named(CERT_FILE, Some(f), None)?);
    }
    for d in &dirs {
        certs.extend(load_named(CERT_DIR, None, Some(d))?);
    }
    if file.is_none() && dirs.is_empty() {
        certs = rustls_native_certs::load_native_certs().certs;
        if net::usable_roots(&certs) == 0 {
            return Err(format!(
                "--system-ca: this system has no CA certificates (a container image often has none). Mount a PEM file with your network's CA and set {CERT_FILE} to it"
            ));
        }
    }
    Ok(certs)
}

fn load_named(
    var: &str,
    file: Option<&Path>,
    dir: Option<&Path>,
) -> Result<Vec<CertificateDer<'static>>, String> {
    let path = file.or(dir).unwrap_or(Path::new("")).display();
    let r = rustls_native_certs::load_certs_from_paths(file, dir);
    let usable = net::usable_roots(&r.certs);
    // One stray file in a directory doesn't spoil the others; a file that was named must be sound.
    match r.errors.first() {
        Some(e) if file.is_some() || usable == 0 => {
            Err(format!("Can't read the CA certificates in {var} ({path}): {e}"))
        }
        _ if usable == 0 => Err(format!(
            "{var} ({path}) has no usable CA certificate (PEM, `-----BEGIN CERTIFICATE-----`, is expected)"
        )),
        _ => Ok(r.certs),
    }
}

#[cfg(test)]
#[path = "trust_test.rs"]
pub(crate) mod tests;
