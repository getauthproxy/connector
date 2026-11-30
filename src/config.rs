//! Environment + endpoint configuration.
//!
//! Two deployment targets. For each we need:
//!   - `as_base`    — the OAuth 2.1 Authorization Server issuer (device-grant login lives under
//!                    `${as_base}/_as/*`; interactive mode only);
//!   - `api_base`   — the dashboard origin serving `/api/[org]/…` (connect tickets, site lookup);
//!   - `resource`   — the RFC 8707 audience the token is bound to (= `api_base`);
//!   - `tunnel_url` — the relay's WebSocket endpoint, `wss://tunnel.…/v1/connect`.

use crate::error::AppError;
use crate::urlenc;
use std::env;

#[derive(Debug, Clone, PartialEq)]
pub enum EnvName {
    Prod,
    Staging,
}

impl EnvName {
    pub fn as_str(&self) -> &'static str {
        match self {
            EnvName::Prod => "prod",
            EnvName::Staging => "staging",
        }
    }
}

#[derive(Debug, Clone)]
pub struct EnvConfig {
    pub name: EnvName,
    /// OAuth AS issuer origin, e.g. `https://authproxy.app`.
    pub as_base: String,
    /// Dashboard API origin, e.g. `https://dash.authproxy.app`.
    pub api_base: String,
    /// RFC 8707 audience the token is bound to (= the dashboard origin).
    pub resource: String,
    /// The relay's WebSocket connect URL.
    pub tunnel_url: String,
}

fn prod() -> EnvConfig {
    EnvConfig {
        name: EnvName::Prod,
        as_base: "https://authproxy.app".into(),
        api_base: "https://dash.authproxy.app".into(),
        resource: "https://dash.authproxy.app".into(),
        tunnel_url: "wss://tunnel.authproxy.app/v1/connect".into(),
    }
}

fn staging() -> EnvConfig {
    EnvConfig {
        name: EnvName::Staging,
        as_base: "https://staging.authproxy.app".into(),
        api_base: "https://dash.staging.authproxy.app".into(),
        resource: "https://dash.staging.authproxy.app".into(),
        tunnel_url: "wss://tunnel.staging.authproxy.app/v1/connect".into(),
    }
}

/// Resolve the active environment config. `--staging` (or `AUTHPROXY_ENV=staging`)
/// selects staging; prod is the default.
///
/// Origins can be overridden by `AUTHPROXY_AS_BASE` / `AUTHPROXY_API_BASE` /
/// `AUTHPROXY_RESOURCE` / `AUTHPROXY_TUNNEL_URL` (test/dev only). This is the ONLY way to point
/// the connector at a non-AuthProxy host — a property the security model relies on.
pub fn resolve_env(staging_flag: bool) -> Result<EnvConfig, AppError> {
    let env_var = env::var("AUTHPROXY_ENV")
        .unwrap_or_default()
        .to_ascii_lowercase();
    let use_staging = staging_flag || env_var == "staging";
    let base = if use_staging { staging() } else { prod() };

    let as_base = env::var("AUTHPROXY_AS_BASE").ok();
    let api_base = env::var("AUTHPROXY_API_BASE").ok();
    let resource = env::var("AUTHPROXY_RESOURCE").ok();
    let tunnel_url = match env::var("AUTHPROXY_TUNNEL_URL") {
        Ok(u) if !u.is_empty() => normalize_tunnel_url(&u)?,
        _ => base.tunnel_url.clone(),
    };
    if as_base.is_some() || api_base.is_some() || resource.is_some() {
        return Ok(EnvConfig {
            name: base.name.clone(),
            as_base: normalize_origin(&as_base.unwrap_or_else(|| base.as_base.clone()))?,
            api_base: normalize_origin(&api_base.unwrap_or_else(|| base.api_base.clone()))?,
            resource: normalize_origin(&resource.unwrap_or_else(|| base.resource.clone()))?,
            tunnel_url,
        });
    }
    Ok(EnvConfig { tunnel_url, ..base })
}

pub struct AsEndpoints {
    pub registration: String,
    pub device_authorization: String,
    pub token: String,
    pub revocation: String,
    #[allow(dead_code)]
    pub verification_base: String,
}

/// AS endpoint URLs for an environment (stable paths).
pub fn as_endpoints(env: &EnvConfig) -> AsEndpoints {
    AsEndpoints {
        registration: format!("{}/_as/register", env.as_base),
        device_authorization: format!("{}/_as/device_authorization", env.as_base),
        token: format!("{}/_as/token", env.as_base),
        revocation: format!("{}/_as/revoke", env.as_base),
        verification_base: format!("{}/_as/device", env.as_base),
    }
}

/// Accept `wss://host[:port]/path` (any host: the override is the operator's own choice), or
/// `ws://` on loopback only (the local tunnel Worker in tests). A credential never travels in
/// cleartext off the machine.
pub fn normalize_tunnel_url(raw: &str) -> Result<String, AppError> {
    let lower = raw.to_ascii_lowercase();
    let as_http = if let Some(rest) = lower.strip_prefix("wss://") {
        format!("https://{rest}")
    } else if let Some(rest) = lower.strip_prefix("ws://") {
        format!("http://{rest}")
    } else {
        return Err(AppError::Usage(format!(
            "AUTHPROXY_TUNNEL_URL must be wss:// (or ws:// on loopback only): {raw}"
        )));
    };
    let (host, _) = urlenc::host_port_of(&as_http)
        .ok_or_else(|| AppError::Usage(format!("Invalid AUTHPROXY_TUNNEL_URL: {raw}")))?;
    if lower.starts_with("ws://") && !is_loopback_host(&host) {
        return Err(AppError::Usage(format!(
            "AUTHPROXY_TUNNEL_URL must be wss:// (or ws:// on loopback only): {raw}"
        )));
    }
    Ok(raw.to_string())
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "[::1]" | "::1")
}

/// Reject anything that is not an absolute http(s) origin and return the
/// normalized `scheme://host[:port]` form. Plain `http:` is allowed ONLY for
/// loopback hosts — a non-loopback http override would send the bearer in
/// cleartext (security review M1).
fn normalize_origin(raw: &str) -> Result<String, AppError> {
    let lower = raw.to_ascii_lowercase();
    let origin = urlenc::origin_of(raw)
        .ok_or_else(|| AppError::Generic(format!("Invalid origin: {raw}")))?;
    if lower.starts_with("https://") {
        return Ok(origin);
    }
    if lower.starts_with("http://") {
        // Pull the host out of the normalized origin to test loopback.
        if let Some((host, _port)) = urlenc::host_port_of(raw) {
            if is_loopback_host(&host) {
                return Ok(origin);
            }
        }
    }
    Err(AppError::Generic(format!(
        "Origin must be https (or http on loopback only): {raw}"
    )))
}

/// True when any origin-override env var is set (test/dev escape hatch).
pub fn has_origin_override() -> bool {
    env::var("AUTHPROXY_AS_BASE").is_ok()
        || env::var("AUTHPROXY_API_BASE").is_ok()
        || env::var("AUTHPROXY_RESOURCE").is_ok()
}

pub fn cli_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// `darwin-arm64`, `linux-x64`, `windows-x64`…: HELLO's `os` and the User-Agent platform.
pub fn platform() -> String {
    let os = match env::consts::OS {
        "macos" => "darwin",
        other => other,
    };
    let arch = match env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        other => other,
    };
    format!("{os}-{arch}")
}

/// The User-Agent sent on every request (a bare/default UA can trip the WAF).
pub fn user_agent() -> String {
    format!("authproxy-connector/{} ({})", cli_version(), platform())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_https_and_loopback_http() {
        assert_eq!(
            normalize_origin("https://dash.authproxy.app/x").unwrap(),
            "https://dash.authproxy.app"
        );
        assert_eq!(
            normalize_origin("http://localhost:8787").unwrap(),
            "http://localhost:8787"
        );
        assert!(normalize_origin("http://evil.example").is_err());
        assert!(normalize_origin("ftp://x").is_err());
    }

    #[test]
    fn tunnel_url_override_is_wss_or_loopback_ws() {
        assert!(normalize_tunnel_url("wss://tunnel.example.com/v1/connect").is_ok());
        assert!(normalize_tunnel_url("ws://127.0.0.1:8787/v1/connect").is_ok());
        assert!(normalize_tunnel_url("ws://evil.example/v1/connect").is_err());
        assert!(normalize_tunnel_url("https://tunnel.example.com/v1/connect").is_err());
    }

    #[test]
    fn platform_names() {
        let p = platform();
        assert!(p.contains('-'));
        assert!(user_agent().starts_with("authproxy-connector/"));
    }
}
