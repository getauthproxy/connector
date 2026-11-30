//! Shared sign-in: reuse the `authproxy` CLI's session (getauthproxy/cli) so nobody signs in twice.
//!
//! **Read-only, access token only.** The connector never writes the CLI's store and never uses
//! its refresh token: the AuthProxy authorization server rotates refresh tokens, so refreshing with
//! the CLI's would sign the CLI out. The file is re-read before every connect ticket, so a refresh
//! the CLI does on its own is picked up.
//!
//! The CLI's store (its `src/store.rs`): `credentials.json` in `AUTHPROXY_CONFIG_DIR`, else
//! `%APPDATA%\authproxy` on Windows, else `$XDG_CONFIG_HOME/authproxy` or `~/.config/authproxy`.
//! `{"version":1,"envs":{"prod"|"staging":{clientId, accessToken, refreshToken?, scope, expiresAt
//! (epoch ms), resource, asBase, apiBase}}}`, written `0600` in a `0700` directory.
//!
//! A session is used only when all of these hold:
//! - on Unix, the file and its directory are real (not symlinks), owned by this user, and not
//!   readable or writable by group or others;
//! - the slot's origins equal the connector's (a token is only ever sent where it was minted for);
//! - its scope includes `dashboard:write` (minting a ticket is a write);
//! - the access token has more than a minute left.

use crate::config::EnvConfig;
use crate::json;
use std::fs;
use std::path::PathBuf;

/// Refuse a token with less than this left (the same skew the CLI uses before refreshing).
const MIN_LIFETIME_MS: i128 = 60_000;
const MAX_FILE: u64 = 1 << 20;

/// The CLI's config directory, as getauthproxy/cli computes it.
pub fn cli_config_dir() -> PathBuf {
    if let Ok(d) = std::env::var("AUTHPROXY_CONFIG_DIR") {
        if !d.is_empty() {
            return PathBuf::from(d);
        }
    }
    #[cfg(windows)]
    if let Ok(appdata) = std::env::var("APPDATA") {
        if !appdata.trim().is_empty() {
            return PathBuf::from(appdata).join("authproxy");
        }
    }
    let base = match std::env::var("XDG_CONFIG_HOME") {
        Ok(x) if !x.trim().is_empty() => PathBuf::from(x),
        _ => PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".into())).join(".config"),
    };
    base.join("authproxy")
}

/// Why the CLI's session can't be used (for one explanatory line).
#[derive(Debug, PartialEq)]
pub enum Unusable {
    /// No CLI store, or no session for this environment: nothing to say.
    Absent,
    /// The file is unsafe to trust (permissions, owner, symlink).
    Unsafe,
    /// Signed in to other origins (an override, or another environment's slot).
    OtherOrigins,
    /// Signed in read-only.
    ReadOnly,
    /// The access token expired; `authproxy` refreshes it the next time it runs.
    Expired,
}

#[cfg(unix)]
fn private_to_me(path: &std::path::Path, dir: bool) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(m) = fs::symlink_metadata(path) else {
        return false;
    };
    let kind_ok = if dir { m.is_dir() } else { m.is_file() };
    let owner_ok = crate::store::current_uid().is_none_or(|uid| m.uid() == uid);
    kind_ok && !m.file_type().is_symlink() && owner_ok && m.mode() & 0o077 == 0
}

/// The CLI's access token for this environment, if it can be used now.
pub fn access_token(env: &EnvConfig, now_ms: i128) -> Result<String, Unusable> {
    let dir = cli_config_dir();
    let path = dir.join("credentials.json");
    let meta = fs::symlink_metadata(&path).map_err(|_| Unusable::Absent)?;
    #[cfg(unix)]
    if !private_to_me(&dir, true) || !private_to_me(&path, false) {
        return Err(Unusable::Unsafe);
    }
    if !meta.is_file() || meta.len() > MAX_FILE {
        return Err(Unusable::Unsafe);
    }
    let raw = fs::read_to_string(&path).map_err(|_| Unusable::Absent)?;
    let doc = json::parse(&raw).map_err(|_| Unusable::Absent)?;
    let slot = doc
        .get("envs")
        .and_then(|e| e.get(env.name.as_str()))
        .ok_or(Unusable::Absent)?;
    let field = |k: &str| slot.get_str(k).unwrap_or("");
    if field("asBase") != env.as_base
        || field("apiBase") != env.api_base
        || field("resource") != env.resource
    {
        return Err(Unusable::OtherOrigins);
    }
    if !field("scope")
        .split_whitespace()
        .any(|s| s == "dashboard:write")
    {
        return Err(Unusable::ReadOnly);
    }
    let token = field("accessToken");
    let expires = slot.get("expiresAt").and_then(|v| v.as_i64()).unwrap_or(0);
    if token.is_empty() || now_ms >= expires as i128 - MIN_LIFETIME_MS {
        return Err(Unusable::Expired);
    }
    // A bearer goes in a header: refuse anything that isn't a plain printable token.
    if token.len() > 4096 || !token.bytes().all(|b| (0x21..0x7f).contains(&b)) {
        return Err(Unusable::Unsafe);
    }
    Ok(token.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::EnvName;
    use crate::testutil::env_lock;

    fn env() -> EnvConfig {
        EnvConfig {
            name: EnvName::Prod,
            as_base: "https://authproxy.app".into(),
            api_base: "https://dash.authproxy.app".into(),
            resource: "https://dash.authproxy.app".into(),
            tunnel_url: "wss://tunnel.authproxy.app/v1/connect".into(),
        }
    }

    const NOW: i128 = 1_800_000_000_000;

    fn store(scope: &str, expires: i128, api: &str) -> String {
        format!(
            r#"{{"version":1,"envs":{{"prod":{{"clientId":"c","accessToken":"ap_at_cli","refreshToken":"ap_rt_cli","scope":"{scope}","expiresAt":{expires},"resource":"{api}","asBase":"https://authproxy.app","apiBase":"{api}"}}}}}}"#
        )
    }

    /// Runs `f` with AUTHPROXY_CONFIG_DIR pointing at a fresh private dir holding `contents`.
    fn with_cli_store(contents: Option<&str>, file_mode: u32, f: impl FnOnce()) {
        let _g = env_lock();
        let dir = std::env::temp_dir().join(format!(
            "apc-cli-store-{}-{}",
            std::process::id(),
            NOW as u64 % 9973 + file_mode as u64
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        if let Some(c) = contents {
            let p = dir.join("credentials.json");
            fs::write(&p, c).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&p, fs::Permissions::from_mode(file_mode)).unwrap();
            }
            #[cfg(not(unix))]
            let _ = file_mode;
        }
        let prev = std::env::var("AUTHPROXY_CONFIG_DIR").ok();
        std::env::set_var("AUTHPROXY_CONFIG_DIR", &dir);
        f();
        match prev {
            Some(v) => std::env::set_var("AUTHPROXY_CONFIG_DIR", v),
            None => std::env::remove_var("AUTHPROXY_CONFIG_DIR"),
        }
        let _ = fs::remove_dir_all(&dir);
    }

    const WRITE: &str = "dashboard:read dashboard:write offline_access";
    const API: &str = "https://dash.authproxy.app";

    #[test]
    fn uses_a_fresh_write_scoped_session_for_the_same_origins() {
        with_cli_store(Some(&store(WRITE, NOW + 600_000, API)), 0o600, || {
            assert_eq!(access_token(&env(), NOW).as_deref(), Ok("ap_at_cli"));
        });
    }

    #[test]
    fn refuses_expired_read_only_or_foreign_sessions() {
        with_cli_store(Some(&store(WRITE, NOW + 30_000, API)), 0o600, || {
            assert_eq!(access_token(&env(), NOW), Err(Unusable::Expired));
        });
        with_cli_store(
            Some(&store("dashboard:read offline_access", NOW + 600_000, API)),
            0o600,
            || {
                assert_eq!(access_token(&env(), NOW), Err(Unusable::ReadOnly));
            },
        );
        with_cli_store(
            Some(&store(WRITE, NOW + 600_000, "https://evil.example")),
            0o600,
            || {
                assert_eq!(access_token(&env(), NOW), Err(Unusable::OtherOrigins));
            },
        );
        let mut staging = env();
        staging.name = EnvName::Staging;
        with_cli_store(Some(&store(WRITE, NOW + 600_000, API)), 0o600, || {
            assert_eq!(access_token(&staging, NOW), Err(Unusable::Absent));
        });
        with_cli_store(None, 0o600, || {
            assert_eq!(access_token(&env(), NOW), Err(Unusable::Absent));
        });
        with_cli_store(Some("not json"), 0o600, || {
            assert_eq!(access_token(&env(), NOW), Err(Unusable::Absent));
        });
    }

    #[test]
    #[cfg(unix)]
    fn refuses_a_store_others_can_read() {
        with_cli_store(Some(&store(WRITE, NOW + 600_000, API)), 0o644, || {
            assert_eq!(access_token(&env(), NOW), Err(Unusable::Unsafe));
        });
    }

    #[test]
    fn never_writes_the_cli_store() {
        let contents = store(WRITE, NOW + 600_000, API);
        with_cli_store(Some(&contents), 0o600, || {
            let _ = access_token(&env(), NOW);
            let after = fs::read_to_string(cli_config_dir().join("credentials.json")).unwrap();
            assert_eq!(after, contents);
            assert_eq!(fs::read_dir(cli_config_dir()).unwrap().count(), 1);
        });
    }
}
