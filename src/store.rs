//! Secure, on-disk credential cache. Model: `aws sso login` —
//! short-lived access token + rotating refresh token under the user config dir,
//! re-login when the refresh lapses.
//!
//! Security invariants:
//!   - config dir created `0700`, credential file written `0600` (owner only;
//!     on Windows the per-user `%APPDATA%` ACL applies instead).
//!   - the file is written atomically (temp + rename) with the restrictive mode
//!     applied BEFORE any secret is written — no permissive window.
//!   - tokens live ONLY in this file; never another path, never a URL, never
//!     printed (see `httpcore::redact`).
//!   - one file holds per-environment slots so prod and staging never clobber.

use crate::config::EnvName;
use crate::json::{self, num_from_i64, Json};
use std::fs;
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const DIR_MODE: u32 = 0o700;
const FILE_MODE: u32 = 0o600;

/// One environment's cached credentials.
#[derive(Debug, Clone, PartialEq)]
pub struct Credentials {
    /// The DCR-registered public client id reused across logins for this env.
    pub client_id: String,
    /// The OAuth access token (opaque, audience-bound, short-lived).
    pub access_token: String,
    /// The rotating refresh token, if `offline_access` was granted.
    pub refresh_token: Option<String>,
    /// Space-separated granted scopes.
    pub scope: String,
    /// Absolute epoch-ms at which the access token expires.
    pub expires_at: i64,
    /// The RFC 8707 resource/audience the token is bound to.
    pub resource: String,
    /// The AS issuer the token was minted by (origin-binding guard on reuse).
    pub as_base: String,
    /// The dashboard API origin the token may be sent to (origin-binding guard).
    pub api_base: String,
}

impl Credentials {
    fn to_json(&self) -> Json {
        let mut o: Vec<(String, Json)> = vec![
            ("clientId".into(), Json::Str(self.client_id.clone())),
            ("accessToken".into(), Json::Str(self.access_token.clone())),
        ];
        if let Some(rt) = &self.refresh_token {
            o.push(("refreshToken".into(), Json::Str(rt.clone())));
        }
        o.push(("scope".into(), Json::Str(self.scope.clone())));
        o.push(("expiresAt".into(), num_from_i64(self.expires_at)));
        o.push(("resource".into(), Json::Str(self.resource.clone())));
        o.push(("asBase".into(), Json::Str(self.as_base.clone())));
        o.push(("apiBase".into(), Json::Str(self.api_base.clone())));
        Json::Obj(o)
    }

    fn from_json(v: &Json) -> Option<Credentials> {
        Some(Credentials {
            client_id: v.get_str("clientId")?.to_string(),
            access_token: v.get_str("accessToken")?.to_string(),
            refresh_token: v.get_str("refreshToken").map(|s| s.to_string()),
            scope: v.get_str("scope")?.to_string(),
            expires_at: v.get("expiresAt")?.as_i64()?,
            resource: v.get_str("resource")?.to_string(),
            as_base: v.get_str("asBase")?.to_string(),
            api_base: v.get_str("apiBase")?.to_string(),
        })
    }
}

/// Resolve the config directory (`~/.config/authproxy-connector`, XDG-aware, overridable;
/// `%APPDATA%\authproxy` on Windows).
pub fn config_dir() -> PathBuf {
    if let Ok(override_dir) = std::env::var("AUTHPROXY_CONNECTOR_CONFIG_DIR") {
        if !override_dir.is_empty() {
            return PathBuf::from(override_dir);
        }
    }
    #[cfg(windows)]
    if let Ok(appdata) = std::env::var("APPDATA") {
        if !appdata.trim().is_empty() {
            return PathBuf::from(appdata).join("authproxy-connector");
        }
    }
    let base = match std::env::var("XDG_CONFIG_HOME") {
        Ok(x) if !x.trim().is_empty() => PathBuf::from(x),
        _ => {
            let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
            PathBuf::from(home).join(".config")
        }
    };
    base.join("authproxy-connector")
}

pub fn credentials_path() -> PathBuf {
    config_dir().join("credentials.json")
}

/// Create the config dir `0700` if absent, and tighten it if it already exists.
pub fn ensure_dir() -> io::Result<PathBuf> {
    let dir = config_dir();
    fs::create_dir_all(&dir)?;
    // `create_dir_all` does not re-chmod an existing dir; enforce it explicitly.
    set_mode(&dir, DIR_MODE);

    // SECURITY (review L3): if the config dir is a symlink, or owned by another
    // user, do NOT write secrets into it — fail loudly. Matters most when
    // AUTHPROXY_CONNECTOR_CONFIG_DIR points at a shared/attacker path.
    let st = fs::symlink_metadata(&dir)?;
    if st.file_type().is_symlink() || !st.is_dir() {
        return Err(io::Error::other(format!(
            "Config dir is not a real directory: {}",
            dir.display()
        )));
    }
    #[cfg(unix)]
    if let Some(uid) = current_uid() {
        if st.uid() != uid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "Refusing to use a config dir owned by another user: {}",
                    dir.display()
                ),
            ));
        }
    }
    Ok(dir)
}

fn read_store() -> Json {
    let empty = || {
        Json::Obj(vec![
            ("version".into(), num_from_i64(1)),
            ("envs".into(), Json::Obj(vec![])),
        ])
    };
    let path = credentials_path();
    if !path.exists() {
        return empty();
    }
    let raw = match fs::read_to_string(&path) {
        Ok(r) => r,
        Err(_) => return empty(),
    };
    match json::parse(&raw) {
        Ok(v) if v.get("envs").map(|e| e.is_object()).unwrap_or(false) => v,
        _ => empty(), // corrupt file → treat as empty; a fresh login overwrites it
    }
}

/// Write the store atomically with `0600`. The temp file is created with the
/// restrictive mode up-front (O_CREAT|O_EXCL), fsync'd, chmod'd again to defeat a
/// permissive umask, then renamed over the target.
fn write_store(store: &Json) -> io::Result<()> {
    let dir = ensure_dir()?;
    let path = credentials_path();
    let tmp = dir.join(format!(".credentials.{}.tmp", rand_hex()));
    let data = store.to_pretty();

    let write_result = (|| -> io::Result<()> {
        // O_CREAT | O_EXCL — no symlink follow on the final component.
        let mut f = open_private_new(&tmp)?;
        f.write_all(data.as_bytes())?;
        f.sync_all()?;
        drop(f);
        set_mode(&tmp, FILE_MODE);
        fs::rename(&tmp, &path)?;
        set_mode(&path, FILE_MODE);
        Ok(())
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_result
}

/// Load the cached credentials for an environment, or `None`.
pub fn load_credentials(env: &EnvName) -> Option<Credentials> {
    let store = read_store();
    let envs = store.get("envs")?;
    let slot = envs.get(env.as_str())?;
    Credentials::from_json(slot)
}

/// Persist (replace) the credentials for an environment.
pub fn save_credentials(env: &EnvName, creds: &Credentials) -> io::Result<()> {
    let mut store = read_store();
    set_env_slot(&mut store, env.as_str(), Some(creds.to_json()));
    write_store(&store)
}

/// Remove the cached credentials for an environment. Returns what was removed.
pub fn clear_credentials(env: &EnvName) -> io::Result<Option<Credentials>> {
    let mut store = read_store();
    let existing = store
        .get("envs")
        .and_then(|e| e.get(env.as_str()))
        .and_then(Credentials::from_json);
    if existing.is_some() {
        set_env_slot(&mut store, env.as_str(), None);
        write_store(&store)?;
    }
    Ok(existing)
}

/// Octal permission bits of the credential file (for diagnostics/tests), or None.
/// Always None on non-Unix platforms, which have no mode bits.
pub fn credentials_file_mode() -> Option<u32> {
    let path = credentials_path();
    if !path.exists() {
        return None;
    }
    #[cfg(unix)]
    {
        fs::metadata(&path).ok().map(|m| m.mode() & 0o777)
    }
    #[cfg(not(unix))]
    {
        None
    }
}

// -- helpers ---------------------------------------------------------------

/// Create a new file that must not already exist, owner-only on Unix (`0600`).
/// On Windows the file inherits the ACL of the per-user config dir
/// (`%APPDATA%` is private to the user by default).
fn open_private_new(path: &Path) -> io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(FILE_MODE);
    opts.open(path)
}

/// Best-effort chmod on Unix; a no-op elsewhere.
fn set_mode(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
}

fn set_env_slot(store: &mut Json, env: &str, value: Option<Json>) {
    if let Json::Obj(top) = store {
        // Ensure an `envs` object exists.
        if !top.iter().any(|(k, _)| k == "envs") {
            top.push(("envs".into(), Json::Obj(vec![])));
        }
        for (k, v) in top.iter_mut() {
            if k == "envs" {
                if let Json::Obj(envs) = v {
                    envs.retain(|(ek, _)| ek != env);
                    if let Some(val) = value {
                        envs.push((env.to_string(), val));
                    }
                }
                return;
            }
        }
    }
}

#[cfg(unix)]
pub(crate) fn current_uid() -> Option<u32> {
    static UID: std::sync::OnceLock<Option<u32>> = std::sync::OnceLock::new();
    *UID.get_or_init(|| {
        // std has no getuid. On Linux, /proc/self is owned by the process's uid, which also works
        // in images without an `id` binary (`FROM scratch`). Elsewhere, shell out to `id -u` once.
        if let Ok(m) = fs::metadata("/proc/self") {
            return Some(m.uid());
        }
        let out = std::process::Command::new("id").arg("-u").output().ok()?;
        if !out.status.success() {
            return None;
        }
        String::from_utf8(out.stdout)
            .ok()?
            .trim()
            .parse::<u32>()
            .ok()
    })
}

/// 16 hex chars of randomness for a temp file name. Reads `/dev/urandom`; falls
/// back to time+pid if that is unavailable (still unpredictable enough for a
/// same-dir temp name that is immediately renamed).
fn rand_hex() -> String {
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        let mut buf = [0u8; 8];
        if f.read_exact(&mut buf).is_ok() {
            return buf.iter().map(|b| format!("{:02x}", b)).collect();
        }
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{:x}{:x}", nanos, std::process::id())
}

/// Atomically write a private (`0600`) file inside the config dir.
pub fn write_private_file(path: &Path, contents: &str) -> io::Result<()> {
    let dir = ensure_dir()?;
    let tmp = dir.join(format!(".cache.{}.tmp", rand_hex()));
    let r = (|| -> io::Result<()> {
        let mut f = open_private_new(&tmp)?;
        f.write_all(contents.as_bytes())?;
        f.sync_all()?;
        drop(f);
        set_mode(&tmp, FILE_MODE);
        fs::rename(&tmp, path)?;
        set_mode(path, FILE_MODE);
        Ok(())
    })();
    if r.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    r
}

// -- connector resume ids (ADR-040 §5.2) --------------------------------------

/// Most remembered sites; the oldest entries are dropped past this.
const MAX_RESUME_ENTRIES: usize = 64;

pub fn resume_path() -> PathBuf {
    config_dir().join("connectors.json")
}

fn resume_key(env: &EnvName, site_id: &str) -> String {
    format!("{}:{}", env.as_str(), site_id)
}

/// The `connectorId` the relay gave this site's last connection from this machine, if any.
pub fn load_resume(env: &EnvName, site_id: &str) -> Option<String> {
    let raw = fs::read_to_string(resume_path()).ok()?;
    let v = json::parse(&raw).ok()?;
    let id = v.get("resume")?.get_str(&resume_key(env, site_id))?;
    is_connector_id(id).then(|| id.to_string())
}

/// Remember a site's `connectorId` (`0600` file). Best effort for callers: a read-only or
/// missing config dir (a `FROM scratch` container) only loses the resume hint.
pub fn save_resume(env: &EnvName, site_id: &str, connector_id: &str) -> io::Result<()> {
    if !is_connector_id(connector_id) {
        return Err(io::Error::other("not a connector id"));
    }
    let key = resume_key(env, site_id);
    let mut entries: Vec<(String, Json)> = fs::read_to_string(resume_path())
        .ok()
        .and_then(|raw| json::parse(&raw).ok())
        .and_then(|v| {
            v.get("resume")
                .and_then(|r| r.as_object().map(|o| o.to_vec()))
        })
        .unwrap_or_default();
    entries.retain(|(k, v)| k != &key && v.as_str().is_some_and(is_connector_id));
    entries.push((key, Json::Str(connector_id.to_string())));
    if entries.len() > MAX_RESUME_ENTRIES {
        let drop = entries.len() - MAX_RESUME_ENTRIES;
        entries.drain(..drop);
    }
    let doc = Json::Obj(vec![
        ("version".into(), num_from_i64(1)),
        ("resume".into(), Json::Obj(entries)),
    ]);
    write_private_file(&resume_path(), &doc.to_pretty())
}

/// `tc_` + 10–40 base32 characters: what the tunnel Worker accepts as a resume header.
pub fn is_connector_id(s: &str) -> bool {
    s.strip_prefix("tc_").is_some_and(|rest| {
        (10..=40).contains(&rest.len())
            && rest
                .bytes()
                .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{env_lock, with_temp_config_dir};

    fn creds() -> Credentials {
        Credentials {
            client_id: "ap_client_1".into(),
            access_token: "ap_at_secret".into(),
            refresh_token: Some("ap_rt_secret".into()),
            scope: "dashboard:read dashboard:write offline_access".into(),
            expires_at: 1_000_000_000_000,
            resource: "https://dash.authproxy.app".into(),
            as_base: "https://authproxy.app".into(),
            api_base: "https://dash.authproxy.app".into(),
        }
    }

    #[test]
    fn round_trips_credentials() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            assert_eq!(load_credentials(&EnvName::Prod), None);
            save_credentials(&EnvName::Prod, &creds()).unwrap();
            assert_eq!(load_credentials(&EnvName::Prod), Some(creds()));
        });
    }

    #[test]
    fn separate_prod_and_staging_slots() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            save_credentials(&EnvName::Prod, &creds()).unwrap();
            let mut staging = creds();
            staging.access_token = "ap_at_staging".into();
            save_credentials(&EnvName::Staging, &staging).unwrap();
            assert_eq!(
                load_credentials(&EnvName::Prod).unwrap().access_token,
                "ap_at_secret"
            );
            assert_eq!(
                load_credentials(&EnvName::Staging).unwrap().access_token,
                "ap_at_staging"
            );
            clear_credentials(&EnvName::Prod).unwrap();
            assert_eq!(load_credentials(&EnvName::Prod), None);
            assert!(load_credentials(&EnvName::Staging).is_some());
        });
    }

    #[test]
    #[cfg(unix)]
    fn file_0600_dir_0700() {
        let _g = env_lock();
        with_temp_config_dir(|dir| {
            save_credentials(&EnvName::Prod, &creds()).unwrap();
            assert_eq!(credentials_file_mode(), Some(0o600));
            let dir_mode = fs::metadata(dir).unwrap().mode() & 0o777;
            assert_eq!(dir_mode & 0o077, 0); // no group/other bits
            let file_mode = fs::metadata(credentials_path()).unwrap().mode() & 0o777;
            assert_eq!(file_mode & 0o004, 0); // no world-read
        });
    }

    #[test]
    fn resume_ids_round_trip_per_env_and_site() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            assert_eq!(load_resume(&EnvName::Prod, "site-a"), None);
            save_resume(&EnvName::Prod, "site-a", "tc_abcdefghij23").unwrap();
            save_resume(&EnvName::Staging, "site-a", "tc_zzzzzzzzzz77").unwrap();
            assert_eq!(
                load_resume(&EnvName::Prod, "site-a").as_deref(),
                Some("tc_abcdefghij23")
            );
            assert_eq!(
                load_resume(&EnvName::Staging, "site-a").as_deref(),
                Some("tc_zzzzzzzzzz77")
            );
            assert!(save_resume(&EnvName::Prod, "site-a", "not-an-id\r\nx").is_err());
            #[cfg(unix)]
            assert_eq!(fs::metadata(resume_path()).unwrap().mode() & 0o777, 0o600);
        });
    }

    #[test]
    fn resume_store_is_bounded() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            for i in 0..(MAX_RESUME_ENTRIES + 5) {
                save_resume(&EnvName::Prod, &format!("s{i}"), "tc_abcdefghij23").unwrap();
            }
            assert_eq!(load_resume(&EnvName::Prod, "s0"), None);
            assert!(load_resume(&EnvName::Prod, &format!("s{}", MAX_RESUME_ENTRIES + 4)).is_some());
        });
    }

    #[test]
    fn connector_id_shape() {
        assert!(is_connector_id("tc_abcdefghij"));
        assert!(!is_connector_id("tc_ABCDEFGHIJ"));
        assert!(!is_connector_id("tc_abc"));
        assert!(!is_connector_id("xx_abcdefghij"));
    }

    #[test]
    fn clear_returns_removed_and_is_idempotent() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            save_credentials(&EnvName::Prod, &creds()).unwrap();
            assert_eq!(clear_credentials(&EnvName::Prod).unwrap(), Some(creds()));
            assert_eq!(clear_credentials(&EnvName::Prod).unwrap(), None);
        });
    }

    #[test]
    fn tolerates_corrupt_store() {
        let _g = env_lock();
        with_temp_config_dir(|_| {
            save_credentials(&EnvName::Prod, &creds()).unwrap();
            fs::write(credentials_path(), "not json").unwrap();
            assert_eq!(load_credentials(&EnvName::Prod), None);
        });
    }

    #[test]
    fn no_stray_temp_files() {
        let _g = env_lock();
        with_temp_config_dir(|dir| {
            save_credentials(&EnvName::Prod, &creds()).unwrap();
            let only = fs::read_to_string(credentials_path()).unwrap();
            assert!(only.contains("ap_at_secret"));
            let entries: Vec<String> = fs::read_dir(dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            assert_eq!(entries, vec!["credentials.json".to_string()]);
        });
    }
}
