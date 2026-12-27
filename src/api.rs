//! Credentials (ADR-040 §4) and the few dashboard API calls the interactive mode makes.
//!
//! - **Connector key** (`aptk1_…`), for servers and containers: from `AUTHPROXY_CONNECTOR_KEY` (or
//!   `--key-env VAR`) or a file (`--key-file`, `AUTHPROXY_CONNECTOR_KEY_FILE`). Never from argv: a
//!   command line is visible to every user of the machine (`ps`) and lands in shell history.
//! - **Connect ticket** (`apt1.…`), interactive: minted with the device-grant login, 60 s and
//!   single use, a fresh one for every connect.
//!
//! Neither is ever printed, logged or put in a URL.

use crate::config::EnvConfig;
use crate::error::AppError;
use crate::httpcore::Http;
use crate::json::{self, Json};
use crate::protocol::sanitize_terminal_text;
use crate::urlenc::encode_uri_component;

pub const KEY_PREFIX: &str = "aptk1_";
/// The key of a connector that serves several apps.
pub const CONNECTOR_KEY_PREFIX: &str = "aptk2_";
pub const TICKET_PREFIX: &str = "apt1.";
pub const DEFAULT_KEY_ENV: &str = "AUTHPROXY_CONNECTOR_KEY";
pub const KEY_FILE_ENV: &str = "AUTHPROXY_CONNECTOR_KEY_FILE";

/// The connect-ticket operation (`sites_tunnel_connect_ticket`, ADR-040 §7.1; tunnel PR 4a).
pub fn ticket_path(org: &str, site: &str) -> String {
    format!(
        "/api/{}/sites/{}/tunnel/connect-ticket",
        encode_uri_component(org),
        encode_uri_component(site)
    )
}

fn is_b32(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
}

/// The site part of a well-formed connector key (`aptk1_<kid>_<site>_<secret>_<tag>`), which
/// also names the resume slot. None when the key isn't one (the relay would say `malformed`).
pub fn key_site(key: &str) -> Option<String> {
    key_subject(key, KEY_PREFIX)
}

/// A well-formed key of a connector that serves several apps (`aptk2_…`, the same shape).
pub fn is_connector_key(key: &str) -> bool {
    key_subject(key, CONNECTOR_KEY_PREFIX).is_some()
}

fn key_subject(key: &str, prefix: &str) -> Option<String> {
    let rest = key.strip_prefix(prefix)?;
    let parts: Vec<&str> = rest.split('_').collect();
    match parts.as_slice() {
        [kid, site, secret, tag]
            if is_b32(kid, 2) && is_b32(site, 26) && is_b32(secret, 26) && is_b32(tag, 8) =>
        {
            Some(site.to_string())
        }
        _ => None,
    }
}

/// Reads the connector key from a file or an environment variable.
pub fn load_key(key_file: Option<&str>, key_env: &str) -> Result<Option<String>, AppError> {
    let file = key_file
        .map(str::to_string)
        .or_else(|| std::env::var(KEY_FILE_ENV).ok().filter(|s| !s.is_empty()));
    let raw = if let Some(path) = file {
        Some(std::fs::read_to_string(&path).map_err(|e| {
            AppError::Usage(format!("Can't read the connector key file {path}: {e}"))
        })?)
    } else {
        std::env::var(key_env).ok().filter(|s| !s.trim().is_empty())
    };
    let Some(raw) = raw else { return Ok(None) };
    let key = raw.trim().to_string();
    if key_site(&key).is_none() && !is_connector_key(&key) {
        return Err(AppError::Usage(
            "That isn't an AuthProxy connector key (it starts with `aptk1_` or `aptk2_`). Copy it again from the dashboard."
                .into(),
        ));
    }
    Ok(Some(key))
}

/// A freshly minted connect ticket.
pub struct Ticket {
    pub ticket: String,
    /// The site id from the ticket's claims (the resume slot).
    pub site_id: Option<String>,
}

fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits = 0;
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// The `site` claim of a ticket. Read only to name the resume slot: the relay verifies it.
pub fn ticket_site(ticket: &str) -> Option<String> {
    let claims = ticket.strip_prefix(TICKET_PREFIX)?.split('.').next()?;
    let v = json::parse(std::str::from_utf8(&b64url_decode(claims)?).ok()?).ok()?;
    let site = v.get_str("site")?;
    (site.len() <= 64 && site.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        .then(|| site.to_string())
}

fn server_message(body: &Json) -> String {
    let m = body
        .get_str("message")
        .or_else(|| body.get_str("error_description"))
        .or_else(|| body.get_str("error"))
        .unwrap_or("");
    sanitize_terminal_text(&m.chars().take(300).collect::<String>())
}

fn api_error(status: u16, body: &Json, what: &str) -> AppError {
    let msg = server_message(body);
    // AuthProxy's refusals say why. One without a word, such as a company proxy's HTML page, isn't its answer: not "refused".
    let refused = if msg.is_empty() {
        AppError::Generic
    } else {
        AppError::Refused
    };
    match status {
        401 => AppError::Relogin(
            "Your login has expired. Run `authproxy-connector login` again.".into(),
        ),
        403 => refused(format!(
            "Permission denied {what}: your role needs `sites:edit` on this site. {msg}"
        )),
        404 => refused(format!("Not found {what}. {msg}")),
        429 | 500..=599 => AppError::Transient(format!(
            "{what} failed: AuthProxy is temporarily unavailable (HTTP {status})."
        )),
        _ => AppError::Generic(format!("{what} failed (HTTP {status}). {msg}")),
    }
}

/// Mints a 60-second, single-use connect ticket for `org/site`.
pub fn mint_ticket(
    http: &Http,
    env: &EnvConfig,
    bearer: &str,
    org: &str,
    site: &str,
) -> Result<Ticket, AppError> {
    let url = format!("{}{}", env.api_base, ticket_path(org, site));
    let (status, body) = http
        .authed_request(&url, "POST", Some(&Json::Obj(vec![])), bearer)
        .map_err(|e| AppError::Transient(format!("Can't reach AuthProxy: {e}")))?;
    if !(200..300).contains(&status) {
        return Err(api_error(
            status,
            &body,
            &format!("getting a tunnel ticket for {org}/{site}"),
        ));
    }
    let ticket = body
        .get_str("ticket")
        .filter(|t| {
            t.starts_with(TICKET_PREFIX)
                && t.len() <= 2048
                && t.bytes().all(|b| (0x21..0x7f).contains(&b))
        })
        .ok_or_else(|| AppError::Generic("The dashboard returned no connect ticket.".into()))?
        .to_string();
    let site_id = ticket_site(&ticket);
    Ok(Ticket { ticket, site_id })
}

/// The organizations the user belongs to: `(slug, name)`.
pub fn list_orgs(
    http: &Http,
    env: &EnvConfig,
    bearer: &str,
) -> Result<Vec<(String, String)>, AppError> {
    let url = format!("{}/api/orgs", env.api_base);
    let (status, body) = http
        .authed_request(&url, "GET", None, bearer)
        .map_err(|e| AppError::Transient(format!("Can't reach AuthProxy: {e}")))?;
    if status != 200 {
        return Err(api_error(status, &body, "listing your organizations"));
    }
    Ok(body
        .get("organizations")
        .and_then(Json::as_array)
        .unwrap_or(&[])
        .iter()
        .filter_map(|o| {
            Some((
                o.get_str("slug")?.to_string(),
                o.get_str("name").unwrap_or("").to_string(),
            ))
        })
        .collect())
}

/// A slug from a directory name: lowercase letters, digits and single hyphens, 3–40 chars.
pub fn slug_for(name: &str) -> String {
    let mut s = String::new();
    for c in name.chars() {
        let c = c.to_ascii_lowercase();
        if c.is_ascii_alphanumeric() {
            s.push(c);
        } else if !s.ends_with('-') && !s.is_empty() {
            s.push('-');
        }
    }
    let mut s: String = s.trim_matches('-').chars().take(40).collect();
    s = s.trim_end_matches('-').to_string();
    while s.len() < 3 {
        s.push_str(if s.is_empty() { "app" } else { "-app" });
    }
    s
}

/// The site for `<port>`: an existing site with this slug or name, or a new tunnel site.
/// Returns the site's slug.
pub fn ensure_tunnel_site(
    http: &Http,
    env: &EnvConfig,
    bearer: &str,
    org: &str,
    name: &str,
    local_hint: &str,
) -> Result<(String, bool), AppError> {
    let slug = slug_for(name);
    let list_url = format!("{}/api/{}/sites", env.api_base, encode_uri_component(org));
    let (status, body) = http
        .authed_request(&list_url, "GET", None, bearer)
        .map_err(|e| AppError::Transient(format!("Can't reach AuthProxy: {e}")))?;
    if status != 200 {
        return Err(api_error(
            status,
            &body,
            &format!("listing the sites of {org}"),
        ));
    }
    let sites = body.get("sites").and_then(Json::as_array).unwrap_or(&[]);
    if let Some(found) = sites
        .iter()
        .find(|s| s.get_str("slug") == Some(slug.as_str()) || s.get_str("name") == Some(name))
    {
        let found_slug = found.get_str("slug").unwrap_or(&slug).to_string();
        return Ok((found_slug, false));
    }
    let payload = Json::Obj(vec![
        ("name".into(), Json::Str(name.chars().take(100).collect())),
        ("slug".into(), Json::Str(slug.clone())),
        (
            "tunnel".into(),
            Json::Obj(vec![("localUrlHint".into(), Json::Str(local_hint.into()))]),
        ),
    ]);
    let (status, body) = http
        .authed_request(&list_url, "POST", Some(&payload), bearer)
        .map_err(|e| AppError::Transient(format!("Can't reach AuthProxy: {e}")))?;
    if !(200..300).contains(&status) {
        return Err(api_error(
            status,
            &body,
            &format!("creating the tunnel site {org}/{slug}"),
        ));
    }
    let created = body
        .get("site")
        .and_then(|s| s.get_str("slug"))
        .unwrap_or(&slug)
        .to_string();
    Ok((created, true))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::httpcore::{HttpRequest, HttpResponse};
    use std::cell::RefCell;

    const KEY: &str = "aptk1_aa_abcdefghijklmnopqrstuvwxyz_abcdefghijklmnopqrstuvwxyz_abcdefgh";

    fn env() -> EnvConfig {
        EnvConfig {
            name: crate::config::EnvName::Prod,
            as_base: "https://authproxy.app".into(),
            api_base: "https://dash.authproxy.app".into(),
            resource: "https://dash.authproxy.app".into(),
            tunnel_url: "wss://tunnel.authproxy.app/v1/connect".into(),
        }
    }

    #[test]
    fn key_shapes() {
        assert_eq!(key_site(KEY).as_deref(), Some("abcdefghijklmnopqrstuvwxyz"));
        assert!(key_site("aptk1_aa_short_x_y").is_none());
        assert!(key_site(&KEY.to_uppercase()).is_none());
        assert!(key_site("apt1.x.y").is_none());
    }

    #[test]
    fn keys_from_env_and_file_never_argv() {
        let _g = crate::testutil::env_lock();
        std::env::set_var("AP_TEST_KEY", format!("  {KEY}\n"));
        assert_eq!(load_key(None, "AP_TEST_KEY").unwrap().as_deref(), Some(KEY));
        std::env::set_var("AP_TEST_KEY", "nope");
        assert!(load_key(None, "AP_TEST_KEY").is_err());
        std::env::remove_var("AP_TEST_KEY");
        assert!(load_key(None, "AP_TEST_KEY").unwrap().is_none());
        let p = std::env::temp_dir().join(format!("apc-key-{}", std::process::id()));
        std::fs::write(&p, KEY).unwrap();
        assert_eq!(
            load_key(Some(p.to_str().unwrap()), "AP_TEST_KEY")
                .unwrap()
                .as_deref(),
            Some(KEY)
        );
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn ticket_site_claim() {
        // {"site":"0b0e…","org":"o"} base64url
        let claims = "eyJzaXRlIjoiMGIwZTdjNmEtMWIyYy00ZDNlLThmNGEtNWI2YzdkOGU5ZjAxIiwib3JnIjoibyJ9";
        let t = format!("apt1.{claims}.sig");
        assert_eq!(
            ticket_site(&t).as_deref(),
            Some("0b0e7c6a-1b2c-4d3e-8f4a-5b6c7d8e9f01")
        );
        assert!(ticket_site("apt1.!!.x").is_none());
    }

    #[test]
    fn slugs() {
        assert_eq!(slug_for("My App"), "my-app");
        assert_eq!(slug_for("a"), "a-app");
        assert_eq!(slug_for("--x--"), "x-app");
        assert_eq!(slug_for("Ünïcode_proj"), "n-code-proj");
        assert!(slug_for(&"x".repeat(100)).len() <= 40);
    }

    #[test]
    fn mints_a_ticket_with_the_bearer_in_the_header() {
        let seen = RefCell::new(Vec::<HttpRequest>::new());
        let transport = |r: &HttpRequest| {
            seen.borrow_mut().push(r.clone());
            Ok(HttpResponse {
                status: 200,
                body: r#"{"ticket":"apt1.eyJzaXRlIjoiYWJjIn0.sig","expiresAt":"x","connectUrl":"wss://tunnel.authproxy.app/v1/connect"}"#.into(),
                headers: Vec::new(),
            })
        };
        let http = Http {
            transport: &transport,
            verbose: false,
        };
        let t = mint_ticket(&http, &env(), "ap_at_x", "acme", "my app").unwrap();
        assert!(t.ticket.starts_with("apt1."));
        assert_eq!(t.site_id.as_deref(), Some("abc"));
        let req = &seen.borrow()[0];
        assert_eq!(
            req.url,
            "https://dash.authproxy.app/api/acme/sites/my%20app/tunnel/connect-ticket"
        );
        assert_eq!(req.method, "POST");
        assert!(req
            .headers
            .iter()
            .any(|(k, v)| k == "Authorization" && v == "Bearer ap_at_x"));
    }

    #[test]
    fn ticket_errors_are_actionable() {
        let said = r#"{"message":"x\u001b[31m"}"#;
        for (status, body, want, code) in [
            (401, said, "login", 4),
            (403, said, "sites:edit", 3),
            (404, said, "Not found", 3),
            (403, "<h1>Blocked by your company</h1>", "sites:edit", 1),
        ] {
            let transport = move |_: &HttpRequest| {
                Ok(HttpResponse {
                    status,
                    body: body.into(),
                    headers: Vec::new(),
                })
            };
            let http = Http {
                transport: &transport,
                verbose: false,
            };
            let e = mint_ticket(&http, &env(), "t", "o", "s").err().unwrap();
            assert_eq!(e.exit_code(), code, "{status} {body}");
            let e = e.to_string();
            assert!(e.contains(want), "{e}");
            assert!(!e.contains('\u{1b}'));
        }
    }

    #[test]
    fn server_errors_and_network_failures_are_transient() {
        for status in [429, 500, 502, 503] {
            let transport = move |_: &HttpRequest| {
                Ok(HttpResponse {
                    status,
                    body: "{}".into(),
                    headers: Vec::new(),
                })
            };
            let http = Http {
                transport: &transport,
                verbose: false,
            };
            assert!(matches!(
                mint_ticket(&http, &env(), "t", "o", "s"),
                Err(AppError::Transient(_))
            ));
        }
        let transport = |_: &HttpRequest| Err(std::io::Error::other("connection refused"));
        let http = Http {
            transport: &transport,
            verbose: false,
        };
        assert!(matches!(
            mint_ticket(&http, &env(), "t", "o", "s"),
            Err(AppError::Transient(_))
        ));
    }

    #[test]
    fn ensure_site_reuses_or_creates() {
        let calls = RefCell::new(Vec::<String>::new());
        let transport = |r: &HttpRequest| {
            calls.borrow_mut().push(format!("{} {}", r.method, r.url));
            Ok(if r.method == "GET" {
                HttpResponse {
                    status: 200,
                    body: r#"{"sites":[{"slug":"other","name":"Other"}]}"#.into(),
                    headers: Vec::new(),
                }
            } else {
                assert!(r
                    .body
                    .as_deref()
                    .unwrap()
                    .contains(r#""tunnel":{"localUrlHint":"http://localhost:3000"}"#));
                HttpResponse {
                    status: 201,
                    body: r#"{"success":true,"site":{"slug":"my-app"}}"#.into(),
                    headers: Vec::new(),
                }
            })
        };
        let http = Http {
            transport: &transport,
            verbose: false,
        };
        let (slug, created) = ensure_tunnel_site(
            &http,
            &env(),
            "t",
            "acme",
            "my-app",
            "http://localhost:3000",
        )
        .unwrap();
        assert_eq!((slug.as_str(), created), ("my-app", true));
        assert_eq!(calls.borrow().len(), 2);
    }
}
