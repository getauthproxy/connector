//! `authproxy-connector <port>` from 0.3.0: the site comes from `sites_share` (ADR-063), the same
//! operation `authproxy share` calls, so both commands give a project the same site and URL.
//!
//! - **Mine only.** The server reuses a site only when the caller created it, in this org, for this
//!   project, and it is still a tunnel site. A teammate's site with the same slug or name is never
//!   reused: the caller gets `<slug>-<suffix>` instead.
//! - **`--allow` / `--reset-allow`.** Emails and `@domain` entries added to who may sign in (or, with
//!   `--reset-allow`, the list becomes the caller plus this run's `--allow`). `*` and public mail
//!   domains are refused here, with the server's wording, before any call; the server checks again.
//! - **Fallback.** A dashboard without `sites_share` answers 404: then the 0.2.0 calls
//!   (`sites_list` + `sites_create`, [`api::ensure_tunnel_site`]) are used. Both paths are kept until
//!   at least 2027-06-30 (ADR-063 §9).
//!
//! No connect ticket is asked for here: the supervisor mints a fresh one for every connection.

use crate::api;
use crate::config::EnvConfig;
use crate::error::AppError;
use crate::httpcore::Http;
use crate::json::Json;
use crate::protocol::sanitize_terminal_text;
use crate::urlenc::encode_uri_component;

/// The server's limit on `allow` entries in one call (`shareInputSchema`).
pub const MAX_ALLOW_ENTRIES: usize = 100;

/// `POST /api/{org}/shares` (`sites_share`).
pub fn share_path(org: &str) -> String {
    format!("/api/{}/shares", encode_uri_component(org))
}

// --- `--allow` -------------------------------------------------------------------------------

/// Public mail providers, as the dashboard's `lib/server/share.ts` (ADR-063 §5.1): anyone can
/// create an address there, so a whole domain would let in the world. Named addresses on them stay
/// allowed (`alice@gmail.com`). A seatbelt, not a boundary: the server decides.
const PUBLIC_MAIL_DOMAINS: &[&str] = &[
    "gmail.com",
    "googlemail.com",
    "icloud.com",
    "me.com",
    "mac.com",
    "aol.com",
    "proton.me",
    "protonmail.com",
    "pm.me",
    "mail.com",
    "zoho.com",
    "zohomail.com",
    "qq.com",
    "163.com",
    "126.com",
    "fastmail.com",
    "fastmail.fm",
    "tutanota.com",
    "tuta.io",
    "tuta.com",
    "web.de",
    "orange.fr",
    "free.fr",
    "laposte.net",
    "wanadoo.fr",
    "sfr.fr",
    "msn.com",
    "ymail.com",
    "gmx.com",
    "gmx.net",
    "mail.ru",
    "yandex.com",
    "yandex.ru",
    "hey.com",
    "protonmail.ch",
    "duck.com",
    "zohomail.eu",
    "inbox.ru",
    "bk.ru",
    "list.ru",
    "naver.com",
    "users.noreply.github.com",
];
/// Families matched on their first label with any country ending (`hotmail.fr`, `yahoo.co.uk`).
const PUBLIC_MAIL_FAMILIES: &[&str] = &[
    "hotmail", "outlook", "live", "yahoo", "gmx", "yandex", "aol",
];

/// One or two labels of 2–3 ASCII letters: `fr`, `com`, `co.uk`, `com.br`.
fn is_country_ending(s: &str) -> bool {
    let labels: Vec<&str> = s.split('.').collect();
    (1..=2).contains(&labels.len())
        && labels
            .iter()
            .all(|l| (2..=3).contains(&l.len()) && l.bytes().all(|b| b.is_ascii_lowercase()))
}

pub fn is_public_mail_domain(domain: &str) -> bool {
    let d = domain.to_ascii_lowercase();
    let d = d.strip_suffix('.').unwrap_or(&d);
    if PUBLIC_MAIL_DOMAINS.contains(&d) {
        return true;
    }
    match d.split_once('.') {
        Some((first, rest)) => PUBLIC_MAIL_FAMILIES.contains(&first) && is_country_ending(rest),
        None => false,
    }
}

/// A DNS name of two labels or more: `[a-z0-9]` at both ends of each label, hyphens inside.
fn is_domain(d: &str) -> bool {
    let labels: Vec<&str> = d.split('.').collect();
    d.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        })
}

/// Splits and checks the `--allow` values (each one comma-separated; the flag repeats), with the
/// same rules and wording as `sites_share`: trimmed, lower-cased, empties dropped, deduplicated,
/// order kept. `alice@x.com` is an email, `@x.com` or `x.com` a domain. A refusal carries the
/// server's code and is a [`AppError::Generic`] (exit 1), as the server's own refusals and the CLI's.
pub fn parse_allow(values: &[String]) -> Result<Vec<String>, AppError> {
    let mut out: Vec<String> = Vec::new();
    let mut bad: Vec<String> = Vec::new();
    for raw in values.iter().flat_map(|v| v.split(',')) {
        let shown = raw.trim();
        let entry = shown.to_ascii_lowercase();
        if entry.is_empty() {
            continue;
        }
        // Printable ASCII only: an invisible character would make an entry that looks right and
        // never matches.
        if !entry.bytes().all(|b| (0x21..0x7f).contains(&b)) {
            bad.push(
                shown
                    .chars()
                    .map(|c| {
                        if (' '..='~').contains(&c) && c != ' ' {
                            c.to_string()
                        } else {
                            format!("\\u{:04x}", c as u32)
                        }
                    })
                    .collect(),
            );
            continue;
        }
        if entry.contains('*') {
            return Err(AppError::Generic(format!(
                "\"{shown}\" is too broad (share_allow_too_broad): a share is for named people and domains. To open a site to everyone signed in, use the dashboard."
            )));
        }
        let normalized = match entry.find('@') {
            Some(at) if at > 0 => {
                let (local, domain) = (&entry[..at], &entry[at + 1..]);
                if entry.len() > 254
                    || local.contains('@')
                    || domain.contains('@')
                    || !is_domain(domain)
                {
                    bad.push(shown.to_string());
                    continue;
                }
                entry.clone()
            }
            _ => {
                let domain = entry.strip_prefix('@').unwrap_or(&entry);
                if !is_domain(domain) {
                    bad.push(shown.to_string());
                    continue;
                }
                if is_public_mail_domain(domain) {
                    return Err(AppError::Generic(format!(
                        "@{domain} is a public mail provider (share_allow_public_domain): anyone can create an address there. Name the people instead (alice@{domain})."
                    )));
                }
                format!("@{domain}")
            }
        };
        if !out.contains(&normalized) {
            out.push(normalized);
        }
    }
    if !bad.is_empty() {
        let shown: Vec<String> = bad
            .iter()
            .take(5)
            .map(|b| sanitize_terminal_text(b))
            .collect();
        return Err(AppError::Generic(format!(
            "Not an email or a domain (invalid_allow): {}",
            shown.join(", ")
        )));
    }
    if out.len() > MAX_ALLOW_ENTRIES {
        return Err(AppError::Generic(format!(
            "--allow takes at most {MAX_ALLOW_ENTRIES} entries per run (invalid_allow; got {})",
            out.len()
        )));
    }
    Ok(out)
}

// --- `sites_share` ---------------------------------------------------------------------------

/// What `sites_share` answered (the parts the connector shows).
#[derive(Debug, Default, PartialEq)]
pub struct Shared {
    pub slug: String,
    pub url: Option<String>,
    pub created: bool,
    pub enabled_again: bool,
    pub owner_email: Option<String>,
    pub owner_readded: bool,
    pub allow_changed: bool,
    /// None when the site's policies can't be shown as one list (edited in the dashboard).
    pub allow: Option<(Vec<String>, Vec<String>)>,
}

/// The site `<port>` serves, and how it was found.
#[derive(Debug, PartialEq)]
pub enum PortSite {
    /// From `sites_share`.
    Shared(Shared),
    /// From the 0.2.0 calls, against a dashboard without `sites_share`.
    Legacy { slug: String, created: bool },
}

impl PortSite {
    pub fn slug(&self) -> &str {
        match self {
            PortSite::Shared(s) => &s.slug,
            PortSite::Legacy { slug, .. } => slug,
        }
    }
}

fn str_list(v: Option<&Json>) -> Vec<String> {
    v.and_then(Json::as_array)
        .unwrap_or(&[])
        .iter()
        .filter_map(Json::as_str)
        .map(str::to_string)
        .collect()
}

fn flag(body: &Json, key: &str) -> bool {
    body.get(key).and_then(Json::as_bool).unwrap_or(false)
}

fn server_message(body: &Json) -> String {
    let m = body
        .get_str("message")
        .or_else(|| body.get_str("error"))
        .unwrap_or("");
    sanitize_terminal_text(&m.chars().take(300).collect::<String>())
}

fn share_error(status: u16, body: &Json, org: &str) -> AppError {
    let msg = server_message(body);
    let org = sanitize_terminal_text(org);
    match status {
        401 => AppError::Relogin(
            "Your login has expired. Run `authproxy-connector login` again.".into(),
        ),
        403 => AppError::Refused(format!(
            "Permission denied sharing in {org}: your role needs `sites:create` (owner, admin or member), and your sign-in the `dashboard:write` scope (run `authproxy-connector login` again if it lacks it). {msg}"
        )),
        404 => AppError::Refused(format!(
            "Organization {org} not found, or you're not a member. {msg}"
        )),
        429 | 500..=599 => AppError::Transient(format!(
            "Sharing in {org} failed: AuthProxy is temporarily unavailable (HTTP {status})."
        )),
        _ => {
            let code = body.get_str("code").map(sanitize_terminal_text);
            let hint = match code.as_deref() {
                Some("slug_taken") => " Pick another --name.",
                Some("policy_not_editable_here") => {
                    " Change who gets in from the dashboard, or run without --allow / --reset-allow."
                }
                _ => "",
            };
            match code {
                Some(c) => AppError::Generic(format!("{msg} ({c}){hint}")),
                None => AppError::Generic(format!("Sharing in {org} failed (HTTP {status}). {msg}")),
            }
        }
    }
}

/// What `<port>` asks `sites_share` for.
#[derive(Clone, Copy)]
pub struct ShareRequest<'a> {
    pub org: &'a str,
    /// The project name (the directory's, or `--name`); the server derives the slug.
    pub name: &'a str,
    /// The local target, a hint shown in the dashboard.
    pub local_hint: &'a str,
    /// Checked entries from [`parse_allow`].
    pub allow: &'a [String],
    pub reset_allow: bool,
}

/// Calls `sites_share`. `Ok(None)` when the dashboard doesn't have it (404): the caller falls back.
pub fn share_site(
    http: &Http,
    env: &EnvConfig,
    bearer: &str,
    req: &ShareRequest,
) -> Result<Option<Shared>, AppError> {
    let ShareRequest {
        org,
        name,
        local_hint,
        allow,
        reset_allow,
    } = *req;
    let mut payload = vec![
        ("name".into(), Json::Str(name.into())),
        ("localUrlHint".into(), Json::Str(local_hint.into())),
    ];
    if !allow.is_empty() {
        payload.push((
            "allow".into(),
            Json::Arr(allow.iter().cloned().map(Json::Str).collect()),
        ));
    }
    if reset_allow {
        payload.push(("replaceAllow".into(), Json::Bool(true)));
    }
    let url = format!("{}{}", env.api_base, share_path(org));
    let (status, body) = http
        .authed_request(&url, "POST", Some(&Json::Obj(payload)), bearer)
        .map_err(|e| AppError::Transient(format!("Can't reach AuthProxy: {e}")))?;
    if status == 404 && body.get("code").is_none() {
        // An uncoded 404 is the router's: this dashboard has no `sites_share`. A coded one
        // (`not_found`: no such org, or not a member) is an answer, never a reason to fall back.
        return Ok(None);
    }
    if !(200..300).contains(&status) {
        return Err(share_error(status, &body, org));
    }
    let site = body.get("site");
    let slug = site
        .and_then(|s| s.get_str("slug"))
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 64
                && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        .ok_or_else(|| AppError::Generic("The dashboard's answer named no site.".into()))?
        .to_string();
    let allow = body
        .get("allow")
        .filter(|a| a.is_object())
        .map(|a| (str_list(a.get("emails")), str_list(a.get("domains"))));
    Ok(Some(Shared {
        slug,
        url: site.and_then(|s| s.get_str("url")).map(str::to_string),
        created: flag(&body, "created"),
        enabled_again: flag(&body, "enabledAgain"),
        owner_email: body.get_str("ownerEmail").map(str::to_string),
        owner_readded: flag(&body, "ownerReadded"),
        allow_changed: flag(&body, "allowChanged"),
        allow,
    }))
}

/// The site for `<port>`: `sites_share`, or the 0.2.0 calls against a dashboard without it.
/// `--allow` / `--reset-allow` need `sites_share`: they are refused on the fallback rather than
/// silently dropped (nothing has been created at that point).
pub fn port_site(
    http: &Http,
    env: &EnvConfig,
    bearer: &str,
    req: &ShareRequest,
) -> Result<PortSite, AppError> {
    if let Some(shared) = share_site(http, env, bearer, req)? {
        return Ok(PortSite::Shared(shared));
    }
    if !req.allow.is_empty() || req.reset_allow {
        return Err(AppError::Generic(
            "This AuthProxy doesn't support --allow / --reset-allow yet (no `sites_share`). Run without them and set who gets in from the dashboard."
                .into(),
        ));
    }
    crate::log::debug(
        "sites_share not found (404): using sites_list + sites_create (connector 0.2.0 behaviour).",
    );
    let (slug, created) =
        api::ensure_tunnel_site(http, env, bearer, req.org, req.name, req.local_hint)?;
    Ok(PortSite::Legacy { slug, created })
}

/// "you (sam@example.com), alice@client.com, anyone @myteam.com".
pub fn who_can_sign_in(owner: Option<&str>, emails: &[String], domains: &[String]) -> String {
    let owner_lc = owner.map(str::to_ascii_lowercase);
    let mut parts: Vec<String> = Vec::new();
    if let Some(o) = owner {
        parts.push(format!("you ({})", sanitize_terminal_text(o)));
    }
    for e in emails {
        if Some(e.to_ascii_lowercase()) == owner_lc {
            continue;
        }
        parts.push(if e == "*" {
            "anyone signed in".into()
        } else {
            sanitize_terminal_text(e)
        });
    }
    for d in domains {
        parts.push(if d == "*" {
            "anyone signed in".into()
        } else {
            format!("anyone @{}", sanitize_terminal_text(d))
        });
    }
    if parts.is_empty() {
        "nobody yet".into()
    } else {
        parts.join(", ")
    }
}

/// The lines `<port>` prints about the site before the tunnel starts.
pub fn summary(org: &str, name: &str, site: &PortSite) -> Vec<String> {
    let org = sanitize_terminal_text(org);
    match site {
        PortSite::Legacy { slug, created } => vec![format!(
            "{} {org}/{}.",
            if *created {
                "Created the tunnel site"
            } else {
                "Using the site"
            },
            sanitize_terminal_text(slug)
        )],
        PortSite::Shared(s) => {
            let slug = sanitize_terminal_text(&s.slug);
            let mut lines = vec![match &s.url {
                Some(u) => format!(
                    "{} {org}/{slug} → {}",
                    if s.created { "Created" } else { "Sharing" },
                    sanitize_terminal_text(u)
                ),
                None => format!(
                    "{} {org}/{slug}",
                    if s.created { "Created" } else { "Sharing" }
                ),
            }];
            if s.created && slug != api::slug_for(name) {
                lines.push(format!(
                    "  `{}` isn't available for your share in this organization (reserved, or another site has it), so this site is `{slug}`. (Since connector 0.3.0, `<port>` only reuses tunnel sites you created.)",
                    api::slug_for(name)
                ));
            }
            match &s.allow {
                Some((emails, domains)) => lines.push(format!(
                    "  Who can sign in: {}",
                    who_can_sign_in(s.owner_email.as_deref(), emails, domains)
                )),
                None => lines.push(
                    "  Who can sign in: set by this site's access policies in the dashboard."
                        .into(),
                ),
            }
            if s.owner_readded {
                lines.push("  You were missing from the list; you're back on it.".into());
            }
            if s.enabled_again {
                lines.push("  The site was turned off; it's on again.".into());
            }
            lines
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::httpcore::{HttpRequest, HttpResponse};
    use std::cell::RefCell;

    fn env() -> EnvConfig {
        EnvConfig {
            name: crate::config::EnvName::Prod,
            as_base: "https://authproxy.app".into(),
            api_base: "https://dash.authproxy.app".into(),
            resource: "https://dash.authproxy.app".into(),
            tunnel_url: "wss://tunnel.authproxy.app/v1/connect".into(),
        }
    }

    fn v(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    fn usage(r: Result<Vec<String>, AppError>) -> String {
        match r {
            Err(AppError::Generic(m)) => m,
            other => panic!("expected a coded refusal (exit 1), got {other:?}"),
        }
    }

    #[test]
    fn allow_splits_trims_lowercases_and_dedupes() {
        let got = parse_allow(&v(&[
            " Alice@Client.com,@myteam.com ",
            "myteam.com,,bob@x.io",
            "alice@client.com",
        ]))
        .unwrap();
        assert_eq!(got, v(&["alice@client.com", "@myteam.com", "bob@x.io"]));
        assert!(parse_allow(&[]).unwrap().is_empty());
        assert!(parse_allow(&v(&[" , "])).unwrap().is_empty());
    }

    #[test]
    fn allow_refuses_wildcards() {
        for e in ["*", "@*", "*@*", "*.com", "a*@x.com", "alice@x.com,*"] {
            let m = usage(parse_allow(&v(&[e])));
            assert!(m.contains("share_allow_too_broad"), "{e}: {m}");
        }
    }

    #[test]
    fn allow_refuses_public_mail_domains_but_not_named_people_there() {
        for e in [
            "@gmail.com",
            "gmail.com",
            "@Outlook.com",
            "hotmail.fr",
            "@yahoo.co.uk",
            "@icloud.com",
            "@proton.me",
            "@orange.fr",
            "@users.noreply.github.com",
        ] {
            let m = usage(parse_allow(&v(&[e])));
            assert!(m.contains("share_allow_public_domain"), "{e}: {m}");
        }
        assert_eq!(
            parse_allow(&v(&["alice@gmail.com"])).unwrap(),
            v(&["alice@gmail.com"])
        );
        // A first label alone isn't a family match: `live.example.com`, `outlook-team.com`.
        assert!(!is_public_mail_domain("live.example.com"));
        assert!(!is_public_mail_domain("outlook-team.com"));
        assert!(is_public_mail_domain("yahoo.com.br"));
        assert!(is_public_mail_domain("gmail.com."));
    }

    #[test]
    fn allow_refuses_malformed_entries_naming_them() {
        let m = usage(parse_allow(&v(&[
            "alice@",
            "nodot",
            "a@b@c.com",
            "-x.com",
            "ok.com",
        ])));
        assert!(m.contains("invalid_allow"), "{m}");
        assert!(
            m.contains("alice@") && m.contains("nodot") && m.contains("-x.com"),
            "{m}"
        );
        let m = usage(parse_allow(&v(&["a\u{200b}@x.com"])));
        assert!(m.contains("\\u200b"), "{m}");
        let many: Vec<String> = (0..101).map(|i| format!("p{i}@x.com")).collect();
        assert!(usage(parse_allow(&many)).contains("at most 100"));
    }

    fn http<'a>(t: &'a crate::httpcore::TransportFn<'a>) -> Http<'a> {
        Http {
            transport: t,
            verbose: false,
        }
    }

    const SHARED: &str = r#"{"success":true,"site":{"slug":"my-app","url":"https://my-app-x7k.on.authproxy.app","tunnel":{"runCommands":{"cli":"authproxy-connector run acme/my-app --to http://localhost:3000"}}},"created":true,"reused":false,"enabledAgain":false,"ownerEmail":"sam@example.com","ownerReadded":false,"allowChanged":true,"allow":{"emails":["sam@example.com","alice@client.com"],"domains":["myteam.com"]}}"#;

    #[test]
    fn port_uses_sites_share_with_name_hint_and_allow() {
        let seen = RefCell::new(Vec::<HttpRequest>::new());
        let transport = |r: &HttpRequest| {
            seen.borrow_mut().push(r.clone());
            Ok(HttpResponse {
                status: 200,
                body: SHARED.into(),
                headers: Vec::new(),
            })
        };
        let allow = v(&["alice@client.com", "@myteam.com"]);
        let site = port_site(
            &http(&transport),
            &env(),
            "ap_at_x",
            &ShareRequest {
                org: "acme",
                name: "My App",
                local_hint: "http://localhost:3000",
                allow: &allow,
                reset_allow: false,
            },
        )
        .unwrap();
        let seen = seen.borrow();
        assert_eq!(seen.len(), 1, "one call, no sites_list / sites_create");
        let req = &seen[0];
        assert_eq!(req.method, "POST");
        assert_eq!(req.url, "https://dash.authproxy.app/api/acme/shares");
        assert!(req
            .headers
            .iter()
            .any(|(k, v)| k == "Authorization" && v == "Bearer ap_at_x"));
        let body = crate::json::parse(req.body.as_deref().unwrap()).unwrap();
        assert_eq!(body.get_str("name"), Some("My App"));
        assert_eq!(body.get_str("localUrlHint"), Some("http://localhost:3000"));
        assert_eq!(str_list(body.get("allow")), allow);
        assert!(body.get("replaceAllow").is_none());
        assert!(
            body.get("ticket").is_none(),
            "the supervisor mints its own tickets"
        );
        let PortSite::Shared(s) = site else { panic!() };
        assert_eq!(s.slug, "my-app");
        assert!(s.created && s.allow_changed && !s.enabled_again);
        assert_eq!(
            s.url.as_deref(),
            Some("https://my-app-x7k.on.authproxy.app")
        );
        let lines = summary("acme", "My App", &PortSite::Shared(s));
        assert_eq!(
            lines[0],
            "Created acme/my-app → https://my-app-x7k.on.authproxy.app"
        );
        assert_eq!(
            lines[1],
            "  Who can sign in: you (sam@example.com), alice@client.com, anyone @myteam.com"
        );
    }

    #[test]
    fn no_allow_sends_no_allow_and_reset_sends_replace() {
        let bodies = RefCell::new(Vec::<String>::new());
        let transport = |r: &HttpRequest| {
            bodies.borrow_mut().push(r.body.clone().unwrap());
            Ok(HttpResponse {
                status: 200,
                body: SHARED.into(),
                headers: Vec::new(),
            })
        };
        let h = http(&transport);
        share_site(
            &h,
            &env(),
            "t",
            &ShareRequest {
                org: "acme",
                name: "app",
                local_hint: "http://localhost:1",
                allow: &[],
                reset_allow: false,
            },
        )
        .unwrap();
        share_site(
            &h,
            &env(),
            "t",
            &ShareRequest {
                org: "acme",
                name: "app",
                local_hint: "http://localhost:1",
                allow: &[],
                reset_allow: true,
            },
        )
        .unwrap();
        let b = bodies.borrow();
        assert!(
            !b[0].contains("allow") && !b[0].contains("replaceAllow"),
            "{}",
            b[0]
        );
        assert!(
            b[1].contains(r#""replaceAllow":true"#) && !b[1].contains(r#""allow""#),
            "{}",
            b[1]
        );
    }

    #[test]
    fn falls_back_to_the_old_calls_on_404() {
        let calls = RefCell::new(Vec::<String>::new());
        let transport = |r: &HttpRequest| {
            calls.borrow_mut().push(format!("{} {}", r.method, r.url));
            Ok(if r.url.ends_with("/shares") {
                HttpResponse {
                    status: 404,
                    body: r#"{"message":"Not Found"}"#.into(),
                    headers: Vec::new(),
                }
            } else if r.method == "GET" {
                HttpResponse {
                    status: 200,
                    body: r#"{"sites":[{"slug":"my-app","name":"my-app"}]}"#.into(),
                    headers: Vec::new(),
                }
            } else {
                panic!("no create expected: the slug exists")
            })
        };
        let site = port_site(
            &http(&transport),
            &env(),
            "t",
            &ShareRequest {
                org: "acme",
                name: "my-app",
                local_hint: "http://localhost:3000",
                allow: &[],
                reset_allow: false,
            },
        )
        .unwrap();
        assert_eq!(
            site,
            PortSite::Legacy {
                slug: "my-app".into(),
                created: false
            }
        );
        assert_eq!(
            *calls.borrow(),
            vec![
                "POST https://dash.authproxy.app/api/acme/shares",
                "GET https://dash.authproxy.app/api/acme/sites"
            ]
        );
        assert_eq!(
            summary("acme", "my-app", &site),
            vec!["Using the site acme/my-app."]
        );
    }

    #[test]
    fn fallback_refuses_allow_instead_of_dropping_it() {
        let calls = RefCell::new(0);
        let transport = |_: &HttpRequest| {
            *calls.borrow_mut() += 1;
            Ok(HttpResponse {
                status: 404,
                body: "{}".into(),
                headers: Vec::new(),
            })
        };
        for (allow, reset) in [(v(&["a@b.com"]), false), (vec![], true)] {
            let e = port_site(
                &http(&transport),
                &env(),
                "t",
                &ShareRequest {
                    org: "acme",
                    name: "x",
                    local_hint: "http://h",
                    allow: &allow,
                    reset_allow: reset,
                },
            )
            .unwrap_err()
            .to_string();
            assert!(e.contains("--allow"), "{e}");
        }
        assert_eq!(*calls.borrow(), 2, "nothing but the sites_share probe");
    }

    #[test]
    fn share_errors_carry_the_server_code() {
        let cases = [
            (422, "share_allow_public_domain", "public mail provider"),
            (422, "share_allow_too_broad", "too broad"),
            (409, "slug_taken", "--name"),
            (409, "policy_not_editable_here", "dashboard"),
            (400, "tunnel_limit", "limit"),
        ];
        for (status, code, want) in cases {
            let body = format!(r#"{{"message":"x {want} \u001b[31m","code":"{code}"}}"#);
            let transport = move |_: &HttpRequest| {
                Ok(HttpResponse {
                    status,
                    body: body.clone(),
                    headers: Vec::new(),
                })
            };
            let e = share_site(
                &http(&transport),
                &env(),
                "t",
                &ShareRequest {
                    org: "acme",
                    name: "x",
                    local_hint: "http://h",
                    allow: &[],
                    reset_allow: false,
                },
            )
            .unwrap_err();
            assert!(matches!(e, AppError::Generic(_)));
            let m = e.to_string();
            assert!(m.contains(code) && m.contains(want), "{m}");
            assert!(!m.contains('\u{1b}'));
        }
        for (status, kind) in [(401, "relogin"), (403, "generic"), (503, "transient")] {
            let transport = move |_: &HttpRequest| {
                Ok(HttpResponse {
                    status,
                    body: "{}".into(),
                    headers: Vec::new(),
                })
            };
            let e = share_site(
                &http(&transport),
                &env(),
                "t",
                &ShareRequest {
                    org: "acme",
                    name: "x",
                    local_hint: "http://h",
                    allow: &[],
                    reset_allow: false,
                },
            )
            .unwrap_err();
            let ok = match kind {
                "relogin" => matches!(e, AppError::Relogin(_)),
                "generic" => {
                    matches!(&e, AppError::Refused(m) if m.contains("sites:create") && m.contains("dashboard:write"))
                }
                _ => matches!(e, AppError::Transient(_)),
            };
            assert!(ok, "{status}: {e:?}");
        }
    }

    #[test]
    fn a_bad_answer_is_an_error_not_a_guess() {
        for body in [r#"{"success":true}"#, r#"{"site":{"slug":"../x"}}"#] {
            let transport = move |_: &HttpRequest| {
                Ok(HttpResponse {
                    status: 200,
                    body: body.into(),
                    headers: Vec::new(),
                })
            };
            assert!(share_site(
                &http(&transport),
                &env(),
                "t",
                &ShareRequest {
                    org: "acme",
                    name: "x",
                    local_hint: "http://h",
                    allow: &[],
                    reset_allow: false
                }
            )
            .is_err());
        }
    }

    #[test]
    fn summary_names_the_reuse_rule_change_and_other_notes() {
        let s = Shared {
            slug: "my-app-k3x9".into(),
            url: None,
            created: true,
            owner_email: Some("Sam@Example.com".into()),
            allow: Some((v(&["sam@example.com"]), vec![])),
            ..Default::default()
        };
        let lines = summary("acme", "my-app", &PortSite::Shared(s));
        assert_eq!(lines[0], "Created acme/my-app-k3x9");
        assert!(
            lines[1].contains("`my-app` isn't available") && lines[1].contains("`my-app-k3x9`"),
            "{}",
            lines[1]
        );
        assert_eq!(lines[2], "  Who can sign in: you (Sam@Example.com)");

        let s = Shared {
            slug: "my-app".into(),
            enabled_again: true,
            owner_readded: true,
            allow: None,
            ..Default::default()
        };
        let lines = summary("acme", "my-app", &PortSite::Shared(s));
        assert_eq!(lines[0], "Sharing acme/my-app");
        assert!(lines[1].contains("dashboard"));
        assert!(lines.iter().any(|l| l.contains("back on it")));
        assert!(lines.iter().any(|l| l.contains("on again")));
        assert_eq!(who_can_sign_in(None, &v(&["*"]), &[]), "anyone signed in");
    }

    #[test]
    fn a_coded_404_is_an_error_not_a_fallback() {
        let calls = RefCell::new(Vec::<String>::new());
        let transport = |r: &HttpRequest| {
            calls.borrow_mut().push(format!("{} {}", r.method, r.url));
            Ok(HttpResponse {
                status: 404,
                body: r#"{"message":"Organization not found","code":"not_found"}"#.into(),
                headers: Vec::new(),
            })
        };
        let req = ShareRequest {
            org: "nope",
            name: "x",
            local_hint: "http://h",
            allow: &[],
            reset_allow: false,
        };
        let e = port_site(&http(&transport), &env(), "t", &req).unwrap_err();
        assert!(
            matches!(&e, AppError::Refused(m) if m.contains("Organization nope not found, or you're not a member")),
            "{e:?}"
        );
        assert_eq!(
            *calls.borrow(),
            vec!["POST https://dash.authproxy.app/api/nope/shares"],
            "no sites_list GET"
        );
    }

    #[test]
    fn allow_and_reset_together_send_both() {
        let body = RefCell::new(String::new());
        let transport = |r: &HttpRequest| {
            *body.borrow_mut() = r.body.clone().unwrap();
            Ok(HttpResponse {
                status: 200,
                body: SHARED.into(),
                headers: Vec::new(),
            })
        };
        let allow = v(&["alice@client.com", "@myteam.com"]);
        let name = format!("  {}  ", "n".repeat(120));
        let req = ShareRequest {
            org: "acme",
            name: &name,
            local_hint: "http://localhost:3000",
            allow: &allow,
            reset_allow: true,
        };
        share_site(&http(&transport), &env(), "t", &req).unwrap();
        let b = crate::json::parse(&body.borrow()).unwrap();
        assert_eq!(str_list(b.get("allow")), allow);
        assert_eq!(b.get("replaceAllow").and_then(Json::as_bool), Some(true));
        assert_eq!(
            b.get_str("name"),
            Some(name.as_str()),
            "sent as given, not truncated"
        );
    }

    #[test]
    fn the_notice_is_neutral_for_a_reserved_base_slug() {
        // `app` is reserved (validateSlug): the server creates `app-k3x9` though nobody has `app`.
        let s = Shared {
            slug: "app-k3x9".into(),
            created: true,
            ..Default::default()
        };
        let lines = summary("acme", "App", &PortSite::Shared(s));
        assert!(
            lines[1].contains("`app` isn't available for your share")
                && lines[1].contains("reserved"),
            "{}",
            lines[1]
        );
        assert!(!lines[1].contains("isn't yours"));
        // Reused (not created) at a suffixed slug: no notice.
        let s = Shared {
            slug: "app-k3x9".into(),
            ..Default::default()
        };
        assert!(!summary("acme", "App", &PortSite::Shared(s))[1].contains("isn't available"));
    }
}
