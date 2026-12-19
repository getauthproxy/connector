//! Thin HTTP helpers over an injectable transport. Every outbound request carries
//! a non-default `User-Agent` (a bare UA trips the Cloudflare WAF with error 1010)
//! and, when authenticated, the bearer in the `Authorization` header — NEVER in a
//! URL or query string. The transport is injectable so the auth/exec logic is
//! unit-testable without network (tests pass a mock; production uses `tls`).

use crate::config;
use crate::json::{self, Json};
use std::io;

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub url: String,
    pub method: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub body: String,
    /// Response headers, names as received (look them up with [`HttpResponse::header`]).
    pub headers: Vec<(String, String)>,
}

impl HttpResponse {
    /// A response with no headers (tests, fixtures).
    pub fn new(status: u16, body: impl Into<String>) -> HttpResponse {
        HttpResponse {
            status,
            body: body.into(),
            headers: Vec::new(),
        }
    }

    /// The first header with this name, compared case-insensitively.
    pub fn header(&self, name: &str) -> Option<&str> {
        header_of(&self.headers, name)
    }
}

/// The first header with this name in a list, compared case-insensitively.
pub fn header_of<'h>(headers: &'h [(String, String)], name: &str) -> Option<&'h str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// A network transport: send a request, get status + raw body text. The lifetime
/// lets callers (tests, `main`) pass closures that borrow local state.
pub type TransportFn<'a> = dyn Fn(&HttpRequest) -> io::Result<HttpResponse> + 'a;

pub struct Http<'a> {
    pub transport: &'a TransportFn<'a>,
    pub verbose: bool,
}

/// Keys whose values must never be printed, even with `--verbose`.
const SECRET_KEYS: &[&str] = &[
    "authorization",
    "access_token",
    "refresh_token",
    "device_code",
    "client_secret",
    "token",
    "code",
    "code_verifier",
    "originsecret",
    "origin_secret",
    "id_token",
];

/// Recursively redact secret-bearing fields for logging.
pub fn redact(value: &Json) -> Json {
    match value {
        Json::Str(s) => Json::Str(redact_bearer(s)),
        Json::Arr(a) => Json::Arr(a.iter().map(redact).collect()),
        Json::Obj(o) => Json::Obj(
            o.iter()
                .map(|(k, v)| {
                    if SECRET_KEYS.contains(&k.to_ascii_lowercase().as_str()) {
                        (k.clone(), Json::Str("[REDACTED]".into()))
                    } else {
                        (k.clone(), redact(v))
                    }
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Replace a bare bearer value in a string (e.g. `"Bearer ap_at_…"`).
fn redact_bearer(s: &str) -> String {
    // Case-insensitive match of "Bearer <non-space>+".
    let lower = s.to_ascii_lowercase();
    if let Some(pos) = lower.find("bearer ") {
        let after = &s[pos + 7..];
        let end = after
            .find(char::is_whitespace)
            .map(|e| pos + 7 + e)
            .unwrap_or(s.len());
        let mut out = String::new();
        out.push_str(&s[..pos]);
        out.push_str("Bearer [REDACTED]");
        out.push_str(&s[end..]);
        out
    } else {
        s.to_string()
    }
}

fn log_verbose(enabled: bool, line: &str) {
    if enabled {
        eprintln!("{line}");
    }
}

fn parse_json(text: &str) -> Json {
    if text.is_empty() {
        return Json::Null;
    }
    match json::parse(text) {
        Ok(v) => v,
        Err(_) => {
            // Non-JSON (e.g. an HTML WAF block page): bounded preview.
            let preview: String = text.chars().take(500).collect();
            Json::Obj(vec![("_nonJson".into(), Json::Str(preview))])
        }
    }
}

impl<'a> Http<'a> {
    fn ua() -> String {
        config::user_agent()
    }

    /// POST an `application/x-www-form-urlencoded` body; parse the JSON reply.
    pub fn post_form(&self, url: &str, form: &[(String, String)]) -> io::Result<(u16, Json)> {
        let keys: Vec<&str> = form.iter().map(|(k, _)| k.as_str()).collect();
        log_verbose(
            self.verbose,
            &format!("POST {url} (form: {})", keys.join(", ")),
        );
        let req = HttpRequest {
            url: url.to_string(),
            method: "POST".into(),
            headers: vec![
                (
                    "Content-Type".into(),
                    "application/x-www-form-urlencoded".into(),
                ),
                ("Accept".into(), "application/json".into()),
                ("User-Agent".into(), Self::ua()),
            ],
            body: Some(crate::urlenc::form_encode(form)),
        };
        let res = (self.transport)(&req)?;
        let body = parse_json(&res.body);
        log_verbose(
            self.verbose,
            &format!("← {} {}", res.status, redact(&body).to_compact()),
        );
        Ok((res.status, body))
    }

    /// POST a JSON body; parse the JSON reply.
    pub fn post_json(&self, url: &str, json_body: &Json) -> io::Result<(u16, Json)> {
        log_verbose(self.verbose, &format!("POST {url} (json)"));
        let req = HttpRequest {
            url: url.to_string(),
            method: "POST".into(),
            headers: vec![
                ("Content-Type".into(), "application/json".into()),
                ("Accept".into(), "application/json".into()),
                ("User-Agent".into(), Self::ua()),
            ],
            body: Some(json_body.to_compact()),
        };
        let res = (self.transport)(&req)?;
        let body = parse_json(&res.body);
        log_verbose(
            self.verbose,
            &format!("← {} {}", res.status, redact(&body).to_compact()),
        );
        Ok((res.status, body))
    }

    /// An authenticated API request (bearer in the header). Status + parsed body.
    pub fn authed_request(
        &self,
        url: &str,
        method: &str,
        body: Option<&Json>,
        bearer: &str,
    ) -> io::Result<(u16, Json)> {
        let mut headers = vec![
            ("Authorization".into(), format!("Bearer {bearer}")),
            ("Accept".into(), "application/json".into()),
            ("User-Agent".into(), Self::ua()),
        ];
        let body_str = body.map(|b| {
            headers.push(("Content-Type".into(), "application/json".into()));
            b.to_compact()
        });
        log_verbose(self.verbose, &format!("{method} {url}"));
        let req = HttpRequest {
            url: url.to_string(),
            method: method.to_string(),
            headers,
            body: body_str,
        };
        let res = (self.transport)(&req)?;
        let parsed = parse_json(&res.body);
        log_verbose(
            self.verbose,
            &format!("← {} {}", res.status, redact(&parsed).to_compact()),
        );
        Ok((res.status, parsed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_secret_keys_and_bearer() {
        let v = json::parse(r#"{"access_token":"x","nested":{"refresh_token":"y","ok":1},"h":"Bearer ap_at_live tail"}"#).unwrap();
        let r = redact(&v);
        assert_eq!(r.get("access_token").unwrap().as_str(), Some("[REDACTED]"));
        assert_eq!(
            r.get("nested")
                .unwrap()
                .get("refresh_token")
                .unwrap()
                .as_str(),
            Some("[REDACTED]")
        );
        assert_eq!(
            r.get("nested").unwrap().get("ok").unwrap().as_i64(),
            Some(1)
        );
        assert_eq!(r.get("h").unwrap().as_str(), Some("Bearer [REDACTED] tail"));
    }

    #[test]
    fn non_json_becomes_preview() {
        let v = parse_json("<html>blocked</html>");
        assert_eq!(
            v.get("_nonJson").unwrap().as_str(),
            Some("<html>blocked</html>")
        );
    }
}
