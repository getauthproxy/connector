//! URL + form encoding and origin parsing (std only). Replaces the parts of the
//! WHATWG `URL`/`URLSearchParams` the TS CLI relied on.

/// `encodeURIComponent` — unreserved set `A-Za-z0-9 - _ . ! ~ * ' ( )`.
pub fn encode_uri_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        let keep = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')'
            );
        if keep {
            out.push(b as char);
        } else {
            out.push('%');
            out.push_str(&format!("{:02X}", b));
        }
    }
    out
}

/// `application/x-www-form-urlencoded` serialization of one component, matching
/// `URLSearchParams`: space becomes `+`, and everything except `A-Za-z0-9 * - . _`
/// is percent-encoded.
fn form_encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b == b' ' {
            out.push('+');
        } else if b.is_ascii_alphanumeric() || matches!(b, b'*' | b'-' | b'.' | b'_') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push_str(&format!("{:02X}", b));
        }
    }
    out
}

/// Serialize ordered key/value pairs as a form body / query string
/// (`k=v&k2=v2`), matching `new URLSearchParams(pairs).toString()`.
pub fn form_encode(pairs: &[(String, String)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", form_encode_component(k), form_encode_component(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// The `scheme://host[:port]` origin of an absolute URL (no trailing slash, no
/// path), matching the WHATWG `URL.origin` for http(s). `None` if `raw` is not a
/// valid absolute http(s) URL.
pub fn origin_of(raw: &str) -> Option<String> {
    let (scheme, rest) = raw.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    // Authority ends at the first '/', '?' or '#'.
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    // Strip userinfo if present (origin never includes it).
    let hostport = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    if hostport.is_empty() {
        return None;
    }
    let (host, port) = split_host_port(hostport);
    if host.is_empty() {
        return None;
    }
    // Normalize away the default port for the scheme.
    let default_port = if scheme == "https" { "443" } else { "80" };
    let host_lc = host.to_ascii_lowercase();
    match port {
        Some(p) if !p.is_empty() && p != default_port => {
            Some(format!("{}://{}:{}", scheme, host_lc, p))
        }
        _ => Some(format!("{}://{}", scheme, host_lc)),
    }
}

/// The host and optional port of an absolute http(s) URL (for the TLS/TCP layer).
pub fn host_port_of(raw: &str) -> Option<(String, u16)> {
    let (scheme, rest) = raw.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    let default_port: u16 = match scheme.as_str() {
        "https" => 443,
        "http" => 80,
        _ => return None,
    };
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let hostport = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    let (host, port) = split_host_port(hostport);
    if host.is_empty() {
        return None;
    }
    let port = match port {
        Some(p) if !p.is_empty() => p.parse::<u16>().ok()?,
        _ => default_port,
    };
    Some((host.to_string(), port))
}

/// The path + query portion of an absolute URL (everything from the first `/`),
/// defaulting to `/`.
pub fn path_query_of(raw: &str) -> String {
    if let Some((_, rest)) = raw.split_once("://") {
        if let Some(idx) = rest.find(['/', '?', '#']) {
            // A query/fragment with no path still needs a leading '/'.
            let tail = &rest[idx..];
            if tail.starts_with('/') {
                return tail.to_string();
            }
            return format!("/{}", tail);
        }
    }
    "/".to_string()
}

fn split_host_port(hostport: &str) -> (&str, Option<&str>) {
    // IPv6 literal: [::1]:443
    if let Some(stripped) = hostport.strip_prefix('[') {
        if let Some(end) = stripped.find(']') {
            let host = &hostport[..end + 2]; // include brackets
            let after = &hostport[end + 2..];
            let port = after.strip_prefix(':');
            return (host, port);
        }
    }
    match hostport.rsplit_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (hostport, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_components() {
        assert_eq!(encode_uri_component("a/b"), "a%2Fb");
        assert_eq!(encode_uri_component("a b!"), "a%20b!");
    }

    #[test]
    fn form_encodes_like_urlsearchparams() {
        let body = form_encode(&[
            ("scope".into(), "dashboard:read offline_access".into()),
            ("client_id".into(), "abc".into()),
        ]);
        assert_eq!(body, "scope=dashboard%3Aread+offline_access&client_id=abc");
    }

    #[test]
    fn parses_origins() {
        assert_eq!(
            origin_of("https://dash.authproxy.app/api/x?y=1").as_deref(),
            Some("https://dash.authproxy.app")
        );
        assert_eq!(
            origin_of("https://dash.authproxy.app:443/").as_deref(),
            Some("https://dash.authproxy.app")
        );
        assert_eq!(
            origin_of("http://localhost:8787/x").as_deref(),
            Some("http://localhost:8787")
        );
        assert_eq!(origin_of("ftp://x/").as_deref(), None);
    }

    #[test]
    fn splits_host_port_and_path() {
        assert_eq!(
            host_port_of("https://dash.authproxy.app/api"),
            Some(("dash.authproxy.app".into(), 443))
        );
        assert_eq!(
            host_port_of("http://127.0.0.1:8787/x"),
            Some(("127.0.0.1".into(), 8787))
        );
        assert_eq!(path_query_of("https://h/api/x?a=1"), "/api/x?a=1");
        assert_eq!(path_query_of("https://h"), "/");
        assert_eq!(path_query_of("https://h?a=1"), "/?a=1");
    }
}
