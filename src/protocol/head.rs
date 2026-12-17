//! Head encoding and header hygiene (ADR-040 §3.3).
//!
//! ```text
//! OPEN:   u8 methodLen (1–16) method · u16 targetLen (1–16,384) target · u16 headerCount (0–256) headers…
//! HEAD:   u16 status (200–599) · u16 headerCount (0–256) headers…
//! header: u16 nameLen (1–256) name · u16 valueLen (0–16,384) value
//! ```
//!
//! Both ends validate every head they receive. The CLI writes these headers into a raw HTTP/1.1
//! stream, so this is what keeps request smuggling out of the local app.
//!
//! Error classes (pinned by the vectors):
//! - a length field above its limit, more than 256 headers, or a head above 64 KiB →
//!   [`HeadError::TooLarge`] (RESET HEAD_TOO_LARGE);
//! - anything else (a zero length where 1 is the minimum, truncation, trailing bytes, a byte
//!   outside the allowed set, a status outside 200–599) → [`HeadError::Protocol`] (RESET
//!   PROTOCOL_ERROR).
//!
//! A length field is checked against its limit before the bytes it announces are read.
//!
//! Header names and values are byte strings (each byte one character, as in the Fetch `Headers`
//! API). Method and target are ASCII once validated; `String`s here hold one char per byte.

use super::codes::reset_code;
use super::constants::{
    MAX_HEAD, MAX_HEADERS, MAX_HEADER_NAME, MAX_HEADER_VALUE, MAX_METHOD, MAX_STATUS, MAX_TARGET,
    MIN_STATUS, WS_ACCEPT_STATUS,
};
use std::fmt;

/// A header: `(name, value)` as byte strings. Names on the wire are lowercase.
pub type Header = (Vec<u8>, Vec<u8>);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestHead {
    pub method: String,
    pub target: String,
    pub headers: Vec<Header>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResponseHead {
    pub status: u16,
    pub headers: Vec<Header>,
}

/// The class of a head error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadError {
    /// RESET 8 (HEAD_TOO_LARGE).
    TooLarge,
    /// RESET 1 (PROTOCOL_ERROR).
    Protocol,
}

impl HeadError {
    /// The RESET code for this error.
    pub fn reset_code(self) -> u16 {
        match self {
            HeadError::TooLarge => reset_code::HEAD_TOO_LARGE,
            HeadError::Protocol => reset_code::PROTOCOL_ERROR,
        }
    }

    /// `too_large` or `protocol`, as in the vectors.
    pub fn as_str(self) -> &'static str {
        match self {
            HeadError::TooLarge => "too_large",
            HeadError::Protocol => "protocol",
        }
    }
}

impl fmt::Display for HeadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for HeadError {}

/// A head error with a short, fixed reason (the RESET message).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeadFailure {
    pub kind: HeadError,
    pub reason: &'static str,
}

impl fmt::Display for HeadFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind, self.reason)
    }
}

impl std::error::Error for HeadFailure {}

fn fail<T>(kind: HeadError, reason: &'static str) -> Result<T, HeadFailure> {
    Err(HeadFailure { kind, reason })
}

/// RFC 9110 tchar: `!#$%&'*+-.^_`|~`, DIGIT, ALPHA.
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// RFC 9110 token.
pub fn is_token(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(|&b| is_tchar(b))
}

/// A lowercase RFC 9110 token: the only header names on the wire.
pub fn is_lowercase_token(bytes: &[u8]) -> bool {
    is_token(bytes) && !bytes.iter().any(|b| b.is_ascii_uppercase())
}

/// HTAB, SP, VCHAR (0x21–0x7E) and obs-text (0x80–0xFF). CR, LF, NUL, DEL and other controls fail.
pub fn is_valid_header_value(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|&b| b == 0x09 || b == 0x20 || (0x21..=0x7e).contains(&b) || b >= 0x80)
}

/// Origin-form target: starts with `/`, bytes 0x21–0x7E only.
pub fn is_origin_form_target(bytes: &[u8]) -> bool {
    bytes.first() == Some(&b'/') && bytes.iter().all(|b| (0x21..=0x7e).contains(b))
}

/// A bounds-checked big-endian reader. Every read returns `None` past the end.
struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Reader { bytes, offset: 0 }
    }

    fn remaining(&self) -> usize {
        self.bytes.len() - self.offset
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.offset.checked_add(n)?;
        let out = self.bytes.get(self.offset..end)?;
        self.offset = end;
        Some(out)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
}

/// One char per byte (Latin-1): total, and identical to ASCII for validated methods and targets.
fn byte_string(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| b as char).collect()
}

/// The bytes of a byte string; `None` when a char doesn't fit in a byte.
fn byte_string_encode(text: &str) -> Option<Vec<u8>> {
    text.chars()
        .map(|c| u8::try_from(u32::from(c)).ok())
        .collect()
}

fn decode_headers(r: &mut Reader<'_>) -> Result<Vec<Header>, HeadFailure> {
    let Some(count) = r.u16() else {
        return fail(HeadError::Protocol, "truncated header count");
    };
    let count = usize::from(count);
    if count > MAX_HEADERS {
        return fail(HeadError::TooLarge, "too many headers");
    }
    let mut headers = Vec::with_capacity(count);
    for _ in 0..count {
        let Some(name_len) = r.u16() else {
            return fail(HeadError::Protocol, "truncated header name length");
        };
        let name_len = usize::from(name_len);
        if name_len == 0 {
            return fail(HeadError::Protocol, "empty header name");
        }
        if name_len > MAX_HEADER_NAME {
            return fail(HeadError::TooLarge, "header name too long");
        }
        let Some(name) = r.take(name_len) else {
            return fail(HeadError::Protocol, "truncated header name");
        };
        if !is_lowercase_token(name) {
            return fail(HeadError::Protocol, "header name is not a lowercase token");
        }
        let Some(value_len) = r.u16() else {
            return fail(HeadError::Protocol, "truncated header value length");
        };
        let value_len = usize::from(value_len);
        if value_len > MAX_HEADER_VALUE {
            return fail(HeadError::TooLarge, "header value too long");
        }
        let Some(value) = r.take(value_len) else {
            return fail(HeadError::Protocol, "truncated header value");
        };
        if !is_valid_header_value(value) {
            return fail(HeadError::Protocol, "forbidden byte in header value");
        }
        headers.push((name.to_vec(), value.to_vec()));
    }
    if r.remaining() != 0 {
        return fail(HeadError::Protocol, "trailing bytes after the last header");
    }
    Ok(headers)
}

/// Decodes and validates an OPEN payload.
pub fn decode_request_head(payload: &[u8]) -> Result<RequestHead, HeadFailure> {
    if payload.len() > MAX_HEAD {
        return fail(HeadError::TooLarge, "head too large");
    }
    let mut r = Reader::new(payload);
    let Some(method_len) = r.u8() else {
        return fail(HeadError::Protocol, "truncated method length");
    };
    let method_len = usize::from(method_len);
    if method_len == 0 {
        return fail(HeadError::Protocol, "empty method");
    }
    if method_len > MAX_METHOD {
        return fail(HeadError::TooLarge, "method too long");
    }
    let Some(method) = r.take(method_len) else {
        return fail(HeadError::Protocol, "truncated method");
    };
    if !is_token(method) {
        return fail(HeadError::Protocol, "method is not a token");
    }
    let Some(target_len) = r.u16() else {
        return fail(HeadError::Protocol, "truncated target length");
    };
    let target_len = usize::from(target_len);
    if target_len == 0 {
        return fail(HeadError::Protocol, "empty target");
    }
    if target_len > MAX_TARGET {
        return fail(HeadError::TooLarge, "target too long");
    }
    let Some(target) = r.take(target_len) else {
        return fail(HeadError::Protocol, "truncated target");
    };
    if !is_origin_form_target(target) {
        return fail(HeadError::Protocol, "target is not origin-form");
    }
    let headers = decode_headers(&mut r)?;
    if !valid_content_length(&headers) {
        return fail(
            HeadError::Protocol,
            "content-length repeated or not a plain decimal",
        );
    }
    Ok(RequestHead {
        method: byte_string(method),
        target: byte_string(target),
        headers,
    })
}

/// Decodes and validates a HEAD payload.
pub fn decode_response_head(payload: &[u8]) -> Result<ResponseHead, HeadFailure> {
    if payload.len() > MAX_HEAD {
        return fail(HeadError::TooLarge, "head too large");
    }
    let mut r = Reader::new(payload);
    let Some(status) = r.u16() else {
        return fail(HeadError::Protocol, "truncated status");
    };
    if !(MIN_STATUS..=MAX_STATUS).contains(&status) {
        return fail(HeadError::Protocol, "status outside 200–599");
    }
    let headers = decode_headers(&mut r)?;
    Ok(ResponseHead { status, headers })
}

/// `^(?:0|[1-9][0-9]{0,15})$`
fn is_plain_content_length(value: &[u8]) -> bool {
    match value {
        [b'0'] => true,
        [b'1'..=b'9', rest @ ..] => rest.len() <= 15 && rest.iter().all(u8::is_ascii_digit),
        _ => false,
    }
}

/// At most one `content-length`, a plain decimal (no sign, no leading zero, no list, ≤ 16 digits).
fn valid_content_length(headers: &[Header]) -> bool {
    let mut seen = false;
    for (name, value) in headers {
        if name.as_slice() != b"content-length" {
            continue;
        }
        if seen || !is_plain_content_length(value) {
            return false;
        }
        seen = true;
    }
    true
}

/// The request's `content-length` (the first one), or `None` when it has none. Meant for heads
/// that passed [`decode_request_head`]; an unparsable value is `None` too.
pub fn declared_content_length(headers: &[Header]) -> Option<u64> {
    let (_, value) = headers
        .iter()
        .find(|(name, _)| name.as_slice() == b"content-length")?;
    if value.is_empty() {
        return None;
    }
    value.iter().try_fold(0u64, |acc, &b| {
        let d = (b as char).to_digit(10)?;
        acc.checked_mul(10)?.checked_add(u64::from(d))
    })
}

fn put_u16(out: &mut Vec<u8>, v: usize) {
    // Callers check every length against a limit ≤ 65,536 first; a count/length is ≤ 65,535.
    out.extend_from_slice(&(v as u16).to_be_bytes());
}

fn encode_headers(out: &mut Vec<u8>, headers: &[Header]) -> Result<(), HeadFailure> {
    if headers.len() > MAX_HEADERS {
        return fail(HeadError::TooLarge, "too many headers");
    }
    put_u16(out, headers.len());
    for (name, value) in headers {
        if !is_lowercase_token(name) {
            return fail(HeadError::Protocol, "header name is not a lowercase token");
        }
        if name.len() > MAX_HEADER_NAME {
            return fail(HeadError::TooLarge, "header name too long");
        }
        if !is_valid_header_value(value) {
            return fail(HeadError::Protocol, "forbidden byte in header value");
        }
        if value.len() > MAX_HEADER_VALUE {
            return fail(HeadError::TooLarge, "header value too long");
        }
        // Checked before writing, so an oversized head is refused without buffering all of it.
        if out.len() + 4 + name.len() + value.len() > MAX_HEAD {
            return fail(HeadError::TooLarge, "head too large");
        }
        put_u16(out, name.len());
        out.extend_from_slice(name);
        put_u16(out, value.len());
        out.extend_from_slice(value);
    }
    Ok(())
}

/// Encodes an OPEN payload (the relay's job; here for tests and tools).
pub fn encode_request_head(head: &RequestHead) -> Result<Vec<u8>, HeadFailure> {
    let method = match byte_string_encode(&head.method) {
        Some(m) if is_token(&m) => m,
        _ => return fail(HeadError::Protocol, "method is not a token"),
    };
    if method.len() > MAX_METHOD {
        return fail(HeadError::TooLarge, "method too long");
    }
    let target = match byte_string_encode(&head.target) {
        Some(t) if is_origin_form_target(&t) => t,
        _ => return fail(HeadError::Protocol, "target is not origin-form"),
    };
    if target.len() > MAX_TARGET {
        return fail(HeadError::TooLarge, "target too long");
    }
    let mut out = Vec::with_capacity(64 + target.len());
    out.push(method.len() as u8);
    out.extend_from_slice(&method);
    put_u16(&mut out, target.len());
    out.extend_from_slice(&target);
    encode_headers(&mut out, &head.headers)?;
    if !valid_content_length(&head.headers) {
        return fail(
            HeadError::Protocol,
            "content-length repeated or not a plain decimal",
        );
    }
    Ok(out)
}

/// Encodes a HEAD payload. On error the CLI sends RESET with [`HeadError::reset_code`].
pub fn encode_response_head(head: &ResponseHead) -> Result<Vec<u8>, HeadFailure> {
    if !(MIN_STATUS..=MAX_STATUS).contains(&head.status) {
        return fail(HeadError::Protocol, "status outside 200–599");
    }
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&head.status.to_be_bytes());
    encode_headers(&mut out, &head.headers)?;
    Ok(out)
}

/// ASCII-lowercases header names: what `sendHead` does before it validates them. ASCII only on
/// purpose (a full Unicode lowercase would turn some non-byte characters into ASCII).
pub fn lowercase_names(headers: &[Header]) -> Vec<Header> {
    headers
        .iter()
        .map(|(n, v)| (n.to_ascii_lowercase(), v.clone()))
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Stripping (§1.1, §3.3). Names on the wire are lowercase; the helpers lowercase anyway (as JS
// `toLowerCase` does on a byte string), so they are safe on names that never went through the
// decoder.

const HOP_BY_HOP: [&[u8]; 9] = [
    b"connection",
    b"keep-alive",
    b"proxy-connection",
    b"transfer-encoding",
    b"te",
    b"trailer",
    b"upgrade",
    // Hop-by-hop in RFC 2616 §13.5.1: a local app's 407 must not make the browser prompt for proxy
    // credentials on our domain, and a browser's proxy credentials must not reach the local app.
    b"proxy-authenticate",
    b"proxy-authorization",
];

/// JS `toLowerCase` on a byte string: A–Z and the Latin-1 capitals À–Þ (but not ×).
fn lower(bytes: &[u8]) -> Vec<u8> {
    bytes
        .iter()
        .map(|&b| match b {
            b'A'..=b'Z' => b + 0x20,
            0xc0..=0xde if b != 0xd7 => b + 0x20,
            _ => b,
        })
        .collect()
}

/// Lowercase, with `_` read as `-`: CGI/WSGI-style servers map `x_authproxy_user` and
/// `x-authproxy-user` to the same variable, so reserved prefixes match in both spellings.
fn canonical_name(name: &[u8]) -> Vec<u8> {
    lower(name)
        .into_iter()
        .map(|b| if b == b'_' { b'-' } else { b })
        .collect()
}

/// JS `String.prototype.trim` on a byte string: TAB, LF, VT, FF, CR, SP and NBSP.
fn js_trim(bytes: &[u8]) -> &[u8] {
    let ws = |b: &u8| matches!(b, 0x09..=0x0d | 0x20 | 0xa0);
    let start = bytes.iter().position(|b| !ws(b)).unwrap_or(bytes.len());
    let end = bytes.iter().rposition(|b| !ws(b)).map_or(start, |e| e + 1);
    &bytes[start..end]
}

/// Names listed in the `connection` header(s): they are hop-by-hop too.
fn connection_listed(headers: &[Header]) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    for (name, value) in headers {
        if lower(name).as_slice() != b"connection" {
            continue;
        }
        for token in value.split(|&b| b == b',') {
            let t = lower(js_trim(token));
            if !t.is_empty() && !out.contains(&t) {
                out.push(t);
            }
        }
    }
    out
}

fn is_hop_by_hop(lowered: &[u8]) -> bool {
    HOP_BY_HOP.contains(&lowered)
}

/// What the object strips from every HEAD, whatever the CLI did: hop-by-hop headers (and any name
/// the response's `connection` header lists), `content-length` (the frames define the body
/// length), and every `x-authproxy-*` (a local app must not plant AuthProxy-namespace headers).
pub fn strip_response_headers(headers: &[Header]) -> Vec<Header> {
    let listed = connection_listed(headers);
    headers
        .iter()
        .filter(|(name, _)| {
            let n = lower(name);
            !is_hop_by_hop(&n)
                && !listed.contains(&n)
                && n.as_slice() != b"content-length"
                && !canonical_name(name).starts_with(b"x-authproxy-")
        })
        .cloned()
        .collect()
}

/// What the CLI strips from every OPEN before it writes the local HTTP/1.1 request: the same
/// hop-by-hop set (and `connection`-listed names) plus `expect`. `content-length` stays as the
/// sender's declaration of the body length (ADR-040 PR 1 implementation notes).
pub fn strip_request_headers(headers: &[Header]) -> Vec<Header> {
    let listed = connection_listed(headers);
    headers
        .iter()
        .filter(|(name, _)| {
            let n = lower(name);
            !is_hop_by_hop(&n) && !listed.contains(&n) && n.as_slice() != b"expect"
        })
        .cloned()
        .collect()
}

/// What the relay removes before framing a request (§1.1): the `x-authproxy-tunnel-*` namespace,
/// matched case-insensitively. Other `x-authproxy-*` headers pass through.
pub fn strip_relay_request_headers(headers: &[Header]) -> Vec<Header> {
    headers
        .iter()
        .filter(|(name, _)| !canonical_name(name).starts_with(b"x-authproxy-tunnel-"))
        .cloned()
        .collect()
}

// ---------------------------------------------------------------------------------------------
// ADR-052 §3.1: WebSocket heads.

/// The handshake headers each end of a WebSocket builds for itself, never carried in WS_OPEN /
/// WS_ACCEPT. `sec-websocket-protocol` (the client's list, then the server's choice) travels.
const WS_HANDSHAKE: [&[u8]; 6] = [
    b"upgrade",
    b"connection",
    b"sec-websocket-key",
    b"sec-websocket-version",
    b"sec-websocket-extensions",
    b"sec-websocket-accept",
];

/// Removes the WebSocket handshake headers (any case); `sec-websocket-protocol` stays.
pub fn strip_websocket_handshake_headers(headers: &[Header]) -> Vec<Header> {
    headers
        .iter()
        .filter(|(name, _)| !WS_HANDSHAKE.contains(&lower(name).as_slice()))
        .cloned()
        .collect()
}

/// A subprotocol value: one RFC 9110 token (the server picks exactly one of the client's list),
/// at most 256 bytes.
pub fn is_websocket_protocol(value: &[u8]) -> bool {
    !value.is_empty() && value.len() <= MAX_HEADER_NAME && is_token(value)
}

/// Encodes a WS_ACCEPT payload: the response-head layout with status 101 and at most one header,
/// `sec-websocket-protocol`. Fails (protocol) for a subprotocol that is not a token.
pub fn encode_ws_accept_head(protocol: Option<&str>) -> Result<Vec<u8>, HeadFailure> {
    let mut out = Vec::with_capacity(32);
    out.extend_from_slice(&WS_ACCEPT_STATUS.to_be_bytes());
    let headers = match protocol {
        None => Vec::new(),
        Some(p) => match byte_string_encode(p) {
            Some(b) if is_websocket_protocol(&b) => vec![(b"sec-websocket-protocol".to_vec(), b)],
            _ => return fail(HeadError::Protocol, "subprotocol is not a token"),
        },
    };
    encode_headers(&mut out, &headers)?;
    Ok(out)
}

/// Decodes a WS_ACCEPT payload: status must be 101; the only header kept is one
/// `sec-websocket-protocol`, which must be a single token (anything else in the head is dropped;
/// a second protocol or a non-token is refused). Returns the chosen subprotocol, if any.
pub fn decode_ws_accept_head(payload: &[u8]) -> Result<Option<String>, HeadFailure> {
    if payload.len() > MAX_HEAD {
        return fail(HeadError::TooLarge, "head too large");
    }
    let mut r = Reader::new(payload);
    let Some(status) = r.u16() else {
        return fail(HeadError::Protocol, "truncated status");
    };
    if status != WS_ACCEPT_STATUS {
        return fail(HeadError::Protocol, "WS_ACCEPT status is not 101");
    }
    let headers = decode_headers(&mut r)?;
    let mut protocols = headers
        .iter()
        .filter(|(name, _)| name.as_slice() == b"sec-websocket-protocol")
        .map(|(_, v)| v);
    let first = protocols.next();
    if protocols.next().is_some() {
        return fail(HeadError::Protocol, "more than one sec-websocket-protocol");
    }
    match first {
        None => Ok(None),
        Some(p) if is_websocket_protocol(p) => Ok(Some(byte_string(p))),
        Some(_) => fail(HeadError::Protocol, "subprotocol is not a token"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(n: &str, v: &str) -> Header {
        (n.as_bytes().to_vec(), v.as_bytes().to_vec())
    }

    #[test]
    fn response_head_round_trips() {
        let head = ResponseHead {
            status: 204,
            headers: vec![h("x-a", "1"), h("set-cookie", "b=2")],
        };
        let bytes = encode_response_head(&head).unwrap();
        assert_eq!(decode_response_head(&bytes).unwrap(), head);
    }

    #[test]
    fn request_head_round_trips() {
        let head = RequestHead {
            method: "POST".into(),
            target: "/a?b=c".into(),
            headers: vec![h("content-length", "5")],
        };
        let bytes = encode_request_head(&head).unwrap();
        assert_eq!(decode_request_head(&bytes).unwrap(), head);
    }

    #[test]
    fn encoder_refuses_bad_heads() {
        let bad = |status, headers| {
            encode_response_head(&ResponseHead { status, headers })
                .unwrap_err()
                .kind
        };
        assert_eq!(bad(199, vec![]), HeadError::Protocol);
        assert_eq!(bad(200, vec![h("X-A", "1")]), HeadError::Protocol);
        assert_eq!(bad(200, vec![h("x-a", "1\r\n")]), HeadError::Protocol);
        assert_eq!(
            bad(200, vec![h("x-a", &"v".repeat(16_385))]),
            HeadError::TooLarge
        );
        assert_eq!(bad(200, vec![h("x", "1"); 257]), HeadError::TooLarge);
        // 5 headers of 16 KiB: above the 64 KiB head limit.
        assert_eq!(
            bad(200, vec![h("x", &"v".repeat(16_384)); 5]),
            HeadError::TooLarge
        );
        let non_byte = encode_request_head(&RequestHead {
            method: "GET".into(),
            target: "/\u{212a}".into(),
            headers: vec![],
        });
        assert_eq!(non_byte.unwrap_err().kind, HeadError::Protocol);
    }

    #[test]
    fn declared_content_length_is_checked() {
        assert_eq!(
            declared_content_length(&[h("content-length", "42")]),
            Some(42)
        );
        assert_eq!(declared_content_length(&[h("x", "1")]), None);
        assert_eq!(
            declared_content_length(&[h("content-length", "99999999999999999999999")]),
            None
        );
        assert_eq!(declared_content_length(&[h("content-length", "")]), None);
    }

    #[test]
    fn latin1_lowercase_matches_js() {
        assert_eq!(lower(b"A\xc0\xd7\xde\xdf"), b"a\xe0\xd7\xfe\xdf".to_vec());
        let headers = vec![
            (b"connection".to_vec(), b" \xc4-x ,\xa0b\xa0".to_vec()),
            (b"\xe4-x".to_vec(), b"1".to_vec()),
            (b"B".to_vec(), b"2".to_vec()),
            (b"c".to_vec(), b"3".to_vec()),
        ];
        assert_eq!(strip_request_headers(&headers), vec![h("c", "3")]);
    }

    #[test]
    fn ws_accept_heads() {
        let head = encode_ws_accept_head(Some("chat")).unwrap();
        assert_eq!(decode_ws_accept_head(&head).unwrap(), Some("chat".into()));
        let none = encode_ws_accept_head(None).unwrap();
        assert_eq!(none, [0, 101, 0, 0]);
        assert_eq!(decode_ws_accept_head(&none).unwrap(), None);
        for bad in ["", "a b", "a,b", "é"] {
            assert_eq!(
                encode_ws_accept_head(Some(bad)).unwrap_err().kind,
                HeadError::Protocol,
                "{bad:?}"
            );
        }
        assert!(encode_ws_accept_head(Some(&"a".repeat(257))).is_err());
        // A 200 is not an accept (a refusal is a HEAD).
        assert!(decode_ws_accept_head(&[0, 200, 0, 0]).is_err());
    }

    #[test]
    fn ws_handshake_headers_are_stripped_in_any_case() {
        let out = strip_websocket_handshake_headers(&[
            h("Upgrade", "websocket"),
            h("SEC-WEBSOCKET-KEY", "x"),
            h("sec-websocket-protocol", "chat"),
            h("cookie", "a=1"),
        ]);
        assert_eq!(
            out,
            vec![h("sec-websocket-protocol", "chat"), h("cookie", "a=1")]
        );
    }
}
