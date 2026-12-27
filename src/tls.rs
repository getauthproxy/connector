//! The production network transport: a hand-written HTTP/1.1 client over a
//! pure-Rust TLS stream (rustls + ring) with Mozilla CA roots compiled into the
//! binary (webpki-roots); the system's only with `--system-ca` (see [`crate::trust`]).
//! No `curl`, no system OpenSSL, so a static musl build depends on no system packages. Plain `http` is also
//! supported for the loopback dev override.
//!
//! Security posture mirrors the TS `fetch` config:
//!   - the bearer travels only in the `Authorization` header (set by the caller),
//!   - redirects are NOT followed (`Connection: close`, no `Location` handling),
//!   - a per-request connect/read timeout bounds a hung connection.

use crate::httpcore::{HttpRequest, HttpResponse};
use crate::net::{self, ConnectError};
use crate::proxy::Outbound;
use crate::trust::Trust;
use crate::urlenc;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const IO_TIMEOUT: Duration = Duration::from_secs(20);
/// A whole answer of [`transport`]: one that comes byte by byte must not hold its caller for ever.
const TOTAL_TIMEOUT: Duration = Duration::from_secs(60);

fn ioerr(msg: impl Into<String>) -> io::Error {
    io::Error::other(msg.into())
}

/// The real transport passed into `Http`.
pub fn transport(
    req: &HttpRequest,
    trust: &Trust,
    outbound: &Outbound,
) -> io::Result<HttpResponse> {
    let bytes = roundtrip(
        req,
        usize::MAX,
        Some(Instant::now() + TOTAL_TIMEOUT),
        trust,
        outbound,
    )?;
    let raw = parse_raw(&bytes)?;
    Ok(HttpResponse {
        status: raw.status,
        body: String::from_utf8_lossy(&raw.body).into_owned(),
        headers: raw.headers,
    })
}

/// A response with its body as bytes (`authproxy update` downloads binaries).
#[derive(Debug, Clone)]
pub struct BytesResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// One request, the body kept as bytes, at most `max_body` bytes of it (a longer answer is an error, never a
/// silently cut file). Redirects are not followed: the caller reads `Location` and decides.
pub fn fetch_bytes(
    req: &HttpRequest,
    max_body: usize,
    trust: &Trust,
    outbound: &Outbound,
) -> io::Result<BytesResponse> {
    // Headers fit in far less than 64 KiB; the cap bounds what a hostile or broken server can make us buffer.
    let bytes = roundtrip(
        req,
        max_body.saturating_add(64 * 1024),
        None,
        trust,
        outbound,
    )?;
    let raw = parse_raw(&bytes)?;
    if raw.truncated {
        return Err(ioerr("truncated response body"));
    }
    if raw.body.len() > max_body {
        return Err(ioerr(format!("response larger than {max_body} bytes")));
    }
    Ok(BytesResponse {
        status: raw.status,
        headers: raw.headers,
        body: raw.body,
    })
}

/// Send `req` and read the raw answer, at most `max` bytes (more is an error).
fn roundtrip(
    req: &HttpRequest,
    max: usize,
    until: Option<Instant>,
    trust: &Trust,
    outbound: &Outbound,
) -> io::Result<Vec<u8>> {
    let (host, port) =
        urlenc::host_port_of(&req.url).ok_or_else(|| ioerr("invalid request URL"))?;
    let is_https = req.url.to_ascii_lowercase().starts_with("https://");
    let path = urlenc::path_query_of(&req.url);

    // Build the raw HTTP/1.1 request bytes.
    let mut raw: Vec<u8> = Vec::new();
    write!(raw, "{} {} HTTP/1.1\r\n", req.method, path)?;
    let default_port = if is_https { 443 } else { 80 };
    let host_header = if port == default_port {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    write!(raw, "Host: {host_header}\r\n")?;
    for (k, v) in &req.headers {
        write!(raw, "{k}: {v}\r\n")?;
    }
    // Identity encoding so we never need a decompressor; close so read ends at EOF.
    write!(raw, "Accept-Encoding: identity\r\n")?;
    write!(raw, "Connection: close\r\n")?;
    if let Some(body) = &req.body {
        write!(raw, "Content-Length: {}\r\n", body.len())?;
    }
    write!(raw, "\r\n")?;
    if let Some(body) = &req.body {
        raw.extend_from_slice(body.as_bytes());
    }

    if is_https {
        https_roundtrip(&host, port, &raw, (max, until), trust, outbound)
    } else {
        http_roundtrip(&host, port, &raw, (max, until))
    }
}

/// The most bytes of an answer, and when it must have ended.
type Bounds = (usize, Option<Instant>);

struct Until<'a>(&'a mut dyn Read, Option<Instant>);

impl Read for Until<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.1.is_some_and(|t| Instant::now() > t) {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "timed out"));
        }
        self.0.read(buf)
    }
}

/// Read to EOF, refusing more than `max` bytes.
fn read_bounded(r: &mut dyn Read, (max, until): Bounds) -> io::Result<Vec<u8>> {
    let r = Until(r, until);
    let mut buf = Vec::new();
    let limit = u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1);
    r.take(limit).read_to_end(&mut buf)?;
    if buf.len() > max {
        return Err(ioerr(format!("response larger than {max} bytes")));
    }
    Ok(buf)
}

fn connect(host: &str, port: u16, outbound: &Outbound) -> Result<TcpStream, ConnectError> {
    let sock = outbound.connect(host, port, CONNECT_TIMEOUT)?;
    sock.set_read_timeout(Some(IO_TIMEOUT))
        .and_then(|()| sock.set_write_timeout(Some(IO_TIMEOUT)))
        .map_err(ConnectError::Connect)?;
    Ok(sock)
}

fn connect_error(e: ConnectError) -> io::Error {
    match e {
        ConnectError::Connect(e) => e,
        ConnectError::Timeout => io::Error::new(io::ErrorKind::TimedOut, "timed out"),
        e => ioerr(e.to_string()),
    }
}

fn http_roundtrip(host: &str, port: u16, raw: &[u8], max: Bounds) -> io::Result<Vec<u8>> {
    // Loopback only (see `config`), so never through a proxy.
    let mut sock = connect(host, port, &Outbound::direct()).map_err(connect_error)?;
    sock.write_all(raw)?;
    sock.flush()?;
    read_bounded(&mut sock, max)
}

fn https_roundtrip(
    host: &str,
    port: u16,
    raw: &[u8],
    (max, until): Bounds,
    trust: &Trust,
    outbound: &Outbound,
) -> io::Result<Vec<u8>> {
    // The request goes out only once the handshake, certificate included, is done.
    let (mut sock, mut conn) = trust
        .connect(host, |config| {
            let sock = connect(host, port, outbound)?;
            let conn = net::handshake(&sock, host, config)?;
            Ok((sock, conn))
        })
        .map_err(connect_error)
        .map_err(|e| match outbound.note(host, port) {
            note if note.is_empty() => e,
            note => ioerr(format!("{e}{note}")),
        })?;
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);

    tls.write_all(raw)?;
    tls.flush()?;

    let mut buf = Vec::new();
    let limit = u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1);
    let read = Until(&mut tls, until).take(limit).read_to_end(&mut buf);
    if buf.len() > max {
        return Err(ioerr(format!("response larger than {max} bytes")));
    }
    match read {
        Ok(_) => Ok(buf),
        // Many servers close the TCP connection without sending TLS close_notify;
        // that surfaces as UnexpectedEof. If we already read a full response, the
        // data is good — accept it. Otherwise, the error is real.
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && !buf.is_empty() => Ok(buf),
        Err(e) => Err(e),
    }
}

struct RawResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    /// Fewer body bytes than `Content-Length` said (the text transport tolerates it; downloads don't).
    truncated: bool,
}

/// Parse a raw HTTP/1.1 response into status, headers and the decoded body bytes.
fn parse_raw(bytes: &[u8]) -> io::Result<RawResponse> {
    let split = find_subslice(bytes, b"\r\n\r\n")
        .ok_or_else(|| ioerr("malformed HTTP response (no header terminator)"))?;
    let head = &bytes[..split];
    let body_raw = &bytes[split + 4..];

    let head_str = String::from_utf8_lossy(head);
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().ok_or_else(|| ioerr("empty HTTP response"))?;
    let status = parse_status(status_line)?;

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key == "content-length" {
                content_length = val.parse::<usize>().ok();
            } else if key == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
        }
    }

    let mut truncated = false;
    let body: Vec<u8> = if chunked {
        dechunk(body_raw)?
    } else if let Some(len) = content_length {
        truncated = body_raw.len() < len;
        body_raw.iter().take(len).copied().collect()
    } else {
        body_raw.to_vec()
    };

    Ok(RawResponse {
        status,
        headers,
        body,
        truncated,
    })
}

fn parse_status(line: &str) -> io::Result<u16> {
    // "HTTP/1.1 200 OK"
    let mut parts = line.split_whitespace();
    let _version = parts.next();
    let code = parts.next().ok_or_else(|| ioerr("no status code"))?;
    code.parse::<u16>()
        .map_err(|_| ioerr(format!("bad status code: {code}")))
}

fn dechunk(mut data: &[u8]) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let nl = find_subslice(data, b"\r\n").ok_or_else(|| ioerr("malformed chunk header"))?;
        let size_line = String::from_utf8_lossy(&data[..nl]);
        // Ignore any chunk extensions after ';'.
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16).map_err(|_| ioerr("bad chunk size"))?;
        data = &data[nl + 2..];
        if size == 0 {
            break;
        }
        if data.len() < size {
            return Err(ioerr("truncated chunk body"));
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size..];
        // Skip the trailing CRLF after the chunk data.
        if data.len() >= 2 && &data[..2] == b"\r\n" {
            data = &data[2..];
        }
    }
    Ok(out)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn to_text(raw: RawResponse) -> HttpResponse {
        HttpResponse {
            status: raw.status,
            body: String::from_utf8_lossy(&raw.body).into_owned(),
            headers: raw.headers,
        }
    }

    #[test]
    fn parses_headers_and_flags_a_short_body() {
        let raw = b"HTTP/1.1 302 Found\r\nLocation: https://example.com/x\r\nX-AuthProxy-CLI-Latest: 0.6.0\r\nContent-Length: 5\r\n\r\nab";
        let r = parse_raw(raw).unwrap();
        assert_eq!(r.status, 302);
        assert!(r.truncated);
        let t = to_text(r);
        assert_eq!(t.header("location"), Some("https://example.com/x"));
        assert_eq!(t.header("x-authproxy-cli-latest"), Some("0.6.0"));
        assert_eq!(t.body, "ab");
    }

    #[test]
    fn read_bounded_refuses_more_than_max() {
        let mut r: &[u8] = b"0123456789";
        assert!(read_bounded(&mut r, (9, None)).is_err());
        let mut r: &[u8] = b"0123456789";
        assert_eq!(read_bounded(&mut r, (10, None)).unwrap().len(), 10);
    }

    #[test]
    fn an_answer_that_never_ends_is_given_up() {
        let mut endless = io::repeat(b'x');
        let e = read_bounded(&mut endless, (usize::MAX, Some(Instant::now()))).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::TimedOut);
    }

    #[test]
    fn parses_content_length_response() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 13\r\n\r\n{\"ok\":true}\r\n";
        let res = to_text(parse_raw(raw).unwrap());
        assert_eq!(res.status, 200);
        // Only the declared 13 bytes are taken (the trailing CRLF is excess).
        assert_eq!(res.body, "{\"ok\":true}\r\n");
    }

    #[test]
    fn parses_chunked_response() {
        let raw = b"HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let res = to_text(parse_raw(raw).unwrap());
        assert_eq!(res.status, 201);
        assert_eq!(res.body, "hello world");
    }

    /// Live end-to-end check of the rustls + hand-written HTTP/1.1 stack against
    /// the real production dashboard. Unauthenticated → expects a 401 bearer
    /// challenge (no side effects). Network-dependent, so ignored by default:
    ///   cargo test --release -- --ignored live_tls_smoke
    #[test]
    #[ignore]
    fn live_tls_smoke() {
        let req = HttpRequest {
            url: "https://dash.authproxy.app/api/_manifest".into(),
            method: "GET".into(),
            headers: vec![
                ("Accept".into(), "application/json".into()),
                ("User-Agent".into(), "authproxy-connector/0.1.0".into()),
            ],
            body: None,
        };
        let res = transport(&req, &Trust::new(), &Outbound::direct())
            .expect("TLS round-trip should succeed");
        eprintln!("live status = {}", res.status);
        assert_eq!(
            res.status, 401,
            "unauthenticated manifest fetch should be 401"
        );
    }

    #[test]
    fn parses_connection_close_body() {
        let raw =
            b"HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\n\r\n{\"error\":\"nope\"}";
        let res = to_text(parse_raw(raw).unwrap());
        assert_eq!(res.status, 403);
        assert_eq!(res.body, "{\"error\":\"nope\"}");
    }
}
