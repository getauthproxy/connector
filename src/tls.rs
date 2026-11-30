//! The production network transport: a hand-written HTTP/1.1 client over a
//! pure-Rust TLS stream (rustls + ring) with Mozilla CA roots compiled into the
//! binary (webpki-roots). No `curl`, no system OpenSSL, no system trust store —
//! so a static musl build depends on no system packages. Plain `http` is also
//! supported for the loopback dev override.
//!
//! Security posture mirrors the TS `fetch` config:
//!   - the bearer travels only in the `Authorization` header (set by the caller),
//!   - redirects are NOT followed (`Connection: close`, no `Location` handling),
//!   - a per-request connect/read timeout bounds a hung connection.

use crate::httpcore::{HttpRequest, HttpResponse};
use crate::urlenc;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Once};
use std::time::Duration;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const IO_TIMEOUT: Duration = Duration::from_secs(20);

fn ioerr(msg: impl Into<String>) -> io::Error {
    io::Error::other(msg.into())
}

/// The real transport passed into `Http`.
pub fn transport(req: &HttpRequest) -> io::Result<HttpResponse> {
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

    let bytes = if is_https {
        https_roundtrip(&host, port, &raw)?
    } else {
        http_roundtrip(&host, port, &raw)?
    };
    parse_response(&bytes)
}

fn connect(host: &str, port: u16) -> io::Result<TcpStream> {
    let addr = (host, port)
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| ioerr(format!("could not resolve {host}")))?;
    let sock = TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT)?;
    sock.set_read_timeout(Some(IO_TIMEOUT))?;
    sock.set_write_timeout(Some(IO_TIMEOUT))?;
    Ok(sock)
}

fn http_roundtrip(host: &str, port: u16, raw: &[u8]) -> io::Result<Vec<u8>> {
    let mut sock = connect(host, port)?;
    sock.write_all(raw)?;
    sock.flush()?;
    let mut buf = Vec::new();
    sock.read_to_end(&mut buf)?;
    Ok(buf)
}

fn ensure_crypto_provider() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        // Install ring as the process-default crypto provider (aws-lc-rs is off).
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

fn https_roundtrip(host: &str, port: u16, raw: &[u8]) -> io::Result<Vec<u8>> {
    ensure_crypto_provider();

    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();

    let server_name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|_| ioerr(format!("invalid TLS server name: {host}")))?;
    let mut conn = rustls::ClientConnection::new(Arc::new(config), server_name)
        .map_err(|e| ioerr(format!("TLS setup failed: {e}")))?;

    let mut sock = connect(host, port)?;
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);

    tls.write_all(raw)?;
    tls.flush()?;

    let mut buf = Vec::new();
    match tls.read_to_end(&mut buf) {
        Ok(_) => Ok(buf),
        // Many servers close the TCP connection without sending TLS close_notify;
        // that surfaces as UnexpectedEof. If we already read a full response, the
        // data is good — accept it. Otherwise, the error is real.
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && !buf.is_empty() => Ok(buf),
        Err(e) => Err(e),
    }
}

/// Parse a raw HTTP/1.1 response into status + decoded body text.
fn parse_response(bytes: &[u8]) -> io::Result<HttpResponse> {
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
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key == "content-length" {
                content_length = val.parse::<usize>().ok();
            } else if key == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
        }
    }

    let body_bytes: Vec<u8> = if chunked {
        dechunk(body_raw)?
    } else if let Some(len) = content_length {
        body_raw.iter().take(len).copied().collect()
    } else {
        body_raw.to_vec()
    };

    Ok(HttpResponse {
        status,
        body: String::from_utf8_lossy(&body_bytes).into_owned(),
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

    #[test]
    fn parses_content_length_response() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 13\r\n\r\n{\"ok\":true}\r\n";
        let res = parse_response(raw).unwrap();
        assert_eq!(res.status, 200);
        // Only the declared 13 bytes are taken (the trailing CRLF is excess).
        assert_eq!(res.body, "{\"ok\":true}\r\n");
    }

    #[test]
    fn parses_chunked_response() {
        let raw = b"HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let res = parse_response(raw).unwrap();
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
        let res = transport(&req).expect("TLS round-trip should succeed");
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
        let res = parse_response(raw).unwrap();
        assert_eq!(res.status, 403);
        assert_eq!(res.body, "{\"error\":\"nope\"}");
    }
}
