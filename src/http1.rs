//! The local leg: HTTP/1.1 to the configured target, one connection per stream (ADR-040 §3.8).
//!
//! - The request head is rebuilt from the OPEN head, whose bytes the protocol engine already
//!   validated (§3.3: no CR, LF or NUL can reach this socket, so no request smuggling).
//! - Response bodies are read as `content-length`, chunked or close-delimited, and each read is
//!   forwarded as it arrives: SSE, MCP Streamable HTTP and NDJSON are never buffered.

use crate::net::ReadHalf;
use crate::protocol::Header;
use std::io::{self, Read};

/// Response heads larger than this are refused (the relay's own head limit, §3.3).
pub const MAX_HEAD: usize = 64 * 1024;
const MAX_CHUNK_LINE: usize = 4 * 1024;
const MAX_TRAILERS: usize = 16 * 1024;

/// The `--to` target: an origin only. The connector never connects anywhere else (§3.8: the OPEN
/// target's host is never used, so the connector can't be turned into an SSRF tool).
#[derive(Debug, Clone, PartialEq)]
pub struct Target {
    pub tls: bool,
    pub host: String,
    pub port: u16,
}

impl Target {
    pub fn parse(raw: &str) -> Result<Target, String> {
        let lower = raw.trim().to_ascii_lowercase();
        let (tls, rest) = if let Some(r) = lower.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = lower.strip_prefix("http://") {
            (false, r)
        } else if !lower.is_empty() && lower.bytes().all(|b| b.is_ascii_digit()) {
            // A bare port: http://localhost:<port>.
            let port: u16 = lower.parse().map_err(|_| format!("invalid port {raw}"))?;
            if port == 0 {
                return Err("port 0 is not a valid target".into());
            }
            return Ok(Target {
                tls: false,
                host: "localhost".into(),
                port,
            });
        } else {
            return Err(format!(
                "the target must be http://host[:port] or https://host[:port], got {raw:?}"
            ));
        };
        let authority = rest.strip_suffix('/').unwrap_or(rest);
        if authority.is_empty() || authority.contains(['/', '?', '#', '@', ' ']) {
            return Err(format!(
                "the target must be an origin with no path, query or credentials, got {raw:?}"
            ));
        }
        let default_port = if tls { 443 } else { 80 };
        let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
            let end = inner.find(']').ok_or("unterminated IPv6 literal")?;
            let port = match inner[end + 1..].strip_prefix(':') {
                Some(p) => p.parse().map_err(|_| format!("invalid port in {raw:?}"))?,
                None if inner.len() == end + 1 => default_port,
                None => return Err(format!("invalid target {raw:?}")),
            };
            (inner[..end].to_string(), port)
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) => (
                    h.to_string(),
                    p.parse().map_err(|_| format!("invalid port in {raw:?}"))?,
                ),
                None => (authority.to_string(), default_port),
            }
        };
        if host.is_empty() || port == 0 {
            return Err(format!("invalid target {raw:?}"));
        }
        Ok(Target { tls, host, port })
    }

    /// `host[:port]`, the port omitted when it is the scheme's default.
    pub fn authority(&self) -> String {
        let h = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == if self.tls { 443 } else { 80 } {
            h
        } else {
            format!("{h}:{}", self.port)
        }
    }

    /// `scheme://host[:port]`.
    pub fn origin(&self) -> String {
        format!(
            "{}://{}",
            if self.tls { "https" } else { "http" },
            self.authority()
        )
    }
}

/// How the request body is framed on the local leg.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RequestFraming {
    /// No body.
    None,
    /// The OPEN head's own `content-length` (the engine enforces that DATA matches it).
    Length,
    /// No length was declared: send `transfer-encoding: chunked`.
    Chunked,
}

/// Serializes the request head. `headers` must already carry the final Host and forwarding
/// headers; the framing header is added here, plus `connection: close`.
pub fn request_head(
    method: &str,
    target: &str,
    headers: &[Header],
    framing: RequestFraming,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + headers.len() * 32);
    out.extend_from_slice(method.as_bytes());
    out.push(b' ');
    out.extend_from_slice(target.as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\n");
    for (k, v) in headers {
        out.extend_from_slice(k);
        out.extend_from_slice(b": ");
        out.extend_from_slice(v);
        out.extend_from_slice(b"\r\n");
    }
    if framing == RequestFraming::Chunked {
        out.extend_from_slice(b"transfer-encoding: chunked\r\n");
    }
    out.extend_from_slice(b"connection: close\r\n\r\n");
    out
}

/// One chunk of a chunked request body.
pub fn chunk(data: &[u8]) -> Vec<u8> {
    let mut out = format!("{:x}\r\n", data.len()).into_bytes();
    out.extend_from_slice(data);
    out.extend_from_slice(b"\r\n");
    out
}

pub const LAST_CHUNK: &[u8] = b"0\r\n\r\n";

#[derive(Debug)]
pub enum ReadError {
    /// The head is over the size or count limits.
    TooLarge,
    /// Not a valid HTTP/1.1 response.
    Malformed(&'static str),
    /// The app closed the connection (before the head, or inside a framed body).
    Closed,
    Timeout,
    Io(io::Error),
}

impl From<io::Error> for ReadError {
    fn from(e: io::Error) -> Self {
        if crate::net::is_timeout(&e) {
            ReadError::Timeout
        } else {
            ReadError::Io(e)
        }
    }
}

#[derive(Debug)]
pub struct ResponseHead {
    pub status: u16,
    /// Names lowercased, values trimmed of optional whitespace.
    pub headers: Vec<Header>,
}

impl ResponseHead {
    pub fn get<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a [u8]> + 'a {
        self.headers
            .iter()
            .filter(move |(k, _)| k.as_slice() == name.as_bytes())
            .map(|(_, v)| v.as_slice())
    }
}

/// How the response body ends.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum BodyKind {
    Empty,
    Length(u64),
    Chunked,
    UntilClose,
}

/// RFC 9112 §6.3, for a response.
pub fn body_kind(head: &ResponseHead, request_method: &str) -> Result<BodyKind, ReadError> {
    if request_method.eq_ignore_ascii_case("HEAD")
        || head.status == 204
        || head.status == 205
        || head.status == 304
        || head.status < 200
    {
        return Ok(BodyKind::Empty);
    }
    let te: Vec<&[u8]> = head.get("transfer-encoding").collect();
    if !te.is_empty() {
        let joined = te
            .iter()
            .map(|v| String::from_utf8_lossy(v).to_ascii_lowercase())
            .collect::<Vec<_>>()
            .join(",");
        let last = joined.rsplit(',').next().unwrap_or("").trim().to_string();
        return Ok(if last == "chunked" {
            BodyKind::Chunked
        } else {
            BodyKind::UntilClose
        });
    }
    let mut len: Option<u64> = None;
    for v in head.get("content-length") {
        for part in String::from_utf8_lossy(v).split(',') {
            let p = part.trim();
            if p.is_empty() || p.len() > 18 || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ReadError::Malformed("invalid content-length"));
            }
            let n: u64 = p
                .parse()
                .map_err(|_| ReadError::Malformed("invalid content-length"))?;
            if len.is_some_and(|l| l != n) {
                return Err(ReadError::Malformed("conflicting content-length"));
            }
            len = Some(n);
        }
    }
    Ok(match len {
        Some(0) => BodyKind::Empty,
        Some(n) => BodyKind::Length(n),
        None => BodyKind::UntilClose,
    })
}

enum ChunkState {
    Size,
    Data(u64),
    DataEnd,
    Trailers,
    Done,
}

/// Reads a response from the local app.
pub struct ResponseReader {
    inner: ReadHalf,
    buf: Vec<u8>,
    pos: usize,
    eof: bool,
    kind: BodyKind,
    remaining: u64,
    chunk: ChunkState,
}

impl ResponseReader {
    pub fn new(inner: ReadHalf) -> Self {
        ResponseReader {
            inner,
            buf: Vec::with_capacity(16 * 1024),
            pos: 0,
            eof: false,
            kind: BodyKind::Empty,
            remaining: 0,
            chunk: ChunkState::Size,
        }
    }

    fn avail(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    /// Reads more bytes; false at EOF.
    fn fill(&mut self) -> Result<bool, ReadError> {
        if self.eof {
            return Ok(false);
        }
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos > 32 * 1024 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        let mut tmp = [0u8; 64 * 1024];
        let n = self.inner.read(&mut tmp)?;
        if n == 0 {
            self.eof = true;
            return Ok(false);
        }
        self.buf.extend_from_slice(&tmp[..n]);
        Ok(true)
    }

    /// Reads one final (non-1xx) response head. Interim 1xx responses are skipped; a 101 is
    /// refused (an HTTP stream never asks for an upgrade).
    pub fn read_head(&mut self) -> Result<ResponseHead, ReadError> {
        self.read_head_inner(false)
    }

    /// [`Self::read_head`] for a WebSocket handshake (ADR-052): a 101 is returned too. The bytes
    /// after it are the WebSocket's: take them with [`Self::into_parts`].
    pub fn read_upgrade_head(&mut self) -> Result<ResponseHead, ReadError> {
        self.read_head_inner(true)
    }

    /// The socket and whatever was read past the head (after a 101: the first WebSocket frames).
    pub fn into_parts(self) -> (ReadHalf, Vec<u8>) {
        let rest = self.buf[self.pos..].to_vec();
        (self.inner, rest)
    }

    fn read_head_inner(&mut self, upgrade: bool) -> Result<ResponseHead, ReadError> {
        loop {
            let raw = loop {
                if let Some(i) = find(self.avail(), b"\r\n\r\n") {
                    let head = self.avail()[..i].to_vec();
                    self.pos += i + 4;
                    break head;
                }
                if self.avail().len() > MAX_HEAD {
                    return Err(ReadError::TooLarge);
                }
                if !self.fill()? {
                    return Err(ReadError::Closed);
                }
            };
            let head = parse_head(&raw)?;
            match head.status {
                101 if upgrade => return Ok(head),
                101 => return Err(ReadError::Malformed("unexpected 101 Switching Protocols")),
                100..=199 => continue,
                _ => return Ok(head),
            }
        }
    }

    pub fn start_body(&mut self, kind: BodyKind) {
        self.kind = kind;
        if let BodyKind::Length(n) = kind {
            self.remaining = n;
        }
        self.chunk = ChunkState::Size;
    }

    /// The next piece of body, at most `max` bytes, as soon as the app sends it.
    /// `Ok(None)` = the body is complete.
    pub fn next_chunk(&mut self, max: usize) -> Result<Option<Vec<u8>>, ReadError> {
        match self.kind {
            BodyKind::Empty => Ok(None),
            BodyKind::Length(_) => {
                if self.remaining == 0 {
                    return Ok(None);
                }
                if self.avail().is_empty() && !self.fill()? {
                    return Err(ReadError::Closed);
                }
                let n = (self.avail().len() as u64)
                    .min(self.remaining)
                    .min(max as u64) as usize;
                let out = self.avail()[..n].to_vec();
                self.pos += n;
                self.remaining -= n as u64;
                Ok(Some(out))
            }
            BodyKind::UntilClose => {
                if self.avail().is_empty() && !self.fill()? {
                    return Ok(None);
                }
                let n = self.avail().len().min(max);
                let out = self.avail()[..n].to_vec();
                self.pos += n;
                Ok(Some(out))
            }
            BodyKind::Chunked => self.next_chunked(max),
        }
    }

    fn line(&mut self, limit: usize) -> Result<Vec<u8>, ReadError> {
        loop {
            if let Some(i) = find(self.avail(), b"\r\n") {
                let l = self.avail()[..i].to_vec();
                self.pos += i + 2;
                return Ok(l);
            }
            if self.avail().len() > limit {
                return Err(ReadError::Malformed("chunk line too long"));
            }
            if !self.fill()? {
                return Err(ReadError::Closed);
            }
        }
    }

    fn next_chunked(&mut self, max: usize) -> Result<Option<Vec<u8>>, ReadError> {
        let mut trailer_bytes = 0usize;
        loop {
            match self.chunk {
                ChunkState::Done => return Ok(None),
                ChunkState::Size => {
                    let line = self.line(MAX_CHUNK_LINE)?;
                    let text = std::str::from_utf8(&line)
                        .map_err(|_| ReadError::Malformed("chunk size"))?;
                    let hex = text.split(';').next().unwrap_or("").trim();
                    if hex.is_empty() || hex.len() > 15 {
                        return Err(ReadError::Malformed("chunk size"));
                    }
                    let n = u64::from_str_radix(hex, 16)
                        .map_err(|_| ReadError::Malformed("chunk size"))?;
                    self.chunk = if n == 0 {
                        ChunkState::Trailers
                    } else {
                        ChunkState::Data(n)
                    };
                }
                ChunkState::Data(left) => {
                    if self.avail().is_empty() && !self.fill()? {
                        return Err(ReadError::Closed);
                    }
                    let n = (self.avail().len() as u64).min(left).min(max as u64) as usize;
                    let out = self.avail()[..n].to_vec();
                    self.pos += n;
                    let left = left - n as u64;
                    self.chunk = if left == 0 {
                        ChunkState::DataEnd
                    } else {
                        ChunkState::Data(left)
                    };
                    return Ok(Some(out));
                }
                ChunkState::DataEnd => {
                    let line = self.line(2)?;
                    if !line.is_empty() {
                        return Err(ReadError::Malformed("missing CRLF after chunk"));
                    }
                    self.chunk = ChunkState::Size;
                }
                ChunkState::Trailers => {
                    // Trailers are not carried in v1 (§3.3): read and drop them.
                    let line = self.line(MAX_TRAILERS)?;
                    trailer_bytes += line.len() + 2;
                    if trailer_bytes > MAX_TRAILERS {
                        return Err(ReadError::Malformed("trailers too large"));
                    }
                    if line.is_empty() {
                        self.chunk = ChunkState::Done;
                        return Ok(None);
                    }
                }
            }
        }
    }
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

pub(crate) fn parse_head(raw: &[u8]) -> Result<ResponseHead, ReadError> {
    let mut lines = raw
        .split(|&b| b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let status_line = lines.next().ok_or(ReadError::Malformed("empty response"))?;
    if status_line.len() < 12 || !status_line.starts_with(b"HTTP/1.") || status_line[8] != b' ' {
        return Err(ReadError::Malformed("bad status line"));
    }
    let code = &status_line[9..12];
    if !code.iter().all(|b| b.is_ascii_digit()) || status_line.get(12).is_some_and(|&b| b != b' ') {
        return Err(ReadError::Malformed("bad status code"));
    }
    let status =
        (code[0] - b'0') as u16 * 100 + (code[1] - b'0') as u16 * 10 + (code[2] - b'0') as u16;
    if !(100..=599).contains(&status) {
        return Err(ReadError::Malformed("bad status code"));
    }
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line[0] == b' ' || line[0] == b'\t' {
            return Err(ReadError::Malformed("obsolete line folding"));
        }
        let colon = line
            .iter()
            .position(|&b| b == b':')
            .ok_or(ReadError::Malformed("header without a colon"))?;
        let name = &line[..colon];
        if name.is_empty() || !name.iter().all(|&b| is_tchar(b)) {
            return Err(ReadError::Malformed("invalid header name"));
        }
        let value = trim_ows(&line[colon + 1..]);
        if value.iter().any(|&b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return Err(ReadError::Malformed("invalid header value"));
        }
        headers.push((name.to_ascii_lowercase(), value.to_vec()));
        if headers.len() > 256 {
            return Err(ReadError::TooLarge);
        }
    }
    Ok(ResponseHead { status, headers })
}

fn trim_ows(v: &[u8]) -> &[u8] {
    let start = v
        .iter()
        .position(|&b| b != b' ' && b != b'\t')
        .unwrap_or(v.len());
    let end = v
        .iter()
        .rposition(|&b| b != b' ' && b != b'\t')
        .map(|i| i + 1)
        .unwrap_or(start);
    &v[start..end.max(start)]
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// A reader that returns its input in small slices, to exercise partial reads.
    struct Dribble(Cursor<Vec<u8>>, usize);
    impl Read for Dribble {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = buf.len().min(self.1);
            self.0.read(&mut buf[..n])
        }
    }

    fn reader(bytes: &[u8], step: usize) -> ResponseReader {
        ResponseReader::new(Box::new(Dribble(Cursor::new(bytes.to_vec()), step)))
    }

    fn body(r: &mut ResponseReader) -> Vec<u8> {
        let mut out = Vec::new();
        while let Some(c) = r.next_chunk(7).unwrap() {
            out.extend(c);
        }
        out
    }

    #[test]
    fn targets() {
        assert_eq!(
            Target::parse("http://localhost:3000").unwrap(),
            Target {
                tls: false,
                host: "localhost".into(),
                port: 3000
            }
        );
        assert_eq!(
            Target::parse("3000").unwrap().origin(),
            "http://localhost:3000"
        );
        assert_eq!(
            Target::parse("https://127.0.0.1:8443/")
                .unwrap()
                .authority(),
            "127.0.0.1:8443"
        );
        assert_eq!(
            Target::parse("https://nas.lan").unwrap().origin(),
            "https://nas.lan"
        );
        assert_eq!(
            Target::parse("http://[::1]:8080").unwrap().authority(),
            "[::1]:8080"
        );
        assert!(Target::parse("http://localhost:3000/app").is_err());
        assert!(Target::parse("http://u:p@localhost").is_err());
        assert!(Target::parse("ftp://x").is_err());
        assert!(Target::parse("0").is_err());
    }

    #[test]
    fn content_length_body_across_partial_reads() {
        let mut r = reader(
            b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nX-A:  b \r\n\r\nhello worldEXTRA",
            3,
        );
        let h = r.read_head().unwrap();
        assert_eq!(h.status, 200);
        assert_eq!(h.headers[1], (b"x-a".to_vec(), b"b".to_vec()));
        let k = body_kind(&h, "GET").unwrap();
        assert_eq!(k, BodyKind::Length(11));
        r.start_body(k);
        assert_eq!(body(&mut r), b"hello world");
    }

    #[test]
    fn chunked_body_with_extensions_and_trailers() {
        let mut r = reader(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5;x=y\r\nhello\r\n6\r\n world\r\n0\r\nX-T: 1\r\n\r\n",
            4,
        );
        let h = r.read_head().unwrap();
        let k = body_kind(&h, "GET").unwrap();
        assert_eq!(k, BodyKind::Chunked);
        r.start_body(k);
        assert_eq!(body(&mut r), b"hello world");
    }

    #[test]
    fn close_delimited_and_bodyless() {
        let mut r = reader(b"HTTP/1.0 200 OK\r\n\r\nstream until close", 5);
        let h = r.read_head().unwrap();
        let k = body_kind(&h, "GET").unwrap();
        assert_eq!(k, BodyKind::UntilClose);
        r.start_body(k);
        assert_eq!(body(&mut r), b"stream until close");
        let h = parse_head(b"HTTP/1.1 304 Not Modified\r\nContent-Length: 5").unwrap();
        assert_eq!(body_kind(&h, "GET").unwrap(), BodyKind::Empty);
        let h = parse_head(b"HTTP/1.1 200 OK\r\nContent-Length: 5").unwrap();
        assert_eq!(body_kind(&h, "HEAD").unwrap(), BodyKind::Empty);
        let h = parse_head(b"HTTP/1.1 205 Reset Content").unwrap();
        assert_eq!(body_kind(&h, "POST").unwrap(), BodyKind::Empty);
    }

    #[test]
    fn skips_interim_and_refuses_101() {
        let mut r = reader(b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n", 64);
        assert_eq!(r.read_head().unwrap().status, 201);
        let mut r = reader(b"HTTP/1.1 101 Switching Protocols\r\n\r\n", 64);
        assert!(matches!(r.read_head(), Err(ReadError::Malformed(_))));
    }

    #[test]
    fn refuses_malformed_heads() {
        for bad in [
            &b"HTTP/2 200 OK"[..],
            b"HTTP/1.1 2000 OK",
            b"HTTP/1.1 200 OK\r\n folded",
            b"HTTP/1.1 200 OK\r\nBad Name: x",
            b"HTTP/1.1 200 OK\r\nX: a\x01b",
        ] {
            assert!(
                parse_head(bad).is_err(),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
        let h = parse_head(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6").unwrap();
        assert!(body_kind(&h, "GET").is_err());
        let h = parse_head(b"HTTP/1.1 200 OK\r\nContent-Length: 5, 5").unwrap();
        assert_eq!(body_kind(&h, "GET").unwrap(), BodyKind::Length(5));
        let h = parse_head(b"HTTP/1.1 200 OK\r\nContent-Length: -1").unwrap();
        assert!(body_kind(&h, "GET").is_err());
    }

    #[test]
    fn truncated_bodies_are_errors() {
        let mut r = reader(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort", 64);
        let h = r.read_head().unwrap();
        r.start_body(body_kind(&h, "GET").unwrap());
        assert_eq!(r.next_chunk(64).unwrap().unwrap(), b"short");
        assert!(matches!(r.next_chunk(64), Err(ReadError::Closed)));
        let mut r = reader(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel",
            64,
        );
        let h = r.read_head().unwrap();
        r.start_body(body_kind(&h, "GET").unwrap());
        assert_eq!(r.next_chunk(64).unwrap().unwrap(), b"hel");
        assert!(matches!(r.next_chunk(64), Err(ReadError::Closed)));
    }

    #[test]
    fn head_size_limit() {
        let mut big = b"HTTP/1.1 200 OK\r\nX: ".to_vec();
        big.extend(std::iter::repeat_n(b'a', MAX_HEAD + 10));
        let mut r = reader(&big, 4096);
        assert!(matches!(r.read_head(), Err(ReadError::TooLarge)));
    }

    #[test]
    fn request_heads() {
        let h = request_head(
            "POST",
            "/a?b=1",
            &[(b"host".to_vec(), b"localhost:3000".to_vec())],
            RequestFraming::Chunked,
        );
        assert_eq!(
            h,
            b"POST /a?b=1 HTTP/1.1\r\nhost: localhost:3000\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\n"
        );
        assert_eq!(chunk(b"hello"), b"5\r\nhello\r\n");
    }
}
