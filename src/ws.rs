//! A hand-written RFC 6455 WebSocket client: the opening handshake, client masking,
//! fragmentation, control frames and the closing handshake. Only what the tunnel needs: one
//! subprotocol, binary and text messages, no extensions (no permessage-deflate).
//!
//! The same reader and writer also serve the local leg of a tunnelled WebSocket (ADR-052, see
//! [`crate::wsleg`]), frame by frame ([`WsReader::read_frame`], [`WsWriter::write_frame`]).
//!
//! The credential travels only in the `Authorization` header of the opening request, never in the
//! URL. A refusal before the upgrade is plain HTTP with a small JSON body; [`connect`] returns it
//! as [`HandshakeError::Refused`] so the caller can act on the status and `reason`.

use crate::json::{self, Json};
use crate::net::{self, Closer, ConnectError, ReadHalf, WriteHalf};
use crate::proxy::Outbound;
use crate::trust::Trust;
use ring::rand::{SecureRandom, SystemRandom};
use std::io::{self, Read, Write};
use std::time::Duration;

/// The largest message the relay sends is 65,544 bytes; fragments are reassembled up to this.
pub const MAX_MESSAGE: usize = 1 << 20;
const MAX_HANDSHAKE_HEAD: usize = 16 * 1024;
const MAX_REFUSAL_BODY: usize = 16 * 1024;
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

#[derive(Debug)]
pub enum HandshakeError {
    /// The server answered with an HTTP status other than 101.
    Refused {
        status: u16,
        body: Json,
        retry_after: Option<u64>,
    },
    /// Could not reach the server (DNS, TCP, TLS).
    Connect(String),
    /// The server spoke, but not a valid WebSocket upgrade.
    Protocol(String),
}

impl std::fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HandshakeError::Refused { status, .. } => write!(f, "refused with HTTP {status}"),
            HandshakeError::Connect(e) => write!(f, "{e}"),
            HandshakeError::Protocol(e) => write!(f, "{e}"),
        }
    }
}

/// The system calls a read that ran into its time limit "Resource temporarily unavailable".
fn no_answer(e: &io::Error, timeout: Duration) -> String {
    match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => {
            format!("no answer within {} s", timeout.as_secs())
        }
        _ => format!("reading the handshake: {e}"),
    }
}

/// A received message.
#[derive(Debug, PartialEq)]
pub enum Message {
    Binary(Vec<u8>),
    Text(String),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    /// The peer's close frame: code (1005 when absent) and reason.
    Close(u16, String),
}

/// One frame as read: FIN, opcode, payload (unmasked).
#[derive(Debug, PartialEq)]
pub struct RawFrame {
    pub fin: bool,
    pub opcode: u8,
    pub payload: Vec<u8>,
}

/// Why [`WsReader::read_frame`] failed.
#[derive(Debug)]
pub enum FrameError {
    /// EOF or an I/O error.
    Io(io::Error),
    /// A frame larger than 1 MiB.
    TooBig,
    /// Against RFC 6455 (reserved bits, a masked server frame, a bad control frame).
    Protocol(&'static str),
}

impl From<io::Error> for FrameError {
    fn from(e: io::Error) -> Self {
        FrameError::Io(e)
    }
}

impl From<FrameError> for io::Error {
    fn from(e: FrameError) -> Self {
        match e {
            FrameError::Io(e) => e,
            FrameError::TooBig => protocol_err("frame too large"),
            FrameError::Protocol(m) => protocol_err(m),
        }
    }
}

pub struct WsReader {
    inner: ReadHalf,
    buf: Vec<u8>,
    pos: usize,
    /// A fragmented message in progress: control frames may arrive between its fragments.
    partial: Option<(u8, Vec<u8>)>,
}

pub struct WsWriter {
    inner: WriteHalf,
    rng: SystemRandom,
}

pub struct Connection {
    pub reader: WsReader,
    pub writer: WsWriter,
    pub closer: Closer,
    /// The subprotocol the server selected.
    pub protocol: String,
}

/// Parsed `ws://` / `wss://` URL.
#[derive(Debug, PartialEq)]
pub struct WsUrl {
    pub tls: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
}

pub fn parse_url(url: &str) -> Option<WsUrl> {
    let (tls, rest) = match url.strip_prefix("wss://") {
        Some(r) => (true, r),
        None => (false, url.strip_prefix("ws://")?),
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let default_port = if tls { 443 } else { 80 };
    let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
        let end = inner.find(']')?;
        let host = &inner[..end];
        let after = &inner[end + 1..];
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None if after.is_empty() => default_port,
            None => return None,
        };
        (host.to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse().ok()?),
            None => (authority.to_string(), default_port),
        }
    };
    if host.is_empty() || path.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return None;
    }
    Some(WsUrl {
        tls,
        host,
        port,
        path: path.to_string(),
    })
}

fn host_header(u: &WsUrl) -> String {
    let h = if u.host.contains(':') {
        format!("[{}]", u.host)
    } else {
        u.host.clone()
    };
    if u.port == if u.tls { 443 } else { 80 } {
        h
    } else {
        format!("{h}:{}", u.port)
    }
}

/// Opens the connection and performs the opening handshake. `headers` are extra request headers
/// (`Authorization`, `User-Agent`, the tunnel's own); `protocol` is the one subprotocol offered.
/// They are sent only once TLS is verified under `trust`, inside the proxy's tunnel if there is one.
pub fn connect(
    url: &str,
    headers: &[(String, String)],
    protocol: &str,
    timeout: Duration,
    trust: &Trust,
    outbound: &Outbound,
) -> Result<Connection, HandshakeError> {
    let u = parse_url(url).ok_or_else(|| HandshakeError::Protocol(format!("bad URL {url}")))?;
    for (k, v) in headers {
        if k.is_empty()
            || k.bytes().any(|b| b <= 0x20 || b == b':' || b >= 0x7f)
            || v.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
        {
            return Err(HandshakeError::Protocol(format!("invalid header {k}")));
        }
    }
    let open = || {
        let tcp = outbound.connect(&u.host, u.port, timeout)?;
        let _ = tcp.set_read_timeout(Some(timeout));
        let _ = tcp.set_write_timeout(Some(timeout));
        Ok(tcp)
    };
    let (reader, mut writer, closer) = if u.tls {
        trust.connect(&u.host, |config| net::split_tls(open()?, &u.host, config))
    } else {
        open().and_then(|tcp| net::split_plain(tcp).map_err(ConnectError::Connect))
    }
    .map_err(|e| {
        let why = match e {
            // These name the host themselves.
            ConnectError::Untrusted(why) | ConnectError::Proxy(why) => why,
            e => format!("{}:{}: {e}", u.host, u.port),
        };
        HandshakeError::Connect(why + &outbound.note(&u.host, u.port))
    })?;

    let rng = SystemRandom::new();
    let mut key_bytes = [0u8; 16];
    rng.fill(&mut key_bytes)
        .map_err(|_| HandshakeError::Connect("no OS randomness".into()))?;
    let key = base64(&key_bytes);

    let mut req = String::new();
    req.push_str(&format!("GET {} HTTP/1.1\r\n", u.path));
    req.push_str(&format!("Host: {}\r\n", host_header(&u)));
    req.push_str("Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n");
    req.push_str(&format!("Sec-WebSocket-Key: {key}\r\n"));
    req.push_str(&format!("Sec-WebSocket-Protocol: {protocol}\r\n"));
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    writer
        .write_all(req.as_bytes())
        .map_err(|e| HandshakeError::Connect(e.to_string()))?;

    let mut wr = WsReader {
        inner: reader,
        buf: Vec::new(),
        pos: 0,
        partial: None,
    };
    let head = wr
        .read_http_head()
        .map_err(|e| HandshakeError::Connect(no_answer(&e, timeout)))?;
    let (status, resp_headers) = parse_http_head(&head)
        .ok_or_else(|| HandshakeError::Protocol("malformed handshake response".into()))?;
    let get = |name: &str| {
        resp_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    };

    if status != 101 {
        let retry_after = get("retry-after").and_then(|v| v.trim().parse::<u64>().ok());
        let body = wr.read_refusal_body(get("content-length"), get("transfer-encoding"));
        let body = json::parse(&String::from_utf8_lossy(&body)).unwrap_or(Json::Null);
        closer.close();
        return Err(HandshakeError::Refused {
            status,
            body,
            retry_after,
        });
    }
    let upgrade_ok = get("upgrade").is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let connection_ok = get("connection").is_some_and(|v| {
        v.split(',')
            .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
    });
    let expected_accept = accept_for(&key);
    let accept_ok = get("sec-websocket-accept").is_some_and(|v| v.trim() == expected_accept);
    let selected = get("sec-websocket-protocol")
        .unwrap_or("")
        .trim()
        .to_string();
    if !upgrade_ok || !connection_ok || !accept_ok {
        closer.close();
        return Err(HandshakeError::Protocol(
            "the server's WebSocket upgrade is invalid".into(),
        ));
    }
    if selected != protocol {
        closer.close();
        return Err(HandshakeError::Protocol(format!(
            "the server did not select the {protocol} subprotocol"
        )));
    }
    if get("sec-websocket-extensions").is_some_and(|v| !v.trim().is_empty()) {
        closer.close();
        return Err(HandshakeError::Protocol(
            "the server selected an extension that was not offered".into(),
        ));
    }
    // From here on, reads block until data (keepalive detects a dead peer).
    closer.set_read_timeout(None);
    Ok(Connection {
        reader: wr,
        writer: WsWriter { inner: writer, rng },
        closer,
        protocol: selected,
    })
}

/// A fresh `Sec-WebSocket-Key`: 16 random bytes, base64.
pub fn new_key() -> io::Result<String> {
    let mut b = [0u8; 16];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| io::Error::other("no OS randomness"))?;
    Ok(base64(&b))
}

/// A per-connection keepalive token (ADR-052 §3.1): 16 random bytes, base64url without padding
/// (22 characters).
pub fn new_keepalive_token() -> io::Result<String> {
    let mut b = [0u8; 16];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| io::Error::other("no OS randomness"))?;
    Ok(base64url(&b))
}

/// base64url (RFC 4648 §5) without padding.
pub fn base64url(data: &[u8]) -> String {
    base64(data)
        .chars()
        .filter(|&c| c != '=')
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            c => c,
        })
        .collect()
}

/// `Sec-WebSocket-Accept` for a key: base64(SHA-1(key + GUID)).
pub fn accept_for(key: &str) -> String {
    let d = ring::digest::digest(
        &ring::digest::SHA1_FOR_LEGACY_USE_ONLY,
        format!("{key}{WS_GUID}").as_bytes(),
    );
    base64(d.as_ref())
}

pub fn base64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(A[(n >> 18) as usize & 63] as char);
        out.push(A[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            A[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            A[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// Status + headers of an HTTP/1.1 response head (without the final CRLFCRLF).
fn parse_http_head(head: &[u8]) -> Option<(u16, Vec<(String, String)>)> {
    let text = std::str::from_utf8(head).ok()?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next()?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next()?;
    if !version.starts_with("HTTP/1.") {
        return None;
    }
    let status = parts.next()?.parse::<u16>().ok()?;
    let mut headers = Vec::new();
    for line in lines {
        let (k, v) = line.split_once(':')?;
        headers.push((k.trim().to_string(), v.trim().to_string()));
    }
    Some((status, headers))
}

impl WsReader {
    /// A reader over a socket whose first bytes were already read (`buffered`: what followed the
    /// 101 head).
    pub fn from_parts(inner: ReadHalf, buffered: Vec<u8>) -> WsReader {
        WsReader {
            inner,
            buf: buffered,
            pos: 0,
            partial: None,
        }
    }

    fn fill(&mut self) -> io::Result<bool> {
        if self.pos > 0 && self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos > 64 * 1024 {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        let mut tmp = [0u8; 32 * 1024];
        let n = self.inner.read(&mut tmp)?;
        if n == 0 {
            return Ok(false);
        }
        self.buf.extend_from_slice(&tmp[..n]);
        Ok(true)
    }

    fn available(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    fn take(&mut self, n: usize) -> Vec<u8> {
        let v = self.buf[self.pos..self.pos + n].to_vec();
        self.pos += n;
        v
    }

    fn read_http_head(&mut self) -> io::Result<Vec<u8>> {
        loop {
            if let Some(i) = find(self.available(), b"\r\n\r\n") {
                let head = self.take(i);
                self.pos += 4;
                return Ok(head);
            }
            if self.available().len() > MAX_HANDSHAKE_HEAD {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "handshake response too large",
                ));
            }
            if !self.fill()? {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection closed during the handshake",
                ));
            }
        }
    }

    /// Best effort: the small JSON body of a refusal. Errors just end it.
    fn read_refusal_body(&mut self, cl: Option<&str>, te: Option<&str>) -> Vec<u8> {
        let want = cl.and_then(|v| v.trim().parse::<usize>().ok());
        let chunked = te.is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
        loop {
            let have = self.available().len();
            if let Some(n) = want {
                if have >= n.min(MAX_REFUSAL_BODY) {
                    let n = n.min(MAX_REFUSAL_BODY);
                    return self.take(n);
                }
            }
            if chunked {
                if let Some(body) = dechunk_complete(self.available()) {
                    return body;
                }
            }
            if have >= MAX_REFUSAL_BODY {
                return self.take(MAX_REFUSAL_BODY);
            }
            match self.fill() {
                Ok(true) => {}
                _ => {
                    let n = self.available().len();
                    let raw = self.take(n);
                    return if chunked {
                        dechunk_complete(&raw).unwrap_or_default()
                    } else {
                        raw
                    };
                }
            }
        }
    }

    fn need(&mut self, n: usize) -> io::Result<()> {
        while self.available().len() < n {
            if !self.fill()? {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "the connection closed",
                ));
            }
        }
        Ok(())
    }

    /// Reads one frame: (fin, opcode, payload).
    fn frame(&mut self) -> io::Result<(bool, u8, Vec<u8>)> {
        let f = self.read_frame()?;
        Ok((f.fin, f.opcode, f.payload))
    }

    /// Reads one frame as it is: no reassembly, no opcode check beyond the control-frame rules.
    /// Frames above 1 MiB are [`FrameError::TooBig`].
    pub fn read_frame(&mut self) -> Result<RawFrame, FrameError> {
        self.need(2)?;
        let b0 = self.available()[0];
        let b1 = self.available()[1];
        let fin = b0 & 0x80 != 0;
        if b0 & 0x70 != 0 {
            return Err(FrameError::Protocol("reserved bits set"));
        }
        let opcode = b0 & 0x0f;
        if b1 & 0x80 != 0 {
            return Err(FrameError::Protocol("a server frame was masked"));
        }
        let len7 = (b1 & 0x7f) as usize;
        let (len, hdr) = match len7 {
            126 => {
                self.need(4)?;
                let a = self.available();
                (u16::from_be_bytes([a[2], a[3]]) as usize, 4)
            }
            127 => {
                self.need(10)?;
                let a = self.available();
                let mut b = [0u8; 8];
                b.copy_from_slice(&a[2..10]);
                let l = u64::from_be_bytes(b);
                if l > MAX_MESSAGE as u64 {
                    return Err(FrameError::TooBig);
                }
                (l as usize, 10)
            }
            n => (n, 2),
        };
        if len > MAX_MESSAGE {
            return Err(FrameError::TooBig);
        }
        let is_control = opcode >= 0x8;
        if is_control && (len > 125 || !fin) {
            return Err(FrameError::Protocol("invalid control frame"));
        }
        self.need(hdr + len)?;
        self.pos += hdr;
        let payload = self.take(len);
        Ok(RawFrame {
            fin,
            opcode,
            payload,
        })
    }

    /// Reads the next complete message, reassembling fragments.
    pub fn read_message(&mut self) -> io::Result<Message> {
        loop {
            let (fin, opcode, payload) = self.frame()?;
            match opcode {
                0x8 => {
                    let (code, reason) = match payload.len() {
                        0 => (1005, String::new()),
                        1 => return Err(protocol_err("invalid close payload")),
                        _ => (
                            u16::from_be_bytes([payload[0], payload[1]]),
                            String::from_utf8_lossy(&payload[2..]).into_owned(),
                        ),
                    };
                    return Ok(Message::Close(code, reason));
                }
                0x9 => return Ok(Message::Ping(payload)),
                0xA => return Ok(Message::Pong(payload)),
                0x0 => {
                    let Some((op, mut data)) = self.partial.take() else {
                        return Err(protocol_err("continuation without a first frame"));
                    };
                    if data.len() + payload.len() > MAX_MESSAGE {
                        return Err(protocol_err("message too large"));
                    }
                    data.extend_from_slice(&payload);
                    if fin {
                        return finish(op, data);
                    }
                    self.partial = Some((op, data));
                }
                0x1 | 0x2 => {
                    if self.partial.is_some() {
                        return Err(protocol_err("new message inside a fragmented one"));
                    }
                    if fin {
                        return finish(opcode, payload);
                    }
                    self.partial = Some((opcode, payload));
                }
                _ => return Err(protocol_err("unknown opcode")),
            }
        }
    }
}

fn finish(opcode: u8, data: Vec<u8>) -> io::Result<Message> {
    if opcode == 0x1 {
        String::from_utf8(data)
            .map(Message::Text)
            .map_err(|_| protocol_err("text message is not UTF-8"))
    } else {
        Ok(Message::Binary(data))
    }
}

fn protocol_err(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

impl WsWriter {
    /// A client writer over a socket that already completed its handshake.
    pub fn new(inner: WriteHalf) -> WsWriter {
        WsWriter {
            inner,
            rng: SystemRandom::new(),
        }
    }

    fn frame(&mut self, opcode: u8, payload: &[u8]) -> io::Result<()> {
        self.write_frame(true, opcode, payload)
    }

    /// Writes one masked frame (`fin` false: the message continues in a continuation frame).
    pub fn write_frame(&mut self, fin: bool, opcode: u8, payload: &[u8]) -> io::Result<()> {
        let mut mask = [0u8; 4];
        self.rng
            .fill(&mut mask)
            .map_err(|_| io::Error::other("no OS randomness"))?;
        let mut out = Vec::with_capacity(payload.len() + 14);
        out.push(if fin { 0x80 } else { 0 } | opcode);
        let len = payload.len();
        if len < 126 {
            out.push(0x80 | len as u8);
        } else if len <= 0xffff {
            out.push(0x80 | 126);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            out.push(0x80 | 127);
            out.extend_from_slice(&(len as u64).to_be_bytes());
        }
        out.extend_from_slice(&mask);
        out.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i & 3]));
        self.inner.write_all(&out)?;
        self.inner.flush()
    }

    pub fn binary(&mut self, data: &[u8]) -> io::Result<()> {
        self.frame(0x2, data)
    }
    pub fn text(&mut self, s: &str) -> io::Result<()> {
        self.frame(0x1, s.as_bytes())
    }
    pub fn pong(&mut self, data: &[u8]) -> io::Result<()> {
        self.frame(0xA, &data[..data.len().min(125)])
    }
    pub fn close(&mut self, code: u16, reason: &str) -> io::Result<()> {
        let mut p = code.to_be_bytes().to_vec();
        // ≤ 123 bytes, cut on a code point (a close reason must stay valid UTF-8).
        p.extend_from_slice(crate::protocol::utf8_truncate(reason, 123).as_bytes());
        self.frame(0x8, &p)
    }
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

/// A complete chunked body, or None while it is incomplete.
fn dechunk_complete(mut data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let nl = find(data, b"\r\n")?;
        let size_line = std::str::from_utf8(&data[..nl]).ok()?;
        let size = usize::from_str_radix(size_line.split(';').next()?.trim(), 16).ok()?;
        data = &data[nl + 2..];
        if size == 0 {
            return Some(out);
        }
        if data.len() < size + 2 {
            return None;
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn a_relay_that_never_answers_is_said_in_words() {
        let e = io::Error::from(io::ErrorKind::WouldBlock);
        assert_eq!(
            no_answer(&e, Duration::from_secs(15)),
            "no answer within 15 s"
        );
    }

    #[test]
    fn accept_matches_rfc_example() {
        // RFC 6455 §1.3.
        assert_eq!(
            accept_for("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn keys_and_tokens() {
        assert_eq!(base64url(&[0xfb, 0xff, 0xfe]), "-__-");
        assert_eq!(base64url(b"f"), "Zg");
        let t = new_keepalive_token().unwrap();
        assert!(crate::protocol::is_keepalive_token(&t), "{t}");
        assert_ne!(t, new_keepalive_token().unwrap());
        assert_eq!(new_key().unwrap().len(), 24);
    }

    #[test]
    fn base64_padding() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn parses_urls() {
        assert_eq!(
            parse_url("wss://tunnel.authproxy.app/v1/connect"),
            Some(WsUrl {
                tls: true,
                host: "tunnel.authproxy.app".into(),
                port: 443,
                path: "/v1/connect".into()
            })
        );
        assert_eq!(
            parse_url("ws://127.0.0.1:8787/v1/connect").unwrap().port,
            8787
        );
        assert_eq!(parse_url("ws://[::1]:9/x").unwrap().host, "::1");
        assert!(parse_url("https://x/").is_none());
        assert!(parse_url("ws://user@x/").is_none());
    }

    /// A tiny in-process server: answers the upgrade, then plays scripted frames.
    fn serve(script: impl FnOnce(std::net::TcpStream) + Send + 'static) -> String {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            script(s);
        });
        format!("ws://127.0.0.1:{port}/v1/connect")
    }

    fn read_request(s: &mut std::net::TcpStream) -> String {
        let mut buf = Vec::new();
        let mut b = [0u8; 1];
        while !buf.ends_with(b"\r\n\r\n") {
            s.read_exact(&mut b).unwrap();
            buf.push(b[0]);
        }
        String::from_utf8(buf).unwrap()
    }

    fn key_of(req: &str) -> String {
        req.lines()
            .find_map(|l| l.strip_prefix("Sec-WebSocket-Key: "))
            .unwrap()
            .trim()
            .to_string()
    }

    #[test]
    fn handshake_fragmentation_and_close() {
        let url = serve(|mut s| {
            let req = read_request(&mut s);
            assert!(req.contains("Authorization: Bearer k\r\n"));
            assert!(req.starts_with("GET /v1/connect HTTP/1.1\r\n"));
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\nSec-WebSocket-Protocol: p1\r\n\r\n",
                accept_for(&key_of(&req))
            );
            let mut out = resp.into_bytes();
            out.extend_from_slice(&[0x02, 0x02, b'a', b'b']); // binary, not FIN
            out.extend_from_slice(&[0x89, 0x01, b'x']); // ping in between
            out.extend_from_slice(&[0x80, 0x01, b'c']); // continuation, FIN
            out.extend_from_slice(&[0x81, 0x04, b'p', b'o', b'n', b'g']);
            out.extend_from_slice(&[0x88, 0x05, 0x03, 0xf4, b'b', b'y', b'e']);
            s.write_all(&out).unwrap();
            // The client's masked close.
            let mut hdr = [0u8; 2];
            s.read_exact(&mut hdr).unwrap();
            assert_eq!(hdr[0], 0x88);
            assert_eq!(hdr[1] & 0x80, 0x80);
        });
        let mut c = connect(
            &url,
            &[("Authorization".into(), "Bearer k".into())],
            "p1",
            Duration::from_secs(5),
            &Trust::new(),
            &Outbound::direct(),
        )
        .unwrap();
        assert_eq!(
            c.reader.read_message().unwrap(),
            Message::Ping(b"x".to_vec())
        );
        assert_eq!(
            c.reader.read_message().unwrap(),
            Message::Binary(b"abc".to_vec())
        );
        assert_eq!(
            c.reader.read_message().unwrap(),
            Message::Text("pong".into())
        );
        assert_eq!(
            c.reader.read_message().unwrap(),
            Message::Close(1012, "bye".into())
        );
        c.writer.close(1000, "").unwrap();
    }

    #[test]
    fn refusal_returns_status_and_json() {
        let url = serve(|mut s| {
            let _ = read_request(&mut s);
            let body = r#"{"error":"unauthorized","reason":"bad_tag","message":"x"}"#;
            let resp = format!(
                "HTTP/1.1 401 Unauthorized\r\ncontent-type: application/json\r\ncontent-length: {}\r\nretry-after: 7\r\n\r\n{body}",
                body.len()
            );
            s.write_all(resp.as_bytes()).unwrap();
        });
        match connect(
            &url,
            &[],
            "p1",
            Duration::from_secs(5),
            &Trust::new(),
            &Outbound::direct(),
        ) {
            Err(HandshakeError::Refused {
                status,
                body,
                retry_after,
            }) => {
                assert_eq!(status, 401);
                assert_eq!(body.get_str("reason"), Some("bad_tag"));
                assert_eq!(retry_after, Some(7));
            }
            other => panic!("unexpected {:?}", other.map(|_| ())),
        }
    }

    #[test]
    fn rejects_bad_accept_and_missing_subprotocol() {
        let url = serve(|mut s| {
            let _ = read_request(&mut s);
            s.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: nope\r\nSec-WebSocket-Protocol: p1\r\n\r\n").unwrap();
        });
        assert!(matches!(
            connect(
                &url,
                &[],
                "p1",
                Duration::from_secs(5),
                &Trust::new(),
                &Outbound::direct()
            ),
            Err(HandshakeError::Protocol(_))
        ));
        let url = serve(|mut s| {
            let req = read_request(&mut s);
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                accept_for(&key_of(&req))
            );
            s.write_all(resp.as_bytes()).unwrap();
        });
        assert!(matches!(
            connect(
                &url,
                &[],
                "p1",
                Duration::from_secs(5),
                &Trust::new(),
                &Outbound::direct()
            ),
            Err(HandshakeError::Protocol(_))
        ));
    }

    #[test]
    fn rejects_masked_server_frames_and_oversize() {
        let url = serve(|mut s| {
            let req = read_request(&mut s);
            let mut out = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: upgrade\r\nSec-WebSocket-Accept: {}\r\nSec-WebSocket-Protocol: p1\r\n\r\n",
                accept_for(&key_of(&req))
            )
            .into_bytes();
            out.extend_from_slice(&[0x82, 0x81, 1, 2, 3, 4, 0]);
            s.write_all(&out).unwrap();
        });
        let mut c = connect(
            &url,
            &[],
            "p1",
            Duration::from_secs(5),
            &Trust::new(),
            &Outbound::direct(),
        )
        .unwrap();
        assert!(c.reader.read_message().is_err());

        let url = serve(|mut s| {
            let req = read_request(&mut s);
            let mut out = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\nSec-WebSocket-Protocol: p1\r\n\r\n",
                accept_for(&key_of(&req))
            )
            .into_bytes();
            out.extend_from_slice(&[0x82, 127]);
            out.extend_from_slice(&(u64::MAX).to_be_bytes());
            s.write_all(&out).unwrap();
        });
        let mut c = connect(
            &url,
            &[],
            "p1",
            Duration::from_secs(5),
            &Trust::new(),
            &Outbound::direct(),
        )
        .unwrap();
        assert!(c.reader.read_message().is_err());
    }

    #[test]
    fn rejects_header_injection() {
        assert!(matches!(
            connect(
                "ws://127.0.0.1:9/x",
                &[("X".into(), "a\r\nb: c".into())],
                "p1",
                Duration::from_millis(50),
                &Trust::new(),
                &Outbound::direct()
            ),
            Err(HandshakeError::Protocol(_))
        ));
    }
}
