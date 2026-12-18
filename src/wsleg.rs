//! The local leg of a tunnelled WebSocket (ADR-052 §3.4): the RFC 6455 client handshake to the
//! `--to` target, and the two pumps between the app's socket and the stream's session thread.
//!
//! ```text
//!   app ──frames──▶ pump_up (reader thread) ──UpEvent──▶ session thread ──WS_MESSAGE──▶ relay
//!   app ◀──frames── pump_down (worker thread) ◀──Down─── session thread ◀──WS_MESSAGE── relay
//! ```
//!
//! - Only the configured target is ever dialled (ADR-040 §3.8); the handshake uses its own key and
//!   never offers an extension (no permessage-deflate).
//! - Messages are forwarded fragment by fragment (≤ 64 KiB each), never buffered whole: a reader
//!   that has no credit stops reading the app, so TCP pushes back on it.
//! - Text messages are checked as UTF-8 both ways (invalid → close 1007); a message is at most
//!   1 MiB (over → 1009). Pings from the app are answered here and never cross the tunnel.
//! - Contents are never logged: the access line has the path, the close code, the duration and the
//!   message counts.

use crate::http1;
use crate::net::Closer;
use crate::protocol::{
    is_sendable_ws_close_code, ws_close_code, Header, MAX_PAYLOAD, MAX_WS_MESSAGE,
};
use crate::ws::{FrameError, WsReader, WsWriter};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// After forwarding the client's close to the app, how long the app has to answer with its own
/// close frame before its socket is closed.
const CLOSE_ECHO_WAIT: Duration = Duration::from_secs(5);

const OP_CONTINUATION: u8 = 0x0;
const OP_TEXT: u8 = 0x1;
const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xA;

/// The opening request to the app. `headers` already carry the final Host, Origin and forwarding
/// headers (`tunnel::local_request_headers`) and no handshake header (the engine strips them):
/// the connector adds its own, with `key`. The client's `sec-websocket-protocol` list stays. A
/// handshake has no body, so `content-length` and `transfer-encoding` are dropped: the app would
/// otherwise wait for a body, or read the first WebSocket frames as one.
pub fn handshake_request(target: &str, headers: &[Header], key: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + headers.len() * 32);
    out.extend_from_slice(b"GET ");
    out.extend_from_slice(target.as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\n");
    let framing = |k: &[u8]| {
        k.eq_ignore_ascii_case(b"content-length") || k.eq_ignore_ascii_case(b"transfer-encoding")
    };
    for (k, v) in headers.iter().filter(|(k, _)| !framing(k)) {
        out.extend_from_slice(k);
        out.extend_from_slice(b": ");
        out.extend_from_slice(v);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(
        b"upgrade: websocket\r\nconnection: Upgrade\r\nsec-websocket-version: 13\r\n",
    );
    out.extend_from_slice(b"sec-websocket-key: ");
    out.extend_from_slice(key.as_bytes());
    out.extend_from_slice(b"\r\n\r\n");
    out
}

fn trim(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|b| *b != b' ' && *b != b'\t')
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|b| *b != b' ' && *b != b'\t')
        .map_or(start, |e| e + 1);
    &bytes[start..end]
}

/// The subprotocols the client offered: every `sec-websocket-protocol` value, split on commas.
pub fn offered_protocols(headers: &[Header]) -> Vec<Vec<u8>> {
    headers
        .iter()
        .filter(|(k, _)| k.as_slice() == b"sec-websocket-protocol")
        .flat_map(|(_, v)| v.split(|&b| b == b','))
        .map(|t| trim(t).to_vec())
        .filter(|t| !t.is_empty())
        .collect()
}

/// Checks the app's 101 (RFC 6455 §4.1): `upgrade: websocket`, `connection: upgrade`, the accept
/// value for our key, no extension, and at most one subprotocol, one the client offered. Returns
/// that subprotocol.
pub fn check_upgrade(
    head: &http1::ResponseHead,
    key: &str,
    offered: &[Vec<u8>],
) -> Result<Option<String>, &'static str> {
    let one = |name: &'static str| -> Result<Option<&[u8]>, &'static str> {
        let mut values = head.get(name);
        let first = values.next();
        if values.next().is_some() {
            return Err("a repeated handshake header");
        }
        Ok(first)
    };
    if !one("upgrade")?.is_some_and(|v| trim(v).eq_ignore_ascii_case(b"websocket")) {
        return Err("no upgrade: websocket");
    }
    let connection_ok = head.get("connection").any(|v| {
        v.split(|&b| b == b',')
            .any(|t| trim(t).eq_ignore_ascii_case(b"upgrade"))
    });
    if !connection_ok {
        return Err("no connection: upgrade");
    }
    let accept = crate::ws::accept_for(key);
    if one("sec-websocket-accept")?.map(trim) != Some(accept.as_bytes()) {
        return Err("wrong sec-websocket-accept");
    }
    if head
        .get("sec-websocket-extensions")
        .any(|v| !trim(v).is_empty())
    {
        return Err("an extension that was not offered");
    }
    match one("sec-websocket-protocol")?.map(trim) {
        None | Some(b"") => Ok(None),
        Some(p) if offered.iter().any(|o| o.as_slice() == p) => {
            // Offered values come from a validated head: printable ASCII.
            Ok(Some(String::from_utf8_lossy(p).into_owned()))
        }
        Some(_) => Err("a subprotocol the client did not offer"),
    }
}

/// UTF-8 checked across fragments: a code point may straddle two of them.
#[derive(Debug, Default)]
pub struct Utf8Stream {
    /// The incomplete code point at the end of the last fragment (≤ 3 bytes).
    carry: Vec<u8>,
}

impl Utf8Stream {
    /// Adds a fragment; `fin`: it ends the message. False once the text is not UTF-8.
    pub fn push(&mut self, data: &[u8], fin: bool) -> bool {
        let joined;
        let bytes = if self.carry.is_empty() {
            data
        } else {
            joined = [self.carry.as_slice(), data].concat();
            &joined[..]
        };
        let rest = match std::str::from_utf8(bytes) {
            Ok(_) => Vec::new(),
            // An invalid sequence (not just one cut short by the end of the fragment).
            Err(e) if e.error_len().is_some() => return false,
            Err(e) => bytes[e.valid_up_to()..].to_vec(),
        };
        self.carry = rest;
        !(fin && !self.carry.is_empty())
    }
}

/// What the session thread (or the reader) asks the app's writer to do.
#[derive(Debug)]
pub enum Down {
    /// One fragment of a message from the client (`more`: the message continues). Credited once
    /// written (or dropped).
    Fragment {
        data: Vec<u8>,
        binary: bool,
        more: bool,
    },
    /// Answer the app's ping: the payload waits in the [`PongSlot`].
    Pong,
    /// Send the app a close frame (once). `await_echo`: the client closed first, so the app has
    /// [`CLOSE_ECHO_WAIT`] to answer before its socket is closed.
    Close {
        code: u16,
        reason: String,
        await_echo: bool,
    },
    /// Both sides closed: stop.
    Finish,
}

/// The pong the app is owed. Only the latest ping needs an answer (RFC 6455 §5.5.3), so a ping
/// replaces the one still waiting, and the writer's channel carries at most one [`Down::Pong`] at a
/// time, however fast the app pings (and however slowly it reads).
#[derive(Debug, Default)]
pub struct PongSlot(Mutex<Option<Vec<u8>>>);

impl PongSlot {
    /// Keeps `payload` as the pong to send. True when nothing was waiting: the writer must be told.
    pub fn offer(&self, payload: Vec<u8>) -> bool {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .replace(payload)
            .is_none()
    }

    /// The pong to send, if any.
    pub fn take(&self) -> Option<Vec<u8>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).take()
    }
}

/// What [`pump_up`] reports from the app.
#[derive(Debug, PartialEq)]
pub enum UpEvent {
    /// A piece of a message for the client (≤ 64 KiB; `more`: the message continues).
    Piece {
        data: Vec<u8>,
        binary: bool,
        more: bool,
    },
    /// The app's side ended: its close frame (code, reason), a rule it broke (the code the
    /// connector closed it with), or a lost socket (1006).
    Close { code: u16, reason: String },
}

/// Who ended a socket, for the access line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClosedBy {
    App,
    Client,
    Connector,
    Reset,
}

/// Counters for the access line (never contents).
#[derive(Debug, Default)]
pub struct Stats {
    to_app: AtomicU64,
    from_app: AtomicU64,
    close: Mutex<Option<(u16, ClosedBy)>>,
}

impl Stats {
    /// The first close wins: it is the one that ended the socket.
    pub fn record_close(&self, code: u16, by: ClosedBy) {
        let mut g = self.close.lock().unwrap_or_else(|e| e.into_inner());
        if g.is_none() {
            *g = Some((code, by));
        }
    }

    pub fn messages(&self) -> (u64, u64) {
        (
            self.to_app.load(Ordering::Relaxed),
            self.from_app.load(Ordering::Relaxed),
        )
    }

    pub fn closed(&self) -> Option<(u16, ClosedBy)> {
        *self.close.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// The terminal line for a socket that was accepted (ADR-052 §3.4).
pub fn access_line(target: &str, stats: &Stats, elapsed: Duration) -> String {
    let (to_app, from_app) = stats.messages();
    let closed = match stats.closed() {
        Some((code, ClosedBy::App)) => format!("closed {code} by the app"),
        Some((code, ClosedBy::Client)) => format!("closed {code} by the client"),
        Some((code, ClosedBy::Connector)) => format!("closed {code} by the connector"),
        Some((code, ClosedBy::Reset)) => format!("reset by the relay ({code})"),
        None => "ended with the tunnel connection".to_string(),
    };
    format!(
        "WS {target} → 101 · {closed} · {} · {to_app} message{} to the app, {from_app} from the app",
        human_duration(elapsed),
        if to_app == 1 { "" } else { "s" }
    )
}

pub fn human_duration(d: Duration) -> String {
    let ms = d.as_millis();
    if ms < 1_000 {
        format!("{ms} ms")
    } else if ms < 120_000 {
        format!("{:.1} s", d.as_secs_f64())
    } else if ms < 7_200_000 {
        format!("{} min", d.as_secs() / 60)
    } else {
        format!("{:.1} h", d.as_secs_f64() / 3_600.0)
    }
}

/// Reads the app's frames until its side ends. `acquire(n)` waits until `n` more bytes fit in the
/// stream's buffer (false: the stream is gone); `emit` hands an event to the session (false: the
/// session is gone). Pings are answered through `down` and `pong`, and the app's close is echoed
/// through `down`.
pub fn pump_up(
    reader: &mut WsReader,
    down: &Sender<Down>,
    pong: &PongSlot,
    stats: &Stats,
    acquire: impl FnMut(usize) -> bool,
    mut emit: impl FnMut(UpEvent) -> bool,
) {
    if let Some((code, reason)) = read_app(reader, down, pong, stats, acquire, &mut emit) {
        // The app broke a rule: close both sides with the code that says which.
        let _ = down.send(Down::Close {
            code,
            reason: reason.to_string(),
            await_echo: false,
        });
        stats.record_close(code, ClosedBy::Connector);
        emit(UpEvent::Close {
            code,
            reason: reason.to_string(),
        });
    }
}

/// [`pump_up`]'s loop. `Some((code, reason))`: the app broke a rule.
fn read_app(
    reader: &mut WsReader,
    down: &Sender<Down>,
    pong: &PongSlot,
    stats: &Stats,
    mut acquire: impl FnMut(usize) -> bool,
    emit: &mut impl FnMut(UpEvent) -> bool,
) -> Option<(u16, &'static str)> {
    let violation = |code: u16, reason: &'static str| Some((code, reason));
    // The message in progress: binary, bytes so far, the UTF-8 check of a text message.
    let mut msg: Option<(bool, usize, Option<Utf8Stream>)> = None;
    loop {
        let f = match reader.read_frame() {
            Ok(f) => f,
            Err(FrameError::TooBig) => {
                return violation(ws_close_code::MESSAGE_TOO_BIG, "message larger than 1 MiB")
            }
            Err(FrameError::Protocol(why)) => return violation(ws_close_code::PROTOCOL_ERROR, why),
            Err(FrameError::Io(_)) => {
                stats.record_close(ws_close_code::ABNORMAL, ClosedBy::App);
                emit(UpEvent::Close {
                    code: ws_close_code::ABNORMAL,
                    reason: String::new(),
                });
                return None;
            }
        };
        match f.opcode {
            OP_PING => {
                if pong.offer(f.payload) {
                    let _ = down.send(Down::Pong);
                }
                continue;
            }
            OP_PONG => continue,
            OP_CLOSE => {
                let (code, reason) = match f.payload.len() {
                    0 => (ws_close_code::NO_STATUS, String::new()),
                    1 => return violation(ws_close_code::PROTOCOL_ERROR, "invalid close frame"),
                    _ => {
                        let code = u16::from_be_bytes([f.payload[0], f.payload[1]]);
                        if !is_sendable_ws_close_code(code) {
                            return violation(ws_close_code::PROTOCOL_ERROR, "invalid close code");
                        }
                        match String::from_utf8(f.payload[2..].to_vec()) {
                            Ok(r) => (code, r),
                            Err(_) => {
                                return violation(
                                    ws_close_code::INVALID_PAYLOAD,
                                    "close reason is not UTF-8",
                                )
                            }
                        }
                    }
                };
                // Echo it (RFC 6455 §5.5.1); a close without a code is answered 1000.
                let _ = down.send(Down::Close {
                    code: if code == ws_close_code::NO_STATUS {
                        ws_close_code::NORMAL
                    } else {
                        code
                    },
                    reason: String::new(),
                    await_echo: false,
                });
                stats.record_close(code, ClosedBy::App);
                emit(UpEvent::Close { code, reason });
                return None;
            }
            OP_TEXT | OP_BINARY => {
                if msg.is_some() {
                    return violation(
                        ws_close_code::PROTOCOL_ERROR,
                        "a new message inside a fragmented one",
                    );
                }
                let binary = f.opcode == OP_BINARY;
                msg = Some((binary, 0, (!binary).then(Utf8Stream::default)));
            }
            OP_CONTINUATION => {
                if msg.is_none() {
                    return violation(
                        ws_close_code::PROTOCOL_ERROR,
                        "a continuation without a first frame",
                    );
                }
            }
            _ => return violation(ws_close_code::PROTOCOL_ERROR, "unknown opcode"),
        }
        let Some((binary, size, utf8)) = msg.as_mut() else {
            continue;
        };
        let binary = *binary;
        *size += f.payload.len();
        if *size > MAX_WS_MESSAGE {
            return violation(ws_close_code::MESSAGE_TOO_BIG, "message larger than 1 MiB");
        }
        if let Some(u) = utf8 {
            if !u.push(&f.payload, f.fin) {
                return violation(
                    ws_close_code::INVALID_PAYLOAD,
                    "a text message is not UTF-8",
                );
            }
        }
        if f.payload.is_empty() {
            // An empty final frame still ends the message; an empty middle one carries nothing.
            if f.fin
                && !emit(UpEvent::Piece {
                    data: Vec::new(),
                    binary,
                    more: false,
                })
            {
                return None;
            }
        } else {
            let pieces = f.payload.len().div_ceil(MAX_PAYLOAD);
            for (i, chunk) in f.payload.chunks(MAX_PAYLOAD).enumerate() {
                if !acquire(chunk.len()) {
                    return None;
                }
                let more = !(f.fin && i + 1 == pieces);
                if !emit(UpEvent::Piece {
                    data: chunk.to_vec(),
                    binary,
                    more,
                }) {
                    return None;
                }
            }
        }
        if f.fin {
            msg = None;
            stats.from_app.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Writes to the app what the session (and [`pump_up`]) asks, until [`Down::Finish`] or until
/// every sender is gone. `consumed(n)` credits each fragment once written or dropped. A write
/// error closes the socket (the reader then reports the loss).
pub fn pump_down(
    writer: &mut WsWriter,
    rx: &Receiver<Down>,
    pong: &PongSlot,
    closer: &Closer,
    stats: &Stats,
    mut consumed: impl FnMut(u64),
) {
    let mut in_msg = false;
    let mut close_sent = false;
    let mut broken = false;
    let mut deadline: Option<Instant> = None;
    loop {
        let next = match deadline {
            Some(d) => match rx.recv_timeout(d.saturating_duration_since(Instant::now())) {
                Ok(m) => m,
                Err(RecvTimeoutError::Timeout) => {
                    // The app never answered the close: end its socket.
                    closer.close();
                    deadline = None;
                    continue;
                }
                Err(RecvTimeoutError::Disconnected) => return,
            },
            None => match rx.recv() {
                Ok(m) => m,
                Err(_) => return,
            },
        };
        match next {
            Down::Fragment { data, binary, more } => {
                if !close_sent && !broken {
                    let opcode = if in_msg {
                        OP_CONTINUATION
                    } else if binary {
                        OP_BINARY
                    } else {
                        OP_TEXT
                    };
                    broken = writer.write_frame(!more, opcode, &data).is_err();
                    in_msg = more;
                    if !more {
                        stats.to_app.fetch_add(1, Ordering::Relaxed);
                    }
                }
                consumed(data.len() as u64);
            }
            Down::Pong => {
                // Taken even when it won't be sent, so the next ping tells the writer again.
                if let Some(p) = pong.take() {
                    if !close_sent && !broken {
                        broken = writer.pong(&p).is_err();
                    }
                }
            }
            Down::Close {
                code,
                reason,
                await_echo,
            } => {
                if !close_sent {
                    close_sent = true;
                    if !broken {
                        broken = writer.close(code, &reason).is_err();
                    }
                    if await_echo && !broken {
                        deadline = Some(Instant::now() + CLOSE_ECHO_WAIT);
                    }
                }
            }
            Down::Finish => return,
        }
        if broken {
            closer.close();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(k: &str, v: &str) -> Header {
        (k.as_bytes().to_vec(), v.as_bytes().to_vec())
    }

    fn resp(headers: &[(&str, &str)]) -> http1::ResponseHead {
        http1::ResponseHead {
            status: 101,
            headers: headers.iter().map(|(k, v)| h(k, v)).collect(),
        }
    }

    #[test]
    fn utf8_across_fragments() {
        let euro = "€".as_bytes(); // 3 bytes
        let mut u = Utf8Stream::default();
        assert!(u.push(&euro[..1], false));
        assert!(u.push(&euro[1..2], false));
        assert!(u.push(&euro[2..], true));
        let mut u = Utf8Stream::default();
        assert!(u.push(&euro[..2], false));
        assert!(!u.push(b"", true)); // cut short at the end of the message
        let mut u = Utf8Stream::default();
        assert!(!u.push(&[0xff], false));
        let mut u = Utf8Stream::default();
        assert!(!u.push(&[0xed, 0xa0, 0x80], true)); // a surrogate
        let mut u = Utf8Stream::default();
        assert!(u.push(b"plain", true));
    }

    #[test]
    fn handshake_request_has_our_own_handshake_headers() {
        let raw = handshake_request(
            "/socket?x=1",
            &[
                h("host", "localhost:3000"),
                h("content-length", "5"),
                h("sec-websocket-protocol", "chat, v2"),
                h("Transfer-Encoding", "chunked"),
            ],
            "dGhlIHNhbXBsZSBub25jZQ==",
        );
        let text = String::from_utf8(raw).unwrap();
        // No body framing: a handshake has no body.
        assert!(
            !text.to_ascii_lowercase().contains("content-length"),
            "{text}"
        );
        assert!(
            !text.to_ascii_lowercase().contains("transfer-encoding"),
            "{text}"
        );
        assert!(text.starts_with(
            "GET /socket?x=1 HTTP/1.1\r\nhost: localhost:3000\r\nsec-websocket-protocol: chat, v2\r\n"
        ));
        assert!(text.contains("sec-websocket-protocol: chat, v2\r\n"));
        assert!(text.contains("sec-websocket-key: dGhlIHNhbXBsZSBub25jZQ==\r\n"));
        assert!(!text.to_ascii_lowercase().contains("extensions"));
        assert!(text.ends_with("\r\n\r\n"));
    }

    #[test]
    fn upgrade_checks() {
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        let accept = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
        let offered = offered_protocols(&[
            h("sec-websocket-protocol", "chat, v2"),
            h("sec-websocket-protocol", " graphql-ws "),
        ]);
        assert_eq!(
            offered,
            vec![b"chat".to_vec(), b"v2".to_vec(), b"graphql-ws".to_vec()]
        );
        let base = [
            ("upgrade", "WebSocket"),
            ("connection", "keep-alive, Upgrade"),
            ("sec-websocket-accept", accept),
        ];
        assert_eq!(check_upgrade(&resp(&base), key, &offered), Ok(None));
        let mut with = base.to_vec();
        with.push(("sec-websocket-protocol", "graphql-ws"));
        assert_eq!(
            check_upgrade(&resp(&with), key, &offered),
            Ok(Some("graphql-ws".into()))
        );
        let mut bad = base.to_vec();
        bad.push(("sec-websocket-protocol", "other"));
        assert!(check_upgrade(&resp(&bad), key, &offered).is_err());
        let mut bad = base.to_vec();
        bad.push(("sec-websocket-extensions", "permessage-deflate"));
        assert!(check_upgrade(&resp(&bad), key, &offered).is_err());
        let mut bad = base.to_vec();
        bad[2] = ("sec-websocket-accept", "nope");
        assert!(check_upgrade(&resp(&bad), key, &offered).is_err());
        assert!(check_upgrade(&resp(&base[1..]), key, &offered).is_err());
        assert!(check_upgrade(&resp(&base), key, &[]).is_ok());
    }

    #[test]
    fn durations() {
        assert_eq!(human_duration(Duration::from_millis(250)), "250 ms");
        assert_eq!(human_duration(Duration::from_millis(12_340)), "12.3 s");
        assert_eq!(human_duration(Duration::from_secs(600)), "10 min");
        assert_eq!(human_duration(Duration::from_secs(9_000)), "2.5 h");
    }

    #[test]
    fn access_line_has_no_content() {
        let stats = Stats::default();
        stats.to_app.store(1, Ordering::Relaxed);
        stats.from_app.store(5, Ordering::Relaxed);
        stats.record_close(1000, ClosedBy::Client);
        stats.record_close(1006, ClosedBy::App);
        assert_eq!(
            access_line("/socket", &stats, Duration::from_millis(1_500)),
            "WS /socket → 101 · closed 1000 by the client · 1.5 s · 1 message to the app, 5 from the app"
        );
    }

    /// `pump_up` over a socket whose server side writes `script` (raw, unmasked frames). Also
    /// returns the pong left waiting.
    fn pump_script(script: Vec<u8>) -> (Vec<UpEvent>, Vec<Down>, Stats, Option<Vec<u8>>) {
        use std::io::Write;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            // The client may stop reading early. Then EOF: a lost socket, if nothing closed it.
            let _ = s.write_all(&script);
            let _ = s.shutdown(std::net::Shutdown::Write);
        });
        let tcp = std::net::TcpStream::connect(addr).unwrap();
        let (read_half, _w, closer) = crate::net::split_plain(tcp).unwrap();
        let mut reader = WsReader::from_parts(read_half, Vec::new());
        let (down_tx, down_rx) = std::sync::mpsc::channel();
        let stats = Stats::default();
        let pong = PongSlot::default();
        let mut events = Vec::new();
        pump_up(
            &mut reader,
            &down_tx,
            &pong,
            &stats,
            |_| true,
            |e| {
                events.push(e);
                true
            },
        );
        closer.close();
        server.join().unwrap();
        drop(down_tx);
        (events, down_rx.iter().collect(), stats, pong.take())
    }

    fn frame(fin: bool, op: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![if fin { 0x80 } else { 0 } | op];
        if payload.len() < 126 {
            out.push(payload.len() as u8);
        } else if payload.len() <= 0xffff {
            out.push(126);
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            out.push(127);
            out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        out.extend_from_slice(payload);
        out
    }

    fn piece(data: &[u8], binary: bool, more: bool) -> UpEvent {
        UpEvent::Piece {
            data: data.to_vec(),
            binary,
            more,
        }
    }

    #[test]
    fn pump_up_fragments_answers_pings_and_ends_on_close() {
        let mut script = frame(false, OP_TEXT, b"a");
        script.extend(frame(true, OP_PING, b"p"));
        script.extend(frame(true, OP_CONTINUATION, b"b"));
        script.extend(frame(true, OP_BINARY, &[7; 70_000]));
        script.extend(frame(true, OP_BINARY, b""));
        script.extend(frame(true, OP_CLOSE, &[0x0f, 0xa1, b'x']));
        let (events, down, stats, pong) = pump_script(script);
        assert_eq!(
            events,
            vec![
                piece(b"a", false, true),
                piece(b"b", false, false),
                piece(&[7; 65_536], true, true),
                piece(&[7; 70_000 - 65_536], true, false),
                piece(b"", true, false),
                UpEvent::Close {
                    code: 4001,
                    reason: "x".into()
                },
            ]
        );
        assert!(matches!(&down[0], Down::Pong));
        assert_eq!(pong.as_deref(), Some(&b"p"[..]));
        assert!(matches!(down[1], Down::Close { code: 4001, .. }));
        assert_eq!(stats.messages(), (0, 3));
        assert_eq!(stats.closed(), Some((4001, ClosedBy::App)));
    }

    #[test]
    fn pings_wait_as_one_pong() {
        // An app that pings far faster than it reads: one pong waits, the latest.
        let mut script = Vec::new();
        for i in 0..1_000 {
            script.extend(frame(true, OP_PING, format!("{i}").as_bytes()));
        }
        script.extend(frame(true, OP_CLOSE, &[0x03, 0xe8]));
        let (_, down, _, pong) = pump_script(script);
        assert_eq!(down.len(), 2, "{down:?}");
        assert!(matches!(down[0], Down::Pong));
        assert!(matches!(down[1], Down::Close { code: 1000, .. }));
        assert_eq!(pong.as_deref(), Some(&b"999"[..]));
    }

    #[test]
    fn pump_down_answers_the_latest_ping() {
        use std::io::Read;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        let (mut app, _) = l.accept().unwrap();
        let (_r, write_half, closer) = crate::net::split_plain(tcp).unwrap();
        let mut writer = WsWriter::new(write_half);
        let (tx, rx) = std::sync::mpsc::channel();
        let pong = PongSlot::default();
        assert!(pong.offer(b"one".to_vec()));
        tx.send(Down::Pong).unwrap();
        assert!(!pong.offer(b"two".to_vec())); // replaces "one", no second wake
        tx.send(Down::Pong).unwrap(); // a stray wake finds nothing: nothing is sent
        tx.send(Down::Finish).unwrap();
        pump_down(&mut writer, &rx, &pong, &closer, &Stats::default(), |_| {});
        closer.close();
        let mut got = Vec::new();
        app.read_to_end(&mut got).unwrap();
        // One masked pong, "two".
        assert_eq!(got.len(), 2 + 4 + 3, "{got:?}");
        assert_eq!(got[0], 0x80 | OP_PONG);
        let unmasked: Vec<u8> = got[6..]
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ got[2 + (i & 3)])
            .collect();
        assert_eq!(unmasked, b"two");
    }

    #[test]
    fn pump_up_enforces_the_message_rules() {
        let cases: Vec<(Vec<u8>, u16)> = vec![
            // Over 1 MiB in two frames.
            (
                [
                    frame(false, OP_BINARY, &[0; 600_000]),
                    frame(true, OP_CONTINUATION, &[0; 600_000]),
                ]
                .concat(),
                1009,
            ),
            // One frame over 1 MiB.
            (frame(true, OP_BINARY, &vec![0; MAX_WS_MESSAGE + 1]), 1009),
            (frame(true, OP_TEXT, &[0xc3]), 1007),
            (frame(true, OP_CONTINUATION, b"x"), 1002),
            (
                [frame(false, OP_TEXT, b"x"), frame(true, OP_TEXT, b"y")].concat(),
                1002,
            ),
            (frame(true, 0x3, b""), 1002),
            (frame(true, OP_CLOSE, &[0x03, 0xed]), 1002), // 1005 is never sent
            (frame(true, OP_CLOSE, &[0x03, 0xe8, 0xff]), 1007),
        ];
        for (script, want) in cases {
            let (events, down, stats, _) = pump_script(script);
            assert!(
                matches!(events.last(), Some(UpEvent::Close { code, .. }) if *code == want),
                "{want}: {events:?}"
            );
            assert!(matches!(down.last(), Some(Down::Close { code, .. }) if *code == want));
            assert_eq!(stats.closed(), Some((want, ClosedBy::Connector)));
        }
        // A close without a code is 1005 for the client, and echoed 1000.
        let (events, down, _, _) = pump_script(frame(true, OP_CLOSE, b""));
        assert_eq!(
            events,
            vec![UpEvent::Close {
                code: 1005,
                reason: String::new()
            }]
        );
        assert!(matches!(down[0], Down::Close { code: 1000, .. }));
        // A lost socket is 1006.
        let (events, _, _, _) = pump_script(frame(false, OP_BINARY, b"x"));
        assert_eq!(
            events,
            vec![
                piece(b"x", true, true),
                UpEvent::Close {
                    code: 1006,
                    reason: String::new()
                }
            ]
        );
    }
}
