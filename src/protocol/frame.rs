//! Frame codec (ADR-040 §3.1, §3.2). One frame per binary WebSocket message, so frames carry no
//! length field:
//!
//! ```text
//! offset 0 u8 type · 1 u8 flags (bit0 END_STREAM, bits 1–7 MUST be 0) · 2 u32 stream id ·
//! 6 u16 reserved (MUST be 0) · 8 payload
//! ```
//!
//! ADR-052 §3.1 (feature `ws`): flags are checked per type. WS_MESSAGE (0x32) has bit 0 = 0 and
//! may set bit 1 (binary) and bit 2 (more); every other type keeps "bits 1–7 MUST be 0". The
//! WebSocket frames 0x30–0x33 decode only with [`decode_frame_with`]`(_, true)`, i.e. on a
//! connection where both HELLO and WELCOME listed `ws`; anywhere else they stay an unknown type
//! (4000), as for a v1 peer.
//!
//! [`decode_frame`] validates everything a frame can get wrong on its own; every such error
//! closes the connection with 4000 (4010 for a HELLO of another version). What depends on
//! connection state (direction, stream ids, credit) is the session's job. Heads are returned raw:
//! a bad head is a stream error, and the session decides whether the stream is still live before
//! it looks at one.

use super::codes::{close_code, is_sendable_ws_close_code};
use super::constants::{
    frame_type, is_keepalive_token, EXTENSION_TYPE_MIN, FLAG_END_STREAM, FLAG_WS_BINARY,
    FLAG_WS_MORE, FRAME_HEADER_SIZE, MAX_HANDSHAKE_PAYLOAD, MAX_MESSAGE, MAX_NOTICE_PAYLOAD,
    MAX_PAYLOAD, MAX_REASON_BYTES, MAX_STREAM_ID, MAX_WINDOW, MAX_WS_CLOSE_REASON, MIN_WINDOW,
    PROTOCOL_VERSION, STREAM_WINDOW,
};
use super::wire_json::{int_in, own, parse_object, printable_id};
use crate::json::Json;
use std::fmt;

/// A decoded HELLO (CLI → relay). The connector only decodes one in tests and tools.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    pub v: u32,
    pub cli: String,
    pub os: String,
    pub features: Vec<String>,
    /// Requested per-stream window; a request, not a grant (§3.5).
    pub window: Option<u32>,
    /// Requested connection window.
    pub conn_window: Option<u32>,
    /// ADR-052 §3.1: the per-connection keepalive token (22 base64url characters). A connector
    /// that lists `ws` sends one; with `ws` negotiated the keepalive becomes `ka:<k>` / `ka-ok:<k>`.
    pub keepalive: Option<String>,
}

/// WELCOME (relay → CLI): the limits in force.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Welcome {
    pub connector_id: String,
    pub site_url: String,
    pub max_streams: u32,
    /// The server-clamped per-stream window in force, both directions.
    pub window: u32,
    /// The server-clamped connection window in force, both directions.
    pub conn_window: u32,
    pub max_frame: u32,
    pub ping_seconds: u32,
    pub max_frames_per_sec: u32,
    pub features: Vec<String>,
    /// `deprecated: true` in WELCOME (absent = false).
    pub deprecated: bool,
    /// AuthProxy ADR-071 §3.4: the newest connector release and the oldest one still supported (`MAJOR.MINOR.PATCH`).
    /// Optional; a malformed value is dropped and the WELCOME stands (a bad version string must never cost a tunnel).
    pub latest_version: Option<String>,
    pub minimum_version: Option<String>,
}

/// One decoded frame. Payload slices borrow from the message.
#[derive(Debug, Clone, PartialEq)]
pub enum Frame<'a> {
    Hello(Hello),
    Welcome(Welcome),
    GoAway {
        last_stream_id: u32,
        code: u16,
        message: String,
    },
    /// The NOTICE JSON object, unparsed beyond JSON (see `notice::parse_notice`).
    Notice(Json),
    Open {
        stream: u32,
        end: bool,
        head: &'a [u8],
    },
    Head {
        stream: u32,
        end: bool,
        head: &'a [u8],
    },
    Data {
        stream: u32,
        end: bool,
        data: &'a [u8],
    },
    Reset {
        stream: u32,
        code: u16,
        message: String,
    },
    Window {
        stream: u32,
        increment: u32,
    },
    /// WS_OPEN (relay → connector): a request head, no body.
    WsOpen {
        stream: u32,
        head: &'a [u8],
    },
    /// WS_ACCEPT (connector → relay): a response head with status 101.
    WsAccept {
        stream: u32,
        head: &'a [u8],
    },
    /// WS_MESSAGE (both ways): one fragment of a message; `more` = the message continues.
    WsMessage {
        stream: u32,
        binary: bool,
        more: bool,
        data: &'a [u8],
    },
    /// WS_CLOSE (both ways).
    WsClose {
        stream: u32,
        code: u16,
        reason: String,
    },
    /// A type ≥ 0x80: v1 negotiates no extension, so it is ignored.
    Extension {
        type_byte: u8,
        flags: u8,
        stream: u32,
        payload: &'a [u8],
    },
}

/// A message that must close the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeError {
    /// 4000, or 4010 for a HELLO of another protocol version.
    pub close: u16,
    pub reason: &'static str,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "close {}: {}", self.close, self.reason)
    }
}

impl std::error::Error for DecodeError {}

fn malformed<T>(reason: &'static str) -> Result<T, DecodeError> {
    Err(DecodeError {
        close: close_code::PROTOCOL_ERROR,
        reason,
    })
}

fn be_u16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

fn be_u32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

/// Decodes one binary WebSocket message on a connection without feature `ws`.
pub fn decode_frame(message: &[u8]) -> Result<Frame<'_>, DecodeError> {
    decode_frame_with(message, false)
}

/// Decodes one binary WebSocket message. `ws`: both HELLO and WELCOME listed `ws` (ADR-052
/// §3.1), so the WebSocket frames 0x30–0x33 are known types.
pub fn decode_frame_with(message: &[u8], ws: bool) -> Result<Frame<'_>, DecodeError> {
    if message.len() < FRAME_HEADER_SIZE {
        return malformed("message shorter than 8 bytes");
    }
    if message.len() > MAX_MESSAGE {
        return malformed("message larger than 65,544 bytes");
    }
    let ty = message[0];
    let flags = message[1];
    let stream = be_u32(&message[2..6]);
    let reserved = be_u16(&message[6..8]);
    let payload = &message[FRAME_HEADER_SIZE..];
    let ws_type = frame_type::WS.contains(&ty);
    let ws = ws && ws_type;
    // Flags per type (ADR-052 §3.1): only WS_MESSAGE defines bits 1 and 2, and it has no
    // END_STREAM.
    let allowed_flags = if ws && ty == frame_type::WS_MESSAGE {
        FLAG_WS_BINARY | FLAG_WS_MORE
    } else {
        FLAG_END_STREAM
    };
    if flags & !allowed_flags != 0 {
        return malformed("reserved flag bits set");
    }
    if reserved != 0 {
        return malformed("reserved field not zero");
    }
    if ws_type && !ws {
        return malformed("unknown frame type");
    }
    if ty >= EXTENSION_TYPE_MIN {
        // Its flags bit 0 and stream id are the extension's own business.
        return Ok(Frame::Extension {
            type_byte: ty,
            flags,
            stream,
            payload,
        });
    }
    let connection_type = matches!(
        ty,
        frame_type::HELLO | frame_type::WELCOME | frame_type::GOAWAY | frame_type::NOTICE
    );
    let stream_type = matches!(
        ty,
        frame_type::OPEN
            | frame_type::HEAD
            | frame_type::DATA
            | frame_type::RESET
            | frame_type::WS_OPEN
            | frame_type::WS_ACCEPT
            | frame_type::WS_MESSAGE
            | frame_type::WS_CLOSE
    );
    let end_stream_type = matches!(ty, frame_type::OPEN | frame_type::HEAD | frame_type::DATA);
    if connection_type && stream != 0 {
        return malformed("connection frame on a stream");
    }
    if stream_type && stream == 0 {
        return malformed("stream frame on stream 0");
    }
    if flags & FLAG_END_STREAM != 0 && !end_stream_type {
        return malformed("END_STREAM on a frame type that does not define it");
    }
    if stream > MAX_STREAM_ID {
        return malformed("stream id above 2^31-1");
    }
    let end = flags & FLAG_END_STREAM != 0;

    match ty {
        frame_type::HELLO => {
            let Some(json) = parse_object(payload, MAX_HANDSHAKE_PAYLOAD) else {
                return malformed("HELLO is not a JSON object of at most 4 KiB");
            };
            let v = own(&json, "v");
            if int_in(v, 0, (1u64 << 53) - 1).is_some_and(|v| v != u64::from(PROTOCOL_VERSION)) {
                return Err(DecodeError {
                    close: close_code::VERSION_UNSUPPORTED,
                    reason: "HELLO of another protocol version",
                });
            }
            match validate_hello(&json) {
                Some(hello) => Ok(Frame::Hello(hello)),
                None => malformed("HELLO fields invalid"),
            }
        }
        frame_type::WELCOME => {
            let Some(json) = parse_object(payload, MAX_HANDSHAKE_PAYLOAD) else {
                return malformed("WELCOME is not a JSON object of at most 4 KiB");
            };
            match validate_welcome(&json) {
                Some(welcome) => Ok(Frame::Welcome(welcome)),
                None => malformed("WELCOME fields invalid"),
            }
        }
        frame_type::NOTICE => match parse_object(payload, MAX_NOTICE_PAYLOAD) {
            Some(json) => Ok(Frame::Notice(json)),
            None => malformed("NOTICE is not a JSON object of at most 1 KiB"),
        },
        frame_type::GOAWAY => {
            if payload.len() < 6 {
                return malformed("GOAWAY payload invalid");
            }
            let last_stream_id = be_u32(&payload[0..4]);
            let code = be_u16(&payload[4..6]);
            let Some(message) = read_reason(&payload[6..]) else {
                return malformed("GOAWAY payload invalid");
            };
            if last_stream_id > MAX_STREAM_ID {
                return malformed("GOAWAY last stream id above 2^31-1");
            }
            Ok(Frame::GoAway {
                last_stream_id,
                code,
                message,
            })
        }
        frame_type::RESET => {
            if payload.len() < 2 {
                return malformed("RESET payload invalid");
            }
            let code = be_u16(&payload[0..2]);
            let Some(message) = read_reason(&payload[2..]) else {
                return malformed("RESET payload invalid");
            };
            Ok(Frame::Reset {
                stream,
                code,
                message,
            })
        }
        frame_type::WINDOW => {
            if payload.len() != 4 {
                return malformed("WINDOW payload is not 4 bytes");
            }
            let increment = be_u32(payload);
            if !(1..=MAX_WINDOW).contains(&increment) {
                return malformed("WINDOW increment outside 1…2^31-1");
            }
            Ok(Frame::Window { stream, increment })
        }
        frame_type::OPEN => Ok(Frame::Open {
            stream,
            end,
            head: payload,
        }),
        frame_type::HEAD => Ok(Frame::Head {
            stream,
            end,
            head: payload,
        }),
        frame_type::DATA => Ok(Frame::Data {
            stream,
            end,
            data: payload,
        }),
        frame_type::WS_OPEN => Ok(Frame::WsOpen {
            stream,
            head: payload,
        }),
        frame_type::WS_ACCEPT => Ok(Frame::WsAccept {
            stream,
            head: payload,
        }),
        frame_type::WS_MESSAGE => Ok(Frame::WsMessage {
            stream,
            binary: flags & FLAG_WS_BINARY != 0,
            more: flags & FLAG_WS_MORE != 0,
            data: payload,
        }),
        frame_type::WS_CLOSE => {
            // `u16 code, u16 reasonLen, reason`: the reason fills the rest exactly.
            if payload.len() < 4 {
                return malformed("WS_CLOSE payload invalid");
            }
            let code = be_u16(&payload[0..2]);
            let len = usize::from(be_u16(&payload[2..4]));
            if len > MAX_WS_CLOSE_REASON || payload.len() - 4 != len {
                return malformed("WS_CLOSE payload invalid");
            }
            if !is_sendable_ws_close_code(code) {
                return malformed("WS_CLOSE code not sendable");
            }
            let Ok(reason) = std::str::from_utf8(&payload[4..]) else {
                return malformed("WS_CLOSE reason is not UTF-8");
            };
            Ok(Frame::WsClose {
                stream,
                code,
                reason: reason.to_string(),
            })
        }
        // 0x05–0x0F, 0x15–0x2F, 0x34–0x7F; and 0x30–0x33 when `ws` was not negotiated (above).
        _ => malformed("unknown frame type"),
    }
}

/// `u16 msgLen, msg` (≤ 256 B UTF-8), filling the rest of the payload exactly.
fn read_reason(rest: &[u8]) -> Option<String> {
    if rest.len() < 2 {
        return None;
    }
    let len = usize::from(be_u16(&rest[0..2]));
    if len > MAX_REASON_BYTES || rest.len() - 2 != len {
        return None;
    }
    std::str::from_utf8(&rest[2..]).ok().map(str::to_string)
}

const MAX_FEATURES: usize = 32;
const MIN_MAX_FRAME: u64 = 1_024;

fn read_features(value: Option<&Json>) -> Option<Vec<String>> {
    let Some(value) = value else {
        return Some(Vec::new());
    };
    let items = value.as_array()?;
    if items.len() > MAX_FEATURES {
        return None;
    }
    items
        .iter()
        .map(|f| printable_id(Some(f), 64).map(str::to_string))
        .collect()
}

/// Checks a window field: absent → `Some(None)`, valid → `Some(Some(w))`, invalid → `None`.
fn optional_window(value: Option<&Json>) -> Option<Option<u32>> {
    match value {
        None => Some(None),
        Some(_) => int_in(value, 1, u64::from(MAX_WINDOW)).map(|w| Some(w as u32)),
    }
}

/// HELLO: `v` must be 1; `cli` and `os` printable ids; windows, when present, 1…2³¹−1;
/// `keepalive`, when present, 22 base64url characters (ADR-052).
pub fn validate_hello(json: &Json) -> Option<Hello> {
    let v = int_in(own(json, "v"), 1, 1)?;
    let cli = printable_id(own(json, "cli"), 64)?;
    let os = printable_id(own(json, "os"), 64)?;
    let features = read_features(own(json, "features"))?;
    let window = optional_window(own(json, "window"))?;
    let conn_window = optional_window(own(json, "connWindow"))?;
    let keepalive = match own(json, "keepalive") {
        None => None,
        Some(k) => Some(k.as_str().filter(|t| is_keepalive_token(t))?.to_string()),
    };
    Some(Hello {
        v: v as u32,
        cli: cli.to_string(),
        os: os.to_string(),
        features,
        window,
        conn_window,
        keepalive,
    })
}

/// WELCOME: every field typed and in range. The windows sit within the clamp range
/// ([64 KiB, 256 KiB] per stream, [64 KiB, maxStreams × 256 KiB] per connection) and `maxFrame` is
/// at least 1 KiB, so a hostile relay can't force 1-byte frames.
pub fn validate_welcome(json: &Json) -> Option<Welcome> {
    let connector_id = printable_id(own(json, "connectorId"), 128)?;
    let site_url = printable_id(own(json, "siteUrl"), 2_048)?;
    let max_streams = int_in(own(json, "maxStreams"), 1, 1_024)?;
    let window = int_in(
        own(json, "window"),
        u64::from(MIN_WINDOW),
        u64::from(STREAM_WINDOW),
    )?;
    let conn_window = int_in(
        own(json, "connWindow"),
        u64::from(MIN_WINDOW),
        max_streams * u64::from(STREAM_WINDOW),
    )?;
    let max_frame = int_in(own(json, "maxFrame"), MIN_MAX_FRAME, MAX_PAYLOAD as u64)?;
    let ping_seconds = int_in(own(json, "pingSeconds"), 1, 3_600)?;
    let max_frames_per_sec = int_in(own(json, "maxFramesPerSec"), 1, 1_000_000)?;
    let features = read_features(own(json, "features"))?;
    let deprecated = match own(json, "deprecated") {
        None => false,
        Some(d) => d.as_bool()?,
    };
    let release_version = |key: &str| {
        own(json, key)
            .and_then(Json::as_str)
            .filter(|v| is_release_version(v))
            .map(str::to_string)
    };
    let latest_version = release_version("latestVersion");
    let minimum_version = release_version("minimumVersion");
    // Every bound above is ≤ 2^28, so the casts are exact.
    Some(Welcome {
        connector_id: connector_id.to_string(),
        site_url: site_url.to_string(),
        max_streams: max_streams as u32,
        window: window as u32,
        conn_window: conn_window as u32,
        max_frame: max_frame as u32,
        ping_seconds: ping_seconds as u32,
        max_frames_per_sec: max_frames_per_sec as u32,
        features,
        deprecated,
        latest_version,
        minimum_version,
    })
}

/// `MAJOR.MINOR.PATCH`, each part 0–9999 with no leading zero, nothing else (ADR-071 §3.4).
pub fn is_release_version(v: &str) -> bool {
    let parts: Vec<&str> = v.split('.').collect();
    parts.len() == 3
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 4
                && p.bytes().all(|b| b.is_ascii_digit())
                && !(p.len() > 1 && p.starts_with('0'))
        })
}

// ---------------------------------------------------------------------------------------------
// Encoders.

/// A value that must not go on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncodeError(pub &'static str);

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for EncodeError {}

/// The 8-byte header + payload, unchecked: callers guarantee `payload.len() ≤ 64 KiB`.
pub(crate) fn raw_frame(ty: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(FRAME_HEADER_SIZE + payload.len());
    out.push(ty);
    out.push(flags);
    out.extend_from_slice(&stream.to_be_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(payload);
    out
}

/// The generic 8-byte header + payload.
pub fn encode_raw_frame(
    ty: u8,
    flags: u8,
    stream: u32,
    payload: &[u8],
) -> Result<Vec<u8>, EncodeError> {
    if payload.len() > MAX_PAYLOAD {
        return Err(EncodeError("payload larger than 64 KiB"));
    }
    Ok(raw_frame(ty, flags, stream, payload))
}

/// Truncates UTF-8 text to at most `max` bytes without splitting a code point.
pub fn utf8_truncate(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

fn reason_bytes(message: &str) -> Vec<u8> {
    let msg = utf8_truncate(message, MAX_REASON_BYTES);
    let mut out = Vec::with_capacity(2 + msg.len());
    out.extend_from_slice(&(msg.len() as u16).to_be_bytes());
    out.extend_from_slice(msg.as_bytes());
    out
}

fn str_json(s: &str) -> Json {
    Json::Str(s.to_string())
}

fn features_json(features: &[String]) -> Json {
    Json::Arr(features.iter().map(|f| str_json(f)).collect())
}

/// HELLO. `None` windows are left out (the relay then uses the tier values).
pub fn encode_hello(hello: &Hello) -> Result<Vec<u8>, EncodeError> {
    let mut fields = vec![
        ("v".to_string(), Json::Num(hello.v.to_string())),
        ("cli".to_string(), str_json(&hello.cli)),
        ("os".to_string(), str_json(&hello.os)),
        ("features".to_string(), features_json(&hello.features)),
    ];
    if let Some(w) = hello.window {
        fields.push(("window".to_string(), Json::Num(w.to_string())));
    }
    if let Some(w) = hello.conn_window {
        fields.push(("connWindow".to_string(), Json::Num(w.to_string())));
    }
    if let Some(k) = &hello.keepalive {
        fields.push(("keepalive".to_string(), str_json(k)));
    }
    let json = Json::Obj(fields);
    if validate_hello(&json).is_none() {
        return Err(EncodeError("invalid HELLO"));
    }
    let payload = json.to_compact();
    if payload.len() > MAX_HANDSHAKE_PAYLOAD {
        return Err(EncodeError("HELLO larger than 4 KiB"));
    }
    Ok(raw_frame(frame_type::HELLO, 0, 0, payload.as_bytes()))
}

/// WELCOME (the relay's job; here for tests and tools).
pub fn encode_welcome(welcome: &Welcome) -> Result<Vec<u8>, EncodeError> {
    let num = |n: u32| Json::Num(n.to_string());
    let mut fields = vec![
        ("connectorId".to_string(), str_json(&welcome.connector_id)),
        ("siteUrl".to_string(), str_json(&welcome.site_url)),
        ("maxStreams".to_string(), num(welcome.max_streams)),
        ("window".to_string(), num(welcome.window)),
        ("connWindow".to_string(), num(welcome.conn_window)),
        ("maxFrame".to_string(), num(welcome.max_frame)),
        ("pingSeconds".to_string(), num(welcome.ping_seconds)),
        (
            "maxFramesPerSec".to_string(),
            num(welcome.max_frames_per_sec),
        ),
        ("features".to_string(), features_json(&welcome.features)),
    ];
    if welcome.deprecated {
        fields.push(("deprecated".to_string(), Json::Bool(true)));
    }
    if let Some(v) = &welcome.latest_version {
        fields.push(("latestVersion".to_string(), str_json(v)));
    }
    if let Some(v) = &welcome.minimum_version {
        fields.push(("minimumVersion".to_string(), str_json(v)));
    }
    let json = Json::Obj(fields);
    if validate_welcome(&json).is_none() {
        return Err(EncodeError("invalid WELCOME"));
    }
    let payload = json.to_compact();
    if payload.len() > MAX_HANDSHAKE_PAYLOAD {
        return Err(EncodeError("WELCOME larger than 4 KiB"));
    }
    Ok(raw_frame(frame_type::WELCOME, 0, 0, payload.as_bytes()))
}

/// GOAWAY. The message is truncated to 256 bytes on a code point boundary.
pub fn encode_goaway(
    last_stream_id: u32,
    code: u16,
    message: &str,
) -> Result<Vec<u8>, EncodeError> {
    if last_stream_id > MAX_STREAM_ID {
        return Err(EncodeError("invalid GOAWAY"));
    }
    Ok(goaway_frame(last_stream_id, code, message))
}

pub(crate) fn goaway_frame(last_stream_id: u32, code: u16, message: &str) -> Vec<u8> {
    let mut payload = Vec::with_capacity(8 + message.len().min(MAX_REASON_BYTES));
    payload.extend_from_slice(&last_stream_id.to_be_bytes());
    payload.extend_from_slice(&code.to_be_bytes());
    payload.extend_from_slice(&reason_bytes(message));
    raw_frame(frame_type::GOAWAY, 0, 0, &payload)
}

fn check_stream(stream: u32) -> Result<(), EncodeError> {
    if !(1..=MAX_STREAM_ID).contains(&stream) {
        return Err(EncodeError("stream id outside 1…2^31-1"));
    }
    Ok(())
}

/// RESET. The message is truncated to 256 bytes on a code point boundary.
pub fn encode_reset(stream: u32, code: u16, message: &str) -> Result<Vec<u8>, EncodeError> {
    check_stream(stream)?;
    Ok(reset_frame(stream, code, message))
}

pub(crate) fn reset_frame(stream: u32, code: u16, message: &str) -> Vec<u8> {
    let mut payload = Vec::with_capacity(4 + message.len().min(MAX_REASON_BYTES));
    payload.extend_from_slice(&code.to_be_bytes());
    payload.extend_from_slice(&reason_bytes(message));
    raw_frame(frame_type::RESET, 0, stream, &payload)
}

/// WINDOW: stream 0 is the connection.
pub fn encode_window(stream: u32, increment: u32) -> Result<Vec<u8>, EncodeError> {
    if stream > MAX_STREAM_ID || !(1..=MAX_WINDOW).contains(&increment) {
        return Err(EncodeError("invalid WINDOW"));
    }
    Ok(window_frame(stream, increment))
}

pub(crate) fn window_frame(stream: u32, increment: u32) -> Vec<u8> {
    raw_frame(frame_type::WINDOW, 0, stream, &increment.to_be_bytes())
}

fn flags_for(end: bool) -> u8 {
    if end {
        FLAG_END_STREAM
    } else {
        0
    }
}

/// OPEN with an encoded request head (the relay's job; here for tests and tools).
pub fn encode_open(stream: u32, head: &[u8], end: bool) -> Result<Vec<u8>, EncodeError> {
    check_stream(stream)?;
    encode_raw_frame(frame_type::OPEN, flags_for(end), stream, head)
}

/// HEAD with an encoded response head.
pub fn encode_head(stream: u32, head: &[u8], end: bool) -> Result<Vec<u8>, EncodeError> {
    check_stream(stream)?;
    encode_raw_frame(frame_type::HEAD, flags_for(end), stream, head)
}

pub(crate) fn head_frame(stream: u32, head: &[u8], end: bool) -> Vec<u8> {
    raw_frame(frame_type::HEAD, flags_for(end), stream, head)
}

/// DATA.
pub fn encode_data(stream: u32, data: &[u8], end: bool) -> Result<Vec<u8>, EncodeError> {
    check_stream(stream)?;
    encode_raw_frame(frame_type::DATA, flags_for(end), stream, data)
}

pub(crate) fn data_frame(stream: u32, data: &[u8], end: bool) -> Vec<u8> {
    raw_frame(frame_type::DATA, flags_for(end), stream, data)
}

// ---- ADR-052 §3.1: the WebSocket frames --------------------------------------------------------

/// WS_OPEN (relay → connector; here for tests and tools): a request head, no END_STREAM.
pub fn encode_ws_open(stream: u32, head: &[u8]) -> Result<Vec<u8>, EncodeError> {
    check_stream(stream)?;
    encode_raw_frame(frame_type::WS_OPEN, 0, stream, head)
}

/// WS_ACCEPT (connector → relay): a response head, status 101 + at most `sec-websocket-protocol`.
pub fn encode_ws_accept(stream: u32, head: &[u8]) -> Result<Vec<u8>, EncodeError> {
    check_stream(stream)?;
    encode_raw_frame(frame_type::WS_ACCEPT, 0, stream, head)
}

fn ws_message_flags(binary: bool, more: bool) -> u8 {
    (if binary { FLAG_WS_BINARY } else { 0 }) | (if more { FLAG_WS_MORE } else { 0 })
}

/// WS_MESSAGE (both ways): one fragment of a message; `more` = the message continues.
pub fn encode_ws_message(
    stream: u32,
    data: &[u8],
    binary: bool,
    more: bool,
) -> Result<Vec<u8>, EncodeError> {
    check_stream(stream)?;
    encode_raw_frame(
        frame_type::WS_MESSAGE,
        ws_message_flags(binary, more),
        stream,
        data,
    )
}

pub(crate) fn ws_message_frame(stream: u32, data: &[u8], binary: bool, more: bool) -> Vec<u8> {
    raw_frame(
        frame_type::WS_MESSAGE,
        ws_message_flags(binary, more),
        stream,
        data,
    )
}

/// WS_CLOSE (both ways): `u16 code, u16 reasonLen, reason`. The reason is truncated to 123 bytes
/// on a code point boundary; the code must be sendable (1000–1003, 1007–1014, 3000–4999).
pub fn encode_ws_close(stream: u32, code: u16, reason: &str) -> Result<Vec<u8>, EncodeError> {
    check_stream(stream)?;
    if !is_sendable_ws_close_code(code) {
        return Err(EncodeError("WS close code not sendable"));
    }
    Ok(ws_close_frame(stream, code, reason))
}

/// Callers check the code with `is_sendable_ws_close_code` first.
pub(crate) fn ws_close_frame(stream: u32, code: u16, reason: &str) -> Vec<u8> {
    let msg = utf8_truncate(reason, MAX_WS_CLOSE_REASON);
    let mut payload = Vec::with_capacity(4 + msg.len());
    payload.extend_from_slice(&code.to_be_bytes());
    payload.extend_from_slice(&(msg.len() as u16).to_be_bytes());
    payload.extend_from_slice(msg.as_bytes());
    raw_frame(frame_type::WS_CLOSE, 0, stream, &payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_round_trips_and_omits_missing_windows() {
        let hello = Hello {
            v: 1,
            cli: "0.1.0".into(),
            os: "linux-x64".into(),
            features: vec![],
            window: None,
            conn_window: Some(65_536),
            keepalive: None,
        };
        let bytes = encode_hello(&hello).unwrap();
        assert_eq!(
            &bytes[8..],
            br#"{"v":1,"cli":"0.1.0","os":"linux-x64","features":[],"connWindow":65536}"#
        );
        assert_eq!(decode_frame(&bytes).unwrap(), Frame::Hello(hello));
    }

    #[test]
    fn hello_encoder_refuses_invalid_fields() {
        let mut hello = Hello {
            v: 1,
            cli: "has space".into(),
            os: "x".into(),
            features: vec![],
            window: None,
            conn_window: None,
            keepalive: None,
        };
        assert!(encode_hello(&hello).is_err());
        hello.cli = "ok".into();
        hello.window = Some(0);
        assert!(encode_hello(&hello).is_err());
        hello.window = None;
        hello.features = vec!["f".into(); 33];
        assert!(encode_hello(&hello).is_err());
        hello.features = vec!["ws".into()];
        hello.keepalive = Some("short".into());
        assert!(encode_hello(&hello).is_err());
        hello.keepalive = Some("AAAAAAAAAAAAAAAAAAAAA+".into());
        assert!(encode_hello(&hello).is_err());
        hello.keepalive = Some("AAAAAAAAAAAAAAAAAAAA-_".into());
        let bytes = encode_hello(&hello).unwrap();
        assert_eq!(decode_frame(&bytes).unwrap(), Frame::Hello(hello));
    }

    #[test]
    fn ws_frames_decode_only_with_the_feature() {
        let msg = encode_ws_message(3, b"hi", true, true).unwrap();
        assert_eq!(msg[1], FLAG_WS_BINARY | FLAG_WS_MORE);
        assert_eq!(decode_frame(&msg).unwrap_err().close, 4000);
        assert_eq!(
            decode_frame_with(&msg, true).unwrap(),
            Frame::WsMessage {
                stream: 3,
                binary: true,
                more: true,
                data: b"hi"
            }
        );
        // Bits 1–2 stay reserved on every other type, even with `ws`.
        let data = raw_frame(frame_type::DATA, FLAG_WS_BINARY, 1, b"");
        assert_eq!(decode_frame_with(&data, true).unwrap_err().close, 4000);
    }

    #[test]
    fn ws_close_round_trips_and_truncates_the_reason() {
        let reason = "é".repeat(100); // 200 bytes
        let bytes = encode_ws_close(1, 4321, &reason).unwrap();
        match decode_frame_with(&bytes, true).unwrap() {
            Frame::WsClose { code, reason, .. } => {
                assert_eq!(code, 4321);
                assert_eq!(reason, "é".repeat(61));
            }
            other => panic!("{other:?}"),
        }
        for bad in [999, 1004, 1005, 1006, 1015, 2999, 5000] {
            assert!(encode_ws_close(1, bad, "").is_err(), "{bad}");
        }
        assert!(encode_ws_close(0, 1000, "").is_err());
    }

    #[test]
    fn welcome_round_trips() {
        let welcome = Welcome {
            connector_id: "tc_1".into(),
            site_url: "https://x.on.authproxy.app".into(),
            max_streams: 2,
            window: 65_536,
            conn_window: 524_288,
            max_frame: 1_024,
            ping_seconds: 30,
            max_frames_per_sec: 10,
            features: vec!["a".into()],
            deprecated: true,
            latest_version: Some("0.4.0".into()),
            minimum_version: Some("0.2.0".into()),
        };
        let bytes = encode_welcome(&welcome).unwrap();
        assert_eq!(decode_frame(&bytes).unwrap(), Frame::Welcome(welcome));
    }

    #[test]
    fn reasons_are_truncated_on_a_char_boundary() {
        let msg = "é".repeat(200); // 400 bytes
        let bytes = encode_reset(1, 2, &msg).unwrap();
        match decode_frame(&bytes).unwrap() {
            Frame::Reset { message, .. } => assert_eq!(message, "é".repeat(128)),
            other => panic!("{other:?}"),
        }
        let odd = format!("a{}", "é".repeat(200));
        let bytes = encode_goaway(0, 0, &odd).unwrap();
        match decode_frame(&bytes).unwrap() {
            Frame::GoAway { message, .. } => assert_eq!(message.len(), 255),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn encoders_refuse_out_of_range_values() {
        assert!(encode_reset(0, 1, "").is_err());
        assert!(encode_data(MAX_STREAM_ID + 1, b"", false).is_err());
        assert!(encode_window(0, 0).is_err());
        assert!(encode_window(0, MAX_WINDOW + 1).is_err());
        assert!(encode_goaway(MAX_STREAM_ID + 1, 0, "").is_err());
        assert!(encode_data(1, &vec![0; MAX_PAYLOAD + 1], false).is_err());
    }

    #[test]
    fn hostile_json_never_panics() {
        let cases: [&[u8]; 8] = [
            br#"{"v":1e999999,"cli":"a","os":"b"}"#,
            br#"{"v":-1e999999,"cli":"a","os":"b"}"#,
            br#"{"v":2.0,"cli":"a","os":"b"}"#,
            br#"{"v":1,"v":2,"cli":"a","os":"b"}"#,
            br#"{"v":1,"cli":"a","os":"b","window":4294967296}"#,
            br#"{"v":"\ud800","cli":"\udfff","os":"b"}"#,
            br#"{"v":[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]}"#,
            br#"{"v":18446744073709551617,"cli":"a","os":"b"}"#,
        ];
        // Above 2^53 − 1 is not a "safe integer" in JS: not another version, just invalid.
        let want = [4000, 4000, 4010, 4010, 4000, 4000, 4000, 4000];
        for (payload, want) in cases.iter().zip(want) {
            let msg = raw_frame(frame_type::HELLO, 0, 0, payload);
            let got = decode_frame(&msg).map(|_| 0).unwrap_or_else(|e| e.close);
            assert_eq!(got, want, "{}", String::from_utf8_lossy(payload));
        }
        let welcome = br#"{"connectorId":"a","siteUrl":"b","maxStreams":1e308,"window":65536,"connWindow":65536,"maxFrame":1024,"pingSeconds":1,"maxFramesPerSec":1,"features":[]}"#;
        let msg = raw_frame(frame_type::WELCOME, 0, 0, welcome);
        assert_eq!(decode_frame(&msg).unwrap_err().close, 4000);
    }
}
