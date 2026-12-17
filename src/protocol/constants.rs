//! `authproxy-tunnel.v1` constants (ADR-040 §3.1, §3.2, §3.5, §3.11).
//!
//! Every number here is part of the wire contract. `vectors/tables.json` carries the same values,
//! and `tests/vectors.rs` checks the two are equal.

/// WebSocket subprotocol name of this major version (§3.7).
pub const SUBPROTOCOL: &str = "authproxy-tunnel.v1";
/// `v` in HELLO.
pub const PROTOCOL_VERSION: u32 = 1;

/// Frame type bytes (§3.2).
pub mod frame_type {
    pub const HELLO: u8 = 0x01;
    pub const WELCOME: u8 = 0x02;
    pub const GOAWAY: u8 = 0x03;
    pub const NOTICE: u8 = 0x04;
    pub const OPEN: u8 = 0x10;
    pub const HEAD: u8 = 0x11;
    pub const DATA: u8 = 0x12;
    pub const RESET: u8 = 0x13;
    pub const WINDOW: u8 = 0x14;
    /// WebSocket frames (ADR-052 §3.1): only on a connection where both sides listed `ws`.
    pub const WS_OPEN: u8 = 0x30;
    pub const WS_ACCEPT: u8 = 0x31;
    pub const WS_MESSAGE: u8 = 0x32;
    pub const WS_CLOSE: u8 = 0x33;

    /// Every frame type with its name, in `tables.json` order.
    pub const ALL: [(&str, u8); 13] = [
        ("HELLO", HELLO),
        ("WELCOME", WELCOME),
        ("GOAWAY", GOAWAY),
        ("NOTICE", NOTICE),
        ("OPEN", OPEN),
        ("HEAD", HEAD),
        ("DATA", DATA),
        ("RESET", RESET),
        ("WINDOW", WINDOW),
        ("WS_OPEN", WS_OPEN),
        ("WS_ACCEPT", WS_ACCEPT),
        ("WS_MESSAGE", WS_MESSAGE),
        ("WS_CLOSE", WS_CLOSE),
    ];

    /// The WebSocket frame types, in `tables.json` (`ws.frameTypes`) order.
    pub const WS: [u8; 4] = [WS_OPEN, WS_ACCEPT, WS_MESSAGE, WS_CLOSE];
}

/// First type byte of the extension range: unknown extension frames are ignored (§3.2).
pub const EXTENSION_TYPE_MIN: u8 = 0x80;
/// The WebSocket types: decoded only with feature `ws` negotiated (ADR-052 §3.1); on any other
/// connection they stay unknown types (close 4000), as for a v1 peer.
pub const RESERVED_TYPES: [u8; 4] = [0x30, 0x31, 0x32, 0x33];

/// Flag bit 0. Bits 1–7 are reserved and MUST be 0, except on WS_MESSAGE (below).
pub const FLAG_END_STREAM: u8 = 0x01;
/// WS_MESSAGE only (ADR-052 §3.1): bit 1 = binary (0 = text), bit 2 = the message continues.
/// Bit 0 MUST be 0 there.
pub const FLAG_WS_BINARY: u8 = 0x02;
pub const FLAG_WS_MORE: u8 = 0x04;

/// The feature both HELLO and WELCOME list to use the WebSocket frames (ADR-052 §3.1).
pub const FEATURE_WS: &str = "ws";
/// Largest WebSocket message, reassembled from its WS_MESSAGE frames: 1 MiB (over it: close 1009).
pub const MAX_WS_MESSAGE: usize = 1_048_576;
/// Largest WS_CLOSE reason in UTF-8 bytes (RFC 6455 §5.5: 125-byte control payload − 2-byte code).
pub const MAX_WS_CLOSE_REASON: usize = 123;
/// The only WS_ACCEPT status.
pub const WS_ACCEPT_STATUS: u16 = 101;
/// With `ws` negotiated the keepalive text messages are `ka:<k>` / `ka-ok:<k>` (ADR-052 §3.1), so
/// the relay's object-wide auto-response can never swallow a browser's own `ping`.
pub const KEEPALIVE_PREFIX: &str = "ka:";
pub const KEEPALIVE_REPLY_PREFIX: &str = "ka-ok:";
/// `tables.json` → `ws.keepaliveTokenPattern`, which [`is_keepalive_token`] implements.
pub const KEEPALIVE_TOKEN_PATTERN: &str = "^[A-Za-z0-9_-]{22}$";

/// The per-connection keepalive token a `ws` connector sends in HELLO: 16 random bytes, base64url
/// without padding, so 22 characters of `[A-Za-z0-9_-]`.
pub fn is_keepalive_token(token: &str) -> bool {
    token.len() == 22
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub const FRAME_HEADER_SIZE: usize = 8;
/// Largest payload of any frame: 64 KiB.
pub const MAX_PAYLOAD: usize = 65_536;
/// Largest WebSocket message: header + payload = 65,544 bytes.
pub const MAX_MESSAGE: usize = FRAME_HEADER_SIZE + MAX_PAYLOAD;

/// HELLO and WELCOME JSON payloads (§3.2).
pub const MAX_HANDSHAKE_PAYLOAD: usize = 4_096;
/// NOTICE JSON payload (§3.2).
pub const MAX_NOTICE_PAYLOAD: usize = 1_024;
/// UTF-8 message of GOAWAY and RESET, in bytes (§3.2).
pub const MAX_REASON_BYTES: usize = 256;

/// Head limits (§3.3, §3.11).
pub const MAX_HEAD: usize = 65_536;
pub const MAX_HEADERS: usize = 256;
pub const MAX_HEADER_NAME: usize = 256;
pub const MAX_HEADER_VALUE: usize = 16_384;
pub const MAX_TARGET: usize = 16_384;
pub const MAX_METHOD: usize = 16;
pub const MIN_STATUS: u16 = 200;
pub const MAX_STATUS: u16 = 599;

/// Flow control (§3.5): the per-stream window.
pub const STREAM_WINDOW: u32 = 262_144;
/// HELLO windows are clamped to at least this, so tiny windows can't keep the object awake.
pub const MIN_WINDOW: u32 = 65_536;
/// WINDOW increments and every credit counter stay within 1 … 2³¹−1.
pub const MAX_WINDOW: u32 = 0x7fff_ffff;

/// Stream ids (§3.4): the object opens odd ids from 1, step 2; the largest is 2³¹−1.
pub const FIRST_STREAM_ID: u32 = 1;
pub const MAX_STREAM_ID: u32 = 0x7fff_ffff;

/// Keepalive text messages (§3.6): the only text messages on the socket.
pub const PING_TEXT: &str = "ping";
pub const PONG_TEXT: &str = "pong";

/// Time limits the callers enforce (§3.6, §3.7, §3.11), in seconds.
pub mod timeouts {
    pub const HELLO_SECONDS: u64 = 10;
    pub const PING_SECONDS: u64 = 30;
    pub const STALE_KEEPALIVE_SECONDS: u64 = 75;
    pub const TIME_TO_HEAD_SECONDS: u64 = 120;
    pub const STREAM_IDLE_SECONDS: u64 = 900;
    /// The idle timer resets only after this many payload bytes moved since its last reset (S2).
    pub const STREAM_IDLE_PROGRESS_BYTES: u64 = 64;
    pub const GO_AWAY_GRACE_SECONDS: u64 = 10;
    pub const CONNECT_NONCE_SECONDS: u64 = 10;
    /// ADR-052 §3.1: a WebSocket stream's lifetime and idle timeout (enforced by the relay).
    pub const WS_LIFETIME_SECONDS: u64 = 86_400;
    pub const WS_IDLE_SECONDS: u64 = 3_600;
}

/// Per-site limits by `subscription_tier` (ADR-040 §9, amended by ADR-043: `pro` is the "Raised"
/// value granted by hand). The connection window is `max_streams × 256 KiB` (S1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TierLimits {
    pub max_streams: u32,
    pub max_frames_per_sec: u32,
    pub stream_lifetime_seconds: u32,
}

pub const TIER_FREE: TierLimits = TierLimits {
    max_streams: 64,
    max_frames_per_sec: 2_000,
    stream_lifetime_seconds: 21_600,
};
pub const TIER_PRO: TierLimits = TierLimits {
    max_streams: 64,
    max_frames_per_sec: 4_000,
    stream_lifetime_seconds: 21_600,
};

/// The most streams a CLI accepts by default, whatever WELCOME says: the top tier.
pub const DEFAULT_MAX_STREAMS_CAP: u32 = TIER_PRO.max_streams;
/// The most WebSocket streams a CLI accepts at once by default (the Raised tier's 128; the relay
/// enforces the site's real cap). Never counted in `max_streams` (ADR-052 §3.1).
pub const DEFAULT_MAX_WS_STREAMS_CAP: u32 = 128;

/// The connection window for a stream cap: `max_streams × 256 KiB`.
pub fn conn_window_for(max_streams: u32) -> u64 {
    u64::from(max_streams) * u64::from(STREAM_WINDOW)
}
