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

    /// Every v1 frame type with its name, in `tables.json` order.
    pub const ALL: [(&str, u8); 9] = [
        ("HELLO", HELLO),
        ("WELCOME", WELCOME),
        ("GOAWAY", GOAWAY),
        ("NOTICE", NOTICE),
        ("OPEN", OPEN),
        ("HEAD", HEAD),
        ("DATA", DATA),
        ("RESET", RESET),
        ("WINDOW", WINDOW),
    ];
}

/// First type byte of the extension range: unknown extension frames are ignored (§3.2).
pub const EXTENSION_TYPE_MIN: u8 = 0x80;
/// The WebSocket passthrough types reserved for v1.1 (feature `ws`, not negotiable in v1).
pub const RESERVED_TYPES: [u8; 4] = [0x30, 0x31, 0x32, 0x33];

/// Flag bit 0. Bits 1–7 are reserved and MUST be 0.
pub const FLAG_END_STREAM: u8 = 0x01;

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

/// The connection window for a stream cap: `max_streams × 256 KiB`.
pub fn conn_window_for(max_streams: u32) -> u64 {
    u64::from(max_streams) * u64::from(STREAM_WINDOW)
}
