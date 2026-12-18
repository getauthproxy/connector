//! `authproxy-tunnel.v1` (ADR-040 §3, with feature `ws` of ADR-052 §3.1), connector side: the frame codec, heads and header hygiene,
//! NOTICE and the terminal sanitizer, and the sans-IO connector engine.
//!
//! A port of `packages/tunnel-protocol` (TypeScript), held to the same shared vectors
//! (`vectors/*.json`, run by `tests/vectors.rs`). The relay's engine is not ported.
//!
//! - [`constants`]: limits, frame types, tiers, timeouts (§3.1, §3.2, §3.5, §3.11).
//! - [`codes`]: RESET, close, GOAWAY and connect-error tables, and the CLI's close actions (§3.9).
//! - [`frame`]: decode one WebSocket message, encode every frame (§3.1, §3.2).
//! - [`head`]: request/response heads, validation and stripping (§3.3, §1.1).
//! - [`notice`]: NOTICE policy, the terminal line, the terminal sanitizer (§3.2).
//! - [`session`]: [`ConnectorSession`], the connection engine (§3.4, §3.5, §3.7).

pub mod codes;
pub mod constants;
pub mod frame;
pub mod head;
pub mod notice;
pub mod session;
mod wire_json;

pub use codes::{
    close_action, close_code, connect_error_action, forwardable_ws_close_code, goaway_code,
    is_sendable_ws_close_code, relay_error_for_reset, reset_code, reset_code_info, ws_close_code,
    CloseAction, ConnectAction, RelayError, ResetCodeInfo, ResetSentBy, CLOSE_CODES,
    CONNECT_ERRORS, RESET_CODES, WS_CLOSE_CODES,
};
pub use constants::*;
pub use frame::{
    decode_frame, decode_frame_with, encode_data, encode_goaway, encode_head, encode_hello,
    encode_open, encode_raw_frame, encode_reset, encode_welcome, encode_window, encode_ws_accept,
    encode_ws_close, encode_ws_message, encode_ws_open, utf8_truncate, DecodeError, EncodeError,
    Frame, Hello, Welcome,
};
pub use head::{
    declared_content_length, decode_request_head, decode_response_head, decode_ws_accept_head,
    encode_request_head, encode_response_head, encode_ws_accept_head, is_lowercase_token,
    is_origin_form_target, is_token, is_valid_header_value, is_websocket_protocol, lowercase_names,
    strip_relay_request_headers, strip_request_headers, strip_response_headers,
    strip_websocket_handshake_headers, HeadError, HeadFailure, Header, RequestHead, ResponseHead,
};
pub use notice::{
    format_notice, is_invisible, parse_notice, sanitize_terminal_text, NoticeMetric, NoticeUnit,
    QuotaNotice,
};
pub use session::{
    clamp_windows, ClampedWindows, ConnectionLimits, ConnectorSession, Event, HelloFields, ResetBy,
    SendHeadError, StreamInfo, StreamKind, StreamState, UsageError, WsCloseBy,
};
