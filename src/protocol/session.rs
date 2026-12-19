//! The connection engine (ADR-040 §3.4 streams, §3.5 flow control, §3.7 handshake), CLI side.
//!
//! Sans-IO: it never touches a socket or a clock. Feed it every WebSocket message with
//! [`ConnectorSession::receive`] / [`ConnectorSession::receive_text`], call the local operations,
//! then send what [`ConnectorSession::take_frames`] returns (in order) and act on
//! [`ConnectorSession::take_events`]. After an [`Event::Close`] (or once
//! [`ConnectorSession::closed`] is `Some`), close the WebSocket with that code.
//!
//! This is a port of the TypeScript `Session` base + `ConnectorSession` in
//! `packages/tunnel-protocol/src/session.ts`; the relay side is not ported.
//!
//! Credit accounting (§3.5): the receiver owns connection credit. Every DATA payload byte received
//! on any stream (open, half-closed, reset or closed) is credited back on stream 0 exactly once, at
//! the first of: consumed ([`ConnectorSession::consume`]), discarded because the stream was reset
//! (including bytes delivered but not yet consumed), or discarded on arrival (late DATA).
//! Invariant, checked by the vectors after every step:
//!
//! ```text
//! conn_recv_credit + Σ stream.held + conn_pending_credit == conn_window
//! ```
//!
//! WINDOW timing: batched when the pending credit reaches half the window
//! (`2 × pending ≥ window`; the stream WINDOW goes before the connection WINDOW); the connection
//! credit is flushed in full whenever a stream is retired (closed or reset, and drained), and
//! whenever no stream is left.
//!
//! ADR-052 §3.1 (feature `ws`, negotiated when HELLO and WELCOME both list it): a second stream
//! kind. The relay opens it with WS_OPEN (a GET head, no body); the connector answers WS_ACCEPT
//! (101, [`ConnectorSession::accept_websocket`]) or refuses with an ordinary HEAD + DATA (the
//! stream then ends like an HTTP response). Once accepted, WS_MESSAGE frames flow both ways under
//! the same stream and connection credit as DATA (credited by [`ConnectorSession::consume`]),
//! messages are at most 1 MiB reassembled (else the engine closes the WebSocket 1009), fragments
//! of one message keep its type (else 1002), and the stream ends when both sides sent WS_CLOSE (or
//! on RESET). WebSocket streams count against their own cap, never `max_streams`. UTF-8 of text
//! messages (1007) is the consumer's job: the engine never buffers message bodies.

use super::codes::{close_code, is_sendable_ws_close_code, reset_code, ws_close_code};
use super::constants::{
    conn_window_for, frame_type, DEFAULT_MAX_STREAMS_CAP, DEFAULT_MAX_WS_STREAMS_CAP, FEATURE_WS,
    KEEPALIVE_PREFIX, KEEPALIVE_REPLY_PREFIX, MAX_PAYLOAD, MAX_WINDOW, MAX_WS_MESSAGE, MIN_WINDOW,
    PING_TEXT, PONG_TEXT, PROTOCOL_VERSION, STREAM_WINDOW,
};
use super::frame::{
    data_frame, decode_frame_with, encode_hello, goaway_frame, head_frame, raw_frame, reset_frame,
    window_frame, ws_close_frame, ws_message_frame, Frame, Hello, Welcome,
};
use super::head::{
    declared_content_length, decode_request_head, encode_response_head, encode_ws_accept_head,
    lowercase_names, strip_request_headers, strip_websocket_handshake_headers, HeadError,
    RequestHead, ResponseHead,
};
use super::notice::{format_notice, parse_notice, sanitize_terminal_text, QuotaNotice};
use crate::json::Json;
use std::collections::{BTreeMap, HashSet};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StreamState {
    Idle,
    Open,
    HalfClosedLocal,
    HalfClosedRemote,
    Closed,
}

impl StreamState {
    /// `idle`, `open`, `half_closed_local`, `half_closed_remote` or `closed`, as in the vectors.
    pub fn as_str(self) -> &'static str {
        match self {
            StreamState::Idle => "idle",
            StreamState::Open => "open",
            StreamState::HalfClosedLocal => "half_closed_local",
            StreamState::HalfClosedRemote => "half_closed_remote",
            StreamState::Closed => "closed",
        }
    }
}

/// The limits WELCOME put in force.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionLimits {
    pub max_streams: u32,
    /// Per-stream window, both directions.
    pub window: u32,
    /// Connection window, both directions.
    pub conn_window: u32,
    /// Largest DATA payload this side may send.
    pub max_frame: u32,
}

/// Why a stream ended in a [`Event::Reset`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResetBy {
    /// A RESET arrived from the relay.
    Peer,
    /// This side reset a stream the peer broke, refused an OPEN, or evicted a lingering stream.
    Engine,
    /// The peer's GOAWAY excluded it (relay side only; the connector never emits it).
    GoAway,
}

impl ResetBy {
    pub fn as_str(self) -> &'static str {
        match self {
            ResetBy::Peer => "peer",
            ResetBy::Engine => "engine",
            ResetBy::GoAway => "goaway",
        }
    }
}

/// Who closed a WebSocket in an [`Event::WsClose`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsCloseBy {
    /// A WS_CLOSE arrived from the relay.
    Peer,
    /// The engine closed it because the relay broke a message rule (1002, 1009).
    Engine,
}

impl WsCloseBy {
    pub fn as_str(self) -> &'static str {
        match self {
            WsCloseBy::Peer => "peer",
            WsCloseBy::Engine => "engine",
        }
    }
}

/// HTTP or WebSocket (ADR-052).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamKind {
    Http,
    Ws,
}

impl StreamKind {
    /// `http` or `ws`, as in the vectors.
    pub fn as_str(self) -> &'static str {
        match self {
            StreamKind::Http => "http",
            StreamKind::Ws => "ws",
        }
    }
}

/// What the engine tells its caller, in order.
#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    /// The handshake completed: these limits are in force.
    Welcome(Welcome),
    /// A request: write it to the local app. `head.headers` are already stripped.
    Open {
        stream: u32,
        head: RequestHead,
        end: bool,
    },
    /// Request body bytes. Call [`ConnectorSession::consume`] once the local app took them.
    Data {
        stream: u32,
        data: Vec<u8>,
        end: bool,
    },
    /// The stream is gone. `message` is terminal-safe.
    Reset {
        stream: u32,
        code: u16,
        message: String,
        by: ResetBy,
    },
    /// Send credit grew on a stream (0 = the connection): writers waiting on credit can resume.
    Credit { stream: u32 },
    /// The relay sent GOAWAY. `message` is terminal-safe.
    GoAway {
        last_stream_id: u32,
        code: u16,
        message: String,
    },
    /// A quota NOTICE to show: print [`format_notice`] of it. Each distinct line once, 16 at most.
    Notice(QuotaNotice),
    /// The keepalive answer arrived.
    Pong,
    /// The last stream is gone and its connection credit flushed.
    Quiescent,
    /// The connection must close with this code.
    Close { code: u16, reason: String },
    /// ADR-052: the relay asks for a WebSocket to the local app (`head.headers` are already
    /// stripped of hop-by-hop and handshake headers). Answer [`ConnectorSession::accept_websocket`]
    /// after the app's 101, or refuse with [`ConnectorSession::send_head`] + DATA.
    WsOpen { stream: u32, head: RequestHead },
    /// ADR-052: one fragment of a message (`more`: the message continues). Credit it with
    /// [`ConnectorSession::consume`] once handed on.
    WsMessage {
        stream: u32,
        data: Vec<u8>,
        binary: bool,
        more: bool,
    },
    /// ADR-052: a WS_CLOSE arrived (`Peer`, `reason` terminal-safe), or the engine closed a
    /// WebSocket whose peer broke a rule (`Engine`; its WS_CLOSE already went out).
    WsClose {
        stream: u32,
        code: u16,
        reason: String,
        by: WsCloseBy,
    },
}

/// A local API misuse. Never caused by peer input: the peer can only cause a close or a RESET.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsageError {
    Closed,
    NotReady,
    WrongPhase,
    GoingAway,
    MaxStreams,
    IdsExhausted,
    StreamNotWritable,
    HeadAlreadySent,
    HeadNotSent,
    PayloadTooLarge,
    NoCredit,
    OverConsume,
    NotQuiescent,
    /// ADR-052: a WS_MESSAGE that would make the message larger than 1 MiB.
    MessageTooLarge,
    /// ADR-052: a WS_MESSAGE fragment of another type than the message it continues.
    WsMessageType,
    /// A value that must not go on the wire (e.g. a HELLO `cli` with a space). TS throws a
    /// `TypeError` there.
    InvalidArgument,
}

impl UsageError {
    /// The snake_case code the vectors use.
    pub fn code(self) -> &'static str {
        match self {
            UsageError::Closed => "closed",
            UsageError::NotReady => "not_ready",
            UsageError::WrongPhase => "wrong_phase",
            UsageError::GoingAway => "going_away",
            UsageError::MaxStreams => "max_streams",
            UsageError::IdsExhausted => "ids_exhausted",
            UsageError::StreamNotWritable => "stream_not_writable",
            UsageError::HeadAlreadySent => "head_already_sent",
            UsageError::HeadNotSent => "head_not_sent",
            UsageError::PayloadTooLarge => "payload_too_large",
            UsageError::NoCredit => "no_credit",
            UsageError::OverConsume => "over_consume",
            UsageError::NotQuiescent => "not_quiescent",
            UsageError::MessageTooLarge => "message_too_large",
            UsageError::WsMessageType => "ws_message_type",
            UsageError::InvalidArgument => "invalid_argument",
        }
    }
}

impl fmt::Display for UsageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for UsageError {}

/// Why [`ConnectorSession::send_head`] refused: misuse, or a head that must not go on the wire
/// (then RESET the stream with [`HeadError::reset_code`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendHeadError {
    Usage(UsageError),
    Head(HeadError),
}

impl From<UsageError> for SendHeadError {
    fn from(e: UsageError) -> Self {
        SendHeadError::Usage(e)
    }
}

impl From<HeadError> for SendHeadError {
    fn from(e: HeadError) -> Self {
        SendHeadError::Head(e)
    }
}

impl fmt::Display for SendHeadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SendHeadError::Usage(e) => write!(f, "{e}"),
            SendHeadError::Head(e) => write!(f, "head:{e}"),
        }
    }
}

impl std::error::Error for SendHeadError {}

/// A stream's accounting, for callers and the vectors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamInfo {
    pub state: StreamState,
    pub kind: StreamKind,
    /// Delivered as [`Event::Data`] and not yet consumed.
    pub held: u64,
    /// Consumed, not yet returned with WINDOW(id).
    pub pending: u64,
    /// What the peer may still send on this stream.
    pub recv_credit: u64,
    /// What this side may still send on this stream.
    pub send_credit: u64,
}

/// What HELLO carries besides `v`. The windows are requests; WELCOME says what is in force.
/// `None` leaves a window out (the relay then uses the tier value).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloFields {
    pub cli: String,
    pub os: String,
    pub features: Vec<String>,
    pub window: Option<u32>,
    pub conn_window: Option<u32>,
    /// ADR-052: required when `features` lists `ws` (16 random bytes, base64url, 22 chars).
    pub keepalive: Option<String>,
}

/// The windows in force after the clamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClampedWindows {
    pub window: u64,
    pub conn_window: u64,
}

/// The HELLO windows are requests, not grants (§3.5): each clamped to [64 KiB, tier value] on its
/// own. A missing window takes the tier value.
pub fn clamp_windows(
    window: Option<u32>,
    conn_window: Option<u32>,
    max_streams: u32,
) -> ClampedWindows {
    let tier_conn = conn_window_for(max_streams);
    let clamp = |v: u64, min: u64, max: u64| v.max(min).min(max);
    ClampedWindows {
        window: clamp(
            u64::from(window.unwrap_or(STREAM_WINDOW)),
            u64::from(MIN_WINDOW),
            u64::from(STREAM_WINDOW),
        ),
        conn_window: clamp(
            conn_window.map_or(tier_conn, u64::from),
            u64::from(MIN_WINDOW),
            tier_conn,
        ),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Handshake,
    Open,
    Closed,
}

#[derive(Debug, Clone)]
struct Stream {
    state: StreamState,
    recv_credit: u64,
    held: u64,
    pending: u64,
    send_credit: u64,
    /// The peer's head (OPEN) arrived. Always true on the connector, kept for parity.
    remote_head: bool,
    /// This side's HEAD went out.
    local_head: bool,
    /// Body bytes the relay still owes by its `content-length`; `None` when it sent none.
    remaining: Option<u64>,
    /// ADR-052: opened with WS_OPEN.
    kind: StreamKind,
    /// WebSocket: WS_ACCEPT went out, so messages may flow both ways.
    accepted: bool,
    /// WebSocket: this side sent WS_CLOSE.
    ws_local_closed: bool,
    /// WebSocket: the relay sent WS_CLOSE.
    ws_remote_closed: bool,
    /// WebSocket: the message being received (binary, bytes so far), `None` between messages.
    in_msg: Option<(bool, u64)>,
    /// WebSocket: the message being sent, `None` between messages.
    out_msg: Option<(bool, u64)>,
}

impl Stream {
    fn new(window: u64, kind: StreamKind) -> Stream {
        Stream {
            state: StreamState::Open,
            recv_credit: window,
            held: 0,
            pending: 0,
            send_credit: window,
            remote_head: true,
            local_head: false,
            remaining: None,
            kind,
            accepted: false,
            ws_local_closed: false,
            ws_remote_closed: false,
            in_msg: None,
            out_msg: None,
        }
    }
}

/// Distinct NOTICEs a connection shows; more are dropped (a hostile relay can't flood the terminal).
const MAX_NOTICES: usize = 16;

/// What `on_data` decided while it held the stream borrowed.
enum DataVerdict {
    Late,
    Reset(u16, &'static str),
    Delivered,
}

/// What `on_ws_message` decided while it held the stream borrowed.
enum WsVerdict {
    Late,
    Reset(u16, &'static str),
    /// This side already closed: dropped, credited on the stream and the connection.
    Drop,
    /// The peer broke a message rule: close the WebSocket with this code.
    Violation(u16, &'static str),
    Delivered,
}

/// The CLI side: sends HELLO, receives OPEN, answers with HEAD.
#[derive(Debug)]
pub struct ConnectorSession {
    phase: Phase,
    limits: Option<ConnectionLimits>,
    /// Keyed by id. The relay's ids only increase, so this order is the insertion order.
    streams: BTreeMap<u32, Stream>,
    send_conn: u64,
    recv_conn: u64,
    conn_pending: u64,
    go_away_sent: Option<u32>,
    go_away_received: Option<u32>,
    frames: Vec<Vec<u8>>,
    events: Vec<Event>,
    close_info: Option<(u16, String)>,
    /// What HELLO asked for, once it went out.
    hello_sent: Option<HelloSent>,
    highest_open_id: u32,
    max_streams_cap: u32,
    max_ws_streams_cap: u32,
    notices_seen: HashSet<String>,
    /// ADR-052: both HELLO and WELCOME listed `ws`.
    ws: bool,
    /// ADR-052: our keepalive token, once `ws` is negotiated.
    keepalive: Option<String>,
}

#[derive(Debug, Clone)]
struct HelloSent {
    window: Option<u32>,
    conn_window: Option<u32>,
    /// HELLO listed `ws` with a keepalive token: the token.
    ws_keepalive: Option<String>,
}

impl Default for ConnectorSession {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_STREAMS_CAP)
    }
}

impl ConnectorSession {
    /// `max_streams_cap`: the most streams this CLI accepts, whatever WELCOME says (the top tier,
    /// 64, by default). Clamped to 1…1024. The WebSocket stream cap is the default, 128.
    pub fn new(max_streams_cap: u32) -> Self {
        Self::with_caps(max_streams_cap, DEFAULT_MAX_WS_STREAMS_CAP)
    }

    /// [`Self::new`] with a WebSocket stream cap too (ADR-052; clamped to 0…1024). WebSocket
    /// streams never count toward `max_streams_cap`.
    pub fn with_caps(max_streams_cap: u32, max_ws_streams_cap: u32) -> Self {
        ConnectorSession {
            phase: Phase::Handshake,
            limits: None,
            streams: BTreeMap::new(),
            send_conn: 0,
            recv_conn: 0,
            conn_pending: 0,
            go_away_sent: None,
            go_away_received: None,
            frames: Vec::new(),
            events: Vec::new(),
            close_info: None,
            hello_sent: None,
            highest_open_id: 0,
            max_streams_cap: max_streams_cap.clamp(1, 1_024),
            max_ws_streams_cap: max_ws_streams_cap.min(1_024),
            notices_seen: HashSet::new(),
            ws: false,
            keepalive: None,
        }
    }

    // ---- outputs --------------------------------------------------------------------------------

    /// Frames to send, in order.
    pub fn take_frames(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.frames)
    }

    pub fn take_events(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.events)
    }

    /// Set once the connection must close: close the WebSocket with this code.
    pub fn closed(&self) -> Option<(u16, String)> {
        self.close_info.clone()
    }

    // ---- state ----------------------------------------------------------------------------------

    /// The limits in force, once WELCOME arrived.
    pub fn limits(&self) -> Option<ConnectionLimits> {
        self.limits
    }

    /// Whether the handshake completed and the connection is not closed.
    pub fn is_open(&self) -> bool {
        self.phase == Phase::Open
    }

    /// Bytes this side may still send on the connection.
    pub fn conn_send_credit(&self) -> u64 {
        self.send_conn
    }

    /// Bytes the peer may still send on the connection.
    pub fn conn_recv_credit(&self) -> u64 {
        self.recv_conn
    }

    /// Consumed or discarded bytes not yet returned with WINDOW(0).
    pub fn conn_pending_credit(&self) -> u64 {
        self.conn_pending
    }

    /// Delivered bytes not yet consumed, over every stream.
    pub fn conn_held(&self) -> u64 {
        self.streams.values().map(|s| s.held).sum()
    }

    /// Received bytes not yet credited back: held + pending. 0 at quiescence.
    pub fn conn_uncredited(&self) -> u64 {
        self.limits.map_or(0, |l| {
            u64::from(l.conn_window).saturating_sub(self.recv_conn)
        })
    }

    /// HTTP streams that are not closed (the ones `max_streams` counts; WebSocket streams never
    /// do).
    pub fn active_streams(&self) -> usize {
        self.streams
            .values()
            .filter(|s| s.state != StreamState::Closed && s.kind == StreamKind::Http)
            .count()
    }

    /// ADR-052: WebSocket streams that are not closed.
    pub fn active_ws_streams(&self) -> usize {
        self.streams
            .values()
            .filter(|s| s.state != StreamState::Closed && s.kind == StreamKind::Ws)
            .count()
    }

    /// ADR-052: both sides listed `ws`, so the WebSocket frames may be used on this connection.
    pub fn ws_negotiated(&self) -> bool {
        self.ws
    }

    /// The keepalive text message to send every `pingSeconds` (§3.6): `ping`, or `ka:<k>` once
    /// `ws` is negotiated (ADR-052). The answer comes back as an [`Event::Pong`].
    pub fn keepalive_text(&self) -> String {
        match (&self.keepalive, self.ws) {
            (Some(k), true) => format!("{KEEPALIVE_PREFIX}{k}"),
            _ => PING_TEXT.to_string(),
        }
    }

    /// Whether a text message is a keepalive answer: `pong`, or `ka-ok:<k>` with `ws`.
    pub fn is_keepalive_answer(&self, text: &str) -> bool {
        if text == PONG_TEXT {
            return true;
        }
        match (&self.keepalive, self.ws) {
            (Some(k), true) => text
                .strip_prefix(KEEPALIVE_REPLY_PREFIX)
                .is_some_and(|rest| rest == k),
            _ => false,
        }
    }

    /// No stream left, so no credit is outstanding on the receive side.
    pub fn is_quiescent(&self) -> bool {
        self.streams.is_empty()
    }

    /// The last stream id this side processed (what GOAWAY carries).
    pub fn highest_stream_id(&self) -> u32 {
        self.highest_open_id
    }

    /// The `last_stream_id` of the GOAWAY this side sent, if it sent one.
    pub fn go_away_sent(&self) -> Option<u32> {
        self.go_away_sent
    }

    /// The `last_stream_id` of the GOAWAY the relay sent, if it sent one.
    pub fn go_away_received(&self) -> Option<u32> {
        self.go_away_received
    }

    /// A tracked stream's accounting; `None` when it is not tracked (never opened, or retired).
    pub fn stream_info(&self, stream: u32) -> Option<StreamInfo> {
        self.streams.get(&stream).map(|s| StreamInfo {
            state: s.state,
            kind: s.kind,
            held: s.held,
            pending: s.pending,
            recv_credit: s.recv_credit,
            send_credit: s.send_credit,
        })
    }

    /// A stream's state, untracked ones included: `Closed` for an id the relay opened (or
    /// skipped), `Idle` otherwise.
    pub fn stream_state(&self, stream: u32) -> StreamState {
        match self.streams.get(&stream) {
            Some(s) => s.state,
            None if self.is_known_id(stream) => StreamState::Closed,
            None => StreamState::Idle,
        }
    }

    /// The largest DATA payload this side may send (0 before WELCOME).
    pub fn max_send_payload(&self) -> usize {
        self.limits
            .map_or(0, |l| MAX_PAYLOAD.min(l.max_frame as usize))
    }

    /// How many bytes one DATA frame on this stream may carry right now: min(stream send credit,
    /// connection send credit, max frame); 0 when the stream is not writable.
    pub fn send_window(&self, stream: u32) -> u64 {
        if self.close_info.is_some() {
            return 0;
        }
        match self.streams.get(&stream) {
            Some(s) if Self::can_send(s) => s
                .send_credit
                .min(self.send_conn)
                .min(self.max_send_payload() as u64),
            _ => 0,
        }
    }

    // ---- inputs ---------------------------------------------------------------------------------

    /// One binary WebSocket message.
    pub fn receive(&mut self, msg: &[u8]) {
        if self.close_info.is_some() {
            return;
        }
        match decode_frame_with(msg, self.ws) {
            Err(e) => {
                self.fail(e.close, e.reason);
                return;
            }
            Ok(frame) => self.dispatch(frame),
        }
        self.settle();
    }

    /// One text WebSocket message: only the keepalive answer (§3.6; `ka-ok:<k>` with `ws`).
    pub fn receive_text(&mut self, text: &str) {
        if self.close_info.is_some() {
            return;
        }
        if self.is_keepalive_answer(text) {
            self.events.push(Event::Pong);
        } else {
            self.fail(close_code::PROTOCOL_ERROR, "unexpected text message");
        }
    }

    // ---- local operations -----------------------------------------------------------------------

    /// Sends HELLO (§3.7). ADR-052: listing `ws` needs a `keepalive` token (16 random bytes,
    /// base64url), else [`UsageError::InvalidArgument`].
    pub fn hello(&mut self, f: HelloFields) -> Result<(), UsageError> {
        if self.close_info.is_some() {
            return Err(UsageError::Closed);
        }
        if self.hello_sent.is_some() {
            return Err(UsageError::WrongPhase);
        }
        let offers_ws = f.features.iter().any(|x| x == FEATURE_WS);
        if offers_ws && f.keepalive.is_none() {
            return Err(UsageError::InvalidArgument);
        }
        let hello = Hello {
            v: PROTOCOL_VERSION,
            cli: f.cli,
            os: f.os,
            features: f.features,
            window: f.window,
            conn_window: f.conn_window,
            keepalive: f.keepalive,
        };
        let frame = encode_hello(&hello).map_err(|_| UsageError::InvalidArgument)?;
        self.frames.push(frame);
        self.hello_sent = Some(HelloSent {
            window: f.window,
            conn_window: f.conn_window,
            ws_keepalive: if offers_ws { hello.keepalive } else { None },
        });
        Ok(())
    }

    /// ADR-052: accepts a WebSocket the relay opened ([`Event::WsOpen`]) after the local app
    /// answered 101, with the subprotocol it chose. Messages may flow after it. A refusal is
    /// [`Self::send_head`] (200–599) + DATA instead. [`SendHeadError::Head`] for a subprotocol
    /// that is not a token (nothing was sent).
    pub fn accept_websocket(
        &mut self,
        stream: u32,
        protocol: Option<&str>,
    ) -> Result<(), SendHeadError> {
        if self.close_info.is_some() {
            return Err(UsageError::Closed.into());
        }
        let s = match self.streams.get_mut(&stream) {
            Some(s) if s.kind == StreamKind::Ws && s.state == StreamState::HalfClosedRemote => s,
            _ => return Err(UsageError::StreamNotWritable.into()),
        };
        if s.local_head {
            return Err(UsageError::HeadAlreadySent.into());
        }
        let payload = encode_ws_accept_head(protocol).map_err(|f| SendHeadError::Head(f.kind))?;
        s.local_head = true;
        s.accepted = true;
        s.state = StreamState::Open;
        self.frames
            .push(raw_frame(frame_type::WS_ACCEPT, 0, stream, &payload));
        self.settle();
        Ok(())
    }

    /// ADR-052: sends one WS_MESSAGE fragment (`more`: the message continues). Credit and the
    /// frame size apply as for DATA ([`Self::send_window`]); a message is at most 1 MiB and keeps
    /// its type across fragments. Refuses without changing any state when it may not.
    pub fn send_ws_message(
        &mut self,
        stream: u32,
        data: &[u8],
        binary: bool,
        more: bool,
    ) -> Result<(), UsageError> {
        if self.close_info.is_some() {
            return Err(UsageError::Closed);
        }
        let max = self.max_send_payload();
        let send_conn = self.send_conn;
        let s = match self.streams.get_mut(&stream) {
            Some(s)
                if s.kind == StreamKind::Ws
                    && s.accepted
                    && !s.ws_local_closed
                    && s.state != StreamState::Closed =>
            {
                s
            }
            _ => return Err(UsageError::StreamNotWritable),
        };
        if data.len() > max {
            return Err(UsageError::PayloadTooLarge);
        }
        if s.out_msg.is_some_and(|(b, _)| b != binary) {
            return Err(UsageError::WsMessageType);
        }
        let len = data.len() as u64;
        let total = s.out_msg.map_or(0, |(_, n)| n) + len;
        if total > MAX_WS_MESSAGE as u64 {
            return Err(UsageError::MessageTooLarge);
        }
        if len > s.send_credit || len > send_conn {
            return Err(UsageError::NoCredit);
        }
        s.send_credit -= len;
        s.out_msg = if more { Some((binary, total)) } else { None };
        self.send_conn -= len;
        self.frames
            .push(ws_message_frame(stream, data, binary, more));
        self.settle();
        Ok(())
    }

    /// ADR-052: sends WS_CLOSE on an accepted WebSocket stream. `Ok(false)` when this side already
    /// closed it, or the stream is gone. The stream ends when the relay's WS_CLOSE arrives (or a
    /// RESET). A WebSocket not accepted yet is ended with [`Self::reset_stream`] instead
    /// ([`UsageError::StreamNotWritable`]); a code that must not be sent is
    /// [`UsageError::InvalidArgument`] (see `forwardable_ws_close_code`).
    pub fn close_websocket(
        &mut self,
        stream: u32,
        code: u16,
        reason: &str,
    ) -> Result<bool, UsageError> {
        if self.close_info.is_some() {
            return Ok(false);
        }
        let Some(s) = self.streams.get_mut(&stream) else {
            return Ok(false);
        };
        if s.state == StreamState::Closed {
            return Ok(false);
        }
        if s.kind != StreamKind::Ws || !s.accepted {
            return Err(UsageError::StreamNotWritable);
        }
        if s.ws_local_closed {
            return Ok(false);
        }
        if !is_sendable_ws_close_code(code) {
            return Err(UsageError::InvalidArgument);
        }
        s.ws_local_closed = true;
        s.out_msg = None;
        self.frames.push(ws_close_frame(stream, code, reason));
        self.ws_maybe_closed(stream);
        self.settle();
        Ok(true)
    }

    /// Answers a stream with the local app's response head. Header names are ASCII-lowercased
    /// first. On [`SendHeadError::Head`] nothing was sent: RESET the stream with its code.
    pub fn send_head(
        &mut self,
        stream: u32,
        head: ResponseHead,
        end: bool,
    ) -> Result<(), SendHeadError> {
        if self.close_info.is_some() {
            return Err(UsageError::Closed.into());
        }
        let s = match self.streams.get_mut(&stream) {
            Some(s)
                if s.state != StreamState::Closed && s.state != StreamState::HalfClosedLocal =>
            {
                s
            }
            _ => return Err(UsageError::StreamNotWritable.into()),
        };
        if s.local_head {
            return Err(UsageError::HeadAlreadySent.into());
        }
        let payload = encode_response_head(&ResponseHead {
            status: head.status,
            headers: lowercase_names(&head.headers),
        })
        .map_err(|f| SendHeadError::Head(f.kind))?;
        s.local_head = true;
        self.frames.push(head_frame(stream, &payload, end));
        if end {
            self.local_ended(stream);
        }
        self.settle();
        Ok(())
    }

    /// Sends DATA. Refuses without changing any state when it may not.
    pub fn send_data(&mut self, stream: u32, data: &[u8], end: bool) -> Result<(), UsageError> {
        if self.close_info.is_some() {
            return Err(UsageError::Closed);
        }
        let max = self.max_send_payload();
        let send_conn = self.send_conn;
        let s = match self.streams.get_mut(&stream) {
            Some(s)
                if s.state != StreamState::Closed && s.state != StreamState::HalfClosedLocal =>
            {
                s
            }
            _ => return Err(UsageError::StreamNotWritable),
        };
        if !s.local_head {
            return Err(UsageError::HeadNotSent);
        }
        if s.kind == StreamKind::Ws && s.accepted {
            return Err(UsageError::StreamNotWritable);
        }
        if data.len() > max {
            return Err(UsageError::PayloadTooLarge);
        }
        let len = data.len() as u64;
        if len > s.send_credit || len > send_conn {
            return Err(UsageError::NoCredit);
        }
        s.send_credit -= len;
        self.send_conn -= len;
        self.frames.push(data_frame(stream, data, end));
        if end {
            self.local_ended(stream);
        }
        self.settle();
        Ok(())
    }

    /// Ends this side's direction with an empty DATA END_STREAM.
    pub fn end_stream(&mut self, stream: u32) -> Result<(), UsageError> {
        self.send_data(stream, &[], true)
    }

    /// The local app took `n` bytes of a stream's delivered data. A stream already reset or
    /// retired is ignored (its bytes were credited as discarded).
    pub fn consume(&mut self, stream: u32, n: u64) -> Result<(), UsageError> {
        if self.close_info.is_some() || n == 0 {
            return Ok(());
        }
        if self.limits.is_none() {
            return Ok(());
        }
        let Some(s) = self.streams.get_mut(&stream) else {
            return Ok(());
        };
        if n > s.held {
            return Err(UsageError::OverConsume);
        }
        s.held -= n;
        self.conn_pending += n;
        // A WebSocket owes stream credit until the relay's WS_CLOSE (it may still be finishing a
        // message).
        let owes_stream_credit = s.kind == StreamKind::Http || !s.ws_remote_closed;
        if matches!(s.state, StreamState::Open | StreamState::HalfClosedLocal) && owes_stream_credit
        {
            s.pending += n;
            self.stream_credit(stream);
        }
        let Some(s) = self.streams.get(&stream) else {
            return Ok(());
        };
        if s.state == StreamState::Closed && s.held == 0 {
            self.retire(stream);
        } else {
            self.maybe_flush_conn();
        }
        self.settle();
        Ok(())
    }

    /// Resets a stream (both directions) and credits every byte of it not yet consumed. Returns
    /// whether a RESET went out: `false` when the session is closed, the stream is not tracked, or
    /// it had already ended both ways (then its unconsumed bytes are just credited).
    pub fn reset_stream(&mut self, stream: u32, code: u16, message: &str) -> bool {
        if self.close_info.is_some() {
            return false;
        }
        let Some(state) = self.streams.get(&stream).map(|s| s.state) else {
            return false;
        };
        if state == StreamState::Closed {
            // Both directions ended but delivered bytes are left: the consumer is gone, so they
            // are discarded and credited (§3.5 rule 2). No RESET for a closed stream.
            self.retire(stream);
            self.settle();
            return false;
        }
        self.frames.push(reset_frame(stream, code, message));
        self.retire(stream);
        self.settle();
        true
    }

    /// [`Self::reset_stream`] that reports a closed session as [`UsageError::Closed`]. Resetting a
    /// stream that is already gone is not an error.
    pub fn reset(&mut self, stream: u32, code: u16, message: &str) -> Result<(), UsageError> {
        if self.close_info.is_some() {
            return Err(UsageError::Closed);
        }
        self.reset_stream(stream, code, message);
        Ok(())
    }

    /// RESET CANCEL (§3.4).
    pub fn cancel(&mut self, stream: u32) -> bool {
        self.reset_stream(stream, reset_code::CANCEL, "")
    }

    /// Sends GOAWAY: no new stream after it (later OPENs get RESET REFUSED); carries the last id
    /// this side processed.
    pub fn go_away(&mut self, code: u16, message: &str) -> Result<(), UsageError> {
        if self.close_info.is_some() {
            return Err(UsageError::Closed);
        }
        let last = self.highest_open_id;
        self.go_away_sent = Some(last);
        self.frames.push(goaway_frame(last, code, message));
        Ok(())
    }

    /// Marks the connection closed by this side (a frame-rate limit, a stale keepalive, …). No
    /// event: the caller already knows.
    pub fn close(&mut self, code: u16, reason: &str) {
        if self.close_info.is_some() {
            return;
        }
        self.close_info = Some((code, reason.to_string()));
        self.phase = Phase::Closed;
    }

    // ---- dispatch -------------------------------------------------------------------------------

    fn dispatch(&mut self, frame: Frame<'_>) {
        match frame {
            Frame::Extension { .. } => {} // unknown extension: ignored (§3.2)
            Frame::GoAway {
                last_stream_id,
                code,
                message,
            } => {
                self.go_away_received = Some(last_stream_id);
                self.events.push(Event::GoAway {
                    last_stream_id,
                    code,
                    message: sanitize_terminal_text(&message),
                });
            }
            Frame::Data { stream, end, data } => {
                if self.require_open() {
                    self.on_data(stream, data, end);
                }
            }
            Frame::Reset {
                stream,
                code,
                message,
            } => {
                if self.require_open() {
                    self.on_reset(stream, code, &message);
                }
            }
            Frame::Window { stream, increment } => {
                if self.require_open() {
                    self.on_window(stream, increment);
                }
            }
            Frame::Welcome(w) => self.on_welcome(w),
            Frame::Notice(json) => {
                if self.require_open() {
                    self.on_notice(&json);
                }
            }
            Frame::Open { stream, end, head } => {
                if self.require_open() {
                    self.on_open(stream, head, end);
                }
            }
            Frame::WsOpen { stream, head } => {
                if self.require_open() {
                    self.on_ws_open(stream, head);
                }
            }
            Frame::WsMessage {
                stream,
                binary,
                more,
                data,
            } => {
                if self.require_open() {
                    self.on_ws_message(stream, data, binary, more);
                }
            }
            Frame::WsClose {
                stream,
                code,
                reason,
            } => {
                if self.require_open() {
                    self.on_ws_close(stream, code, &reason);
                }
            }
            // HELLO, HEAD and WS_ACCEPT only travel CLI → relay.
            Frame::Hello(_) => self.fail(close_code::PROTOCOL_ERROR, "HELLO sent to the connector"),
            Frame::Head { .. } => {
                self.fail(close_code::PROTOCOL_ERROR, "HEAD sent to the connector")
            }
            Frame::WsAccept { .. } => self.fail(
                close_code::PROTOCOL_ERROR,
                "WS_ACCEPT sent to the connector",
            ),
        }
    }

    fn require_open(&mut self) -> bool {
        if self.phase == Phase::Open {
            return true;
        }
        self.fail(
            close_code::PROTOCOL_ERROR,
            "frame before the handshake completed",
        );
        false
    }

    fn is_known_id(&self, id: u32) -> bool {
        id % 2 == 1 && id <= self.highest_open_id
    }

    fn on_welcome(&mut self, w: Welcome) {
        let Some(sent) = self.hello_sent.clone() else {
            return self.fail(close_code::PROTOCOL_ERROR, "unexpected WELCOME");
        };
        let (asked_window, asked_conn) = (sent.window, sent.conn_window);
        if self.phase != Phase::Handshake {
            return self.fail(close_code::PROTOCOL_ERROR, "unexpected WELCOME");
        }
        // WELCOME may lower what HELLO asked for, never raise it (§3.5): a hostile relay must not
        // make this CLI buffer more, or accept more streams, than it chose.
        let asked = clamp_windows(asked_window, asked_conn, w.max_streams);
        if w.max_streams > self.max_streams_cap
            || u64::from(w.window) > asked.window
            || u64::from(w.conn_window) > asked.conn_window
        {
            return self.fail(
                close_code::PROTOCOL_ERROR,
                "WELCOME grants more than HELLO asked for",
            );
        }
        // ADR-052: WELCOME may only list a feature HELLO offered.
        if w.features.iter().any(|f| f == FEATURE_WS) {
            let Some(k) = sent.ws_keepalive else {
                return self.fail(
                    close_code::PROTOCOL_ERROR,
                    "WELCOME lists a feature HELLO did not offer",
                );
            };
            self.ws = true;
            self.keepalive = Some(k);
        }
        self.limits = Some(ConnectionLimits {
            max_streams: w.max_streams,
            window: w.window,
            conn_window: w.conn_window,
            max_frame: w.max_frame,
        });
        self.send_conn = u64::from(w.conn_window);
        self.recv_conn = u64::from(w.conn_window);
        self.phase = Phase::Open;
        self.events.push(Event::Welcome(w));
    }

    fn on_notice(&mut self, json: &Json) {
        let Some(notice) = parse_notice(json) else {
            return;
        };
        // Each (metric, line) once per connection, and a bounded number in all.
        let key = format!("{}:{}", notice.metric.as_str(), format_notice(&notice));
        if self.notices_seen.contains(&key) || self.notices_seen.len() >= MAX_NOTICES {
            return;
        }
        self.notices_seen.insert(key);
        self.events.push(Event::Notice(notice));
    }

    fn on_open(&mut self, id: u32, payload: &[u8], end: bool) {
        // Only the relay opens streams, on odd ids that only increase (§3.4).
        if id % 2 == 0 || id <= self.highest_open_id {
            return self.fail(
                close_code::PROTOCOL_ERROR,
                "OPEN with an even or reused stream id",
            );
        }
        self.highest_open_id = id;
        let Some(limits) = self.limits else {
            return self.fail(close_code::PROTOCOL_ERROR, "OPEN before WELCOME");
        };
        let max_streams = limits.max_streams as usize;
        if self.go_away_sent.is_some() || self.active_streams() >= max_streams {
            return self.refuse(id, reset_code::REFUSED, "refused");
        }
        // Closed streams whose request bytes the local app hasn't taken yet stay tracked, at most
        // max_streams of them: past that the oldest is dropped, so a relay can't grow this map
        // without bound. Its response is complete, so only unread request bytes are lost.
        if self.streams.len() >= 2 * max_streams {
            self.evict_lingering();
        }
        let head = match decode_request_head(payload) {
            Ok(h) => h,
            Err(f) => return self.refuse(id, f.kind.reset_code(), f.reason),
        };
        let declared = declared_content_length(&head.headers);
        if end && declared.is_some_and(|d| d != 0) {
            return self.refuse(
                id,
                reset_code::PROTOCOL_ERROR,
                "content-length with no body",
            );
        }
        let mut stream = Stream::new(u64::from(limits.window), StreamKind::Http);
        stream.remaining = declared;
        self.streams.insert(id, stream);
        let head = RequestHead {
            method: head.method,
            target: head.target,
            headers: strip_request_headers(&head.headers),
        };
        self.events.push(Event::Open {
            stream: id,
            head,
            end,
        });
        if end {
            self.remote_ended(id);
        }
    }

    fn on_data(&mut self, id: u32, data: &[u8], end: bool) {
        if !self.is_known_id(id) {
            return self.fail(
                close_code::PROTOCOL_ERROR,
                "DATA on a stream that was never opened",
            );
        }
        let len = data.len() as u64;
        if len > self.recv_conn {
            return self.fail(close_code::FLOW_CONTROL, "connection window overrun");
        }
        self.recv_conn -= len;
        let verdict = match self.streams.get_mut(&id) {
            None => DataVerdict::Late,
            Some(s) if s.state == StreamState::Closed => DataVerdict::Late,
            Some(s) => {
                if s.kind == StreamKind::Ws && s.accepted {
                    DataVerdict::Reset(reset_code::PROTOCOL_ERROR, "DATA on a WebSocket stream")
                } else if s.state == StreamState::HalfClosedRemote {
                    DataVerdict::Reset(reset_code::PROTOCOL_ERROR, "DATA after END_STREAM")
                } else if !s.remote_head {
                    DataVerdict::Reset(reset_code::PROTOCOL_ERROR, "DATA before HEAD")
                } else if len > s.recv_credit {
                    DataVerdict::Reset(reset_code::FLOW_CONTROL, "stream window overrun")
                } else {
                    // The declared content-length is the body: never more, and exactly that at
                    // END_STREAM.
                    let left = match s.remaining {
                        Some(rem) => match rem.checked_sub(len) {
                            Some(left) if !(end && left != 0) => Ok(Some(left)),
                            _ => Err(()),
                        },
                        None => Ok(None),
                    };
                    match left {
                        Err(()) => DataVerdict::Reset(
                            reset_code::PROTOCOL_ERROR,
                            "body length differs from content-length",
                        ),
                        Ok(left) => {
                            if left.is_some() {
                                s.remaining = left;
                            }
                            s.recv_credit -= len;
                            s.held += len;
                            DataVerdict::Delivered
                        }
                    }
                }
            }
        };
        match verdict {
            // Late DATA (rule 3): discarded on arrival, credited.
            DataVerdict::Late => self.release(len),
            DataVerdict::Reset(code, reason) => {
                self.conn_pending += len; // flushed by retire(), after the RESET
                self.engine_reset(id, code, reason);
            }
            DataVerdict::Delivered => {
                self.events.push(Event::Data {
                    stream: id,
                    data: data.to_vec(),
                    end,
                });
                if end {
                    self.remote_ended(id);
                }
            }
        }
    }

    fn on_reset(&mut self, id: u32, code: u16, message: &str) {
        if !self.is_known_id(id) {
            return self.fail(
                close_code::PROTOCOL_ERROR,
                "RESET on a stream that was never opened",
            );
        }
        match self.streams.get(&id) {
            None => return,
            Some(s) if s.state == StreamState::Closed => return,
            Some(_) => {}
        }
        self.events.push(Event::Reset {
            stream: id,
            code,
            message: sanitize_terminal_text(message),
            by: ResetBy::Peer,
        });
        self.retire(id);
    }

    fn on_window(&mut self, id: u32, increment: u32) {
        let increment = u64::from(increment);
        if id == 0 {
            if self.send_conn + increment > u64::from(MAX_WINDOW) {
                return self.fail(close_code::FLOW_CONTROL, "connection window above 2^31-1");
            }
            self.send_conn += increment;
            self.events.push(Event::Credit { stream: 0 });
            return;
        }
        if !self.is_known_id(id) {
            return self.fail(
                close_code::PROTOCOL_ERROR,
                "WINDOW on a stream that was never opened",
            );
        }
        let Some(s) = self.streams.get_mut(&id) else {
            return;
        };
        // Closed, or this side finished sending: the credit has no use.
        if matches!(s.state, StreamState::Closed | StreamState::HalfClosedLocal) {
            return;
        }
        if s.send_credit + increment > u64::from(MAX_WINDOW) {
            return self.engine_reset(id, reset_code::FLOW_CONTROL, "stream window above 2^31-1");
        }
        s.send_credit += increment;
        self.events.push(Event::Credit { stream: id });
    }

    /// ADR-052: the relay asks for a WebSocket to the local app. Same id rules as OPEN; its own
    /// stream cap.
    fn on_ws_open(&mut self, id: u32, payload: &[u8]) {
        if id % 2 == 0 || id <= self.highest_open_id {
            return self.fail(
                close_code::PROTOCOL_ERROR,
                "WS_OPEN with an even or reused stream id",
            );
        }
        self.highest_open_id = id;
        let Some(limits) = self.limits else {
            return self.fail(close_code::PROTOCOL_ERROR, "WS_OPEN before WELCOME");
        };
        if self.go_away_sent.is_some()
            || self.active_ws_streams() >= self.max_ws_streams_cap as usize
        {
            return self.refuse(id, reset_code::REFUSED, "refused");
        }
        if self.streams.len() >= 2 * limits.max_streams as usize + self.max_ws_streams_cap as usize
        {
            self.evict_lingering();
        }
        let head = match decode_request_head(payload) {
            Ok(h) => h,
            Err(f) => return self.refuse(id, f.kind.reset_code(), f.reason),
        };
        if head.method != "GET" {
            return self.refuse(id, reset_code::PROTOCOL_ERROR, "a WebSocket opens with GET");
        }
        let mut stream = Stream::new(u64::from(limits.window), StreamKind::Ws);
        stream.state = StreamState::HalfClosedRemote; // no request body
        self.streams.insert(id, stream);
        let head = RequestHead {
            method: head.method,
            target: head.target,
            headers: strip_websocket_handshake_headers(&strip_request_headers(&head.headers)),
        };
        self.events.push(Event::WsOpen { stream: id, head });
    }

    /// ADR-052: one WS_MESSAGE fragment. Counted against credit exactly like DATA.
    fn on_ws_message(&mut self, id: u32, data: &[u8], binary: bool, more: bool) {
        if !self.is_known_id(id) {
            return self.fail(
                close_code::PROTOCOL_ERROR,
                "WS_MESSAGE on a stream that was never opened",
            );
        }
        let len = data.len() as u64;
        if len > self.recv_conn {
            return self.fail(close_code::FLOW_CONTROL, "connection window overrun");
        }
        self.recv_conn -= len;
        let verdict = match self.streams.get_mut(&id) {
            None => WsVerdict::Late,
            Some(s) if s.state == StreamState::Closed => WsVerdict::Late,
            Some(s) => {
                if s.kind != StreamKind::Ws || !s.accepted {
                    WsVerdict::Reset(
                        reset_code::PROTOCOL_ERROR,
                        "WS_MESSAGE on a stream that is not an accepted WebSocket",
                    )
                } else if s.ws_remote_closed {
                    WsVerdict::Reset(reset_code::PROTOCOL_ERROR, "WS_MESSAGE after WS_CLOSE")
                } else if len > s.recv_credit {
                    WsVerdict::Reset(reset_code::FLOW_CONTROL, "stream window overrun")
                } else if s.ws_local_closed {
                    // This side already closed: what the peer sent before seeing it is dropped,
                    // and credited on the stream too, so a peer still finishing a message can
                    // reach its own WS_CLOSE.
                    WsVerdict::Drop
                } else if s.in_msg.is_some_and(|(b, _)| b != binary) {
                    WsVerdict::Violation(
                        ws_close_code::PROTOCOL_ERROR,
                        "message type changed between fragments",
                    )
                } else {
                    let total = s.in_msg.map_or(0, |(_, n)| n) + len;
                    if total > MAX_WS_MESSAGE as u64 {
                        WsVerdict::Violation(
                            ws_close_code::MESSAGE_TOO_BIG,
                            "message larger than 1 MiB",
                        )
                    } else {
                        s.recv_credit -= len;
                        s.held += len;
                        s.in_msg = if more { Some((binary, total)) } else { None };
                        WsVerdict::Delivered
                    }
                }
            }
        };
        match verdict {
            WsVerdict::Late => self.release(len),
            WsVerdict::Reset(code, reason) => {
                self.conn_pending += len; // flushed by retire(), after the RESET
                self.engine_reset(id, code, reason);
            }
            WsVerdict::Drop => self.drop_ws(id, len),
            WsVerdict::Violation(code, reason) => self.ws_violation(id, len, code, reason),
            WsVerdict::Delivered => self.events.push(Event::WsMessage {
                stream: id,
                data: data.to_vec(),
                binary,
                more,
            }),
        }
    }

    /// ADR-052: the peer broke a message rule. The fragment is dropped and credited, the WebSocket
    /// is closed with `code` (WS_CLOSE goes out), and the stream ends when the peer's WS_CLOSE
    /// arrives (or a RESET).
    fn ws_violation(&mut self, id: u32, len: u64, code: u16, reason: &str) {
        self.drop_ws(id, len);
        if let Some(s) = self.streams.get_mut(&id) {
            // Never already closed locally here: `on_ws_message` drops every fragment after this
            // side's WS_CLOSE.
            s.in_msg = None;
            s.ws_local_closed = true;
            s.out_msg = None;
        }
        self.frames.push(ws_close_frame(id, code, reason));
        self.events.push(Event::WsClose {
            stream: id,
            code,
            reason: reason.to_string(),
            by: WsCloseBy::Engine,
        });
        self.ws_maybe_closed(id);
    }

    /// ADR-052: a WebSocket fragment discarded on arrival: credited on the connection and on the
    /// stream.
    fn drop_ws(&mut self, id: u32, len: u64) {
        if let Some(s) = self.streams.get_mut(&id) {
            s.recv_credit -= len;
            s.pending += len;
        }
        self.stream_credit(id);
        self.release(len);
    }

    /// ADR-052: WS_CLOSE from the relay.
    fn on_ws_close(&mut self, id: u32, code: u16, reason: &str) {
        if !self.is_known_id(id) {
            return self.fail(
                close_code::PROTOCOL_ERROR,
                "WS_CLOSE on a stream that was never opened",
            );
        }
        let Some(s) = self.streams.get_mut(&id) else {
            return;
        };
        if s.state == StreamState::Closed {
            return;
        }
        if s.kind != StreamKind::Ws || !s.accepted {
            return self.engine_reset(
                id,
                reset_code::PROTOCOL_ERROR,
                "WS_CLOSE on a stream that is not an accepted WebSocket",
            );
        }
        if s.ws_remote_closed {
            return self.engine_reset(id, reset_code::PROTOCOL_ERROR, "second WS_CLOSE");
        }
        s.ws_remote_closed = true;
        s.in_msg = None;
        s.pending = 0; // no more stream credit is owed to a peer that closed
        self.events.push(Event::WsClose {
            stream: id,
            code,
            reason: sanitize_terminal_text(reason),
            by: WsCloseBy::Peer,
        });
        self.ws_maybe_closed(id);
    }

    /// Both WS_CLOSEs crossed: the stream is closed, and retired once its delivered bytes are
    /// consumed.
    fn ws_maybe_closed(&mut self, id: u32) {
        let Some(s) = self.streams.get_mut(&id) else {
            return;
        };
        if !s.ws_local_closed || !s.ws_remote_closed {
            return;
        }
        s.state = StreamState::Closed;
        if s.held == 0 {
            self.retire(id);
        }
    }

    /// Returns a stream's pending credit with WINDOW(id) once it reaches half the window (§3.5
    /// batching).
    fn stream_credit(&mut self, id: u32) {
        let Some(window) = self.limits.map(|l| u64::from(l.window)) else {
            return;
        };
        let Some(s) = self.streams.get_mut(&id) else {
            return;
        };
        if s.pending > 0 && s.pending * 2 >= window {
            // pending ≤ window ≤ 256 KiB.
            let increment = u32::try_from(s.pending).unwrap_or(MAX_WINDOW);
            self.frames.push(window_frame(id, increment));
            s.recv_credit += s.pending;
            s.pending = 0;
        }
    }

    // ---- internals ------------------------------------------------------------------------------

    fn fail(&mut self, code: u16, reason: &str) {
        self.close(code, reason);
        self.events.push(Event::Close {
            code,
            reason: reason.to_string(),
        });
    }

    fn can_send(s: &Stream) -> bool {
        if s.kind == StreamKind::Ws && s.accepted {
            return !s.ws_local_closed && s.state != StreamState::Closed;
        }
        s.local_head && matches!(s.state, StreamState::Open | StreamState::HalfClosedRemote)
    }

    fn remote_ended(&mut self, id: u32) {
        let Some(s) = self.streams.get_mut(&id) else {
            return;
        };
        s.state = if s.state == StreamState::HalfClosedLocal {
            StreamState::Closed
        } else {
            StreamState::HalfClosedRemote
        };
        s.pending = 0; // no more stream credit is owed to a peer that finished sending
        if s.state == StreamState::Closed && s.held == 0 {
            self.retire(id);
        }
    }

    fn local_ended(&mut self, id: u32) {
        let Some(s) = self.streams.get_mut(&id) else {
            return;
        };
        s.state = if s.state == StreamState::HalfClosedRemote {
            StreamState::Closed
        } else {
            StreamState::HalfClosedLocal
        };
        if s.state == StreamState::Closed && s.held == 0 {
            self.retire(id);
        }
    }

    /// A stream the engine itself resets because the peer broke a rule on it.
    fn engine_reset(&mut self, id: u32, code: u16, reason: &str) {
        self.frames.push(reset_frame(id, code, reason));
        self.events.push(Event::Reset {
            stream: id,
            code,
            message: reason.to_string(),
            by: ResetBy::Engine,
        });
        self.retire(id);
    }

    /// RESET for an OPEN that never became a stream; its request DATA is then late and credited.
    fn refuse(&mut self, id: u32, code: u16, reason: &str) {
        self.frames.push(reset_frame(id, code, reason));
        self.events.push(Event::Reset {
            stream: id,
            code,
            message: reason.to_string(),
            by: ResetBy::Engine,
        });
    }

    /// Drops the oldest closed stream (credited, no frame: the peer already closed it too).
    fn evict_lingering(&mut self) {
        let oldest = self
            .streams
            .iter()
            .find(|(_, s)| s.state == StreamState::Closed)
            .map(|(id, _)| *id);
        if let Some(id) = oldest {
            self.events.push(Event::Reset {
                stream: id,
                code: reset_code::STREAM_CLOSED,
                message: String::new(),
                by: ResetBy::Engine,
            });
            self.retire(id);
        }
    }

    /// Removes a stream: whatever it still holds is discarded and credited, then flushed in full.
    fn retire(&mut self, id: u32) {
        if let Some(s) = self.streams.remove(&id) {
            self.conn_pending += s.held;
        }
        self.flush_conn();
        if self.streams.is_empty() {
            self.events.push(Event::Quiescent);
        }
    }

    /// Credits discarded bytes (rule 2 or 3).
    fn release(&mut self, n: u64) {
        self.conn_pending += n;
        self.maybe_flush_conn();
    }

    fn maybe_flush_conn(&mut self) {
        if let Some(l) = self.limits {
            if self.conn_pending * 2 >= u64::from(l.conn_window) {
                self.flush_conn();
            }
        }
    }

    fn flush_conn(&mut self) {
        if self.conn_pending == 0 {
            return;
        }
        // conn_pending ≤ conn_window ≤ 2^28 by the invariant.
        let increment = u32::try_from(self.conn_pending).unwrap_or(MAX_WINDOW);
        self.frames.push(window_frame(0, increment));
        self.recv_conn += u64::from(increment);
        self.conn_pending -= u64::from(increment);
    }

    /// Quiescence: with no stream left, no connection credit stays pending.
    fn settle(&mut self) {
        if self.phase == Phase::Open && self.streams.is_empty() {
            self.flush_conn();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::constants::frame_type;
    use crate::protocol::frame::{encode_data, encode_open, encode_welcome, raw_frame};
    use crate::protocol::head::encode_request_head;

    fn established(max_streams: u32, window: u32, conn_window: u32) -> ConnectorSession {
        let mut s = ConnectorSession::default();
        s.hello(HelloFields {
            cli: "t".into(),
            os: "t".into(),
            features: vec![],
            window: None,
            conn_window: None,
            keepalive: None,
        })
        .unwrap();
        let w = encode_welcome(&Welcome {
            connector_id: "tc".into(),
            site_url: "https://x".into(),
            max_streams,
            window,
            conn_window,
            max_frame: 65_536,
            ping_seconds: 30,
            max_frames_per_sec: 2_000,
            features: vec![],
            deprecated: false,
            latest_version: None,
            minimum_version: None,
        })
        .unwrap();
        s.receive(&w);
        assert!(s.closed().is_none());
        s.take_frames();
        s.take_events();
        s
    }

    fn open(id: u32, content_length: Option<&str>, end: bool) -> Vec<u8> {
        let headers = content_length
            .map(|c| vec![(b"content-length".to_vec(), c.as_bytes().to_vec())])
            .unwrap_or_default();
        let head = encode_request_head(&RequestHead {
            method: "POST".into(),
            target: "/".into(),
            headers,
        })
        .unwrap();
        encode_open(id, &head, end).unwrap()
    }

    fn invariant(s: &ConnectorSession) {
        let l = s.limits().unwrap();
        assert_eq!(
            s.conn_recv_credit() + s.conn_held() + s.conn_pending_credit(),
            u64::from(l.conn_window)
        );
    }

    #[test]
    fn hostile_window_increments_never_overflow() {
        let mut s = established(16, 262_144, 4_194_304);
        s.receive(&window_frame(0, MAX_WINDOW));
        assert_eq!(s.closed().map(|c| c.0), Some(close_code::FLOW_CONTROL));
        let mut s = established(16, 262_144, 4_194_304);
        s.receive(&open(1, None, false));
        s.send_head(
            1,
            ResponseHead {
                status: 200,
                headers: vec![],
            },
            false,
        )
        .unwrap();
        s.take_frames();
        s.take_events();
        s.receive(&window_frame(1, MAX_WINDOW));
        let frames = s.take_frames();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0][0], frame_type::RESET);
        assert!(s.closed().is_none());
        invariant(&s);
    }

    #[test]
    fn huge_content_length_never_overflows() {
        let mut s = established(16, 262_144, 4_194_304);
        s.receive(&open(1, Some("9999999999999999"), false));
        s.receive(&encode_data(1, &[0; 10], true).unwrap());
        let events = s.take_events();
        assert!(matches!(
            events.last(),
            Some(Event::Quiescent) | Some(Event::Reset { .. })
        ));
        assert!(s.closed().is_none());
        invariant(&s);
    }

    fn xorshift(seed: u64) -> impl FnMut() -> u64 {
        let mut x = seed;
        move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        }
    }

    #[test]
    fn random_bytes_never_panic() {
        let mut next = xorshift(0x9e37_79b9_7f4a_7c15);
        for round in 0..2_000 {
            let mut s = match round % 3 {
                0 => established(4, 65_536, 131_072),
                1 => established_ws(4),
                _ => ConnectorSession::default(),
            };
            for _ in 0..20 {
                let len = (next() % 64) as usize;
                let mut msg: Vec<u8> = (0..len).map(|_| next() as u8).collect();
                // Mostly valid headers, so the payload parsers see the garbage too.
                if msg.len() >= 8 && next() % 4 != 0 {
                    msg[0] = [
                        0x01, 0x02, 0x03, 0x04, 0x10, 0x11, 0x12, 0x13, 0x14, 0x30, 0x31, 0x32,
                        0x33,
                    ][next() as usize % 13];
                    msg[1] &= 7;
                    msg[2] &= 0x7f;
                    msg[6] = 0;
                    msg[7] = 0;
                }
                s.receive(&msg);
            }
            s.take_frames();
            s.take_events();
        }
    }

    #[test]
    fn hostile_input_storm_keeps_the_invariant() {
        // A deterministic pseudo-random walk over valid-ish frames from a hostile relay. A
        // session the relay got closed is replaced, so the walk keeps exercising open sessions.
        let mut next = xorshift(0x2545_f491_4f6c_dd1d);
        let mut s = established(4, 65_536, 131_072);
        let mut id = 1u32;
        let (mut open_steps, mut closes) = (0usize, 0usize);
        for _ in 0..20_000 {
            if s.closed().is_some() {
                closes += 1;
                s = established(4, 65_536, 131_072);
                id = 1;
            }
            open_steps += 1;
            let r = next();
            // Mostly ids the relay opened (DATA on any other id closes, legitimately).
            let stream = if r & 0xff != 0 && id > 1 {
                ((r >> 8) as u32 % (id - 1)) | 1
            } else {
                ((r >> 8) as u32 % (id + 2)) | 1
            };
            match r % 10 {
                0 => {
                    s.receive(&open(
                        id,
                        if r & 0x100 != 0 { Some("100") } else { None },
                        r & 0x200 != 0,
                    ));
                    id += 2;
                }
                1 | 2 | 9 => {
                    let len = (next() % 16_000) as usize;
                    s.receive(&raw_frame(
                        frame_type::DATA,
                        (r >> 20) as u8 & 1,
                        stream,
                        &vec![7; len],
                    ));
                }
                3 => s.receive(&reset_frame(stream, (r >> 16) as u16, "x\u{1b}[2J")),
                4 => s.receive(&window_frame(stream, (next() % 70_000) as u32 + 1)),
                5 | 8 => {
                    let held = s.stream_info(stream).map_or(0, |i| i.held);
                    let n = if r & 0x20 != 0 {
                        held
                    } else {
                        held / 2 + (r & 1)
                    };
                    s.consume(stream, n).ok();
                }
                6 => {
                    s.send_head(
                        stream,
                        ResponseHead {
                            status: 200,
                            headers: vec![],
                        },
                        r & 0x10 != 0,
                    )
                    .ok();
                }
                7 => {
                    let n = s.send_window(stream).min(5_000) as usize;
                    s.send_data(stream, &vec![1; n], r & 0x10 != 0).ok();
                }
                _ => {
                    if r & 0x40 != 0 {
                        s.reset_stream(stream, reset_code::CANCEL, "");
                    }
                }
            }
            s.take_frames();
            s.take_events();
            if s.closed().is_none() {
                invariant(&s);
                assert!(s.conn_send_credit() <= u64::from(MAX_WINDOW));
                assert!(s.streams.len() <= 8);
            }
        }
        // The walk must mostly run on open sessions to mean anything.
        assert!(
            closes < open_steps / 10,
            "{closes} closes in {open_steps} steps"
        );
    }

    #[test]
    fn notices_dedupe_and_cap_at_16() {
        let mut s = established(16, 262_144, 4_194_304);
        let notice = |pct: u32| {
            raw_frame(
                frame_type::NOTICE,
                0,
                0,
                format!(r#"{{"kind":"quota","metric":"awake","pct":{pct}}}"#).as_bytes(),
            )
        };
        s.receive(&notice(1));
        s.receive(&notice(1));
        // 1.5 shows as "1 %": the same line, so shown once.
        s.receive(&raw_frame(
            frame_type::NOTICE,
            0,
            0,
            br#"{"kind":"quota","metric":"awake","pct":1.5}"#,
        ));
        assert_eq!(s.take_events().len(), 1);
        for pct in 2..40 {
            s.receive(&notice(pct));
        }
        let shown: Vec<String> = s
            .take_events()
            .iter()
            .map(|e| match e {
                Event::Notice(n) => format_notice(n),
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(shown.len(), 15);
        assert_eq!(shown[14], "16 % of this month's tunnel awake time used");
        assert!(s.closed().is_none());
    }

    #[test]
    fn usage_errors_change_nothing() {
        let mut s = ConnectorSession::new(64);
        assert_eq!(
            s.send_data(1, b"x", false),
            Err(UsageError::StreamNotWritable)
        );
        assert_eq!(s.max_send_payload(), 0);
        assert_eq!(s.send_window(1), 0);
        assert_eq!(s.consume(1, 5), Ok(()));
        let bad = HelloFields {
            cli: "a b".into(),
            os: "x".into(),
            features: vec![],
            window: None,
            conn_window: None,
            keepalive: None,
        };
        assert_eq!(s.hello(bad), Err(UsageError::InvalidArgument));
        assert!(s.take_frames().is_empty());
        s.close(1000, "bye");
        assert_eq!(s.go_away(0, ""), Err(UsageError::Closed));
        assert_eq!(s.reset(1, 5, ""), Err(UsageError::Closed));
        assert!(!s.cancel(1));
        assert!(s.take_events().is_empty());
    }

    // ---- ADR-052: feature `ws` ----------------------------------------------------------------

    const KA: &str = "AAAAAAAAAAAAAAAAAAAAAA";

    fn established_ws(ws_cap: u32) -> ConnectorSession {
        let mut s = ConnectorSession::with_caps(64, ws_cap);
        s.hello(HelloFields {
            cli: "t".into(),
            os: "t".into(),
            features: vec!["ws".into()],
            window: None,
            conn_window: None,
            keepalive: Some(KA.into()),
        })
        .unwrap();
        let w = encode_welcome(&Welcome {
            connector_id: "tc".into(),
            site_url: "https://x".into(),
            max_streams: 16,
            window: 262_144,
            conn_window: 4_194_304,
            max_frame: 65_536,
            ping_seconds: 30,
            max_frames_per_sec: 2_000,
            features: vec!["ws".into()],
            deprecated: false,
            latest_version: None,
            minimum_version: None,
        })
        .unwrap();
        s.receive(&w);
        assert!(s.closed().is_none());
        assert!(s.ws_negotiated());
        s.take_frames();
        s.take_events();
        s
    }

    fn ws_open(id: u32) -> Vec<u8> {
        let head = encode_request_head(&RequestHead {
            method: "GET".into(),
            target: "/socket".into(),
            headers: vec![],
        })
        .unwrap();
        raw_frame(frame_type::WS_OPEN, 0, id, &head)
    }

    fn accepted(id: u32) -> ConnectorSession {
        let mut s = established_ws(128);
        s.receive(&ws_open(id));
        s.accept_websocket(id, None).unwrap();
        s.take_frames();
        s.take_events();
        s
    }

    #[test]
    fn hello_with_ws_needs_a_keepalive_token() {
        let mut s = ConnectorSession::default();
        let mut f = HelloFields {
            cli: "t".into(),
            os: "t".into(),
            features: vec!["ws".into()],
            window: None,
            conn_window: None,
            keepalive: None,
        };
        assert_eq!(s.hello(f.clone()), Err(UsageError::InvalidArgument));
        f.keepalive = Some("not-22-chars".into());
        assert_eq!(s.hello(f.clone()), Err(UsageError::InvalidArgument));
        assert!(s.take_frames().is_empty());
        f.keepalive = Some(KA.into());
        assert_eq!(s.hello(f), Ok(()));
        assert_eq!(s.keepalive_text(), "ping"); // not negotiated yet
    }

    #[test]
    fn keepalive_switches_with_ws() {
        let s = established_ws(128);
        assert_eq!(s.keepalive_text(), format!("ka:{KA}"));
        assert!(s.is_keepalive_answer(&format!("ka-ok:{KA}")));
        assert!(s.is_keepalive_answer("pong"));
        assert!(!s.is_keepalive_answer("ka-ok:BBBBBBBBBBBBBBBBBBBBBB"));
        let mut s = established(16, 262_144, 4_194_304);
        assert_eq!(s.keepalive_text(), "ping");
        s.receive_text(&format!("ka-ok:{KA}"));
        assert_eq!(s.closed().map(|c| c.0), Some(close_code::PROTOCOL_ERROR));
    }

    #[test]
    fn ws_frames_without_the_feature_close_4000() {
        let mut s = established(16, 262_144, 4_194_304);
        s.receive(&ws_open(1));
        assert_eq!(s.closed().map(|c| c.0), Some(close_code::PROTOCOL_ERROR));
    }

    #[test]
    fn ws_streams_have_their_own_cap() {
        let mut s = established_ws(2);
        s.receive(&ws_open(1));
        s.receive(&ws_open(3));
        s.receive(&ws_open(5));
        assert_eq!(s.active_ws_streams(), 2);
        assert_eq!(s.active_streams(), 0);
        let frames = s.take_frames();
        assert_eq!(frames.len(), 1);
        assert_eq!(&frames[0][..2], &[frame_type::RESET, 0]);
        assert_eq!(&frames[0][8..10], &reset_code::REFUSED.to_be_bytes());
        // HTTP streams still open: WebSocket streams never count toward max_streams.
        s.receive(&open(7, None, true));
        assert_eq!(s.active_streams(), 1);
        assert!(s.take_frames().is_empty());
        // After GOAWAY, a WS_OPEN is refused too.
        s.go_away(0, "").unwrap();
        s.take_frames();
        s.receive(&ws_open(9));
        let frames = s.take_frames();
        assert_eq!(frames[0][0], frame_type::RESET);
        assert!(s.closed().is_none());
    }

    #[test]
    fn credit_after_local_close() {
        // The connector side of the relay vector `ws-credit-after-local-close`.
        let mut s = accepted(1);
        assert_eq!(s.close_websocket(1, 1001, ""), Ok(true));
        assert_eq!(s.close_websocket(1, 1001, ""), Ok(false));
        assert_eq!(s.take_frames()[0][0], frame_type::WS_CLOSE);
        let big = ws_message_frame(1, &[b'a'; 65_536], true, true);
        s.receive(&big);
        assert!(s.take_frames().is_empty());
        s.receive(&big);
        // Half the stream window dropped: the stream WINDOW goes out, so the peer can finish.
        assert_eq!(s.take_frames(), vec![window_frame(1, 131_072)]);
        assert!(s.take_events().is_empty());
        assert_eq!(s.conn_pending_credit(), 131_072);
        assert_eq!(s.stream_info(1).unwrap().recv_credit, 262_144);
        invariant(&s);
        s.receive(&ws_message_frame(1, b"a", true, false));
        s.receive(&ws_close_frame(1, 1000, ""));
        assert_eq!(s.take_frames(), vec![window_frame(0, 131_073)]);
        let events = s.take_events();
        assert!(matches!(
            events[..],
            [
                Event::WsClose {
                    code: 1000,
                    by: WsCloseBy::Peer,
                    ..
                },
                Event::Quiescent
            ]
        ));
        assert!(s.is_quiescent());
    }

    #[test]
    fn fragment_type_change_closes_1002() {
        let mut s = accepted(1);
        s.receive(&ws_message_frame(1, b"aa", false, true));
        s.receive(&ws_message_frame(1, b"aa", true, false));
        let frames = s.take_frames();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0][0], frame_type::WS_CLOSE);
        assert_eq!(&frames[0][8..10], &1002u16.to_be_bytes());
        let events = s.take_events();
        assert!(matches!(
            events[1],
            Event::WsClose {
                code: 1002,
                by: WsCloseBy::Engine,
                ..
            }
        ));
        // The delivered fragment is still held until consumed; the dropped one is credited.
        assert_eq!(s.conn_held(), 2);
        assert_eq!(
            s.send_ws_message(1, b"x", false, false),
            Err(UsageError::StreamNotWritable)
        );
        s.receive(&ws_close_frame(1, 1002, ""));
        assert!(!s.is_quiescent()); // 2 bytes held
        s.consume(1, 2).unwrap();
        assert!(s.is_quiescent());
        assert_eq!(s.conn_uncredited(), 0);
    }

    #[test]
    fn ws_rules_reset_the_stream() {
        // DATA on an accepted WebSocket.
        let mut s = accepted(1);
        s.receive(&data_frame(1, b"abc", false));
        assert_eq!(s.take_frames()[0][0], frame_type::RESET);
        assert!(s.is_quiescent());
        invariant(&s);
        // A message after the peer's WS_CLOSE, then a second WS_CLOSE on another stream.
        let mut s = accepted(1);
        s.receive(&ws_close_frame(1, 1000, ""));
        s.receive(&ws_message_frame(1, b"a", false, false));
        assert_eq!(s.take_frames()[0][0], frame_type::RESET);
        invariant(&s);
        // WS_MESSAGE and WS_CLOSE before WS_ACCEPT.
        let mut s = established_ws(128);
        s.receive(&ws_open(1));
        s.receive(&ws_message_frame(1, b"a", false, false));
        assert_eq!(s.take_frames()[0][0], frame_type::RESET);
        s.receive(&ws_open(3));
        s.receive(&ws_close_frame(3, 1000, ""));
        assert_eq!(s.take_frames()[0][0], frame_type::RESET);
        assert!(s.closed().is_none());
        invariant(&s);
        // WS_ACCEPT from the relay closes the connection.
        s.receive(&raw_frame(frame_type::WS_ACCEPT, 0, 3, &[0, 101, 0, 0]));
        assert_eq!(s.closed().map(|c| c.0), Some(close_code::PROTOCOL_ERROR));
    }

    #[test]
    fn send_ws_message_rules() {
        let mut s = accepted(1);
        assert_eq!(
            s.send_ws_message(1, &vec![0; 65_537], true, true),
            Err(UsageError::PayloadTooLarge)
        );
        s.send_ws_message(1, b"a", true, true).unwrap();
        assert_eq!(
            s.send_ws_message(1, b"a", false, false),
            Err(UsageError::WsMessageType)
        );
        assert_eq!(
            s.send_data(1, b"a", false),
            Err(UsageError::StreamNotWritable)
        );
        // 1 MiB per message: 15 more full fragments fit (minus the first byte), the 16th not.
        let mut sent = 1usize;
        while sent + 65_536 <= MAX_WS_MESSAGE {
            // Keep credit flowing: the relay returns it.
            s.receive(&window_frame(1, 65_536));
            s.receive(&window_frame(0, 65_536));
            s.send_ws_message(1, &vec![0; 65_536], true, true).unwrap();
            sent += 65_536;
        }
        s.receive(&window_frame(1, 65_536));
        assert_eq!(
            s.send_ws_message(1, &vec![0; 65_536], true, true),
            Err(UsageError::MessageTooLarge)
        );
        s.send_ws_message(1, &vec![0; MAX_WS_MESSAGE - sent], true, false)
            .unwrap();
        assert_eq!(
            s.close_websocket(1, 1005, ""),
            Err(UsageError::InvalidArgument)
        );
        assert_eq!(s.close_websocket(1, 4321, "bye"), Ok(true));
        assert_eq!(
            s.send_ws_message(1, b"", true, false),
            Err(UsageError::StreamNotWritable)
        );
        // Not accepted yet: no WS_CLOSE (reset it instead).
        s.receive(&ws_open(3));
        assert_eq!(
            s.close_websocket(3, 1000, ""),
            Err(UsageError::StreamNotWritable)
        );
        assert_eq!(
            s.accept_websocket(3, Some("a b")),
            Err(SendHeadError::Head(HeadError::Protocol))
        );
        assert_eq!(s.accept_websocket(3, Some("chat")), Ok(()));
        assert_eq!(
            s.accept_websocket(3, None),
            Err(SendHeadError::Usage(UsageError::StreamNotWritable))
        );
    }

    #[test]
    fn hostile_ws_storm_keeps_the_invariant() {
        // A pseudo-random walk over WebSocket frames from a hostile relay, with the local side
        // consuming, sending and closing at random.
        let mut next = xorshift(0x0bad_cafe_dead_beef);
        let mut s = established_ws(4);
        let mut id = 1u32;
        let (mut steps, mut closes) = (0usize, 0usize);
        for _ in 0..30_000 {
            if s.closed().is_some() {
                closes += 1;
                s = established_ws(4);
                id = 1;
            }
            steps += 1;
            let r = next();
            let stream = if id > 1 {
                ((r >> 8) as u32 % (id - 1)) | 1
            } else {
                1
            };
            match r % 12 {
                0 => {
                    s.receive(&ws_open(id));
                    id += 2;
                }
                1 => {
                    s.accept_websocket(stream, None).ok();
                }
                2..=4 => {
                    let len = (next() % 70_000) as usize;
                    let len = len.min(MAX_PAYLOAD);
                    s.receive(&ws_message_frame(
                        stream,
                        &vec![7; len],
                        r & 0x100 != 0,
                        r & 0x200 != 0,
                    ));
                }
                5 => s.receive(&ws_close_frame(stream, 1000, "")),
                6 => s.receive(&window_frame(stream, (next() % 70_000) as u32 + 1)),
                7 => s.receive(&window_frame(0, (next() % 70_000) as u32 + 1)),
                8 => {
                    let held = s.stream_info(stream).map_or(0, |i| i.held);
                    s.consume(stream, if r & 0x20 != 0 { held } else { held / 2 })
                        .ok();
                }
                9 => {
                    let n = s.send_window(stream).min(5_000) as usize;
                    s.send_ws_message(stream, &vec![1; n], r & 0x10 != 0, r & 0x40 != 0)
                        .ok();
                }
                10 => {
                    s.close_websocket(stream, 1000, "").ok();
                }
                _ => {
                    if r & 0x40 != 0 {
                        s.reset_stream(stream, reset_code::CANCEL, "");
                    } else {
                        s.receive(&reset_frame(stream, reset_code::CANCEL, ""));
                    }
                }
            }
            s.take_frames();
            s.take_events();
            if s.closed().is_none() {
                invariant(&s);
                assert!(s.conn_send_credit() <= u64::from(MAX_WINDOW));
                assert!(s.streams.len() <= 2 * 16 + 4);
                for st in s.streams.values() {
                    assert!(st.in_msg.is_none_or(|(_, n)| n <= MAX_WS_MESSAGE as u64));
                    assert!(st.recv_credit <= 262_144);
                }
            }
        }
        assert!(closes < steps / 10, "{closes} closes in {steps} steps");
    }

    #[test]
    fn stream_state_reports_skipped_ids_as_closed() {
        let mut s = established(16, 262_144, 4_194_304);
        s.receive(&open(5, None, false));
        assert_eq!(s.stream_state(5), StreamState::Open);
        assert_eq!(s.stream_state(3), StreamState::Closed);
        assert_eq!(s.stream_state(7), StreamState::Idle);
        assert_eq!(s.stream_state(4), StreamState::Idle);
        assert!(s.stream_info(3).is_none());
    }
}
