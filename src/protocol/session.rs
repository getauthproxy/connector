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

use super::codes::{close_code, reset_code};
use super::constants::{
    conn_window_for, DEFAULT_MAX_STREAMS_CAP, MAX_PAYLOAD, MAX_WINDOW, MIN_WINDOW, PONG_TEXT,
    PROTOCOL_VERSION, STREAM_WINDOW,
};
use super::frame::{
    data_frame, decode_frame, encode_hello, goaway_frame, head_frame, reset_frame, window_frame,
    Frame, Hello, Welcome,
};
use super::head::{
    declared_content_length, decode_request_head, encode_response_head, lowercase_names,
    strip_request_headers, HeadError, RequestHead, ResponseHead,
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
}

/// Distinct NOTICEs a connection shows; more are dropped (a hostile relay can't flood the terminal).
const MAX_NOTICES: usize = 16;

/// What `on_data` decided while it held the stream borrowed.
enum DataVerdict {
    Late,
    Reset(u16, &'static str),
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
    /// The windows HELLO asked for, once it went out.
    hello_sent: Option<(Option<u32>, Option<u32>)>,
    highest_open_id: u32,
    max_streams_cap: u32,
    notices_seen: HashSet<String>,
}

impl Default for ConnectorSession {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_STREAMS_CAP)
    }
}

impl ConnectorSession {
    /// `max_streams_cap`: the most streams this CLI accepts, whatever WELCOME says (the top tier,
    /// 64, by default). Clamped to 1…1024.
    pub fn new(max_streams_cap: u32) -> Self {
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
            notices_seen: HashSet::new(),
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

    /// Streams that are not closed (the ones `max_streams` counts).
    pub fn active_streams(&self) -> usize {
        self.streams
            .values()
            .filter(|s| s.state != StreamState::Closed)
            .count()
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
        match decode_frame(msg) {
            Err(e) => {
                self.fail(e.close, e.reason);
                return;
            }
            Ok(frame) => self.dispatch(frame),
        }
        self.settle();
    }

    /// One text WebSocket message: only the keepalive answer (§3.6).
    pub fn receive_text(&mut self, text: &str) {
        if self.close_info.is_some() {
            return;
        }
        if text == PONG_TEXT {
            self.events.push(Event::Pong);
        } else {
            self.fail(close_code::PROTOCOL_ERROR, "unexpected text message");
        }
    }

    // ---- local operations -----------------------------------------------------------------------

    /// Sends HELLO (§3.7).
    pub fn hello(&mut self, f: HelloFields) -> Result<(), UsageError> {
        if self.close_info.is_some() {
            return Err(UsageError::Closed);
        }
        if self.hello_sent.is_some() {
            return Err(UsageError::WrongPhase);
        }
        let hello = Hello {
            v: PROTOCOL_VERSION,
            cli: f.cli,
            os: f.os,
            features: f.features,
            window: f.window,
            conn_window: f.conn_window,
        };
        let frame = encode_hello(&hello).map_err(|_| UsageError::InvalidArgument)?;
        self.frames.push(frame);
        self.hello_sent = Some((f.window, f.conn_window));
        Ok(())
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
        let Some(window) = self.limits.map(|l| u64::from(l.window)) else {
            return Ok(());
        };
        let Some(s) = self.streams.get_mut(&stream) else {
            return Ok(());
        };
        if n > s.held {
            return Err(UsageError::OverConsume);
        }
        s.held -= n;
        self.conn_pending += n;
        if matches!(s.state, StreamState::Open | StreamState::HalfClosedLocal) {
            s.pending += n;
            if s.pending * 2 >= window {
                // pending ≤ window ≤ 256 KiB.
                let increment = u32::try_from(s.pending).unwrap_or(MAX_WINDOW);
                self.frames.push(window_frame(stream, increment));
                s.recv_credit += s.pending;
                s.pending = 0;
            }
        }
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
            // HELLO and HEAD only travel CLI → relay.
            Frame::Hello(_) => self.fail(close_code::PROTOCOL_ERROR, "HELLO sent to the connector"),
            Frame::Head { .. } => {
                self.fail(close_code::PROTOCOL_ERROR, "HEAD sent to the connector")
            }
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
        let Some((asked_window, asked_conn)) = self.hello_sent else {
            return self.fail(close_code::PROTOCOL_ERROR, "unexpected WELCOME");
        };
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
        let window = u64::from(limits.window);
        self.streams.insert(
            id,
            Stream {
                state: StreamState::Open,
                recv_credit: window,
                held: 0,
                pending: 0,
                send_credit: window,
                remote_head: true,
                local_head: false,
                remaining: declared,
            },
        );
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
                if s.state == StreamState::HalfClosedRemote {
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

    // ---- internals ------------------------------------------------------------------------------

    fn fail(&mut self, code: u16, reason: &str) {
        self.close(code, reason);
        self.events.push(Event::Close {
            code,
            reason: reason.to_string(),
        });
    }

    fn can_send(s: &Stream) -> bool {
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
            let mut s = if round % 2 == 0 {
                established(4, 65_536, 131_072)
            } else {
                ConnectorSession::default()
            };
            for _ in 0..20 {
                let len = (next() % 64) as usize;
                let mut msg: Vec<u8> = (0..len).map(|_| next() as u8).collect();
                // Mostly valid headers, so the payload parsers see the garbage too.
                if msg.len() >= 8 && next() % 4 != 0 {
                    msg[0] =
                        [0x01, 0x02, 0x03, 0x04, 0x10, 0x11, 0x12, 0x13, 0x14][next() as usize % 9];
                    msg[1] &= 1;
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
        };
        assert_eq!(s.hello(bad), Err(UsageError::InvalidArgument));
        assert!(s.take_frames().is_empty());
        s.close(1000, "bye");
        assert_eq!(s.go_away(0, ""), Err(UsageError::Closed));
        assert_eq!(s.reset(1, 5, ""), Err(UsageError::Closed));
        assert!(!s.cancel(1));
        assert!(s.take_events().is_empty());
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
