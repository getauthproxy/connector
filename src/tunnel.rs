//! One relay connection: the protocol engine on a session thread, a reader thread for the
//! WebSocket, and one worker per stream for the local leg (ADR-040 §3.4–3.8).
//!
//! ```text
//!   relay ──ws──▶ reader thread ──Input::Ws──▶ ┌────────────────┐ ──frames──▶ ws writer ──▶ relay
//!                                              │ session thread │
//!   stream worker ──Input::Head/Data/Failed──▶ │ (the engine)   │ ──Body──▶ upload thread ──▶ app
//!   upload thread ──Input::Consumed──────────▶ └────────────────┘
//! ```
//!
//! - The session thread owns the sans-IO [`ConnectorSession`] and the WebSocket writer; every
//!   input is one message on one channel, so the engine never needs a lock.
//! - Flow control both ways: request bytes are credited back only once written to the local
//!   socket (`Consumed`), and a worker stops reading the app once one stream window of response
//!   bytes waits for credit ([`Budget`]), so TCP pushes back on the app (§3.5).
//! - Each `read()` of the app is forwarded at once (no coalescing timer): SSE and token streams
//!   flow as written (§3.8).
//! - WebSockets (ADR-052, feature `ws`): a WS_OPEN gets a worker that does the handshake with the
//!   app; after its 101 the worker pumps frames both ways ([`crate::wsleg`]) under the same
//!   credit rules, and a refusal goes back as an ordinary HTTP response.

use crate::config;
use crate::http1::{self, BodyKind, ReadError, RequestFraming, ResponseReader, Target};
use crate::log;
use crate::mcp::screen::{self, Screened};
use crate::mcp::{self, Bridge};
use crate::net::{self, Closer};
use crate::protocol::{
    self, format_notice, forwardable_ws_close_code, reset_code, ws_close_code, ConnectorSession,
    Event, Header, HelloFields, RequestHead, ResponseHead, SendHeadError, Welcome, WsCloseBy,
    FEATURE_WS,
};
use crate::ws::{self, Message, WsReader, WsWriter};
use crate::wsleg::{self, ClosedBy, Down, UpEvent};
use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, SystemTime};

/// The per-stream window (§3.5): at most this many response bytes wait for credit per stream.
const STREAM_BUFFER: usize = 256 * 1024;
/// What HELLO asks for. Requests, not grants: WELCOME says what applies (§3.5).
const HELLO_WINDOW: u32 = 256 * 1024;
const HELLO_CONN_WINDOW: u32 = 16 * 1024 * 1024;
/// Time to WELCOME after the upgrade.
const WELCOME_TIMEOUT: Duration = Duration::from_secs(15);
/// Local connect, and time to the app's response head (the relay gives up at 120 s, §3.11).
const LOCAL_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const LOCAL_HEAD_TIMEOUT: Duration = Duration::from_secs(120);
/// Graceful shutdown: streams in flight get this long after GOAWAY(0) (§3.9).
const SHUTDOWN_GRACE: Duration = Duration::from_secs(10);

/// At teardown, how long an open WebSocket's worker has to send the app its close frame before
/// the app's socket is closed (an app that doesn't read would block that write forever).
const WS_TEARDOWN_GRACE: Duration = Duration::from_secs(2);

/// `--mcp`: how often a response stream looks whether its client left or the connector stops.
const MCP_POLL: Duration = Duration::from_secs(1);
/// `--mcp`: a comment on a stream quiet for this long, well under the relay's 15 idle minutes.
const MCP_KEEPALIVE: Duration = Duration::from_secs(30);

/// How the `Host` header reaches the local app (§3.8).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum HostMode {
    /// The app sees its own local address: `Host` always, and on a request with the site's own `Origin` also
    /// `Origin`, `X-Forwarded-Host` and the site's `Referer`. Page loads keep the public host in
    /// `X-Forwarded-Host`, and `X-Forwarded-Proto` is always `https`.
    Rewrite,
    /// Keep the public host and origin.
    Preserve,
}

/// Where requests go.
#[derive(Debug, Clone)]
pub enum Local {
    /// The `--to` origin, over HTTP/1.1.
    Http(Target),
    /// `--to` with `--mcp`: the same, for an MCP server ([`screen`]).
    McpHttp(Target, mcp::LargeBodies),
    /// `--mcp`: the owner's program, in this process ([`crate::mcp`]).
    Mcp(Arc<Bridge>),
}

impl std::fmt::Display for Local {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Local::Http(t) => write!(f, "{}", t.origin()),
            Local::McpHttp(t, _) => write!(f, "{} (MCP)", t.origin()),
            Local::Mcp(b) => write!(f, "{} (MCP over stdio)", b.name()),
        }
    }
}

#[derive(Debug, Clone)]
pub struct RunConfig {
    pub local: Local,
    pub host_mode: HostMode,
    pub local_insecure_tls: bool,
    pub access_log: bool,
    pub max_streams: u32,
    /// The app's name in the log, when this connector serves several.
    pub label: Option<String>,
    /// The hints about this app that are shown once.
    pub shown: Arc<Shown>,
}

/// One hint of each kind per app, not per request.
#[derive(Debug, Default)]
pub struct Shown {
    cookie: AtomicBool,
    head: AtomicBool,
    form: AtomicBool,
}

/// Shared with the Ctrl-C handler: asks the current connection to shut down gracefully.
#[derive(Default)]
pub struct Control {
    stop: AtomicBool,
    current: Mutex<Option<Sender<Input>>>,
    wake: Condvar,
    wake_lock: Mutex<()>,
}

impl Control {
    pub fn new() -> Arc<Control> {
        Arc::new(Control::default())
    }

    /// First Ctrl-C: GOAWAY(0), let streams finish, close 1000. Returns false when a shutdown
    /// was already requested (the caller then exits at once).
    pub fn request_stop(&self) -> bool {
        if self.stop.swap(true, Ordering::SeqCst) {
            return false;
        }
        if let Some(tx) = self
            .current
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            let _ = tx.send(Input::Shutdown);
        }
        let _g = self.wake_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.wake.notify_all();
        true
    }

    pub fn stopping(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    /// Sleeps up to `d`; returns early (true) when a shutdown is requested.
    pub fn sleep(&self, d: Duration) -> bool {
        let deadline = Instant::now() + d;
        let mut g = self.wake_lock.lock().unwrap_or_else(|e| e.into_inner());
        while !self.stopping() {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            g = self
                .wake
                .wait_timeout(g, deadline - now)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        true
    }

    fn set_current(&self, tx: Option<Sender<Input>>) {
        *self.current.lock().unwrap_or_else(|e| e.into_inner()) = tx;
    }
}

/// Everything the session thread reacts to.
pub enum Input {
    Ws(Message),
    WsLost(String),
    Head {
        stream: u32,
        head: ResponseHead,
        end: bool,
    },
    Data {
        stream: u32,
        data: Vec<u8>,
        end: bool,
    },
    /// The local leg failed: RESET with this code (if the stream is still open).
    Failed {
        stream: u32,
        code: u16,
    },
    /// Request bytes written to the local socket: credit them (§3.5 rule 1).
    Consumed {
        stream: u32,
        n: u64,
    },
    /// ADR-052: the app accepted the WebSocket (a valid 101) with this subprotocol.
    WsAccepted {
        stream: u32,
        protocol: Option<String>,
    },
    /// ADR-052: a piece of the app's message for the client.
    WsSend {
        stream: u32,
        data: Vec<u8>,
        binary: bool,
        more: bool,
    },
    /// ADR-052: the app's side of the WebSocket ended (its close, a rule it broke, or a lost
    /// socket: 1006).
    WsClosed {
        stream: u32,
        code: u16,
        reason: String,
    },
    Shutdown,
}

/// How one connection ended.
#[derive(Debug, PartialEq)]
pub enum Outcome {
    /// A close frame went either way: the code decides what happens next (§3.9).
    Closed {
        code: u16,
        reason: String,
        by_peer: bool,
    },
    /// No close frame: EOF, an I/O error, or no keepalive answer. Treated like 1006.
    Lost(String),
    /// Ctrl-C (or SIGTERM) completed.
    Shutdown,
}

/// What a connection learned, for the supervisor.
pub struct Session {
    pub welcome: Option<Welcome>,
    pub outcome: Outcome,
    pub goaway_code: Option<u16>,
}

/// At least this often, whatever WELCOME says: a connection can die without a word (another Wi-Fi, a sleep, a
/// proxy that goes away), and until then visitors get errors.
const MAX_PING_EVERY: Duration = Duration::from_secs(20);
/// After a ping, silence for this long means that the connection is dead. A phone that changes cells can pause for
/// more than ten seconds, and a tunnel that works must never be cut.
const PING_GRACE: Duration = Duration::from_secs(15);
/// Frames arrive but no answer to our pings, for this long: what we send doesn't arrive.
const PONG_GRACE: Duration = Duration::from_secs(65);
/// A ping waits behind the data sent before it, and its answer behind the data that arrives. The slowest links we
/// make room for, in bytes per second.
const SLOW_UPLOAD: u64 = 16 * 1024;
const SLOW_DOWNLOAD: u64 = 64 * 1024;
/// No more than this waits in the buffers between us and the relay.
const MAX_BUFFERED: u64 = 4 * 1024 * 1024;
/// How often the loop looks at the clock, to notice that the computer slept.
const SLEEP_CHECK: Duration = Duration::from_secs(5);

#[derive(Debug, PartialEq)]
enum Keepalive {
    Wait,
    Ping,
    Dead,
}

/// What the reader's thread saw. Written there: a slow write holds the session's thread up, and what came meanwhile
/// still waits in the channel.
#[derive(Default)]
struct Heard {
    bytes: AtomicU64,
    /// Text messages: only the answers to our pings are text (§3.6).
    pongs: AtomicU64,
}

/// Is the relay still there? (§3.6)
struct Liveness {
    every: Duration,
    next_ping: Instant,
    heard: Arc<Heard>,
    /// `heard.bytes` at the last check, and at the last pong.
    bytes_seen: u64,
    bytes_at_pong: u64,
    pongs_seen: u64,
    last_pong: Instant,
    /// The first ping sent since anything arrived.
    unanswered: Option<Instant>,
    /// Bytes sent on this connection; its value at each ping without a pong yet, and at the last one that got it.
    /// The difference is all that can still be on its way.
    sent: u64,
    pings: VecDeque<u64>,
    delivered: u64,
    seen: (Instant, SystemTime),
}

impl Liveness {
    fn new(now: Instant, wall: SystemTime) -> Liveness {
        Liveness {
            every: MAX_PING_EVERY,
            next_ping: now + MAX_PING_EVERY,
            heard: Arc::default(),
            bytes_seen: 0,
            bytes_at_pong: 0,
            pongs_seen: 0,
            last_pong: now,
            unanswered: None,
            sent: 0,
            pings: VecDeque::new(),
            delivered: 0,
            seen: (now, wall),
        }
    }

    fn set_interval(&mut self, seconds: u32, now: Instant) {
        let every = Duration::from_secs(u64::from(seconds.max(5))).min(MAX_PING_EVERY);
        if every != self.every {
            self.every = every;
            self.next_ping = now + every;
        }
    }

    /// The time the data on its way may need, at worst.
    fn upload_time(&self) -> Duration {
        Duration::from_secs((self.sent - self.delivered).min(MAX_BUFFERED) / SLOW_UPLOAD)
    }

    fn listen(&mut self, now: Instant) {
        let bytes = self.heard.bytes.load(Ordering::Relaxed);
        let pongs = self.heard.pongs.load(Ordering::Relaxed);
        if bytes != self.bytes_seen {
            self.bytes_seen = bytes;
            self.unanswered = None;
        }
        if pongs != self.pongs_seen {
            for _ in self.pongs_seen..pongs {
                self.delivered = self.pings.pop_front().unwrap_or(self.delivered);
            }
            self.pongs_seen = pongs;
            self.last_pong = now;
            self.bytes_at_pong = bytes;
        }
    }

    /// When to look again.
    fn wait(&self, now: Instant) -> Duration {
        let dead_at = self.unanswered.map(|t| t + PING_GRACE + self.upload_time());
        let next = dead_at.map_or(self.next_ping, |d| d.min(self.next_ping));
        next.saturating_duration_since(now).min(SLEEP_CHECK)
    }

    fn check(&mut self, now: Instant, wall: SystemTime) -> Keepalive {
        let (then, wall_then) = std::mem::replace(&mut self.seen, (now, wall));
        // The monotonic clock stands still while the computer sleeps, the other one doesn't.
        let slept = wall
            .duration_since(wall_then)
            .is_ok_and(|d| d > now.duration_since(then) + PING_GRACE);
        self.listen(now);
        let upload = self.upload_time();
        let download = Duration::from_secs((self.bytes_seen - self.bytes_at_pong) / SLOW_DOWNLOAD);
        let silent = self
            .unanswered
            .is_some_and(|t| now.duration_since(t) > PING_GRACE + upload);
        if silent || now.duration_since(self.last_pong) > PONG_GRACE + upload + download {
            Keepalive::Dead
        } else if now >= self.next_ping || slept && self.unanswered.is_none() {
            self.next_ping = now + self.every;
            self.unanswered.get_or_insert(now);
            self.pings.push_back(self.sent);
            Keepalive::Ping
        } else {
            Keepalive::Wait
        }
    }
}

/// Body pieces for the upload thread.
enum Body {
    Data(Vec<u8>),
    End,
}

/// Bytes of response a worker has handed over but the engine hasn't framed yet.
struct Budget {
    state: Mutex<(usize, bool)>, // (queued, cancelled)
    cv: Condvar,
}

impl Budget {
    fn new() -> Arc<Budget> {
        Arc::new(Budget {
            state: Mutex::new((0, false)),
            cv: Condvar::new(),
        })
    }
    /// Waits until `n` more bytes fit. False once the stream is cancelled.
    fn acquire(&self, n: usize) -> bool {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while !g.1 && g.0 > 0 && g.0 + n > STREAM_BUFFER {
            g = self.cv.wait(g).unwrap_or_else(|e| e.into_inner());
        }
        if g.1 {
            return false;
        }
        g.0 += n;
        true
    }
    fn release(&self, n: usize) {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        g.0 = g.0.saturating_sub(n);
        self.cv.notify_all();
    }
    fn cancel(&self) {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        g.1 = true;
        self.cv.notify_all();
    }
    fn cancelled(&self) -> bool {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).1
    }
}

/// The share of WELCOME's `maxFramesPerSec` the connector allows itself.
const PACE_SHARE: f64 = 0.9;
/// The bucket: this many seconds of the paced rate.
const PACE_BURST_SECS: f64 = 0.8;
/// While the relay averages over the connection's life (its first 10 s), the connector keeps its
/// own average under this share of the rate.
const PACE_YOUNG_SHARE: f64 = 0.95;
const PACE_YOUNG: Duration = Duration::from_secs(10);
/// Data frames one stream may send in a row before the others get their turn.
const PACE_ROUND: usize = 16;

/// Paces the frames the connector sends below WELCOME's `maxFramesPerSec` (ADR-040 §3.12).
///
/// The relay counts every message the connector sends (each frame and each keepalive), in a
/// bucket of 2 s of frames refilled at the rate, and closes the whole connection with 4011 after
/// 5 s without a token, which stops every stream of the site for a minute. A chatty app (one
/// WS_MESSAGE per message it writes) could get there alone, so the session thread spends one token
/// per frame from a bucket filled at 90 % of the rate:
///
/// - Data (DATA and WS_MESSAGE) takes its token before it is framed, and waits when there is none:
///   the stream's [`Budget`] then fills, its worker blocks, and TCP pushes back on the app.
/// - Everything else (HEAD, WINDOW, RESET, WS_ACCEPT, WS_CLOSE, keepalives, GOAWAY) is never held
///   back: it is charged when written, and the debt it leaves (at most one bucket) delays data.
/// - The bucket holds 0.8 s of the paced rate, so a page load goes at once. Any T seconds carry at
///   most (0.8 + T) × 90 % of the rate, plus the frames past the debt floor: the relay's bucket
///   never empties, and its 10 s average stays under the rate (≤ 97.2 %).
/// - The relay weighs small non-final DATA 4× while that average is over the rate, and until the
///   connection is 10 s old it averages over the connection's life: so in that time data also waits
///   once the frames since WELCOME reach 95 % of the rate per second begun.
/// - Once data waited, it resumes when 10 ms of tokens are back; one stream sends at most
///   [`PACE_ROUND`] frames in a row, then the others get their turn.
struct Pacer {
    /// WELCOME's rate, the paced rate, and the bucket's size. `None` until WELCOME: no data goes
    /// before it.
    rate: Option<(f64, f64, f64)>,
    tokens: f64,
    last: Instant,
    /// When WELCOME came, and the frames charged since then (for the first 10 s).
    start: Instant,
    since_start: u64,
    /// Tokens taken for data frames that the engine holds and `flush_frames` hasn't written.
    taken: usize,
    /// Data waits for tokens.
    held: bool,
    /// A stream used its round with data left: another round is due at once.
    more: bool,
    /// The stream that sent the last paced frame: the next round starts after it.
    last_stream: u32,
}

impl Pacer {
    fn new(now: Instant) -> Pacer {
        Pacer {
            rate: None,
            tokens: 0.0,
            last: now,
            start: now,
            since_start: 0,
            taken: 0,
            held: false,
            more: false,
            last_stream: 0,
        }
    }

    /// WELCOME's `maxFramesPerSec` (at least 1, the frame decoder checks).
    fn set_limit(&mut self, max_frames_per_sec: u32, now: Instant) {
        let relay = f64::from(max_frames_per_sec).max(1.0);
        let rate = relay * PACE_SHARE;
        let burst = (rate * PACE_BURST_SECS).max(1.0);
        if self.rate.is_none() {
            // A full bucket to start with (the relay's starts with 2 s of frames).
            self.tokens = burst;
            self.start = now;
            self.since_start = 0;
        } else {
            self.tokens = self.tokens.min(burst);
        }
        self.rate = Some((relay, rate, burst));
        self.last = now;
    }

    fn refill(&mut self, now: Instant) {
        if let Some((_, rate, burst)) = self.rate {
            let dt = now.saturating_duration_since(self.last).as_secs_f64();
            self.tokens = (self.tokens + dt * rate).min(burst);
        }
        self.last = now;
    }

    /// The level at which held data resumes: 10 ms of tokens.
    fn resume_level(&self) -> f64 {
        self.rate
            .map_or(1.0, |(_, rate, burst)| (rate / 100.0).clamp(1.0, burst))
    }

    /// In the connection's first 10 s: how many more frames fit in this second's allowance.
    fn young_room(&self, now: Instant) -> Option<f64> {
        let (relay, _, _) = self.rate?;
        let age = now.saturating_duration_since(self.start);
        if age >= PACE_YOUNG {
            return None;
        }
        let seconds = (age.as_secs() + 1) as f64;
        Some((relay * PACE_YOUNG_SHARE * seconds).floor() - self.since_start as f64)
    }

    /// Takes the token of one data frame on `stream`, the `round`-th in a row there. False: the
    /// data waits (no token left, or the stream's round is over and [`Self::more`] is set).
    fn take(&mut self, stream: u32, now: Instant, round: &mut usize) -> bool {
        if self.rate.is_none() {
            return true;
        }
        if self.held {
            return false;
        }
        if *round >= PACE_ROUND {
            self.more = true;
            return false;
        }
        self.refill(now);
        if self.tokens >= 1.0 && self.young_room(now).is_none_or(|r| r >= 1.0) {
            self.tokens -= 1.0;
            self.taken += 1;
            self.since_start += 1;
            self.last_stream = stream;
            *round += 1;
            true
        } else {
            self.held = true;
            false
        }
    }

    /// The frame [`Self::take`] was for was not sent after all.
    fn give_back(&mut self, round: &mut usize) {
        if self.rate.is_some() && self.taken > 0 {
            self.tokens += 1.0;
            self.taken -= 1;
            self.since_start = self.since_start.saturating_sub(1);
            *round = round.saturating_sub(1);
        }
    }

    /// `n` frames were written: those no token was taken for are charged now (never held back),
    /// down to a debt of one bucket.
    fn sent(&mut self, n: usize, now: Instant) {
        let Some((_, _, burst)) = self.rate else {
            return;
        };
        self.refill(now);
        let untaken = n.saturating_sub(self.taken);
        self.taken = self.taken.saturating_sub(n);
        self.since_start += untaken as u64;
        self.tokens = (self.tokens - untaken as f64).max(-burst);
    }

    /// Held data may go again, or a round is due (and the caller flushes every stream).
    fn resume(&mut self, now: Instant) -> bool {
        if std::mem::take(&mut self.more) && !self.held {
            return true;
        }
        if !self.held {
            return false;
        }
        self.refill(now);
        if self.tokens >= self.resume_level() && self.young_room(now).is_none_or(|r| r >= 1.0) {
            self.held = false;
            true
        } else {
            false
        }
    }

    /// How long until held data may go again, or a round is due (`None`: nothing waits).
    fn wait(&self, now: Instant) -> Option<Duration> {
        let (_, rate, burst) = self.rate?;
        if !self.held {
            return self.more.then_some(Duration::ZERO);
        }
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        let have = (self.tokens + elapsed * rate).min(burst);
        let need = (self.resume_level() - have).max(0.0);
        // Rounded up to the next millisecond, so the wake finds the tokens there.
        let tokens = Duration::from_millis((need / rate * 1000.0).ceil() as u64);
        // A full second's allowance waits for the next second since WELCOME.
        let young = match self.young_room(now) {
            Some(r) if r < 1.0 => {
                let age = now.saturating_duration_since(self.start);
                Duration::from_secs(age.as_secs() + 1) - age
            }
            _ => Duration::ZERO,
        };
        Some(tokens.max(young))
    }
}

/// The first header whose value is longer than the tunnel carries: its name, for the log, and its length.
fn oversize_header(headers: &[Header]) -> Option<(String, usize)> {
    let (name, value) = headers
        .iter()
        .find(|(_, v)| v.len() > protocol::MAX_HEADER_VALUE)?;
    let name: String = String::from_utf8_lossy(name).chars().take(64).collect();
    Some((protocol::sanitize_terminal_text(&name), value.len()))
}

/// The session thread's view of one stream.
struct StreamCtl {
    body_tx: Option<Sender<Body>>,
    budget: Arc<Budget>,
    closer: Arc<Mutex<Option<Closer>>>,
    pending: VecDeque<(Vec<u8>, bool)>,
    /// The response's END_STREAM went out.
    response_done: bool,
    /// ADR-052: a WebSocket stream (before its 101 it is served like a request, so a refusal is an
    /// ordinary response).
    ws: Option<WsCtl>,
}

/// The session thread's view of one WebSocket.
struct WsCtl {
    /// To the worker that writes to the app.
    down: Sender<Down>,
    stats: Arc<wsleg::Stats>,
    /// The app's side, in order, waiting for credit.
    queue: VecDeque<Up>,
    /// WS_ACCEPT went out.
    accepted: bool,
    /// Our WS_CLOSE went out.
    local_closed: bool,
    /// The relay's WS_CLOSE arrived.
    peer_closed: bool,
    /// The client's message being written to the app: `Some(None)` binary, `Some(Some(_))` text
    /// (with its UTF-8 check).
    in_msg: Option<Option<wsleg::Utf8Stream>>,
}

enum Up {
    Msg(Vec<u8>, bool, bool),
    Close(u16, String),
}

impl StreamCtl {
    /// Nothing more can happen on this stream: both directions are finished here.
    fn finished(&self) -> bool {
        self.response_done && self.body_tx.is_none()
    }

    fn cancel(&mut self) {
        self.budget.cancel();
        self.body_tx = None;
        self.pending.clear();
        if let Some(c) = self
            .closer
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            c.close();
        }
    }
}

/// Closes these local sockets after `grace`, on a thread of its own (the caller doesn't wait).
fn close_after(grace: Duration, closers: Vec<Arc<Mutex<Option<Closer>>>>) {
    if closers.is_empty() {
        return;
    }
    let close_all = |closers: &[Arc<Mutex<Option<Closer>>>]| {
        for c in closers {
            if let Some(c) = c.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                c.close();
            }
        }
    };
    let later = closers.clone();
    let spawned = std::thread::Builder::new()
        .name("ws-linger".into())
        .spawn(move || {
            std::thread::sleep(grace);
            close_all(&later);
        });
    if spawned.is_err() {
        // No thread for the grace period: close them now.
        close_all(&closers);
    }
}

/// The public site, from WELCOME's `siteUrl`.
#[derive(Clone)]
struct Public {
    host: String,
    origin: String,
}

fn public_of(site_url: &str) -> Public {
    let origin = crate::urlenc::origin_of(site_url).unwrap_or_else(|| site_url.to_string());
    let host = origin
        .split_once("://")
        .map(|(_, h)| h.to_string())
        .unwrap_or_else(|| origin.clone());
    Public { host, origin }
}

/// Runs one connection until it ends. `on_welcome` runs once, when WELCOME arrives.
pub fn run(
    conn: ws::Connection,
    cfg: &Arc<RunConfig>,
    ctl: &Arc<Control>,
    on_welcome: &mut dyn FnMut(&Welcome),
) -> Session {
    let ws::Connection {
        mut reader,
        mut writer,
        closer,
        ..
    } = conn;
    let (tx, rx) = mpsc::channel::<Input>();
    ctl.set_current(Some(tx.clone()));
    if ctl.stopping() {
        let _ = tx.send(Input::Shutdown);
    }

    let reader_tx = tx.clone();
    let liveness = Liveness::new(Instant::now(), SystemTime::now());
    let heard = liveness.heard.clone();
    let reader_thread = std::thread::Builder::new()
        .name("relay-reader".into())
        .spawn(move || {
            let _fault = OnFault(reader_tx.clone(), || Input::WsLost("internal fault".into()));
            loop {
                match reader.read_message() {
                    Ok(m) => {
                        let n = match &m {
                            Message::Binary(b) => b.len() as u64,
                            _ => 1,
                        };
                        if matches!(m, Message::Text(_)) {
                            heard.pongs.fetch_add(1, Ordering::Relaxed);
                        }
                        heard.bytes.fetch_add(n, Ordering::Relaxed);
                        let close = matches!(m, Message::Close(..));
                        if reader_tx.send(Input::Ws(m)).is_err() || close {
                            return;
                        }
                    }
                    Err(e) => {
                        let _ = reader_tx.send(Input::WsLost(e.to_string()));
                        return;
                    }
                }
            }
        })
        .ok();

    let mut s = SessionThread {
        engine: ConnectorSession::new(cfg.max_streams),
        writer: &mut writer,
        tx: tx.clone(),
        cfg: cfg.clone(),
        streams: HashMap::new(),
        welcome: None,
        public: None,
        goaway_code: None,
        pacer: Pacer::new(Instant::now()),
        liveness,
    };
    let outcome = s.run(&rx, on_welcome);

    // Tear down: every local leg, then the socket (unblocks the reader thread). An open
    // WebSocket gets a close frame first (1001), sent by its worker before it ends; an app that
    // doesn't read could block that write forever, so its socket is closed after a grace period.
    let mut lingering = Vec::new();
    for (_, mut st) in s.streams.drain() {
        match st.ws.take() {
            Some(w) if w.accepted && !w.local_closed => {
                w.stats
                    .record_close(ws_close_code::GOING_AWAY, ClosedBy::Connector);
                let _ = w.down.send(Down::Close {
                    code: ws_close_code::GOING_AWAY,
                    reason: "the tunnel connection ended".into(),
                    await_echo: false,
                });
                let _ = w.down.send(Down::Finish);
                st.budget.cancel();
                lingering.push(st.closer.clone());
            }
            _ => st.cancel(),
        }
    }
    close_after(WS_TEARDOWN_GRACE, lingering);
    let welcome = s.welcome.take();
    let goaway_code = s.goaway_code;
    drop(s);
    ctl.set_current(None);
    closer.close();
    drop(tx);
    if let Some(t) = reader_thread {
        let _ = t.join();
    }
    Session {
        welcome,
        outcome,
        goaway_code,
    }
}

struct SessionThread<'a> {
    engine: ConnectorSession,
    writer: &'a mut ws::WsWriter,
    tx: Sender<Input>,
    cfg: Arc<RunConfig>,
    streams: HashMap<u32, StreamCtl>,
    welcome: Option<Welcome>,
    public: Option<Public>,
    goaway_code: Option<u16>,
    pacer: Pacer,
    liveness: Liveness,
}

enum Step {
    Continue,
    End(Outcome),
}

impl SessionThread<'_> {
    fn run(&mut self, rx: &Receiver<Input>, on_welcome: &mut dyn FnMut(&Welcome)) -> Outcome {
        // ADR-052: WebSockets, with a fresh keepalive token for this connection.
        let Ok(token) = ws::new_keepalive_token() else {
            return Outcome::Lost("no OS randomness".into());
        };
        let hello = HelloFields {
            cli: config::cli_version(),
            os: config::platform(),
            features: vec![FEATURE_WS.to_string()],
            window: Some(HELLO_WINDOW),
            conn_window: Some(HELLO_CONN_WINDOW),
            keepalive: Some(token),
        };
        if self.engine.hello(hello).is_err() {
            return Outcome::Lost("could not start the handshake".into());
        }
        if let Err(e) = self.flush_frames() {
            return Outcome::Lost(e);
        }

        let started = Instant::now();
        let mut shutdown_deadline: Option<Instant> = None;

        loop {
            let now = Instant::now();
            let wait = if let Some(d) = shutdown_deadline {
                d.saturating_duration_since(now)
                    .min(Duration::from_millis(200))
            } else if self.welcome.is_none() {
                (started + WELCOME_TIMEOUT).saturating_duration_since(now)
            } else {
                self.liveness.wait(now)
            };
            // Data waiting for the frame rate wakes the loop when it may go.
            let wait = self.pacer.wait(now).map_or(wait, |p| wait.min(p));
            let step = match rx.recv_timeout(wait) {
                Ok(Input::Shutdown) => {
                    if self.welcome.is_none() || shutdown_deadline.is_some() {
                        let _ = self.writer.close(1000, "bye");
                        return Outcome::Shutdown;
                    }
                    let _ = self.engine.go_away(0, "bye");
                    self.close_all_ws(ws_close_code::GOING_AWAY, "the connector is shutting down");
                    shutdown_deadline = Some(Instant::now() + SHUTDOWN_GRACE);
                    Step::Continue
                }
                Ok(input) => self.handle(input),
                Err(RecvTimeoutError::Timeout) => {
                    let now = Instant::now();
                    if shutdown_deadline.is_some() {
                        Step::Continue
                    } else if self.welcome.is_none() {
                        if now >= started + WELCOME_TIMEOUT {
                            Step::End(Outcome::Lost("no WELCOME from the relay".into()))
                        } else {
                            Step::Continue
                        }
                    } else {
                        Step::Continue
                    }
                }
                Err(RecvTimeoutError::Disconnected) => {
                    Step::End(Outcome::Lost("internal channel closed".into()))
                }
            };
            if let Step::End(o) = step {
                return o;
            }
            if self.pacer.resume(Instant::now()) {
                self.flush_paced();
            }
            // Events can produce frames and frames can be refused: drive to a fixed point.
            if let Err(e) = self.drive(on_welcome) {
                return Outcome::Lost(e);
            }
            if let Some(w) = &self.welcome {
                self.liveness.set_interval(w.ping_seconds, Instant::now());
            }
            // §3.6 keepalive, checked on every turn: a busy connection never times out of
            // `recv_timeout`, and must keep pinging (the relay closes 4008 after 45 s silence).
            if self.welcome.is_some() && shutdown_deadline.is_none() {
                match self.liveness.check(Instant::now(), SystemTime::now()) {
                    Keepalive::Wait => {}
                    Keepalive::Dead => return Outcome::Lost("the relay stopped answering".into()),
                    Keepalive::Ping => {
                        if let Err(e) = self.writer.text(&self.engine.keepalive_text()) {
                            return Outcome::Lost(e.to_string());
                        }
                        self.pacer.sent(1, Instant::now());
                    }
                }
            }
            if let Some((code, reason)) = self.engine.closed() {
                let _ = self.writer.close(code, &reason);
                return Outcome::Closed {
                    code,
                    reason,
                    by_peer: false,
                };
            }
            if let Some(d) = shutdown_deadline {
                let idle =
                    self.engine.active_streams() == 0 && self.engine.active_ws_streams() == 0;
                if idle || Instant::now() >= d {
                    let _ = self.writer.close(1000, "bye");
                    return Outcome::Shutdown;
                }
            }
        }
    }

    fn flush_frames(&mut self) -> Result<(), String> {
        let frames = self.engine.take_frames();
        if frames.is_empty() {
            return Ok(());
        }
        self.pacer.sent(frames.len(), Instant::now());
        for f in frames {
            if log::debug_enabled() {
                log::debug(&format!(
                    "send frame type={:#04x} stream={} len={}",
                    f[0],
                    u32::from_be_bytes([f[2], f[3], f[4], f[5]]),
                    f.len()
                ));
            }
            self.liveness.sent += f.len() as u64;
            self.writer.binary(&f).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    fn drive(&mut self, on_welcome: &mut dyn FnMut(&Welcome)) -> Result<(), String> {
        for _ in 0..1024 {
            self.flush_frames()?;
            let events = self.engine.take_events();
            if events.is_empty() {
                break;
            }
            for e in events {
                self.event(e, on_welcome);
            }
        }
        self.flush_frames()
    }

    fn handle(&mut self, input: Input) -> Step {
        match input {
            Input::Ws(Message::Binary(b)) => {
                if log::debug_enabled() && b.len() >= 8 {
                    log::debug(&format!(
                        "recv frame type={:#04x} stream={} len={}",
                        b[0],
                        u32::from_be_bytes([b[2], b[3], b[4], b[5]]),
                        b.len()
                    ));
                }
                self.engine.receive(&b)
            }
            Input::Ws(Message::Text(t)) => {
                self.engine.receive_text(&t);
            }
            Input::Ws(Message::Ping(p)) => {
                if let Err(e) = self.writer.pong(&p) {
                    return Step::End(Outcome::Lost(e.to_string()));
                }
            }
            Input::Ws(Message::Pong(_)) => {}
            Input::Ws(Message::Close(code, reason)) => {
                let echo = if code == 1005 { 1000 } else { code };
                let _ = self.writer.close(echo, "");
                return Step::End(Outcome::Closed {
                    code,
                    reason: protocol::sanitize_terminal_text(&reason),
                    by_peer: true,
                });
            }
            Input::WsLost(e) => return Step::End(Outcome::Lost(e)),
            Input::Head { stream, head, end } => {
                log::debug(&format!("head {stream} status={} end={end}", head.status));
                if self.streams.contains_key(&stream) {
                    match self.engine.send_head(stream, head, end) {
                        Ok(()) => {
                            if end {
                                self.response_finished(stream);
                            }
                        }
                        Err(SendHeadError::Head(e)) => {
                            let code = match e {
                                protocol::HeadError::TooLarge => reset_code::HEAD_TOO_LARGE,
                                _ => reset_code::PROTOCOL_ERROR,
                            };
                            let _ = self.engine.reset(stream, code, "response head refused");
                            self.cancel(stream);
                        }
                        Err(SendHeadError::Usage(_)) => self.cancel(stream),
                    }
                }
            }
            Input::Data { stream, data, end } => {
                log::debug(&format!("data {stream} len={} end={end}", data.len()));
                if let Some(st) = self.streams.get_mut(&stream) {
                    st.pending.push_back((data, end));
                    self.flush_stream(stream);
                }
            }
            Input::Failed { stream, code } => {
                if self.streams.contains_key(&stream) {
                    let _ = self.engine.reset(stream, code, "");
                    self.cancel(stream);
                }
            }
            Input::Consumed { stream, n } => {
                let _ = self.engine.consume(stream, n);
            }
            Input::WsAccepted { stream, protocol } => self.ws_accepted(stream, protocol),
            Input::WsSend {
                stream,
                data,
                binary,
                more,
            } => {
                let n = data.len();
                if let Some(st) = self.streams.get_mut(&stream) {
                    match st.ws.as_mut() {
                        Some(w) if w.accepted && !w.local_closed => {
                            w.queue.push_back(Up::Msg(data, binary, more));
                        }
                        // Nobody will send it: free its room so the reader isn't stuck.
                        _ => st.budget.release(n),
                    }
                }
                self.flush_stream(stream);
            }
            Input::WsClosed {
                stream,
                code,
                reason,
            } => {
                if let Some(w) = self.streams.get_mut(&stream).and_then(|st| st.ws.as_mut()) {
                    if w.accepted {
                        w.queue.push_back(Up::Close(code, reason));
                    }
                }
                self.flush_stream(stream);
            }
            Input::Shutdown => {}
        }
        Step::Continue
    }

    fn cancel(&mut self, stream: u32) {
        if let Some(mut st) = self.streams.remove(&stream) {
            st.cancel();
        }
    }

    /// The frame rate allows data again, or a stream used its round: every stream flushes (one
    /// round each), starting after the one that sent last, so a chatty stream can't keep the
    /// others waiting.
    fn flush_paced(&mut self) {
        let mut ids: Vec<u32> = self.streams.keys().copied().collect();
        ids.sort_unstable();
        let after = self.pacer.last_stream;
        let first = ids.iter().position(|id| *id > after).unwrap_or(0);
        ids.rotate_left(first);
        for id in ids {
            if self.pacer.held {
                break;
            }
            self.flush_stream(id);
        }
    }

    /// Frames as much queued data as the credit and the frame rate allow.
    fn flush_stream(&mut self, stream: u32) {
        let Some(st) = self.streams.get_mut(&stream) else {
            return;
        };
        if st.ws.as_ref().is_some_and(|w| w.accepted) {
            return self.flush_ws(stream);
        }
        let mut done = false;
        let mut failed = false;
        let now = Instant::now();
        let mut round = 0;
        while let Some((data, end)) = st.pending.front_mut() {
            let end = *end;
            if data.is_empty() {
                if end {
                    if !self.pacer.take(stream, now, &mut round) {
                        break;
                    }
                    if self.engine.send_data(stream, &[], true).is_err() {
                        self.pacer.give_back(&mut round);
                        failed = true;
                        break;
                    }
                    done = true;
                }
                st.pending.pop_front();
                continue;
            }
            let window = self.engine.send_window(stream) as usize;
            if window == 0 || !self.pacer.take(stream, now, &mut round) {
                break;
            }
            let n = window.min(data.len());
            let last = n == data.len();
            if self
                .engine
                .send_data(stream, &data[..n], last && end)
                .is_err()
            {
                self.pacer.give_back(&mut round);
                failed = true;
                break;
            }
            st.budget.release(n);
            if last {
                st.pending.pop_front();
                if end {
                    done = true;
                }
            } else {
                data.drain(..n);
            }
        }
        if failed {
            self.cancel(stream);
        } else if done {
            self.response_finished(stream);
        }
    }

    /// ADR-052: sends what the app said, in order, as the credit allows: message pieces as
    /// WS_MESSAGE, then its close as WS_CLOSE.
    fn flush_ws(&mut self, stream: u32) {
        let Some(StreamCtl {
            ws: Some(w),
            budget,
            ..
        }) = self.streams.get_mut(&stream)
        else {
            return;
        };
        let mut failed = false;
        let now = Instant::now();
        let mut round = 0;
        while let Some(front) = w.queue.front_mut() {
            match front {
                Up::Close(code, reason) => {
                    // After the client's own close, a lost app socket is just the end of it.
                    let code = if w.peer_closed && *code == ws_close_code::ABNORMAL {
                        ws_close_code::NORMAL
                    } else {
                        forwardable_ws_close_code(*code)
                    };
                    let reason = reason.clone();
                    let _ = self.engine.close_websocket(stream, code, &reason);
                    w.local_closed = true;
                    w.queue.clear();
                    budget.release(usize::MAX);
                    break;
                }
                Up::Msg(data, binary, more) => {
                    let (binary, more) = (*binary, *more);
                    if data.is_empty() {
                        if !self.pacer.take(stream, now, &mut round) {
                            break;
                        }
                        if self
                            .engine
                            .send_ws_message(stream, &[], binary, more)
                            .is_err()
                        {
                            self.pacer.give_back(&mut round);
                            failed = true;
                            break;
                        }
                        w.queue.pop_front();
                        continue;
                    }
                    let window = self.engine.send_window(stream) as usize;
                    if window == 0 || !self.pacer.take(stream, now, &mut round) {
                        break;
                    }
                    let n = window.min(data.len());
                    let last = n == data.len();
                    // A piece split for credit continues the same message.
                    let piece_more = if last { more } else { true };
                    if self
                        .engine
                        .send_ws_message(stream, &data[..n], binary, piece_more)
                        .is_err()
                    {
                        self.pacer.give_back(&mut round);
                        failed = true;
                        break;
                    }
                    budget.release(n);
                    if last {
                        w.queue.pop_front();
                    } else {
                        data.drain(..n);
                    }
                }
            }
        }
        if failed {
            self.cancel(stream);
        } else {
            self.maybe_finish_ws(stream);
        }
    }

    /// ADR-052: both WS_CLOSEs crossed: the worker sends the app's last bytes and stops.
    fn maybe_finish_ws(&mut self, stream: u32) {
        let done = self
            .streams
            .get(&stream)
            .and_then(|st| st.ws.as_ref())
            .is_some_and(|w| w.local_closed && w.peer_closed);
        if done {
            if let Some(st) = self.streams.remove(&stream) {
                if let Some(w) = st.ws {
                    let _ = w.down.send(Down::Finish);
                }
            }
        }
    }

    /// ADR-052: closes a WebSocket both ways now (the connector's own decision: a client message
    /// that is not UTF-8, or a shutdown).
    fn close_ws_both(&mut self, stream: u32, code: u16, reason: &str) {
        let Some(StreamCtl {
            ws: Some(w),
            budget,
            ..
        }) = self.streams.get_mut(&stream)
        else {
            return;
        };
        if !w.accepted || w.local_closed {
            return;
        }
        let _ = self.engine.close_websocket(stream, code, reason);
        w.local_closed = true;
        w.queue.clear();
        budget.release(usize::MAX);
        w.stats.record_close(code, ClosedBy::Connector);
        let _ = w.down.send(Down::Close {
            code,
            reason: reason.to_string(),
            await_echo: false,
        });
        self.maybe_finish_ws(stream);
    }

    /// Graceful shutdown: every open WebSocket is closed `code` both ways.
    fn close_all_ws(&mut self, code: u16, reason: &str) {
        let ids: Vec<u32> = self
            .streams
            .iter()
            .filter(|(_, st)| st.ws.as_ref().is_some_and(|w| w.accepted))
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            self.close_ws_both(id, code, reason);
        }
    }

    /// ADR-052: the app answered 101: accept the stream.
    fn ws_accepted(&mut self, stream: u32, protocol: Option<String>) {
        let Some(w) = self.streams.get_mut(&stream).and_then(|st| st.ws.as_mut()) else {
            return;
        };
        match self.engine.accept_websocket(stream, protocol.as_deref()) {
            Ok(()) => w.accepted = true,
            Err(SendHeadError::Head(e)) => {
                let _ = self
                    .engine
                    .reset(stream, e.reset_code(), "WebSocket subprotocol refused");
                self.cancel(stream);
            }
            Err(SendHeadError::Usage(_)) => self.cancel(stream),
        }
    }

    /// ADR-052: a fragment of the client's message, for the app.
    fn ws_message(&mut self, stream: u32, data: Vec<u8>, binary: bool, more: bool) {
        let n = data.len() as u64;
        let mut delivered = false;
        let mut invalid = false;
        if let Some(w) = self.streams.get_mut(&stream).and_then(|st| st.ws.as_mut()) {
            if w.accepted && !w.local_closed {
                let check = w
                    .in_msg
                    .get_or_insert_with(|| (!binary).then(wsleg::Utf8Stream::default));
                let ok = check.as_mut().is_none_or(|u| u.push(&data, !more));
                if !more {
                    w.in_msg = None;
                }
                if ok {
                    delivered = w.down.send(Down::Fragment { data, binary, more }).is_ok();
                } else {
                    invalid = true;
                }
            }
        }
        if !delivered && n > 0 {
            // Nobody will write these bytes: they are discarded, so credit them (§3.5).
            let _ = self.engine.consume(stream, n);
        }
        if invalid {
            self.close_ws_both(
                stream,
                ws_close_code::INVALID_PAYLOAD,
                "a text message is not UTF-8",
            );
        }
    }

    /// ADR-052: a WS_CLOSE from the relay, or one the engine sent for a broken message rule.
    fn ws_close(&mut self, stream: u32, code: u16, reason: String, by: WsCloseBy) {
        let Some(StreamCtl {
            ws: Some(w),
            budget,
            ..
        }) = self.streams.get_mut(&stream)
        else {
            return;
        };
        match by {
            WsCloseBy::Peer => {
                w.peer_closed = true;
                w.stats.record_close(code, ClosedBy::Client);
                // The app answers with its own close; until then it may still send.
                let _ = w.down.send(Down::Close {
                    code,
                    reason,
                    await_echo: true,
                });
            }
            WsCloseBy::Engine => {
                // Our WS_CLOSE already went out.
                w.local_closed = true;
                w.queue.clear();
                budget.release(usize::MAX);
                w.stats.record_close(code, ClosedBy::Connector);
                let _ = w.down.send(Down::Close {
                    code,
                    reason,
                    await_echo: false,
                });
            }
        }
        self.maybe_finish_ws(stream);
    }

    /// The response ended. The request may still be uploading (an app can answer first): the
    /// entry stays until its body ends too.
    fn response_finished(&mut self, stream: u32) {
        if let Some(st) = self.streams.get_mut(&stream) {
            st.response_done = true;
            if st.finished() {
                self.streams.remove(&stream);
            }
        }
    }

    fn event(&mut self, e: Event, on_welcome: &mut dyn FnMut(&Welcome)) {
        match e {
            Event::Welcome(w) => {
                self.pacer.set_limit(w.max_frames_per_sec, Instant::now());
                self.public = Some(public_of(&w.site_url));
                on_welcome(&w);
                self.welcome = Some(w);
            }
            Event::Open { stream, head, end } => {
                log::debug(&format!("open {stream} end={end}"));
                self.open(stream, head, end)
            }
            Event::Data { stream, data, end } => {
                let n = data.len() as u64;
                let mut delivered = false;
                let mut remove = false;
                if let Some(st) = self.streams.get_mut(&stream) {
                    if let Some(tx) = st.body_tx.as_ref() {
                        delivered = (n == 0 || tx.send(Body::Data(data)).is_ok())
                            && (!end || tx.send(Body::End).is_ok());
                    }
                    if end {
                        st.body_tx = None;
                        remove = st.finished();
                    }
                }
                if remove {
                    self.streams.remove(&stream);
                }
                if !delivered && n > 0 {
                    // Nobody will write these bytes: they are discarded, so credit them (§3.5).
                    let _ = self.engine.consume(stream, n);
                }
            }
            Event::Reset { stream, code, .. } => {
                log::debug(&format!("reset {stream} code={code}"));
                if let Some(w) = self.streams.get(&stream).and_then(|st| st.ws.as_ref()) {
                    w.stats.record_close(code, ClosedBy::Reset);
                }
                self.cancel(stream)
            }
            Event::Credit { stream } => {
                if stream == 0 {
                    let ids: Vec<u32> = self.streams.keys().copied().collect();
                    for id in ids {
                        self.flush_stream(id);
                    }
                } else {
                    self.flush_stream(stream);
                }
            }
            Event::GoAway { code, .. } => {
                self.goaway_code = Some(code);
            }
            Event::Notice(n) => log::warn(&format_notice(&n)),
            Event::Pong | Event::Quiescent | Event::Close { .. } => {}
            Event::WsOpen { stream, head } => {
                log::debug(&format!("ws open {stream}"));
                self.open_ws(stream, head)
            }
            Event::WsMessage {
                stream,
                data,
                binary,
                more,
            } => self.ws_message(stream, data, binary, more),
            Event::WsClose {
                stream,
                code,
                reason,
                by,
            } => {
                log::debug(&format!("ws close {stream} code={code} by={}", by.as_str()));
                self.ws_close(stream, code, reason, by)
            }
        }
    }

    fn open(&mut self, stream: u32, head: RequestHead, end: bool) {
        let Some(public) = self.public.clone() else {
            let _ = self.engine.reset(stream, reset_code::INTERNAL, "");
            return;
        };
        let budget = Budget::new();
        let closer = Arc::new(Mutex::new(None));
        let (body_tx, body_rx) = if end {
            (None, None)
        } else {
            let (t, r) = mpsc::channel();
            (Some(t), Some(r))
        };
        let worker = Worker {
            stream,
            head,
            end,
            cfg: self.cfg.clone(),
            public,
            tx: self.tx.clone(),
            budget: budget.clone(),
            closer: closer.clone(),
        };
        let spawned = std::thread::Builder::new()
            .name(format!("stream-{stream}"))
            .spawn(move || worker.run(body_rx));
        if spawned.is_err() {
            let _ = self.engine.reset(stream, reset_code::INTERNAL, "");
            return;
        }
        self.streams.insert(
            stream,
            StreamCtl {
                body_tx,
                budget,
                closer,
                pending: VecDeque::new(),
                response_done: false,
                ws: None,
            },
        );
    }

    /// ADR-052: a WebSocket to the app. Its worker answers with `WsAccepted` after the app's 101,
    /// or with an ordinary response (HEAD + DATA) when the app refuses.
    fn open_ws(&mut self, stream: u32, head: RequestHead) {
        let Some(public) = self.public.clone() else {
            let _ = self.engine.reset(stream, reset_code::INTERNAL, "");
            return;
        };
        let budget = Budget::new();
        let closer = Arc::new(Mutex::new(None));
        let (down_tx, down_rx) = mpsc::channel();
        let stats = Arc::new(wsleg::Stats::default());
        let worker = Worker {
            stream,
            head,
            end: true,
            cfg: self.cfg.clone(),
            public,
            tx: self.tx.clone(),
            budget: budget.clone(),
            closer: closer.clone(),
        };
        let (reader_down, worker_stats) = (down_tx.clone(), stats.clone());
        let spawned = std::thread::Builder::new()
            .name(format!("ws-{stream}"))
            .spawn(move || worker.run_ws(down_rx, reader_down, worker_stats));
        if spawned.is_err() {
            let _ = self.engine.reset(stream, reset_code::INTERNAL, "");
            return;
        }
        self.streams.insert(
            stream,
            StreamCtl {
                body_tx: None,
                budget,
                closer,
                pending: VecDeque::new(),
                response_done: false,
                ws: Some(WsCtl {
                    down: down_tx,
                    stats,
                    queue: VecDeque::new(),
                    accepted: false,
                    local_closed: false,
                    peer_closed: false,
                    in_msg: None,
                }),
            },
        );
    }
}

/// One request through the local leg.
struct Worker {
    stream: u32,
    head: RequestHead,
    end: bool,
    cfg: Arc<RunConfig>,
    public: Public,
    tx: Sender<Input>,
    budget: Arc<Budget>,
    closer: Arc<Mutex<Option<Closer>>>,
}

/// Response headers the connector never forwards (the relay strips them too, §3.3).
fn is_hop_by_hop(name: &[u8]) -> bool {
    matches!(
        name,
        b"connection"
            | b"keep-alive"
            | b"proxy-connection"
            | b"transfer-encoding"
            | b"te"
            | b"trailer"
            | b"upgrade"
            | b"content-length"
            | b"proxy-authenticate"
            | b"proxy-authorization"
    )
}

/// The address the client used. `X-Forwarded-Host` is set by AuthProxy on every request (a client's own is
/// dropped there), and names the site's custom domain when it was used; WELCOME only knows the permanent
/// address, the fallback.
fn request_public(incoming: &[Header], welcome: &Public) -> Public {
    let mut named = incoming.iter().filter(|(k, _)| k == b"x-forwarded-host");
    let (Some((_, v)), None) = (named.next(), named.next()) else {
        return welcome.clone();
    };
    match std::str::from_utf8(v) {
        Ok(host)
            if !host.is_empty()
                && host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':')) =>
        {
            Public {
                host: host.to_ascii_lowercase(),
                origin: format!("https://{}", host.to_ascii_lowercase()),
            }
        }
        _ => welcome.clone(),
    }
}

/// The site's own page sent it: one `Origin`, the address the client used.
fn is_own_request(incoming: &[Header], public: &Public) -> bool {
    let mut origins = incoming.iter().filter(|(k, _)| k == b"origin");
    matches!((origins.next(), origins.next()), (Some((_, v)), None)
        if v.eq_ignore_ascii_case(public.origin.as_bytes()))
}

/// The app refused a form that the site's own page sent, with a status frameworks use for a wrong address.
/// It may have another reason (a permission, a wrong field), so this is only worth a hint.
fn refused_own_form(method: &str, incoming: &[Header], public: &Public, status: u16) -> bool {
    let form = incoming.iter().any(|(k, v)| {
        let v = v.to_ascii_lowercase();
        k == b"content-type"
            && (v.starts_with(b"application/x-www-form-urlencoded")
                || v.starts_with(b"multipart/form-data"))
    });
    matches!(status, 403 | 422)
        && !matches!(method, "GET" | "HEAD")
        && form
        && is_own_request(incoming, public)
}

/// Builds the local request headers: Host, Origin and the forwarding headers (§3.8).
///
/// Apps accept a form, a server action or a WebSocket only from their own address: they compare `Origin` with
/// `Host`, or with the forwarded host. In rewrite mode, on a request with the site's own `Origin`, all of them
/// (and the site's `Referer`) therefore name the target. Every other request keeps the public host in
/// `X-Forwarded-Host`, so that links in pages stay right. A cross-site `Origin` stays as it is, with the public
/// host: the app's own check still refuses it.
///
/// `X-Forwarded-Proto` stays `https`, whatever the target's scheme. The visitor is on https, and an app that is
/// told `http` drops its `Secure` cookies (so a sign-in silently fails) or redirects to https. The price: an app
/// that also compares the scheme (Rails, SvelteKit, Sinatra, Django with `SECURE_PROXY_SSL_HEADER`, Open WebUI) still
/// refuses with an http target, and needs `preserve`.
fn local_request_headers(
    incoming: &[Header],
    mode: HostMode,
    target: &Target,
    public: &Public,
) -> Vec<Header> {
    let mut out: Vec<Header> = Vec::with_capacity(incoming.len() + 3);
    let as_target = mode == HostMode::Rewrite && is_own_request(incoming, public);
    let host = match mode {
        HostMode::Rewrite => target.authority(),
        HostMode::Preserve => public.host.clone(),
    };
    out.push((b"host".to_vec(), host.into_bytes()));
    for (k, v) in incoming {
        match k.as_slice() {
            b"host" | b"x-forwarded-host" | b"x-forwarded-proto" | b"x-forwarded-port"
            | b"connection" => continue,
            b"origin" if as_target => out.push((k.clone(), target.origin().into_bytes())),
            b"referer" if as_target => {
                let n = public.origin.len();
                let ours = v.len() >= n
                    && v[..n].eq_ignore_ascii_case(public.origin.as_bytes())
                    && matches!(v.get(n), None | Some(b'/'));
                let mut value = v.clone();
                if ours {
                    // The scheme of `X-Forwarded-Proto`: Flask-WTF compares the two.
                    value = format!("https://{}", target.authority()).into_bytes();
                    value.extend_from_slice(&v[n..]);
                }
                out.push((k.clone(), value));
            }
            _ => out.push((k.clone(), v.clone())),
        }
    }
    let host = if as_target {
        target.authority()
    } else {
        public.host.clone()
    };
    out.push((b"x-forwarded-host".to_vec(), host.into_bytes()));
    out.push((b"x-forwarded-proto".to_vec(), b"https".to_vec()));
    out
}

/// In rewrite mode, a `Location` that names the target, as the browser must see it; None = leave it alone.
///
/// The scheme doesn't count (an app that trusts `X-Forwarded-Proto` says `https://localhost:3000`), the port
/// does, and the loopback names are one. The result is always on the site itself. A request sent again to its
/// own address (a GET, or any method with 307 or 308) is left alone: rewriting it would loop.
fn public_location(
    location: &[u8],
    target: &Target,
    public_origin: &str,
    (method, request_target): (&str, &str),
    status: u16,
) -> Option<Vec<u8>> {
    let raw = std::str::from_utf8(location).ok()?;
    let lower = raw.to_ascii_lowercase();
    let own_port = if target.tls { 443 } else { 80 };
    let (scheme_port, at) = if lower.starts_with("https://") {
        (443, 8)
    } else if lower.starts_with("http://") {
        (80, 7)
    } else if lower.starts_with("//") {
        (own_port, 2)
    } else {
        return None;
    };
    let after = &raw[at..];
    let end = after.find(['/', '?', '#', '\\']).unwrap_or(after.len());
    let (authority, rest) = after.split_at(end);
    if rest.starts_with('\\') {
        return None;
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !p.contains(']') => (h, p.parse::<u16>().ok()?),
        // `Host: app` with `X-Forwarded-Proto: https` gives `https://app/`, for a target on port 80 too.
        _ if target.port == own_port => (authority, own_port),
        _ => (authority, scheme_port),
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let loopback = |h: &str| {
        matches!(
            h.to_ascii_lowercase().as_str(),
            "localhost" | "127.0.0.1" | "::1"
        )
    };
    let same_host =
        host.eq_ignore_ascii_case(&target.host) || (loopback(host) && loopback(&target.host));
    if !same_host || port != target.port {
        return None;
    }
    let slash = if rest.starts_with('/') { "" } else { "/" };
    let path = format!("{slash}{rest}");
    let asked = path.split('#').next().unwrap_or_default();
    let same_method = matches!(method, "GET" | "HEAD") || matches!(status, 307 | 308);
    if same_method && asked == request_target {
        return None;
    }
    Some(format!("{public_origin}{path}").into_bytes())
}

/// Headers that redirect: `Location`, and those whose framework's own script in the page follows them the same way
/// (Next.js server actions, Remix, Inertia, htmx). A JSON `HX-Location` isn't an address, so it stays as it is.
const REDIRECT_HEADERS: [&[u8]; 7] = [
    b"location",
    b"x-action-redirect",
    b"x-remix-redirect",
    b"x-inertia-location",
    b"x-inertia-redirect",
    b"hx-redirect",
    b"hx-location",
];

/// `map` (see [`public_location`]) on every header that redirects.
fn public_redirects(headers: &mut [Header], map: impl Fn(&[u8]) -> Option<Vec<u8>>) {
    for (k, v) in headers {
        let mapped = match k.as_slice() {
            b"x-action-redirect" => action_redirect(v, &map),
            name if REDIRECT_HEADERS.contains(&name) => map(v),
            _ => None,
        };
        if let Some(l) = mapped {
            *v = l;
        }
    }
}

/// Next.js writes `<address>;push` or `;replace`.
fn action_redirect(value: &[u8], map: impl Fn(&[u8]) -> Option<Vec<u8>>) -> Option<Vec<u8>> {
    let kind = [&b";push"[..], b";replace"]
        .into_iter()
        .find(|k| value.ends_with(k))
        .unwrap_or_default();
    let mut mapped = map(&value[..value.len() - kind.len()])?;
    mapped.extend_from_slice(kind);
    Some(mapped)
}

/// Adds the body's length as this connector parsed it, so that the client can tell a download that was cut from a
/// complete one. Older relays drop it.
fn declare_length(head: &mut ResponseHead, kind: &BodyKind) {
    if let BodyKind::Length(n) = kind {
        head.headers
            .push((b"content-length".to_vec(), n.to_string().into_bytes()));
    }
}

/// The response head for the relay: lowercase names, hop-by-hop and `content-length` dropped (the caller adds the
/// length it parsed),
/// plus anything the response's own `connection` header lists.
pub fn relay_response_head(status: u16, headers: Vec<Header>) -> ResponseHead {
    let listed: Vec<Vec<u8>> = headers
        .iter()
        .filter(|(k, _)| k == b"connection")
        .flat_map(|(_, v)| {
            v.split(|&b| b == b',')
                .map(|t| {
                    let t: Vec<u8> = t
                        .iter()
                        .copied()
                        .skip_while(|b| *b == b' ' || *b == b'\t')
                        .collect();
                    let end = t
                        .iter()
                        .rposition(|b| *b != b' ' && *b != b'\t')
                        .map(|i| i + 1)
                        .unwrap_or(0);
                    t[..end].to_ascii_lowercase()
                })
                .collect::<Vec<_>>()
        })
        .collect();
    let headers = headers
        .into_iter()
        .filter(|(k, _)| !is_hop_by_hop(k) && !listed.iter().any(|l| l == k))
        .collect();
    ResponseHead { status, headers }
}

/// Why AuthProxy will drop this `Set-Cookie` (§6.4), for the one-time warning.
pub fn cookie_drop_reason(set_cookie: &[u8]) -> Option<&'static str> {
    let text = String::from_utf8_lossy(set_cookie);
    let mut parts = text.split(';');
    let pair = parts.next().unwrap_or("");
    let name = pair
        .split_once('=')
        .map(|(n, _)| n)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let mut bare = name.as_str();
    loop {
        if let Some(r) = bare.strip_prefix("__secure-") {
            bare = r;
        } else if let Some(r) = bare.strip_prefix("__host-") {
            bare = r;
        } else {
            break;
        }
    }
    if bare.starts_with("authproxy") || bare.starts_with("__authproxy") {
        return Some("its name is reserved for AuthProxy");
    }
    if parts.any(|a| {
        let a = a.trim_start().to_ascii_lowercase();
        a == "domain" || a.starts_with("domain=") || a.starts_with("domain ")
    }) {
        return Some("it has a Domain attribute (tunnel cookies must be host-only)");
    }
    None
}

fn header_bytes(headers: mcp::Headers) -> Vec<Header> {
    headers
        .into_iter()
        .map(|(k, v)| (k.as_bytes().to_vec(), v.into_bytes()))
        .collect()
}

/// Tells the session thread when the thread that holds it panics: a fault ends one request, or one connection, never the
/// other apps, and nothing waits for a thread that is gone.
struct OnFault<F: Fn() -> Input>(Sender<Input>, F);

impl<F: Fn() -> Input> Drop for OnFault<F> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            let _ = self.0.send((self.1)());
        }
    }
}

fn stream_fault(tx: Sender<Input>, stream: u32) -> OnFault<impl Fn() -> Input> {
    OnFault(tx, move || Input::Failed {
        stream,
        code: reset_code::INTERNAL,
    })
}

impl Worker {
    fn on_fault(&self) -> OnFault<impl Fn() -> Input> {
        stream_fault(self.tx.clone(), self.stream)
    }

    fn fail(&self, code: u16) {
        let _ = self.tx.send(Input::Failed {
            stream: self.stream,
            code,
        });
    }

    fn run(self, body_rx: Option<Receiver<Body>>) {
        log::set_label(self.cfg.label.as_deref());
        let _fault = self.on_fault();
        let started = Instant::now();
        let outcome = match &self.cfg.local {
            Local::Http(t) => self.serve(t, body_rx, None),
            Local::McpHttp(t, bodies) => self.serve_mcp_http(t, bodies, body_rx),
            Local::Mcp(b) => self.serve_mcp(b, body_rx),
        };
        if self.cfg.access_log {
            let ms = started.elapsed().as_millis();
            let target = truncate(&self.head.target, 120);
            let line = match outcome {
                Served::Done { status, bytes } => {
                    format!(
                        "{} {} → {} · {} ms · {}",
                        self.head.method,
                        target,
                        status,
                        ms,
                        human_bytes(bytes)
                    )
                }
                Served::Cancelled(Some(status)) => {
                    format!(
                        "{} {} → {} · cancelled by the client after {} ms",
                        self.head.method, target, status, ms
                    )
                }
                Served::Cancelled(None) => {
                    format!(
                        "{} {} → cancelled by the client after {} ms",
                        self.head.method, target, ms
                    )
                }
                Served::Failed(what) => {
                    format!("{} {} → {} after {} ms", self.head.method, target, what, ms)
                }
            };
            log::access(&line);
        }
    }

    /// Connects to the configured target, and only to it (§3.8). On failure the stream is
    /// already RESET and the access-log outcome is returned.
    fn connect(&self, t: &Target) -> Result<(net::ReadHalf, net::WriteHalf, Closer), Served> {
        let tcp = match net::connect_tcp(&t.host, t.port, LOCAL_CONNECT_TIMEOUT) {
            Ok(s) => s,
            Err(e) => {
                self.fail(reset_code::LOCAL_CONNECT_FAILED);
                return Err(Served::Failed(format!(
                    "502 local app unreachable at {} ({e})",
                    t.origin()
                )));
            }
        };
        let _ = tcp.set_read_timeout(Some(LOCAL_HEAD_TIMEOUT));
        let split = if t.tls {
            let cfg = if self.cfg.local_insecure_tls {
                net::insecure_local_config()
            } else {
                net::verified_config(true)
            };
            net::split_tls(tcp, &t.host, cfg)
        } else {
            net::split_plain(tcp).map_err(net::ConnectError::Connect)
        };
        let (read_half, write_half, closer) = match split {
            Ok(s) => s,
            Err(
                e @ (net::ConnectError::Tls(_)
                | net::ConnectError::UnknownIssuer
                | net::ConnectError::Untrusted(_)
                | net::ConnectError::Proxy(_)),
            ) => {
                self.fail(reset_code::LOCAL_TLS);
                let e = match e {
                    net::ConnectError::Tls(e) => e,
                    e => e.to_string(),
                };
                return Err(Served::Failed(format!("502 local TLS failed ({e}); --local-insecure-tls accepts a self-signed certificate")));
            }
            Err(net::ConnectError::Timeout) => {
                self.fail(reset_code::LOCAL_TIMEOUT);
                return Err(Served::Failed("504 local TLS handshake timed out".into()));
            }
            Err(net::ConnectError::Connect(e)) => {
                self.fail(reset_code::LOCAL_CONNECT_FAILED);
                return Err(Served::Failed(format!("502 local connection failed ({e})")));
            }
        };
        {
            let mut slot = self.closer.lock().unwrap_or_else(|e| e.into_inner());
            if self.budget.cancelled() {
                closer.close();
                return Err(Served::Cancelled(None));
            }
            *slot = Some(closer.clone());
        }
        Ok((read_half, write_half, closer))
    }

    /// `message`: a body that was read before, instead of `body_rx`.
    fn serve(
        &self,
        t: &Target,
        body_rx: Option<Receiver<Body>>,
        message: Option<(Vec<u8>, Option<mcp::LargeBody>)>,
    ) -> Served {
        // 1. Connect.
        let (read_half, mut write_half, closer) = match self.connect(t) {
            Ok(c) => c,
            Err(outcome) => return outcome,
        };

        // 2. The request head.
        let declared = self
            .head
            .headers
            .iter()
            .any(|(k, _)| k.as_slice() == b"content-length");
        let framing = if message.is_some() {
            RequestFraming::Length
        } else if self.end {
            if declared {
                RequestFraming::Length
            } else {
                RequestFraming::None
            }
        } else if declared {
            RequestFraming::Length
        } else {
            RequestFraming::Chunked
        };
        let mut headers = local_request_headers(
            &self.head.headers,
            self.cfg.host_mode,
            t,
            &request_public(&self.head.headers, &self.public),
        );
        if let Some((body, _)) = &message {
            // The bytes we read, called what we read them as.
            headers.retain(|(k, _)| !matches!(k.as_slice(), b"content-length" | b"content-type"));
            let mut set = |k: &str, v: String| headers.push((k.into(), v.into_bytes()));
            set("content-length", body.len().to_string());
            set("content-type", "application/json".into());
        }
        let raw = http1::request_head(&self.head.method, &self.head.target, &headers, framing);
        if write_half.write_all(&raw).is_err() {
            if self.budget.cancelled() {
                return Served::Cancelled(None);
            }
            self.fail(reset_code::LOCAL_RESET);
            return Served::Failed("502 the local app closed the connection".into());
        }

        // 3. The request body, on its own thread (the app may answer before reading it all).
        if let Some((body, large)) = message {
            let _ = std::thread::Builder::new()
                .name(format!("message-{}", self.stream))
                .spawn(move || {
                    let _ = write_half.write_all(&body);
                    drop(large);
                });
            let result = self.respond(t, read_half, &closer);
            closer.close();
            return result;
        }
        let uploader = body_rx.map(|rx| {
            let tx = self.tx.clone();
            let stream = self.stream;
            std::thread::Builder::new()
                .name(format!("upload-{stream}"))
                .spawn(move || {
                    let _fault = stream_fault(tx.clone(), stream);
                    upload(stream, rx, write_half, framing, tx)
                })
        });

        // 4. The response.
        let result = self.respond(t, read_half, &closer);
        if let Some(Ok(h)) = uploader {
            // The upload thread ends when the body ends or the stream is dropped.
            drop(h);
        }
        closer.close();
        result
    }

    /// `--mcp`: the request goes to the owner's program, in this process.
    fn serve_mcp(&self, bridge: &Arc<Bridge>, body_rx: Option<Receiver<Body>>) -> Served {
        let request = |body| mcp::Request {
            method: &self.head.method,
            target: &self.head.target,
            headers: &self.head.headers,
            body,
        };
        // From its head alone, so that a stranger to the session can't fill the memory.
        let (max, refused) = match bridge.admit(&request(&[])) {
            Ok(max) => (max, None),
            Err(r) => (0, Some(r)),
        };
        let (body, large, refused) = match self.read_message(body_rx, max, refused, &bridge.large) {
            Ok(read) => read,
            Err(outcome) => return outcome,
        };
        let reply = refused.unwrap_or_else(|| bridge.handle(&request(&body)));
        drop((body, large));
        match reply {
            mcp::Reply::Events(events) => {
                let headers = header_bytes(vec![
                    ("content-type", "text/event-stream".into()),
                    ("cache-control", "no-cache, no-transform".into()),
                    ("x-accel-buffering", "no".into()),
                ]);
                // At once: the relay waits 120 s for a head, and a tool may take longer.
                if !self.send_head(200, headers, false) {
                    return Served::Cancelled(Some(200));
                }
                self.stream_events(bridge, &events)
            }
            full => self.send_reply(full),
        }
    }

    /// An answer of ours, whole.
    fn send_reply(&self, reply: mcp::Reply) -> Served {
        match reply {
            mcp::Reply::Full {
                status,
                headers,
                body,
            } => {
                let headers = header_bytes(headers);
                if !self.send_head(status, headers, body.is_empty()) {
                    return Served::Cancelled(Some(status));
                }
                let n = body.len() as u64;
                if n > 0 && !self.send_body(&body, true) {
                    return Served::Cancelled(Some(status));
                }
                Served::Done { status, bytes: n }
            }
            mcp::Reply::Events(_) => Served::Cancelled(None),
        }
    }

    /// The whole body of a message, at most `max` bytes, or a refusal. It is read to its end all the same: the credit
    /// goes back.
    #[allow(clippy::type_complexity)]
    fn read_message(
        &self,
        body_rx: Option<Receiver<Body>>,
        max: usize,
        mut refused: Option<mcp::Reply>,
        bodies: &mcp::LargeBodies,
    ) -> Result<(Vec<u8>, Option<mcp::LargeBody>, Option<mcp::Reply>), Served> {
        let (mut body, mut large) = (Vec::new(), None);
        while let Some(rx) = &body_rx {
            let d = match rx.recv() {
                Ok(Body::Data(d)) => d,
                Ok(Body::End) => break,
                Err(_) => return Err(Served::Cancelled(None)),
            };
            let n = d.len() as u64;
            let size = body.len() + d.len();
            if refused.is_none() && size > max {
                refused = Some(mcp::too_large());
            } else if refused.is_none() && size > mcp::LARGE_BODY && large.is_none() {
                large = bodies.hold(&mcp::Request {
                    method: &self.head.method,
                    target: &self.head.target,
                    headers: &self.head.headers,
                    body: &[],
                });
                if large.is_none() {
                    refused = Some(mcp::too_many_large());
                }
            }
            if refused.is_some() {
                body = Vec::new();
                large = None;
            } else {
                body.extend_from_slice(&d);
            }
            let stream = self.stream;
            if self.tx.send(Input::Consumed { stream, n }).is_err() {
                return Err(Served::Cancelled(None));
            }
        }
        Ok((body, large, refused))
    }

    /// `--to <url> --mcp`: as any app, once the message has been looked at.
    fn serve_mcp_http(
        &self,
        t: &Target,
        bodies: &mcp::LargeBodies,
        body_rx: Option<Receiver<Body>>,
    ) -> Served {
        let refused = screen::head(&self.head.headers);
        if refused.is_none() && body_rx.is_none() && self.head.method != "POST" {
            return self.serve(t, body_rx, None);
        }
        let (body, large, refused) =
            match self.read_message(body_rx, mcp::MAX_MESSAGE, refused, bodies) {
                Ok(read) => read,
                Err(outcome) => return outcome,
            };
        let body = match refused.map_or_else(
            || screen::body(&self.head.method, &body),
            Screened::Answered,
        ) {
            Screened::AsItIs => body,
            Screened::Instead(b) => b,
            Screened::Answered(reply) => return self.send_reply(reply),
        };
        self.serve(t, None, Some((body, large)))
    }

    fn stream_events(&self, bridge: &Bridge, events: &mcp::Events) -> Served {
        let mut bytes = 0u64;
        let mut quiet_since = Instant::now();
        loop {
            // Asked at once after each event that was sent: who has it all may leave, and lost nothing.
            let event = match events.next(MCP_POLL) {
                mcp::Next::Event(e) => e,
                mcp::Next::Idle if self.budget.cancelled() => {
                    return Served::Cancelled(Some(200));
                }
                mcp::Next::Idle if events.standing && bridge.stopping() => Vec::new(),
                mcp::Next::Idle if quiet_since.elapsed() >= MCP_KEEPALIVE => {
                    b": keepalive\n\n".to_vec()
                }
                mcp::Next::Idle => continue,
                mcp::Next::End => Vec::new(),
            };
            let end = event.is_empty();
            if !self.send_body(&event, end) {
                return Served::Cancelled(Some(200));
            }
            if end {
                return Served::Done { status: 200, bytes };
            }
            bytes += event.len() as u64;
            quiet_since = Instant::now();
        }
    }

    /// The session thread refuses such a head too, but its answer comes after this worker's line in the access log.
    fn head_refused(&self, head: &ResponseHead) -> Option<Served> {
        let kind = protocol::encode_response_head(&ResponseHead {
            status: head.status,
            headers: protocol::lowercase_names(&head.headers),
        })
        .err()?
        .kind;
        // The details once: visitors must not fill the log.
        if !self.cfg.shown.head.swap(true, Ordering::Relaxed) {
            log::warn(&match oversize_header(&head.headers) {
                Some((name, len)) => format!(
                    "Refused your app's response: its header `{name}` has {len} bytes, and the tunnel carries at most {} per header. The visitor got an error. Shown once.",
                    protocol::MAX_HEADER_VALUE
                ),
                None => "Refused your app's response: its headers are not valid, or too large for the tunnel (64 KiB, 256 headers). The visitor got an error. Shown once.".to_string(),
            });
        }
        self.fail(match kind {
            protocol::HeadError::TooLarge => reset_code::HEAD_TOO_LARGE,
            _ => reset_code::PROTOCOL_ERROR,
        });
        Some(Served::Failed(format!(
            "502 the tunnel refused the response headers (the app said {})",
            head.status
        )))
    }

    fn send_head(&self, status: u16, headers: Vec<Header>, end: bool) -> bool {
        let head = ResponseHead { status, headers };
        let stream = self.stream;
        self.tx.send(Input::Head { stream, head, end }).is_ok()
    }

    /// `end`: these are the last bytes (there may be none). False when the client left.
    fn send_body(&self, bytes: &[u8], end: bool) -> bool {
        let mut rest = bytes;
        loop {
            let (now, later) = rest.split_at(rest.len().min(protocol::MAX_PAYLOAD));
            let last = later.is_empty();
            let data = Input::Data {
                stream: self.stream,
                data: now.to_vec(),
                end: end && last,
            };
            if !self.budget.acquire(now.len()) || self.tx.send(data).is_err() {
                return false;
            }
            if last {
                return true;
            }
            rest = later;
        }
    }

    fn respond(&self, t: &Target, read_half: net::ReadHalf, closer: &Closer) -> Served {
        let mut r = ResponseReader::new(read_half);
        let head = match r.read_head() {
            Ok(h) => h,
            Err(e) => return self.read_failed(e, None),
        };
        self.forward_response(t, r, head, closer)
    }

    /// Sends the app's response (its head is read) to the relay: HEAD, then the body as DATA.
    fn forward_response(
        &self,
        t: &Target,
        mut r: ResponseReader,
        head: http1::ResponseHead,
        closer: &Closer,
    ) -> Served {
        closer.set_read_timeout(None);
        let kind = match http1::body_kind(&head, &self.head.method) {
            Ok(k) => k,
            Err(e) => return self.read_failed(e, None),
        };
        let status = head.status;
        if !self.cfg.shown.cookie.load(Ordering::Relaxed) {
            for v in head.get("set-cookie") {
                if let Some(why) = cookie_drop_reason(v) {
                    if !self.cfg.shown.cookie.swap(true, Ordering::Relaxed) {
                        log::warn(&format!(
                            "your app set a cookie that AuthProxy will drop: {why}. Shown once. See https://authproxy.app/docs/tunnel#cookies"
                        ));
                    }
                    break;
                }
            }
        }
        let empty = kind == BodyKind::Empty;
        let mut relay_head = relay_response_head(status, head.headers);
        declare_length(&mut relay_head, &kind);
        if self.cfg.host_mode == HostMode::Rewrite {
            let public = request_public(&self.head.headers, &self.public);
            if refused_own_form(&self.head.method, &self.head.headers, &public, status)
                && !self.cfg.shown.form.swap(true, Ordering::Relaxed)
            {
                log::warn(&format!(
                    "your app answered {status} to a form from your site's own pages. If it refused the form's address (Rails, SvelteKit and some Django apps do), use --host-header preserve. Shown once. See https://authproxy.app/docs/tunnel#host-and-origin-headers"
                ));
            }
            let asked = (self.head.method.as_str(), self.head.target.as_str());
            public_redirects(&mut relay_head.headers, |l| {
                public_location(l, t, &public.origin, asked, status)
            });
        }
        if let Some(refused) = self.head_refused(&relay_head) {
            return refused;
        }
        if self
            .tx
            .send(Input::Head {
                stream: self.stream,
                head: relay_head,
                end: empty,
            })
            .is_err()
        {
            return Served::Cancelled(Some(status));
        }
        if empty {
            return Served::Done { status, bytes: 0 };
        }
        r.start_body(kind);
        let mut bytes = 0u64;
        let mut remaining = match kind {
            BodyKind::Length(n) => Some(n),
            _ => None,
        };
        loop {
            match r.next_chunk(protocol::MAX_PAYLOAD) {
                Ok(Some(chunk)) => {
                    let n = chunk.len();
                    bytes += n as u64;
                    if let Some(rem) = remaining.as_mut() {
                        *rem = rem.saturating_sub(n as u64);
                    }
                    let end = remaining == Some(0);
                    if !self.budget.acquire(n) {
                        return Served::Cancelled(Some(status));
                    }
                    if self
                        .tx
                        .send(Input::Data {
                            stream: self.stream,
                            data: chunk,
                            end,
                        })
                        .is_err()
                    {
                        return Served::Cancelled(Some(status));
                    }
                    if end {
                        return Served::Done { status, bytes };
                    }
                }
                Ok(None) => {
                    if !self.budget.acquire(0) {
                        return Served::Cancelled(Some(status));
                    }
                    let _ = self.tx.send(Input::Data {
                        stream: self.stream,
                        data: Vec::new(),
                        end: true,
                    });
                    return Served::Done { status, bytes };
                }
                Err(e) => return self.read_failed(e, Some(status)),
            }
        }
    }

    fn read_failed(&self, e: ReadError, status: Option<u16>) -> Served {
        if self.budget.cancelled() {
            return Served::Cancelled(status);
        }
        let (code, what) = match &e {
            ReadError::Timeout => (
                reset_code::LOCAL_TIMEOUT,
                "504 the local app did not answer in time".to_string(),
            ),
            ReadError::TooLarge => (
                reset_code::HEAD_TOO_LARGE,
                "502 the response head is over 64 KiB".to_string(),
            ),
            ReadError::Malformed(m) => (
                reset_code::LOCAL_RESET,
                format!("502 invalid HTTP/1.1 response from the local app ({m})"),
            ),
            ReadError::Closed => (
                reset_code::LOCAL_RESET,
                "502 the local app closed the connection".to_string(),
            ),
            ReadError::Io(err)
                if err.kind() == std::io::ErrorKind::InvalidData
                    && matches!(&self.cfg.local, Local::Http(t) | Local::McpHttp(t, _) if t.tls) =>
            {
                (
                    reset_code::LOCAL_TLS,
                    format!("502 local TLS error ({err})"),
                )
            }
            ReadError::Io(err) => (
                reset_code::LOCAL_RESET,
                format!("502 local connection error ({err})"),
            ),
        };
        self.fail(code);
        Served::Failed(match status {
            Some(s) => format!(
                "{s}, then {}",
                what.split_once(' ').map(|x| x.1).unwrap_or(&what)
            ),
            None => what,
        })
    }
}

enum Served {
    Done { status: u16, bytes: u64 },
    Cancelled(Option<u16>),
    Failed(String),
}

/// How long a WebSocket handshake may take: the relay waits 30 s for WS_ACCEPT or HEAD.
const WS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

impl Worker {
    /// ADR-052: one WebSocket through the local leg (`Ok`: it was accepted, and has ended). `down` feeds the writer half (this thread,
    /// after the 101); `reader_down` is the reader's way to it (pongs, the close echo).
    fn run_ws(self, down: Receiver<Down>, reader_down: Sender<Down>, stats: Arc<wsleg::Stats>) {
        log::set_label(self.cfg.label.as_deref());
        let _fault = self.on_fault();
        let started = Instant::now();
        let outcome = self.serve_ws(down, reader_down, &stats);
        if !self.cfg.access_log {
            return;
        }
        let target = ws_log_target(&self.head.target);
        let line = match outcome {
            Ok(()) => wsleg::access_line(&target, &stats, started.elapsed()),
            Err(Served::Done { status, bytes }) => format!(
                "WS {target} → refused {status} · {} ms · {}",
                started.elapsed().as_millis(),
                human_bytes(bytes)
            ),
            Err(Served::Cancelled(_)) => format!(
                "WS {target} → cancelled by the client after {} ms",
                started.elapsed().as_millis()
            ),
            Err(Served::Failed(what)) => format!(
                "WS {target} → {what} after {} ms",
                started.elapsed().as_millis()
            ),
        };
        log::access(&line);
    }

    fn serve_ws(
        &self,
        down: Receiver<Down>,
        reader_down: Sender<Down>,
        stats: &Arc<wsleg::Stats>,
    ) -> Result<(), Served> {
        let t = match &self.cfg.local {
            Local::Http(t) => t,
            Local::Mcp(_) | Local::McpHttp(..) => {
                // Refused as an app would: an ordinary answer to the handshake.
                self.send_head(426, Vec::new(), true);
                return Err(Served::Done {
                    status: 426,
                    bytes: 0,
                });
            }
        };
        // 1. Connect: only the configured target (ADR-040 §3.8).
        let (read_half, mut write_half, closer) = self.connect(t)?;
        closer.set_read_timeout(Some(WS_HANDSHAKE_TIMEOUT));
        // 2. The handshake, with our own key, the Host / Origin rules of an HTTP request, the
        //    client's subprotocol list, and no extension.
        let Ok(key) = ws::new_key() else {
            self.fail(reset_code::INTERNAL);
            closer.close();
            return Err(Served::Failed("502 no OS randomness".into()));
        };
        let headers = local_request_headers(
            &self.head.headers,
            self.cfg.host_mode,
            t,
            &request_public(&self.head.headers, &self.public),
        );
        let offered = wsleg::offered_protocols(&self.head.headers);
        let raw = wsleg::handshake_request(&self.head.target, &headers, &key);
        if write_half
            .write_all(&raw)
            .and_then(|_| write_half.flush())
            .is_err()
        {
            closer.close();
            if self.budget.cancelled() {
                return Err(Served::Cancelled(None));
            }
            self.fail(reset_code::LOCAL_RESET);
            return Err(Served::Failed(
                "502 the local app closed the connection".into(),
            ));
        }
        let mut r = ResponseReader::new(read_half);
        let head = match r.read_upgrade_head() {
            Ok(h) => h,
            Err(e) => {
                let out = self.read_failed(e, None);
                closer.close();
                return Err(out);
            }
        };
        if head.status != 101 {
            // A refusal: back to the client as an ordinary response.
            let out = self.forward_response(t, r, head, &closer);
            closer.close();
            return Err(out);
        }
        let protocol = match wsleg::check_upgrade(&head, &key, &offered) {
            Ok(p) => p,
            Err(why) => {
                self.fail(reset_code::LOCAL_RESET);
                closer.close();
                return Err(Served::Failed(format!(
                    "502 invalid WebSocket handshake from the local app ({why})"
                )));
            }
        };
        closer.set_read_timeout(None);
        if self
            .tx
            .send(Input::WsAccepted {
                stream: self.stream,
                protocol,
            })
            .is_err()
        {
            closer.close();
            return Err(Served::Cancelled(Some(101)));
        }
        // 3. The pumps: the reader on its own thread, the writer here.
        let (read_half, buffered) = r.into_parts();
        let mut reader = WsReader::from_parts(read_half, buffered);
        let pong = Arc::new(wsleg::PongSlot::default());
        let (tx, budget, stream, up_stats, up_pong) = (
            self.tx.clone(),
            self.budget.clone(),
            self.stream,
            stats.clone(),
            pong.clone(),
        );
        let reader_thread = std::thread::Builder::new()
            .name(format!("ws-up-{stream}"))
            .spawn(move || {
                let _fault = stream_fault(tx.clone(), stream);
                let up_tx = tx.clone();
                wsleg::pump_up(
                    &mut reader,
                    &reader_down,
                    &up_pong,
                    &up_stats,
                    |n| budget.acquire(n),
                    |e| {
                        let input = match e {
                            UpEvent::Piece { data, binary, more } => Input::WsSend {
                                stream,
                                data,
                                binary,
                                more,
                            },
                            UpEvent::Close { code, reason } => Input::WsClosed {
                                stream,
                                code,
                                reason,
                            },
                        };
                        up_tx.send(input).is_ok()
                    },
                );
            });
        let mut writer = WsWriter::new(write_half);
        let tx = self.tx.clone();
        wsleg::pump_down(&mut writer, &down, &pong, &closer, stats, |n| {
            let _ = tx.send(Input::Consumed { stream, n });
        });
        closer.close();
        if let Ok(t) = reader_thread {
            let _ = t.join();
        }
        Ok(())
    }
}

/// Writes the request body to the app and credits each piece once written (§3.5).
fn upload(
    stream: u32,
    rx: Receiver<Body>,
    mut w: net::WriteHalf,
    framing: RequestFraming,
    tx: Sender<Input>,
) {
    let mut broken = false;
    while let Ok(b) = rx.recv() {
        match b {
            Body::Data(d) => {
                let n = d.len() as u64;
                if !broken {
                    let r = if framing == RequestFraming::Chunked {
                        w.write_all(&http1::chunk(&d))
                    } else {
                        w.write_all(&d)
                    };
                    // An app that stops reading (it answered already, or closed) gets no more
                    // bytes; they are still credited, as discarded.
                    broken = r.is_err();
                }
                if tx.send(Input::Consumed { stream, n }).is_err() {
                    return;
                }
            }
            Body::End => {
                if !broken && framing == RequestFraming::Chunked {
                    let _ = w.write_all(http1::LAST_CHUNK);
                }
                let _ = w.flush();
                return;
            }
        }
    }
}

/// A WebSocket's target for the access line: the path only, since a WebSocket's query often
/// carries a token (`?token=…`), and a socket's line is printed when it ends, maybe hours later.
fn ws_log_target(target: &str) -> String {
    truncate(target.split_once('?').map_or(target, |(path, _)| path), 120)
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        // Targets are ASCII (0x21–0x7E, §3.3), so byte slicing is safe.
        format!("{}…", &s[..max])
    }
}

pub fn human_bytes(n: u64) -> String {
    if n < 1000 {
        format!("{n} B")
    } else if n < 1_000_000 {
        format!("{:.1} kB", n as f64 / 1e3)
    } else if n < 1_000_000_000 {
        format!("{:.1} MB", n as f64 / 1e6)
    } else {
        format!("{:.2} GB", n as f64 / 1e9)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(k: &str, v: &str) -> Header {
        (k.as_bytes().to_vec(), v.as_bytes().to_vec())
    }

    const PUB: &str = "https://app-x7k.on.authproxy.app";

    /// The headers an app compares, after the rules: host, origin, forwarded host, proto, referer.
    fn seen(mode: HostMode, to: &str, incoming: &[Header]) -> Vec<Option<String>> {
        let out = local_request_headers(
            incoming,
            mode,
            &Target::parse(to).unwrap(),
            &request_public(incoming, &public_of(PUB)),
        );
        [
            "host",
            "origin",
            "x-forwarded-host",
            "x-forwarded-proto",
            "referer",
        ]
        .iter()
        .map(|n| {
            let all: Vec<_> = out.iter().filter(|(k, _)| k == n.as_bytes()).collect();
            assert!(all.len() <= 1, "{n} sent twice");
            all.first()
                .map(|(_, v)| String::from_utf8(v.clone()).unwrap())
        })
        .collect()
    }
    fn some(v: [&str; 5]) -> Vec<Option<String>> {
        v.iter()
            .map(|x| (!x.is_empty()).then(|| x.to_string()))
            .collect()
    }

    #[test]
    fn a_fault_in_a_worker_ends_its_request_and_tells_the_session() {
        let (tx, rx) = mpsc::channel();
        let t = std::thread::spawn(move || {
            let _fault = OnFault(tx, || Input::Failed {
                stream: 7,
                code: reset_code::INTERNAL,
            });
            panic!("a test's fault");
        });
        assert!(t.join().is_err());
        assert!(matches!(rx.recv(), Ok(Input::Failed { stream: 7, .. })));
        // Without a fault nothing is said.
        let (tx, rx) = mpsc::channel();
        drop(OnFault(tx, || Input::WsLost(String::new())));
        assert!(rx.recv().is_err());
    }

    #[test]
    fn the_length_goes_on_once_and_as_parsed() {
        let lengths = |raw: &[u8], method: &str| {
            let head = http1::parse_head(raw).unwrap();
            let kind = http1::body_kind(&head, method).unwrap();
            let mut relay = relay_response_head(head.status, head.headers);
            declare_length(&mut relay, &kind);
            relay
                .headers
                .iter()
                .filter(|(k, _)| k == b"content-length")
                .map(|(_, v)| String::from_utf8(v.clone()).unwrap())
                .collect::<Vec<_>>()
        };
        let twice = b"HTTP/1.1 200 OK\r\nContent-Length: 05\r\nContent-Length: 5";
        assert_eq!(lengths(twice, "GET"), ["5"]);
        assert!(lengths(twice, "HEAD").is_empty());
        let chunked = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked";
        assert!(lengths(chunked, "GET").is_empty());
        let same = b"HTTP/1.1 304 Not Modified\r\nContent-Length: 5";
        assert!(lengths(same, "GET").is_empty());
    }

    #[test]
    fn the_header_that_is_too_long_is_named() {
        let h = |n: &str, len: usize| (n.as_bytes().to_vec(), vec![b'a'; len]);
        let max = protocol::MAX_HEADER_VALUE;
        assert_eq!(oversize_header(&[h("a", max)]), None);
        assert_eq!(
            oversize_header(&[h("a", 1), h("set-cookie", max + 1)]),
            Some(("set-cookie".to_string(), max + 1))
        );
    }

    #[test]
    fn rewrite_mode_gives_one_address_to_the_sites_own_requests() {
        let own = [
            h("host", "x"),
            h("origin", PUB),
            h("referer", &format!("{PUB}/form?x=1")),
            h("x-forwarded-host", "app-x7k.on.authproxy.app"),
            h("x-forwarded-proto", "https"),
            h("x-forwarded-port", "8443"),
        ];
        assert_eq!(
            seen(HostMode::Rewrite, "http://localhost:3000", &own),
            some([
                "localhost:3000",
                "http://localhost:3000",
                "localhost:3000",
                "https",
                "https://localhost:3000/form?x=1"
            ])
        );
        assert_eq!(
            seen(HostMode::Rewrite, "https://127.0.0.1:8443", &own),
            some([
                "127.0.0.1:8443",
                "https://127.0.0.1:8443",
                "127.0.0.1:8443",
                "https",
                "https://127.0.0.1:8443/form?x=1"
            ])
        );
        assert_eq!(
            seen(HostMode::Preserve, "http://localhost:3000", &own),
            some([
                "app-x7k.on.authproxy.app",
                PUB,
                "app-x7k.on.authproxy.app",
                "https",
                &format!("{PUB}/form?x=1")
            ])
        );
        let out = local_request_headers(
            &own,
            HostMode::Rewrite,
            &Target::parse("3000").unwrap(),
            &public_of(PUB),
        );
        assert!(!out.iter().any(|(k, _)| k == b"x-forwarded-port"));
    }

    #[test]
    fn rewrite_mode_leaves_every_other_request_public() {
        // A page load: no Origin, and its Referer stays.
        assert_eq!(
            seen(
                HostMode::Rewrite,
                "3000",
                &[h("referer", &format!("{PUB}/x"))]
            ),
            some([
                "localhost:3000",
                "",
                "app-x7k.on.authproxy.app",
                "https",
                &format!("{PUB}/x")
            ])
        );
        // Another site never becomes the app itself, whatever else it sends.
        for evil in [
            "https://evil.example",
            "null",
            "https://app-x7k.on.authproxy.app.evil.example",
            "http://app-x7k.on.authproxy.app",
        ] {
            assert_eq!(
                seen(
                    HostMode::Rewrite,
                    "3000",
                    &[h("origin", evil), h("referer", &format!("{PUB}/x"))]
                ),
                some([
                    "localhost:3000",
                    evil,
                    "app-x7k.on.authproxy.app",
                    "https",
                    &format!("{PUB}/x")
                ])
            );
        }
        // Two Origin headers: neither is trusted.
        let two = local_request_headers(
            &[h("origin", PUB), h("origin", "https://evil.example")],
            HostMode::Rewrite,
            &Target::parse("3000").unwrap(),
            &public_of(PUB),
        );
        assert!(two.contains(&h("origin", PUB)) && two.contains(&h("x-forwarded-proto", "https")));
        // Someone else's Referer on the site's own request.
        for r in [
            "https://evil.example/x",
            "https://app-x7k.on.authproxy.app.evil.example/x",
        ] {
            assert_eq!(
                seen(
                    HostMode::Rewrite,
                    "3000",
                    &[h("origin", PUB), h("referer", r)]
                )[4]
                .as_deref(),
                Some(r)
            );
        }
    }

    #[test]
    fn a_custom_domain_is_the_sites_own_address_too() {
        let custom = [
            h("origin", "https://admin.acme.com"),
            h("x-forwarded-host", "admin.acme.com"),
        ];
        assert_eq!(
            seen(HostMode::Rewrite, "3000", &custom),
            some([
                "localhost:3000",
                "http://localhost:3000",
                "localhost:3000",
                "https",
                ""
            ])
        );
        assert_eq!(
            seen(HostMode::Preserve, "3000", &custom),
            some([
                "admin.acme.com",
                "https://admin.acme.com",
                "admin.acme.com",
                "https",
                ""
            ])
        );
        // The other address of the same site is another site to it.
        assert_eq!(
            seen(
                HostMode::Rewrite,
                "3000",
                &[h("origin", PUB), h("x-forwarded-host", "admin.acme.com")]
            )[1]
            .as_deref(),
            Some(PUB)
        );
        // Not a host name, or named twice: WELCOME's address.
        for bad in [
            vec![h("x-forwarded-host", "a b")],
            vec![h("x-forwarded-host", "")],
            vec![
                h("x-forwarded-host", "a.com"),
                h("x-forwarded-host", "b.com"),
            ],
        ] {
            assert_eq!(request_public(&bad, &public_of(PUB)).origin, PUB);
        }
    }

    #[test]
    fn a_hint_is_for_a_refused_form_of_the_sites_own_pages() {
        let form = |origin: &str, kind: &str| [h("origin", origin), h("content-type", kind)];
        let hinted = |method: &str, headers: &[Header], status: u16| {
            refused_own_form(method, headers, &public_of(PUB), status)
        };
        let own = form(PUB, "application/x-www-form-urlencoded; charset=UTF-8");
        assert!(hinted("POST", &own, 422) && hinted("PATCH", &own, 403));
        assert!(hinted(
            "POST",
            &form(PUB, "multipart/form-data; boundary=x"),
            403
        ));
        assert!(!hinted("POST", &own, 200) && !hinted("POST", &own, 401));
        assert!(!hinted("GET", &own, 403));
        // An API's validation errors, and what an app is right to refuse.
        assert!(!hinted("POST", &form(PUB, "application/json"), 422));
        let evil = form("https://evil.example", "application/x-www-form-urlencoded");
        assert!(!hinted("POST", &evil, 403));
        assert!(!hinted("POST", &own[1..], 403));
    }

    #[test]
    fn every_header_that_redirects_leads_to_the_site() {
        let target = Target::parse("3000").unwrap();
        let after = |name: &str, value: &str| {
            let mut headers = [h(name, value)];
            public_redirects(&mut headers, |l| {
                public_location(l, &target, PUB, ("POST", "/f"), 200)
            });
            String::from_utf8(headers[0].1.clone()).unwrap()
        };
        for name in REDIRECT_HEADERS {
            let name = std::str::from_utf8(name).unwrap();
            assert_eq!(
                after(name, "http://localhost:3000/a"),
                format!("{PUB}/a"),
                "{name}"
            );
            for same in [
                "/a",
                "https://evil.example/a",
                r#"{"path":"http://localhost:3000/a"}"#,
            ] {
                assert_eq!(after(name, same), same, "{name}");
            }
        }
        let local = "http://localhost:3000/a";
        assert_eq!(
            after("x-action-redirect", &format!("{local};push")),
            format!("{PUB}/a;push")
        );
        assert_eq!(after("link", local), local);
    }

    #[test]
    fn a_location_that_names_the_target_becomes_the_sites() {
        let answer = |to: &str, l: &str, method: &str, status: u16| {
            public_location(
                l.as_bytes(),
                &Target::parse(to).unwrap(),
                PUB,
                (method, "/f?a=1"),
                status,
            )
            .map(|v| String::from_utf8(v).unwrap())
        };
        let map = |to: &str, l: &str, method: &str| answer(to, l, method, 302);
        for (from, path) in [
            ("http://localhost:3000/done?x=1#y", "/done?x=1#y"),
            ("https://localhost:3000/done", "/done"),
            ("HTTP://LOCALHOST:3000/Done", "/Done"),
            ("http://127.0.0.1:3000/done", "/done"),
            ("http://[::1]:3000/done", "/done"),
            ("//localhost:3000/done", "/done"),
            ("http://localhost:3000", "/"),
            ("http://localhost:3000?q=1", "/?q=1"),
            ("http://localhost:3000//evil.example/x", "//evil.example/x"),
            ("http://localhost:3000/f?a=1", "/f?a=1"),
        ] {
            assert_eq!(
                map("3000", from, "POST"),
                Some(format!("{PUB}{path}")),
                "{from}"
            );
        }
        for from in [
            "/done",
            "done",
            "",
            "?x",
            "http://localhost/done",
            "http://localhost:3001/x",
            "https://example.com:3000/x",
            "http://localhost:3000.evil.example/x",
            "http://localhost.evil.example:3000/",
            "http://localhost:3000\\@evil.example",
            "https://idp.example/a?redirect_uri=http://localhost:3000/cb",
            "myapp://localhost:3000/x",
            "http://localhost:99999/",
        ] {
            assert_eq!(map("3000", from, "POST"), None, "{from}");
        }
        // The same for a server action's redirect, which keeps how it navigates.
        let action = |v: &str| {
            let map = |l: &[u8]| map("3000", std::str::from_utf8(l).unwrap(), "POST");
            action_redirect(v.as_bytes(), |l| map(l).map(String::into_bytes))
                .map(|v| String::from_utf8(v).unwrap())
        };
        for kind in [";push", ";replace", ""] {
            assert_eq!(
                action(&format!("https://localhost:3000/a;b{kind}")),
                Some(format!("{PUB}/a;b{kind}"))
            );
        }
        assert_eq!(action("/done;push"), None);
        assert_eq!(action("https://evil.example/;push"), None);
        // A name in front of the host (built here: a secret scanner takes the whole URL for a password).
        let named = ["http://localhost:3000", "evil.example/x"].join("@");
        assert_eq!(map("3000", &named, "POST"), None);
        // A GET sent to its own address would loop.
        assert_eq!(map("3000", "https://localhost:3000/f?a=1#z", "GET"), None);
        assert_eq!(
            map("3000", "http://localhost:3000/f?a=2", "GET"),
            Some(format!("{PUB}/f?a=2"))
        );
        // So would a POST that must stay a POST (Rails' force_ssl); after a 302 or 303 it becomes a GET.
        for status in [307, 308] {
            assert_eq!(
                answer("3000", "https://localhost:3000/f?a=1", "POST", status),
                None
            );
            assert_eq!(
                answer("3000", "https://localhost:3000/g", "POST", status),
                Some(format!("{PUB}/g"))
            );
        }
        // Default ports, under either scheme, and a target that isn't this machine.
        for (to, from) in [
            ("http://app", "https://app/x"),
            ("http://app", "http://app/x"),
            ("http://app", "http://app:80/x"),
            ("https://app", "http://app/x"),
            ("http://app:443", "https://app/x"),
        ] {
            assert_eq!(map(to, from, "POST"), Some(format!("{PUB}/x")), "{from}");
        }
        assert_eq!(map("http://app", "https://app:8443/x", "POST"), None);
        assert_eq!(map("http://app:8080", "https://app/x", "POST"), None);
        assert_eq!(map("http://app", "https://app/f?a=1", "GET"), None);
        assert_eq!(
            map("https://nas.lan", "https://nas.lan/x", "POST"),
            Some(format!("{PUB}/x"))
        );
        assert_eq!(map("https://nas.lan", "https://localhost/x", "POST"), None);
    }

    #[test]
    fn response_heads_drop_hop_by_hop() {
        let head = relay_response_head(
            200,
            vec![
                h("content-type", "text/event-stream"),
                h("connection", "keep-alive, x-private"),
                h("x-private", "1"),
                h("content-length", "5"),
                h("transfer-encoding", "chunked"),
                h("set-cookie", "a=b"),
            ],
        );
        assert_eq!(
            head.headers,
            vec![
                h("content-type", "text/event-stream"),
                h("set-cookie", "a=b")
            ]
        );
    }

    #[test]
    fn cookie_warnings() {
        assert!(cookie_drop_reason(b"sid=1; Path=/; HttpOnly").is_none());
        assert!(cookie_drop_reason(b"sid=1; Domain=example.com").is_some());
        assert!(cookie_drop_reason(b"sid=1; domain").is_some());
        assert!(cookie_drop_reason(b"__Host-authproxy_session=x; Path=/").is_some());
        assert!(cookie_drop_reason(b"AuthProxy_x=1").is_some());
        assert!(cookie_drop_reason(b"domainish=1; Path=/").is_none());
    }

    #[test]
    fn budget_blocks_until_released_or_cancelled() {
        let b = Budget::new();
        assert!(b.acquire(STREAM_BUFFER));
        let b2 = b.clone();
        let t = std::thread::spawn(move || b2.acquire(1));
        std::thread::sleep(Duration::from_millis(50));
        b.release(STREAM_BUFFER);
        assert!(t.join().unwrap());
        assert!(b.acquire(STREAM_BUFFER - 1));
        let b3 = b.clone();
        let t = std::thread::spawn(move || b3.acquire(10));
        std::thread::sleep(Duration::from_millis(50));
        b.cancel();
        assert!(!t.join().unwrap());
    }

    /// Seconds after which a connection is given up, within `for_secs`. Each second the app sends `sends` bytes if
    /// there is room, the link carries `up` of what waits (at most `buffer`), and `down(second)` bytes arrive. A
    /// ping is answered once all that was sent before it has gone, unless `up` is 0.
    fn given_up(
        sends: u64,
        up: u64,
        buffer: u64,
        down: impl Fn(u64) -> u64,
        for_secs: u64,
    ) -> Option<u64> {
        let (t0, w0) = (Instant::now(), SystemTime::now());
        let mut l = Liveness::new(t0, w0);
        let (mut gone, mut pings) = (0, VecDeque::new());
        for n in 1..for_secs {
            gone = (gone + up).min(l.sent);
            l.sent += sends.min(buffer.saturating_sub(l.sent - gone));
            while up > 0 && pings.front().is_some_and(|at| *at <= gone) {
                pings.pop_front();
                l.heard.pongs.fetch_add(1, Ordering::Relaxed);
                l.heard.bytes.fetch_add(1, Ordering::Relaxed);
            }
            l.heard.bytes.fetch_add(down(n), Ordering::Relaxed);
            match l.check(t0 + Duration::from_secs(n), w0 + Duration::from_secs(n)) {
                Keepalive::Dead => return Some(n),
                Keepalive::Ping => pings.push_back(l.sent),
                Keepalive::Wait => {}
            }
        }
        None
    }

    #[test]
    fn a_silent_connection_is_dead_soon_after_a_ping() {
        // Pinged after 20 s, though WELCOME says 30, and given up 15 s later.
        assert_eq!(given_up(0, 0, 0, |_| 0, 200), Some(36));
        // Frames arrive but no pong does: our own direction is dead.
        assert_eq!(given_up(0, 0, 0, |_| 100, 200), Some(66));
        // It works, and nobody uses it.
        assert_eq!(given_up(0, 1000, 0, |_| 0, 2000), None);
        let mut l = Liveness::new(Instant::now(), SystemTime::now());
        l.set_interval(30, Instant::now());
        assert_eq!(l.every, MAX_PING_EVERY);
    }

    #[test]
    fn a_slow_link_that_is_full_is_not_a_dead_connection() {
        const K: u64 = 1024;
        // Uploads that never end, over 0.25 to 8 Mbit/s, with nothing else heard from the relay.
        for up in [32 * K, 64 * K, 128 * K, K * K] {
            for buffer in [256 * K, 640 * K, 4096 * K] {
                assert_eq!(
                    given_up(u64::MAX, up, buffer, |_| 0, 2000),
                    None,
                    "{up} {buffer}"
                );
                assert_eq!(given_up(u64::MAX, up, buffer, |n| n % 7 * 50, 2000), None);
            }
        }
        // The upload ends and the link is dead: noticed all the same, a while later.
        assert!(given_up(300 * K, 0, 600 * K, |_| 0, 2000).is_some_and(|n| n < 120));
        assert!(given_up(u64::MAX, 0, 4096 * K, |_| 0, 2000).is_some());
        // An answer that waits behind a large download.
        assert_eq!(given_up(0, 0, 0, |_| 128 * K, 1000), None);
    }

    #[test]
    fn a_computer_that_slept_asks_at_once() {
        let (t0, w0) = (Instant::now(), SystemTime::now());
        let s = Duration::from_secs;
        let mut l = Liveness::new(t0, w0);
        assert!(l.wait(t0) <= s(5));
        assert_eq!(l.check(t0 + s(5), w0 + s(5)), Keepalive::Wait);
        assert_eq!(l.check(t0 + s(6), w0 + s(3600)), Keepalive::Ping);
        assert_eq!(l.check(t0 + s(22), w0 + s(3616)), Keepalive::Dead);
        // A clock set back is no sleep.
        let mut l = Liveness::new(t0, w0);
        assert_eq!(l.check(t0 + s(5), w0 - s(3600)), Keepalive::Wait);
    }

    /// Takes up to `n` data frames at `now`, a fresh round per stream turn; returns how many went.
    fn take_n(p: &mut Pacer, n: usize, now: Instant) -> usize {
        let mut round = 0;
        (0..n)
            .take_while(|_| {
                if round == PACE_ROUND {
                    round = 0;
                }
                p.take(1, now, &mut round)
            })
            .count()
    }

    #[test]
    fn pacer_holds_data_never_control_frames() {
        let t0 = Instant::now();
        let ms = Duration::from_millis;
        let mut p = Pacer::new(t0);
        // Before WELCOME nothing is paced (and no data can be sent anyway).
        assert!(p.take(1, t0, &mut 0));
        p.sent(1, t0);
        assert_eq!(p.wait(t0), None);
        // 2,000 frames/s: 1,800 for the connector, a bucket of 1,440 (0.8 s), resumes at 18.
        p.set_limit(2_000, t0);
        assert_eq!(take_n(&mut p, 2_000, t0), 1_440);
        assert_eq!(p.last_stream, 1);
        assert!(!p.take(3, t0, &mut 0), "an empty bucket holds data");
        p.sent(1_440, t0); // the data frames: their tokens were taken already
        p.sent(5, t0); // 5 control frames go anyway, and leave a debt
        assert!(!p.take(3, t0 + ms(30), &mut 0), "held until resumed");
        // 5 + 18 tokens at 1,800/s: 12.8 ms.
        assert_eq!(p.wait(t0), Some(ms(13)));
        assert!(!p.resume(t0 + ms(12)));
        assert!(p.resume(t0 + ms(13)));
        assert_eq!(p.wait(t0 + ms(13)), None);
        assert!(p.take(3, t0 + ms(13), &mut 0));
        // A lower rate later keeps no more than its own bucket.
        p.set_limit(1, t0 + ms(13));
        assert!(p.tokens <= 1.0);
    }

    #[test]
    fn pacer_lets_a_page_load_through_at_once() {
        // ~200 small requests (HEAD + DATA each) on a fresh connection: no wait.
        let t0 = Instant::now();
        let mut p = Pacer::new(t0);
        p.set_limit(2_000, t0);
        assert_eq!(take_n(&mut p, 400, t0), 400);
        p.sent(800, t0);
        assert_eq!(p.wait(t0), None);
        // And the bucket is refilled within a second, never more than 0.8 s of the rate.
        let later = t0 + Duration::from_secs(60);
        assert_eq!(take_n(&mut p, 5_000, later), 1_440);
    }

    #[test]
    fn pacer_debt_is_at_most_one_bucket() {
        let t0 = Instant::now();
        let t = t0 + Duration::from_secs(60); // past the first 10 s
        let mut p = Pacer::new(t0);
        p.set_limit(2_000, t0);
        // 10,000 control frames at once (HEADs, WINDOWs, WS_CLOSEs at shutdown): the debt stops at
        // one bucket, so data waits (1,440 + 18) / 1,800 s, not (10,000 − 1,440 + 18) / 1,800 s.
        p.sent(10_000, t);
        assert!(!p.take(1, t, &mut 0));
        assert_eq!(p.wait(t), Some(Duration::from_millis(810)));
    }

    #[test]
    fn pacer_rounds_share_the_bucket_between_streams() {
        let t0 = Instant::now();
        let mut p = Pacer::new(t0);
        p.set_limit(2_000, t0);
        let mut round = 0;
        for _ in 0..PACE_ROUND {
            assert!(p.take(1, t0, &mut round));
        }
        // The stream's round is over: it waits for the next round, which is due at once.
        assert!(!p.take(1, t0, &mut round));
        assert!(!p.held);
        assert_eq!(p.wait(t0), Some(Duration::ZERO));
        assert!(p.resume(t0));
        assert_eq!(p.wait(t0), None);
        // Another stream in the meantime has a round of its own.
        assert!(p.take(3, t0, &mut 0));
    }

    #[test]
    fn pacer_keeps_a_young_connection_under_the_rate() {
        // The relay averages over the connection's life until it is 10 s old, and weighs small
        // frames 4× above the rate: 95 % of the rate per second begun since WELCOME.
        let t0 = Instant::now();
        let ms = Duration::from_millis;
        let mut p = Pacer::new(t0);
        p.set_limit(2_000, t0);
        assert_eq!(take_n(&mut p, 2_000, t0), 1_440);
        // Half a second later 900 tokens are back, but only 1,900 − 1,440 frames fit this second.
        p.resume(t0 + ms(500));
        assert_eq!(take_n(&mut p, 2_000, t0 + ms(500)), 460);
        assert_eq!(p.wait(t0 + ms(500)), Some(ms(500)));
        assert!(!p.resume(t0 + ms(999)));
        assert!(p.resume(t0 + ms(1_000)));
        // From 10 s on, only the bucket counts.
        let mut p = Pacer::new(t0);
        p.set_limit(2_000, t0);
        p.sent(100_000, t0 + Duration::from_secs(9));
        let t = t0 + Duration::from_secs(11);
        p.resume(t);
        assert_eq!(take_n(&mut p, 5_000, t), 1_440);
    }

    #[test]
    fn websocket_access_lines_have_no_query() {
        assert_eq!(ws_log_target("/socket?token=secret&x=1"), "/socket");
        assert_eq!(ws_log_target("/socket"), "/socket");
        assert_eq!(ws_log_target("/?"), "/");
        assert_eq!(
            ws_log_target(&format!("/{}", "a".repeat(200))).len(),
            120 + "…".len()
        );
    }

    #[test]
    fn sizes() {
        assert_eq!(human_bytes(999), "999 B");
        assert_eq!(human_bytes(3400), "3.4 kB");
        assert_eq!(truncate("/abc", 2), "/a…");
    }
}

#[cfg(test)]
#[path = "tunnel_ws_test.rs"]
mod ws_e2e;
