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

use crate::config;
use crate::http1::{self, BodyKind, ReadError, RequestFraming, ResponseReader, Target};
use crate::log;
use crate::net::{self, Closer};
use crate::protocol::{
    self, format_notice, reset_code, ConnectorSession, Event, Header, HelloFields, RequestHead,
    ResponseHead, SendHeadError, Welcome,
};
use crate::ws::{self, Message};
use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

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

/// How the `Host` header reaches the local app (§3.8).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum HostMode {
    /// `Host` (and a same-site `Origin`) become the target's; the public host goes in
    /// `X-Forwarded-Host`.
    Rewrite,
    /// Keep the public host and origin.
    Preserve,
}

#[derive(Debug, Clone)]
pub struct RunConfig {
    pub target: Target,
    pub host_mode: HostMode,
    pub local_insecure_tls: bool,
    pub access_log: bool,
    pub max_streams: u32,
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

#[derive(Debug, PartialEq)]
enum Keepalive {
    Wait,
    Ping,
    /// Two pings went unanswered (§3.6): the connection is dead.
    Dead,
}

fn keepalive(now: Instant, next_ping: Instant, last_pong: Instant, every: Duration) -> Keepalive {
    if now < next_ping {
        Keepalive::Wait
    } else if now.duration_since(last_pong) > every * 2 + Duration::from_secs(5) {
        Keepalive::Dead
    } else {
        Keepalive::Ping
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

/// The session thread's view of one stream.
struct StreamCtl {
    body_tx: Option<Sender<Body>>,
    budget: Arc<Budget>,
    closer: Arc<Mutex<Option<Closer>>>,
    pending: VecDeque<(Vec<u8>, bool)>,
    /// The response's END_STREAM went out.
    response_done: bool,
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
    let reader_thread = std::thread::Builder::new()
        .name("relay-reader".into())
        .spawn(move || loop {
            match reader.read_message() {
                Ok(m) => {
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
    };
    let outcome = s.run(&rx, on_welcome);

    // Tear down: every local leg, then the socket (unblocks the reader thread).
    for (_, mut st) in s.streams.drain() {
        st.cancel();
    }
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
}

enum Step {
    Continue,
    End(Outcome),
}

impl SessionThread<'_> {
    fn run(&mut self, rx: &Receiver<Input>, on_welcome: &mut dyn FnMut(&Welcome)) -> Outcome {
        let hello = HelloFields {
            cli: config::cli_version(),
            os: config::platform(),
            features: vec![],
            window: Some(HELLO_WINDOW),
            conn_window: Some(HELLO_CONN_WINDOW),
            keepalive: None,
        };
        if self.engine.hello(hello).is_err() {
            return Outcome::Lost("could not start the handshake".into());
        }
        if let Err(e) = self.flush_frames() {
            return Outcome::Lost(e);
        }

        let started = Instant::now();
        let mut ping_every = Duration::from_secs(30);
        let mut next_ping = Instant::now() + ping_every;
        let mut last_pong = Instant::now();
        let mut shutdown_deadline: Option<Instant> = None;

        loop {
            let now = Instant::now();
            let wait = if let Some(d) = shutdown_deadline {
                d.saturating_duration_since(now)
                    .min(Duration::from_millis(200))
            } else if self.welcome.is_none() {
                (started + WELCOME_TIMEOUT).saturating_duration_since(now)
            } else {
                next_ping.saturating_duration_since(now)
            };
            let step = match rx.recv_timeout(wait) {
                Ok(Input::Shutdown) => {
                    if self.welcome.is_none() || shutdown_deadline.is_some() {
                        let _ = self.writer.close(1000, "bye");
                        return Outcome::Shutdown;
                    }
                    let _ = self.engine.go_away(0, "bye");
                    shutdown_deadline = Some(Instant::now() + SHUTDOWN_GRACE);
                    Step::Continue
                }
                Ok(input) => self.handle(input, &mut last_pong),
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
            // Events can produce frames and frames can be refused: drive to a fixed point.
            if let Err(e) = self.drive(on_welcome) {
                return Outcome::Lost(e);
            }
            if let Some(w) = &self.welcome {
                let p = Duration::from_secs(u64::from(w.ping_seconds.clamp(5, 300)));
                if p != ping_every {
                    ping_every = p;
                    next_ping = Instant::now() + ping_every;
                }
            }
            // §3.6 keepalive, checked on every turn: a busy connection never times out of
            // `recv_timeout`, and must keep pinging (the relay closes 4008 after 75 s silence).
            if self.welcome.is_some() && shutdown_deadline.is_none() {
                match keepalive(Instant::now(), next_ping, last_pong, ping_every) {
                    Keepalive::Wait => {}
                    Keepalive::Dead => {
                        return Outcome::Lost("the relay stopped answering keepalives".into())
                    }
                    Keepalive::Ping => {
                        next_ping = Instant::now() + ping_every;
                        if let Err(e) = self.writer.text("ping") {
                            return Outcome::Lost(e.to_string());
                        }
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
                if self.engine.active_streams() == 0 || Instant::now() >= d {
                    let _ = self.writer.close(1000, "bye");
                    return Outcome::Shutdown;
                }
            }
        }
    }

    fn flush_frames(&mut self) -> Result<(), String> {
        for f in self.engine.take_frames() {
            if log::debug_enabled() {
                log::debug(&format!(
                    "send frame type={:#04x} stream={} len={}",
                    f[0],
                    u32::from_be_bytes([f[2], f[3], f[4], f[5]]),
                    f.len()
                ));
            }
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

    fn handle(&mut self, input: Input, last_pong: &mut Instant) -> Step {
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
                if t == "pong" {
                    *last_pong = Instant::now();
                }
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
            Input::Shutdown => {}
        }
        Step::Continue
    }

    fn cancel(&mut self, stream: u32) {
        if let Some(mut st) = self.streams.remove(&stream) {
            st.cancel();
        }
    }

    /// Frames as much queued response data as the credit allows.
    fn flush_stream(&mut self, stream: u32) {
        let Some(st) = self.streams.get_mut(&stream) else {
            return;
        };
        let mut done = false;
        let mut failed = false;
        while let Some((data, end)) = st.pending.front_mut() {
            let end = *end;
            if data.is_empty() {
                if end {
                    if self.engine.send_data(stream, &[], true).is_err() {
                        failed = true;
                        break;
                    }
                    done = true;
                }
                st.pending.pop_front();
                continue;
            }
            let window = self.engine.send_window(stream) as usize;
            if window == 0 {
                break;
            }
            let n = window.min(data.len());
            let last = n == data.len();
            if self
                .engine
                .send_data(stream, &data[..n], last && end)
                .is_err()
            {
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
            Event::WsOpen { .. } | Event::WsMessage { .. } | Event::WsClose { .. } => {}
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

/// Builds the local request headers: Host, Origin and the forwarding headers (§3.8).
pub fn local_request_headers(
    incoming: &[Header],
    mode: HostMode,
    target: &Target,
    public_host: &str,
    public_origin: &str,
) -> Vec<Header> {
    let mut out: Vec<Header> = Vec::with_capacity(incoming.len() + 3);
    let host = match mode {
        HostMode::Rewrite => target.authority(),
        HostMode::Preserve => public_host.to_string(),
    };
    out.push((b"host".to_vec(), host.into_bytes()));
    for (k, v) in incoming {
        match k.as_slice() {
            b"host" | b"x-forwarded-host" | b"x-forwarded-proto" | b"connection" => continue,
            b"origin" if mode == HostMode::Rewrite => {
                // Only the public site's own origin becomes the target's: a cross-site Origin
                // stays as it is, so the app's CSRF check still refuses it.
                if v.eq_ignore_ascii_case(public_origin.as_bytes()) {
                    out.push((k.clone(), target.origin().into_bytes()));
                } else {
                    out.push((k.clone(), v.clone()));
                }
            }
            _ => out.push((k.clone(), v.clone())),
        }
    }
    out.push((
        b"x-forwarded-host".to_vec(),
        public_host.as_bytes().to_vec(),
    ));
    out.push((b"x-forwarded-proto".to_vec(), b"https".to_vec()));
    out
}

/// The response head for the relay: lowercase names, hop-by-hop and `content-length` dropped,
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

static COOKIE_WARNED: AtomicBool = AtomicBool::new(false);

impl Worker {
    fn fail(&self, code: u16) {
        let _ = self.tx.send(Input::Failed {
            stream: self.stream,
            code,
        });
    }

    fn run(self, body_rx: Option<Receiver<Body>>) {
        let started = Instant::now();
        let outcome = self.serve(body_rx);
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

    fn serve(&self, body_rx: Option<Receiver<Body>>) -> Served {
        let t = &self.cfg.target;
        // 1. Connect: only ever to the configured target (§3.8).
        let tcp = match net::connect_tcp(&t.host, t.port, LOCAL_CONNECT_TIMEOUT) {
            Ok(s) => s,
            Err(e) => {
                self.fail(reset_code::LOCAL_CONNECT_FAILED);
                return Served::Failed(format!(
                    "502 local app unreachable at {} ({e})",
                    t.origin()
                ));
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
        let (read_half, mut write_half, closer) = match split {
            Ok(s) => s,
            Err(net::ConnectError::Tls(e)) => {
                self.fail(reset_code::LOCAL_TLS);
                return Served::Failed(format!("502 local TLS failed ({e}); --local-insecure-tls accepts a self-signed certificate"));
            }
            Err(net::ConnectError::Timeout) => {
                self.fail(reset_code::LOCAL_TIMEOUT);
                return Served::Failed("504 local TLS handshake timed out".into());
            }
            Err(net::ConnectError::Connect(e)) => {
                self.fail(reset_code::LOCAL_CONNECT_FAILED);
                return Served::Failed(format!("502 local connection failed ({e})"));
            }
        };
        {
            let mut slot = self.closer.lock().unwrap_or_else(|e| e.into_inner());
            if self.budget.cancelled() {
                closer.close();
                return Served::Cancelled(None);
            }
            *slot = Some(closer.clone());
        }

        // 2. The request head.
        let declared = self
            .head
            .headers
            .iter()
            .any(|(k, _)| k.as_slice() == b"content-length");
        let framing = if self.end {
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
        let headers = local_request_headers(
            &self.head.headers,
            self.cfg.host_mode,
            t,
            &self.public.host,
            &self.public.origin,
        );
        let raw = http1::request_head(&self.head.method, &self.head.target, &headers, framing);
        if write_half.write_all(&raw).is_err() {
            if self.budget.cancelled() {
                return Served::Cancelled(None);
            }
            self.fail(reset_code::LOCAL_RESET);
            return Served::Failed("502 the local app closed the connection".into());
        }

        // 3. The request body, on its own thread (the app may answer before reading it all).
        let uploader = body_rx.map(|rx| {
            let tx = self.tx.clone();
            let stream = self.stream;
            std::thread::Builder::new()
                .name(format!("upload-{stream}"))
                .spawn(move || upload(stream, rx, write_half, framing, tx))
        });

        // 4. The response.
        let result = self.respond(read_half, &closer);
        if let Some(Ok(h)) = uploader {
            // The upload thread ends when the body ends or the stream is dropped.
            drop(h);
        }
        closer.close();
        result
    }

    fn respond(&self, read_half: net::ReadHalf, closer: &Closer) -> Served {
        let mut r = ResponseReader::new(read_half);
        let head = match r.read_head() {
            Ok(h) => h,
            Err(e) => return self.read_failed(e, None),
        };
        closer.set_read_timeout(None);
        let kind = match http1::body_kind(&head, &self.head.method) {
            Ok(k) => k,
            Err(e) => return self.read_failed(e, None),
        };
        let status = head.status;
        if !COOKIE_WARNED.load(Ordering::Relaxed) {
            for v in head.get("set-cookie") {
                if let Some(why) = cookie_drop_reason(v) {
                    if !COOKIE_WARNED.swap(true, Ordering::Relaxed) {
                        log::warn(&format!(
                            "your app set a cookie that AuthProxy will drop: {why}. Shown once. See https://authproxy.app/docs/tunnel#cookies"
                        ));
                    }
                    break;
                }
            }
        }
        let empty = kind == BodyKind::Empty;
        let relay_head = relay_response_head(status, head.headers);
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
                if err.kind() == std::io::ErrorKind::InvalidData && self.cfg.target.tls =>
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

    #[test]
    fn rewrite_mode_rewrites_host_and_same_site_origin() {
        let t = Target::parse("http://localhost:3000").unwrap();
        let out = local_request_headers(
            &[
                h("host", "app-x7k.on.authproxy.app"),
                h("origin", "https://app-x7k.on.authproxy.app"),
                h("x-forwarded-for", "203.0.113.7"),
                h("x-forwarded-host", "spoofed"),
                h("cookie", "a=b"),
            ],
            HostMode::Rewrite,
            &t,
            "app-x7k.on.authproxy.app",
            "https://app-x7k.on.authproxy.app",
        );
        assert_eq!(
            out,
            vec![
                h("host", "localhost:3000"),
                h("origin", "http://localhost:3000"),
                h("x-forwarded-for", "203.0.113.7"),
                h("cookie", "a=b"),
                h("x-forwarded-host", "app-x7k.on.authproxy.app"),
                h("x-forwarded-proto", "https"),
            ]
        );
    }

    #[test]
    fn rewrite_mode_keeps_a_cross_site_origin() {
        let t = Target::parse("http://localhost:3000").unwrap();
        let out = local_request_headers(
            &[h("origin", "https://evil.example")],
            HostMode::Rewrite,
            &t,
            "app.on.authproxy.app",
            "https://app.on.authproxy.app",
        );
        assert!(out.contains(&h("origin", "https://evil.example")));
        assert!(out.contains(&h("host", "localhost:3000")));
    }

    #[test]
    fn preserve_mode_keeps_public_host_and_origin() {
        let t = Target::parse("https://127.0.0.1:8443").unwrap();
        let out = local_request_headers(
            &[h("origin", "https://app.on.authproxy.app")],
            HostMode::Preserve,
            &t,
            "app.on.authproxy.app",
            "https://app.on.authproxy.app",
        );
        assert_eq!(out[0], h("host", "app.on.authproxy.app"));
        assert!(out.contains(&h("origin", "https://app.on.authproxy.app")));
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

    #[test]
    fn keepalive_schedule() {
        let t0 = Instant::now();
        let every = Duration::from_secs(30);
        assert_eq!(keepalive(t0, t0 + every, t0, every), Keepalive::Wait);
        assert_eq!(
            keepalive(t0 + every, t0 + every, t0, every),
            Keepalive::Ping
        );
        // One missed pong is fine; two (plus slack) is dead.
        assert_eq!(
            keepalive(t0 + every * 2, t0 + every * 2, t0, every),
            Keepalive::Ping
        );
        assert_eq!(
            keepalive(t0 + every * 3, t0 + every * 3, t0, every),
            Keepalive::Dead
        );
    }

    #[test]
    fn sizes() {
        assert_eq!(human_bytes(999), "999 B");
        assert_eq!(human_bytes(3400), "3.4 kB");
        assert_eq!(truncate("/abc", 2), "/a…");
    }
}
