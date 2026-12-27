//! `--mcp -- <program>`: an MCP server that speaks stdio, served as MCP Streamable HTTP.
//!
//! ```text
//!   relay ──▶ stream worker ──Request──▶ Bridge ──stdin──▶ program (one per MCP session)
//!                  ◀──────────Reply──────  ◀─────stdout──
//! ```
//!
//! - **No port is opened.** Requests come from the relay connection, in this process, and only from
//!   there: another program or a web page on this computer has nothing to connect to.
//! - **One program per MCP session**, so two callers never share its state. A session belongs to the
//!   caller who opened it: AuthProxy names them in `X-Auth-User-Id`, after removing any such header
//!   a client sent, and nothing else can reach the bridge. A request that names nobody is refused
//!   before anything else happens.
//! - **The program lives shorter than its session.** After a crash, a long idle time or an eviction,
//!   the next request starts it again and replays the client's own handshake. If it then describes
//!   itself differently, the session ends: the client must not go on with what it learnt before.
//! - MCP versions with sessions (2025-03-26 to 2025-11-25) here, and the one without (2026-07-28) in [`stateless`].
//!
//! Nothing a caller sends chooses the program or its arguments, and message contents are never logged.

mod message;
mod modern;
mod outbox;
mod process;
pub mod screen;
mod stateless;

pub use message::MAX_MESSAGE;
pub use outbox::Next;
pub use process::{kill_all, CommandSpec};

use crate::json::Json;
use crate::log;
use crate::protocol::sanitize_terminal_text;
use crate::tunnel::Control;
use message::{Kind, Message};
use outbox::Outbox;
use process::{Line, Process};
use ring::rand::{SecureRandom, SystemRandom};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

pub const DEFAULT_MAX_PROGRAMS: usize = 8;
/// Sessions remembered, their program running or not.
const MAX_SESSIONS: usize = 256;
/// An `initialize` is kept for as long as its session, so it is held to a smaller size.
const MAX_INITIALIZE: usize = 64 * 1024;
/// A body over this needs a [`LargeBody`], and at most this many are held at once.
pub const LARGE_BODY: usize = 256 * 1024;
const MAX_LARGE_BODIES: usize = 4;
/// Of one caller: a slow upload holds its place.
const MAX_LARGE_BODIES_EACH: usize = 2;
/// The program's own messages waiting for a stream to go to.
const MAX_QUEUED: usize = 64;
/// For a program that was starting when the connector stops: its three steps of [`Process::stop`], and a little.
const STOP_WAIT: Duration = Duration::from_secs(8);
const MAX_CRASHES: usize = 3;
const MAX_FAILED_STARTS: u32 = 3;
/// The versions this transport exists in, for `MCP-Protocol-Version`.
const HTTP_VERSIONS: [&str; 3] = ["2025-03-26", "2025-06-18", "2025-11-25"];

/// The id of our own first message to a program that serves callers of the version without sessions.
const HELLO: &str = "\"authproxy-hello\"";

/// The connector's own handshake, to check the program before the tunnel opens.
fn probe() -> Vec<u8> {
    format!(
        r#"{{"jsonrpc":"2.0","id":"authproxy-check","method":"initialize","params":{{"protocolVersion":"2025-11-25","capabilities":{{}},"clientInfo":{{"name":"authproxy-connector","version":"{}"}}}}}}"#,
        crate::config::cli_version()
    )
    .into_bytes()
}

#[derive(Debug, Clone)]
pub struct Timing {
    /// From the start of the program to its `initialize` answer. Under the relay's 120 s.
    pub handshake: Duration,
    /// The same for the first check: `npx` and `uvx` may download the program.
    pub first_handshake: Duration,
    /// A program without a request for this long is stopped.
    pub idle: Duration,
    /// Somebody else's program can make room for a new session after this long.
    pub evictable: Duration,
    /// Crashes further apart than this don't add up.
    pub crash_window: Duration,
    /// A question to a caller of the version without sessions is given up after this long.
    pub question: Duration,
}

/// A site changed to another type can have public paths, and a gateway can be told to send no identity.
const ANONYMOUS: &str = "AuthProxy did not say who is calling, so nothing was started: this program runs on somebody's \
    computer, for signed-in callers only. Its owner can remove the public path, or turn on the identity headers of this \
    MCP server.";

impl Default for Timing {
    fn default() -> Self {
        Timing {
            handshake: Duration::from_secs(90),
            first_handshake: Duration::from_secs(300),
            idle: Duration::from_secs(3600),
            evictable: Duration::from_secs(300),
            crash_window: Duration::from_secs(60),
            question: Duration::from_secs(600),
        }
    }
}

/// One HTTP request, its body read. Header names are lower case.
pub struct Request<'a> {
    pub method: &'a str,
    pub target: &'a str,
    pub headers: &'a [(Vec<u8>, Vec<u8>)],
    pub body: &'a [u8],
}

impl Request<'_> {
    fn header(&self, name: &str) -> Option<String> {
        self.headers
            .iter()
            .find(|(k, _)| k.as_slice() == name.as_bytes())
            .map(|(_, v)| String::from_utf8_lossy(v).trim().to_string())
    }

    fn accepts_events(&self) -> bool {
        self.header("accept").is_none_or(|a| {
            let a = a.to_ascii_lowercase();
            a.contains("text/event-stream") || a.contains("*/*")
        })
    }

    /// Its header names a version after those with sessions.
    fn is_newer(&self) -> bool {
        self.header("mcp-protocol-version")
            .is_some_and(|v| v.as_str() > HTTP_VERSIONS[2])
    }

    /// Who is calling: the person, or the service account.
    fn caller(&self) -> String {
        format!(
            "{}\n{}",
            self.header("x-auth-user-id").unwrap_or_default(),
            self.header("x-auth-service").unwrap_or_default()
        )
    }

    /// AuthProxy named nobody: such callers can't be told apart, and may be anybody.
    fn is_anonymous(&self) -> bool {
        ["x-auth-user-id", "x-auth-service"]
            .iter()
            .all(|h| self.header(h).is_none_or(|v| v.is_empty()))
    }
}

pub type Headers = Vec<(&'static str, String)>;

pub enum Reply {
    Full {
        status: u16,
        headers: Headers,
        body: Vec<u8>,
    },
    /// `text/event-stream`, for as long as the stream lasts.
    Events(Events),
}

/// The reading side of a response stream. Dropped = the client left.
pub struct Events {
    outbox: Arc<Outbox>,
    /// A stream that only listens: it answers nothing, so nobody waits for it when the connector stops.
    pub standing: bool,
    /// Whose request ends with the stream.
    cancels: Option<Weak<Session>>,
}

impl Events {
    /// Of a session for callers of the version without sessions.
    fn of(s: &Arc<Session>, outbox: Arc<Outbox>, standing: bool) -> Events {
        Events {
            outbox,
            standing,
            cancels: Some(Arc::downgrade(s)),
        }
    }

    pub fn next(&self, wait: Duration) -> Next {
        self.outbox.next(wait)
    }
}

impl Drop for Events {
    fn drop(&mut self) {
        self.outbox.abandon();
        if let Some(s) = self.cancels.as_ref().and_then(Weak::upgrade) {
            s.left(&self.outbox);
        }
    }
}

fn full(status: u16, content_type: &str, body: Vec<u8>) -> Reply {
    Reply::Full {
        status,
        headers: vec![("content-type", content_type.to_string())],
        body,
    }
}

fn refuse(status: u16, id: &str, code: i32, message: &str) -> Reply {
    full(
        status,
        "application/json",
        message::error(id, code, message),
    )
}

fn empty(status: u16) -> Reply {
    Reply::Full {
        status,
        headers: Vec::new(),
        body: Vec::new(),
    }
}

fn no_session() -> Reply {
    refuse(
        404,
        "null",
        -32001,
        "Session not found: it ended. Connect again.",
    )
}

struct Pending {
    id: String,
    progress: Option<String>,
    outbox: Arc<Outbox>,
    /// For a caller of the version without sessions; `id` is ours then.
    call: Option<stateless::Call>,
}

impl Pending {
    /// A question was put to the caller, who isn't back yet.
    fn held(&self) -> bool {
        self.call.as_ref().is_some_and(|c| c.held.is_some())
    }

    fn fail(&self, why: &str) {
        let id = self.call.as_ref().map_or(&self.id, |c| &c.id);
        let e = message::error(id, -32603, why);
        self.outbox.finish(Some(message::event(&e)));
    }
}

struct Handshake {
    id: String,
    answer: Sender<Message>,
}

#[derive(Default)]
struct Running {
    process: Option<Arc<Process>>,
    /// Counts the starts, so that a late line or end of an earlier program is ignored.
    generation: u64,
    handshake: Option<Handshake>,
    /// Requests without an answer yet, oldest first.
    pending: Vec<Pending>,
    /// Requests the program sent, by id: only their answers are passed on.
    asked: HashSet<String>,
    standing: Option<Arc<Outbox>>,
    queued: VecDeque<Vec<u8>>,
    /// The client sent `notifications/initialized`.
    initialized: bool,
    crashes: VecDeque<Instant>,
    ended: bool,
    warned: bool,
    /// For callers of the version without sessions: our last id, who listens, what the program is.
    last_id: u64,
    listens: Vec<stateless::Listening>,
    states: VecDeque<stateless::State>,
    described: Option<modern::Described>,
}

impl Running {
    /// Somebody still waits for an answer, or was asked something.
    fn busy(&self) -> bool {
        self.pending.iter().any(|p| p.outbox.open() || p.held())
    }

    fn listening(&self) -> bool {
        self.standing.as_ref().is_some_and(|o| o.open())
            || self.listens.iter().any(stateless::Listening::open)
    }
}

struct Session {
    id: String,
    caller: String,
    /// The first message to the program: the client's `initialize`, or ours.
    hello: Message,
    /// For callers of the version without sessions.
    client: Option<modern::Client>,
    /// The program gets that version, not a session.
    speaks: bool,
    /// What the program answered the first time: its version and its capabilities.
    described: Mutex<Option<(Option<Json>, Option<Json>)>>,
    /// Held while the program starts, so that two requests don't start two.
    starting: Mutex<()>,
    running: Mutex<Running>,
    last_used: Mutex<Instant>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Session {
    fn new(id: String, caller: String, initialize: Message) -> Arc<Session> {
        Session::with(id, caller, initialize, None, false)
    }

    fn modern(
        id: String,
        caller: String,
        client: modern::Client,
        speaks: bool,
    ) -> Option<Arc<Session>> {
        let hello = if speaks {
            client.discover(HELLO)
        } else {
            client.initialize(HELLO)
        };
        let hello = message::parse(&hello).ok()?;
        Some(Session::with(id, caller, hello, Some(client), speaks))
    }

    fn with(
        id: String,
        caller: String,
        hello: Message,
        client: Option<modern::Client>,
        speaks: bool,
    ) -> Arc<Session> {
        Arc::new(Session {
            id,
            caller,
            hello,
            client,
            speaks,
            described: Mutex::new(None),
            starting: Mutex::new(()),
            running: Mutex::new(Running::default()),
            last_used: Mutex::new(Instant::now()),
        })
    }

    fn touch(&self) {
        *lock(&self.last_used) = Instant::now();
    }

    /// Somebody waits for an answer or listens, or the program is starting.
    fn in_use(&self) -> bool {
        if self.starting.try_lock().is_err() {
            return true;
        }
        let r = lock(&self.running);
        r.busy() || r.listening()
    }

    /// Since when nobody has needed the program, if it runs and nobody waits for it.
    fn idle_since(&self) -> Option<Instant> {
        // Starting: not idle.
        let _starting = self.starting.try_lock().ok()?;
        let r = lock(&self.running);
        r.process.as_ref()?;
        (!r.busy()).then(|| *lock(&self.last_used))
    }

    /// Takes the idle program out of the session, to stop it. The next request starts another.
    fn park(&self) -> Option<Arc<Process>> {
        let _starting = self.starting.try_lock().ok()?;
        let mut r = lock(&self.running);
        if r.busy() {
            return None;
        }
        r.generation += 1;
        r.pending.clear();
        r.process.take()
    }

    fn on_line(&self, generation: u64, line: Line) {
        let mut r = lock(&self.running);
        if r.generation != generation {
            return;
        }
        let msg = match line {
            Line::TooLong => {
                log::warn("the program wrote a message over 10 MiB: dropped.");
                r.fail_all("The answer was larger than 10 MiB.");
                return;
            }
            Line::Text(t) if t.iter().all(u8::is_ascii_whitespace) => return,
            Line::Text(t) => match message::parse(&t) {
                Ok(m) => m,
                Err(why) => {
                    if !std::mem::replace(&mut r.warned, true) {
                        log::warn(&format!(
                            "the program wrote something on stdout that isn't an MCP message ({}): ignored. Logs belong on stderr. Said once.",
                            why.text()
                        ));
                    }
                    return;
                }
            },
        };
        if let Kind::Response { id } = &msg.kind {
            if r.handshake.as_ref().is_some_and(|h| h.id == *id) {
                if let Some(h) = r.handshake.take() {
                    let _ = h.answer.send(msg);
                }
                return;
            }
        }
        if let Some(client) = &self.client {
            return self.on_modern(&mut r, client, msg);
        }
        match &msg.kind {
            Kind::Response { id } => {
                if let Some(i) = r.pending.iter().position(|p| p.id == *id) {
                    let p = r.pending.remove(i);
                    p.outbox.finish(Some(msg.event()));
                }
            }
            Kind::Notification { method } if method == "notifications/progress" => {
                let token = msg.progress_token();
                if let Some(p) = r
                    .pending
                    .iter()
                    .find(|p| token.is_some() && p.progress == token)
                {
                    p.outbox.push(msg.event());
                }
            }
            // Answered here, never by the caller: see [`Message::for_the_program`].
            Kind::Request { id, method } if method == "roots/list" => {
                if let Some(p) = &r.process {
                    p.send(message::no_roots(id));
                }
            }
            kind => {
                if let Kind::Request { id, .. } = kind {
                    r.asked.insert(id.clone());
                }
                // stdio doesn't say which request this is about: the standing stream first, then
                // the oldest request, then whichever stream opens next.
                let event = msg.event();
                let sent = r.standing.as_ref().is_some_and(|o| o.push(event.clone()))
                    || r.pending.iter().any(|p| p.outbox.push(event.clone()));
                if !sent && r.queued.len() < MAX_QUEUED {
                    r.queued.push_back(event);
                }
            }
        }
    }

    /// Ends every stream. The session is over.
    fn end(&self) {
        let process = {
            let mut r = lock(&self.running);
            r.ended = true;
            if let Some(o) = r.standing.take() {
                o.finish(None);
            }
            r.listens.drain(..).for_each(|l| l.end());
            r.process.take()
        };
        if let Some(p) = process {
            p.stop();
        }
    }
}

enum StartError {
    /// Every program is in use.
    Busy,
    /// It didn't start, ended, or didn't answer.
    Failed(String),
    /// It answers, but not as before.
    Changed,
}

#[derive(Default)]
struct State {
    sessions: HashMap<String, Arc<Session>>,
    /// Programs running or about to, by caller. Our own checks have no caller and take nobody's place.
    programs: HashMap<String, usize>,
}

impl State {
    fn taken(&self) -> usize {
        self.held_by_callers().sum()
    }

    fn held_by_callers(&self) -> impl Iterator<Item = usize> + '_ {
        self.programs
            .iter()
            .filter(|(c, _)| !c.is_empty())
            .map(|(_, n)| *n)
    }

    fn held(&self, caller: &str) -> usize {
        self.programs.get(caller).copied().unwrap_or(0)
    }

    /// The session to forget for one more of `caller`: their own used the longest ago, else one of whoever has
    /// the most. Never one in use.
    fn least_needed(&self, caller: &str) -> Option<String> {
        let mut count: HashMap<&str, usize> = HashMap::new();
        for s in self.sessions.values() {
            *count.entry(&s.caller).or_default() += 1;
        }
        self.sessions
            .values()
            .filter(|s| !s.in_use())
            .min_by_key(|s| {
                let theirs = s.caller != caller;
                let many = std::cmp::Reverse(count[s.caller.as_str()]);
                (theirs, many, *lock(&s.last_used))
            })
            .map(|s| s.id.clone())
    }
}

pub struct Bridge {
    spec: CommandSpec,
    max_programs: usize,
    timing: Timing,
    ctl: Arc<Control>,
    state: Mutex<State>,
    room: Condvar,
    failed_starts: Mutex<u32>,
    /// We are asking the program ourselves whether it still works.
    checking: AtomicBool,
    /// The program only speaks MCP 2026-07-28. Settled by [`Bridge::check`].
    speaks: AtomicBool,
    /// Callers of the version without sessions are served by any program (`--mcp-new`). Off by default: that version
    /// doesn't name the conversation, so all of one person's in one app share a program, and may move each other's state.
    newer: bool,
    /// Callers who used that version and were refused, with their app, and since when. Most come back with a session.
    turned_away: Mutex<Vec<(String, String, Instant)>>,
    pub large: LargeBodies,
    fatal: Mutex<Option<String>>,
}

/// Large request bodies held in memory now, by caller.
#[derive(Debug, Clone, Default)]
pub struct LargeBodies(Arc<Mutex<HashMap<String, usize>>>);

/// The right to hold one large body in memory.
pub struct LargeBody(LargeBodies, String);

impl LargeBodies {
    /// `None` when too many are held.
    pub fn hold(&self, req: &Request) -> Option<LargeBody> {
        let caller = req.caller();
        let mut large = lock(&self.0);
        let all: usize = large.values().sum();
        let own = large.get(&caller).copied().unwrap_or(0);
        if all >= MAX_LARGE_BODIES || own >= MAX_LARGE_BODIES_EACH {
            return None;
        }
        large.insert(caller.clone(), own + 1);
        Some(LargeBody(self.clone(), caller))
    }
}

impl Drop for LargeBody {
    fn drop(&mut self) {
        let mut large = lock(&self.0 .0);
        if let Some(n) = large.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                large.remove(&self.1);
            }
        }
    }
}

impl std::fmt::Debug for Bridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Bridge({})", self.spec.name())
    }
}

impl Bridge {
    pub fn new(
        spec: CommandSpec,
        max_programs: usize,
        timing: Timing,
        newer: bool,
        ctl: Arc<Control>,
    ) -> Arc<Bridge> {
        let b = Arc::new(Bridge {
            spec,
            max_programs,
            timing,
            ctl,
            state: Mutex::new(State::default()),
            room: Condvar::new(),
            failed_starts: Mutex::new(0),
            checking: AtomicBool::new(false),
            speaks: AtomicBool::new(false),
            newer,
            turned_away: Mutex::default(),
            large: LargeBodies::default(),
            fatal: Mutex::new(None),
        });
        let weak = Arc::downgrade(&b);
        let every = (b.timing.idle / 10).min(Duration::from_secs(30));
        let _ = std::thread::Builder::new()
            .name("mcp-idle".into())
            .spawn(move || loop {
                std::thread::sleep(every);
                match weak.upgrade() {
                    Some(b) => b.stop_idle(),
                    None => return,
                }
            });
        b
    }

    pub fn name(&self) -> String {
        self.spec.name()
    }

    pub fn stopping(&self) -> bool {
        self.ctl.stopping()
    }

    /// Why the bridge gave up, if it did.
    pub fn fatal(&self) -> Option<String> {
        lock(&self.fatal).clone()
    }

    /// Starts the program once, asks it who it is, and stops it. Before the tunnel opens, so that a
    /// typo never shows an address as working.
    ///
    /// This also settles how we speak with it. One that knows sessions gets them, whether it also knows the version
    /// without or not: some of those (on the Python SDK) can put questions to the caller with a session only. The other
    /// version is for programs that refuse `initialize`.
    pub fn check(self: &Arc<Self>, wait: Duration) -> Result<String, String> {
        let start = |hello: &[u8]| {
            let hello = message::parse(hello).map_err(|e| StartError::Failed(e.text().into()))?;
            let s = Session::new(String::new(), String::new(), hello);
            let answer = self.start(&s, wait);
            s.end();
            answer
        };
        let mut answer = start(&probe());
        let refused = answer.as_ref().is_ok_and(|a| a.json.get("error").is_some());
        let mut speaks = false;
        if refused {
            let newer = start(&modern::ourselves().discover(HELLO));
            let described = newer.as_ref().ok().and_then(modern::Described::read);
            if described.is_some_and(|d| d.modern) {
                (answer, speaks) = (newer, true);
            }
        }
        // Only what the program said, never that it didn't start this time: it may run for somebody.
        let before = self.speaks.load(Ordering::SeqCst);
        if speaks || (answer.is_ok() && !refused) {
            self.speaks.store(speaks, Ordering::SeqCst);
        }
        if speaks && !before {
            log::warn(
                "this MCP server only speaks version 2026-07-28. Older clients can't use it, and all conversations of one person in one app share a program.",
            );
        }
        let answer = match answer {
            Ok(a) => a,
            Err(StartError::Failed(why)) => return Err(why),
            Err(StartError::Busy) => return Err("too many programs are running".into()),
            Err(StartError::Changed) => return Err("it changed".into()),
        };
        let Some(result) = answer.json.get("result") else {
            let why = answer
                .json
                .get("error")
                .and_then(|e| e.get_str("message"))
                .unwrap_or("no reason given");
            return Err(format!(
                "it refused the MCP handshake: {}",
                sanitize_terminal_text(why)
            ));
        };
        let described = modern::Described::read(&answer);
        let name = result
            .get("serverInfo")
            .and_then(|i| i.get_str("name"))
            .or(described.as_ref().and_then(modern::Described::name));
        Ok(sanitize_terminal_text(name.unwrap_or("unnamed")))
    }

    pub fn first_check(self: &Arc<Self>) -> Result<String, String> {
        self.check(self.timing.first_handshake)
    }

    /// Ends every session and waits for every program, those that are still starting included. What ignores that
    /// is for [`kill_all`].
    pub fn shutdown(&self) {
        self.ctl.request_stop();
        let sessions: Vec<_> = lock(&self.state).sessions.drain().map(|(_, s)| s).collect();
        let stops: Vec<_> = sessions
            .into_iter()
            .map(|s| std::thread::spawn(move || s.end()))
            .collect();
        for s in stops {
            let _ = s.join();
        }
        let deadline = Instant::now() + STOP_WAIT;
        let mut st = lock(&self.state);
        while !st.programs.is_empty() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return;
            }
            st = self
                .room
                .wait_timeout(st, left)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    // --- Starting ---------------------------------------------------------------------------

    /// The most programs one caller may hold: from 4 places on, one is left for somebody else.
    fn share(&self) -> usize {
        self.max_programs - usize::from(self.max_programs >= 4)
    }

    /// Takes a place for one more program, making room if needed: this caller's program that has been idle the
    /// longest, else somebody else's that has been idle for a while, or at all if they hold several and this
    /// caller none. Never one that somebody waits for.
    fn reserve(&self, for_session: &Session) -> Result<(), StartError> {
        let caller = &for_session.caller;
        let full = |st: &State| {
            !caller.is_empty()
                && (st.taken() >= self.max_programs || st.held(caller) >= self.share())
        };
        let mut st = lock(&self.state);
        if full(&st) {
            let only_own = st.held(caller) >= self.share();
            let mut idle: Vec<(bool, Instant, Arc<Session>)> = st
                .sessions
                .values()
                .filter(|s| !std::ptr::eq(s.as_ref(), for_session))
                .filter_map(|s| {
                    let since = s.idle_since()?;
                    let theirs = s.caller != *caller;
                    let spare = st.held(caller) == 0 && st.held(&s.caller) > 1;
                    (!theirs || !only_own && (spare || since.elapsed() >= self.timing.evictable))
                        .then(|| (theirs, since, s.clone()))
                })
                .collect();
            idle.sort_by_key(|(theirs, since, _)| (*theirs, *since));
            let Some(p) = idle.iter().find_map(|(_, _, s)| s.park()) else {
                return Err(StartError::Busy);
            };
            log::info("Stopping the program idle the longest, to start another (see --mcp-max).");
            drop(st);
            p.stop();
            st = lock(&self.state);
            let deadline = Instant::now() + Duration::from_secs(3);
            while full(&st) {
                let now = Instant::now();
                if now >= deadline {
                    return Err(StartError::Busy);
                }
                st = self
                    .room
                    .wait_timeout(st, deadline - now)
                    .unwrap_or_else(|e| e.into_inner())
                    .0;
            }
        }
        // Under this lock: `shutdown` takes it after it said so, and then waits for every program counted here.
        if self.stopping() {
            return Err(StartError::Failed("the connector is stopping".into()));
        }
        *st.programs.entry(caller.clone()).or_default() += 1;
        Ok(())
    }

    fn release(&self, caller: &str) {
        let mut st = lock(&self.state);
        if let Some(n) = st.programs.get_mut(caller) {
            *n -= 1;
            if *n == 0 {
                st.programs.remove(caller);
            }
        }
        self.room.notify_all();
    }

    /// Starts the session's program and replays the client's `initialize`.
    fn start(self: &Arc<Self>, s: &Arc<Session>, wait: Duration) -> Result<Message, StartError> {
        let Kind::Request { id, .. } = &s.hello.kind else {
            return Err(StartError::Failed("not a request".into()));
        };
        self.reserve(s)?;
        let (answer, answered) = mpsc::channel();
        let generation = {
            let mut r = lock(&s.running);
            r.generation += 1;
            r.asked.clear();
            r.warned = false;
            r.handshake = Some(Handshake {
                id: id.clone(),
                answer,
            });
            r.generation
        };
        let (on_line, on_end) = (Arc::downgrade(s), Arc::downgrade(s));
        let bridge = Arc::downgrade(self);
        let caller = s.caller.clone();
        let started = Process::start(
            &self.spec,
            move |line| {
                if let Some(s) = on_line.upgrade() {
                    s.on_line(generation, line);
                }
            },
            move |how, stopped| {
                ended(&bridge, &on_end, generation, &how, stopped);
                if let Some(b) = bridge.upgrade() {
                    b.release(&caller);
                }
            },
        );
        let process = match started {
            Ok(p) => p,
            Err(e) => {
                self.release(&s.caller);
                lock(&s.running).handshake = None;
                return Err(StartError::Failed(e.to_string()));
            }
        };
        {
            let mut r = lock(&s.running);
            if r.ended {
                drop(r);
                process.stop();
                return Err(StartError::Failed("the session ended".into()));
            }
            r.process = Some(process.clone());
        }
        process.send(s.hello.raw.clone());
        // In short waits: Ctrl-C must not wait for a program that is still downloading.
        let deadline = Instant::now() + wait;
        let answer = loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match answered.recv_timeout(left.min(Duration::from_millis(200))) {
                Err(mpsc::RecvTimeoutError::Timeout) if !left.is_zero() && !self.stopping() => {}
                other => break other,
            }
        };
        match answer {
            Ok(m) => Ok(m),
            Err(e) => {
                process.stop();
                {
                    // `ended` may have run before the program was stored above.
                    let mut r = lock(&s.running);
                    if r.generation == generation {
                        r.handshake = None;
                        r.process = None;
                    }
                }
                Err(StartError::Failed(match e {
                    mpsc::RecvTimeoutError::Timeout => {
                        format!("no MCP answer within {} s", wait.as_secs())
                    }
                    mpsc::RecvTimeoutError::Disconnected => {
                        "it ended before it answered".to_string()
                    }
                }))
            }
        }
    }

    /// The session's program, started again if it isn't running.
    fn ensure_running(self: &Arc<Self>, s: &Arc<Session>) -> Result<Arc<Process>, Reply> {
        let _one = lock(&s.starting);
        {
            let r = lock(&s.running);
            if r.ended {
                return Err(no_session());
            }
            if let Some(p) = &r.process {
                return Ok(p.clone());
            }
        }
        let e = match self.start(s, self.timing.handshake) {
            Ok(answer) if Some(described(&answer)) == *lock(&s.described) => {
                *lock(&self.failed_starts) = 0;
                let r = lock(&s.running);
                let Some(p) = r.process.clone() else {
                    return Err(refuse(502, "null", -32603, "The program stopped."));
                };
                if r.initialized {
                    p.send(br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.to_vec());
                }
                log::info("The program was started again for a session that was waiting.");
                return Ok(p);
            }
            Ok(_) => StartError::Changed,
            Err(e) => e,
        };
        Err(match e {
            StartError::Changed => {
                log::warn("the program describes itself differently since it was started again: the session ended.");
                self.forget(s);
                no_session()
            }
            e => self.not_started(e),
        })
    }

    fn not_started(self: &Arc<Self>, e: StartError) -> Reply {
        let why = match e {
            StartError::Failed(why) => why,
            _ => {
                log::warn("no room for another program: a session was refused (see --mcp-max).");
                let mut r = refuse(
                    503,
                    "null",
                    -32000,
                    "Too many sessions are open on this server. Try again later.",
                );
                if let Reply::Full { headers, .. } = &mut r {
                    headers.push(("retry-after", "30".into()));
                }
                return r;
            }
        };
        log::error(&format!("the program didn't start: {why}"));
        let failed = {
            let mut n = lock(&self.failed_starts);
            *n += 1;
            *n
        };
        if failed >= MAX_FAILED_STARTS
            && !self.stopping()
            && !self.checking.swap(true, Ordering::SeqCst)
        {
            // Is it the program, or what this caller sends it? Ask it ourselves, and only believe its own failure.
            match self.check(self.timing.handshake) {
                Ok(_) => *lock(&self.failed_starts) = 0,
                Err(_) if self.stopping() => {}
                // It may be a program that can't run twice, and somebody is working with it.
                Err(why) if self.somebody_works() => log::warn(&format!(
                    "the program doesn't start a second time ({why}). It still runs for somebody, so the tunnel stays open."
                )),
                Err(why) => {
                    *lock(&self.fatal) = Some(format!(
                        "`{}` doesn't start any more ({why}). The tunnel is closed: nobody can reach it now.",
                        self.name()
                    ));
                    self.ctl.request_stop();
                }
            }
            self.checking.store(false, Ordering::SeqCst);
        }
        refuse(
            502,
            "null",
            -32603,
            "The MCP server behind this address didn't start. Its owner can see why.",
        )
    }

    /// A caller's program runs and has answered.
    fn somebody_works(&self) -> bool {
        lock(&self.state)
            .sessions
            .values()
            .any(|s| s.starting.try_lock().is_ok() && lock(&s.running).process.is_some())
    }

    fn forget(&self, s: &Session) {
        {
            // Not another one that has its name by now.
            let mut st = lock(&self.state);
            let same = |k: &Arc<Session>| std::ptr::eq(Arc::as_ptr(k), s);
            if st.sessions.get(&s.id).is_some_and(same) {
                st.sessions.remove(&s.id);
            }
        }
        s.end();
    }

    fn stop_idle(&self) {
        self.tell_who_stayed_away();
        let sessions: Vec<_> = lock(&self.state).sessions.values().cloned().collect();
        for s in sessions {
            // A standing stream is a client that listens: keep its program.
            let listening = lock(&s.running).listening();
            s.give_up(self.timing.question);
            let unused = s
                .idle_since()
                .is_some_and(|since| since.elapsed() >= self.timing.idle);
            if let Some(p) = (unused && !listening).then(|| s.park()).flatten() {
                log::info(
                    "Stopping a program nobody used for a while. It starts again when needed.",
                );
                p.stop();
            }
        }
    }

    // --- Requests ---------------------------------------------------------------------------

    /// What the head alone decides, before the body is read: a refusal, or how large the body may be.
    pub fn admit(&self, req: &Request) -> Result<usize, Reply> {
        let path = req.target.split('?').next().unwrap_or("");
        if !matches!(path, "/" | "/mcp" | "/mcp/") {
            return Err(full(
                404,
                "text/plain; charset=utf-8",
                b"The MCP endpoint is /mcp.\n".to_vec(),
            ));
        }
        if req.is_anonymous() {
            return Err(refuse(401, "null", -32000, ANONYMOUS));
        }
        if self.stopping() {
            return Err(stopping_now());
        }
        // The version without sessions: such a request says all it needs itself.
        if req.is_newer() && req.method == "POST" && self.serves_newer() {
            return Ok(MAX_MESSAGE);
        }
        if req.header("mcp-session-id").is_none() {
            // Only an `initialize` gets anywhere without a session.
            return Ok(MAX_INITIALIZE);
        }
        self.session(req).map(|_| MAX_MESSAGE)
    }

    pub fn handle(self: &Arc<Self>, req: &Request) -> Reply {
        let max = match self.admit(req) {
            Ok(max) => max,
            Err(r) => return r,
        };
        if req.body.len() > max {
            return too_large();
        }
        match req.method {
            "POST" => self.post(req),
            "GET" => self.get(req),
            "DELETE" => match self.session(req) {
                Ok(s) => {
                    self.forget(&s);
                    empty(204)
                }
                Err(r) => r,
            },
            _ => Reply::Full {
                status: 405,
                headers: vec![("allow", "GET, POST, DELETE".into())],
                body: Vec::new(),
            },
        }
    }

    /// The caller's own session. Somebody else's looks like one that doesn't exist.
    fn session(&self, req: &Request) -> Result<Arc<Session>, Reply> {
        let Some(id) = req.header("mcp-session-id") else {
            return Err(refuse(
                400,
                "null",
                -32000,
                "No session: send `initialize` first, then the Mcp-Session-Id it returns.",
            ));
        };
        let s = lock(&self.state)
            .sessions
            .get(&id)
            .filter(|s| s.caller == req.caller() && s.client.is_none())
            .cloned()
            .ok_or_else(no_session)?;
        if let Some(v) = req.header("mcp-protocol-version") {
            let negotiated = lock(&s.described)
                .as_ref()
                .and_then(|(v, _)| v.as_ref()?.as_str().map(str::to_string));
            if !HTTP_VERSIONS.contains(&v.as_str()) && negotiated.as_deref() != Some(&v) {
                return Err(refuse(
                    400,
                    "null",
                    -32000,
                    "Unsupported MCP-Protocol-Version.",
                ));
            }
        }
        s.touch();
        Ok(s)
    }

    fn get(self: &Arc<Self>, req: &Request) -> Reply {
        let s = match self.session(req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        if !req.accepts_events() {
            return refuse(
                406,
                "null",
                -32000,
                "Accept must include text/event-stream.",
            );
        }
        let outbox = Arc::new(Outbox::default());
        let mut r = lock(&s.running);
        if r.ended {
            return no_session();
        }
        for event in r.queued.drain(..) {
            outbox.push(event);
        }
        // One at a time: a client that reconnects replaces the stream it lost.
        if let Some(old) = r.standing.replace(outbox.clone()) {
            old.finish(None);
        }
        Reply::Events(Events {
            outbox,
            standing: true,
            cancels: None,
        })
    }

    fn post(self: &Arc<Self>, req: &Request) -> Reply {
        let json = req.header("content-type").is_some_and(|t| {
            t.split(';')
                .next()
                .is_some_and(|t| t.trim().eq_ignore_ascii_case("application/json"))
        });
        if !json {
            return refuse(
                415,
                "null",
                -32000,
                "Content-Type must be application/json.",
            );
        }
        let msg = match message::from_caller(req.body) {
            Ok(m) => m,
            Err(e) => {
                let code = if e == message::Invalid::NotJson {
                    -32700
                } else {
                    -32600
                };
                return refuse(
                    400,
                    "null",
                    code,
                    &format!("Invalid message: {}.", e.text()),
                );
            }
        };
        let initialize =
            matches!(&msg.kind, Kind::Request { method, .. } if method == "initialize");
        // Its header alone says so too: then what is missing in the message is refused in that version's words.
        // Not in a session: a program may have agreed on a draft with a later name.
        let by_header = || req.is_newer() && req.header("mcp-session-id").is_none();
        let newer = msg.is_stateless() || self.serves_newer() && by_header();
        if newer && !initialize {
            return if self.serves_newer() {
                self.stateless(req, &msg)
            } else {
                self.turn_away(req, &msg)
            };
        }
        if initialize {
            lock(&self.turned_away).retain(|(caller, ..)| *caller != req.caller());
            return self.initialize(req, msg);
        }
        let s = match self.session(req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        match &msg.kind {
            Kind::Request { id, .. } => {
                if !req.accepts_events() {
                    return refuse(406, id, -32000, "Accept must include text/event-stream.");
                }
                self.request(&s, id, &msg)
            }
            Kind::Notification { method } => {
                self.notification(&s, method, &msg);
                empty(202)
            }
            Kind::Response { id } => {
                let mut r = lock(&s.running);
                // Only what the program that runs now asked for.
                if r.asked.remove(id) {
                    if let Some(p) = &r.process {
                        // No question was about folders: those are answered by us.
                        p.send(if msg.answers_with_roots() {
                            message::no_roots(id)
                        } else {
                            msg.raw.clone()
                        });
                    }
                }
                empty(202)
            }
        }
    }

    fn initialize(self: &Arc<Self>, req: &Request, msg: Message) -> Reply {
        if req.header("mcp-session-id").is_some() {
            return refuse(400, "null", -32600, "This session is already initialized.");
        }
        let Some(id) = new_id() else {
            return refuse(500, "null", -32603, "No random numbers.");
        };
        let Ok(msg) = msg.for_the_program() else {
            return refuse(400, "null", -32700, "Invalid message: not valid JSON.");
        };
        let s = Session::new(id.clone(), req.caller(), msg);
        let _one = lock(&s.starting);
        let answer = match self.start(&s, self.timing.handshake) {
            Ok(a) => a,
            Err(e) => {
                s.end();
                return self.not_started(e);
            }
        };
        *lock(&self.failed_starts) = 0;
        if self.stopping() {
            s.end();
            return stopping_now();
        }
        let mut headers: Headers = vec![("content-type", "application/json".into())];
        if answer.json.get("result").is_some() {
            *lock(&s.described) = Some(described(&answer));
            if !self.remember(&s) {
                s.end();
                return self.not_started(StartError::Busy);
            }
            headers.push(("mcp-session-id", id));
        } else {
            // The program refused (a version it doesn't speak): its answer, and no session.
            s.end();
        }
        Reply::Full {
            status: 200,
            headers,
            body: answer.raw,
        }
    }

    /// False when there is no room: every session is in use.
    fn remember(&self, s: &Arc<Session>) -> bool {
        let forgotten = {
            let mut st = lock(&self.state);
            let mut forgotten = None;
            if st.sessions.len() >= MAX_SESSIONS {
                let Some(id) = st.least_needed(&s.caller) else {
                    return false;
                };
                forgotten = st.sessions.remove(&id);
            }
            st.sessions.insert(s.id.clone(), s.clone());
            log::info(&format!(
                "Started {} for a new session ({} of {} running).",
                self.name(),
                st.taken(),
                self.max_programs
            ));
            forgotten
        };
        if let Some(o) = forgotten {
            o.end();
        }
        true
    }

    fn request(self: &Arc<Self>, s: &Arc<Session>, id: &str, msg: &Message) -> Reply {
        let process = match self.ensure_running(s) {
            Ok(p) => p,
            Err(r) => return r,
        };
        let outbox = Arc::new(Outbox::default());
        {
            let mut r = lock(&s.running);
            if r.pending.iter().any(|p| p.id == id) {
                return refuse(400, id, -32600, "A request with this id is still running.");
            }
            if r.standing.as_ref().is_none_or(|o| !o.open()) {
                for event in r.queued.drain(..) {
                    outbox.push(event);
                }
            }
            r.pending.push(Pending {
                id: id.to_string(),
                progress: msg.asked_progress_token(),
                outbox: outbox.clone(),
                call: None,
            });
            // Under the lock: the end of this program fails every request it finds here.
            let same = r.process.as_ref().is_some_and(|p| Arc::ptr_eq(p, &process));
            if !same || !process.send(msg.raw.clone()) {
                r.pending.retain(|p| p.id != id);
                return refuse(503, id, -32603, "The program doesn't read its messages.");
            }
        }
        Reply::Events(Events {
            outbox,
            standing: false,
            cancels: None,
        })
    }

    fn notification(self: &Arc<Self>, s: &Arc<Session>, method: &str, msg: &Message) {
        // Dropping the capability alone is not enough: the reference file server asks for roots when it hears this,
        // whether the client declared them or not, and then opens what it is told.
        // And what isn't news by its name (an `initialize` without an id) is somebody's trick.
        if !message::is_news(method) {
            return;
        }
        let mut r = lock(&s.running);
        match method {
            "notifications/initialized" => r.initialized = true,
            "notifications/cancelled" => {
                // The program owes a cancelled request no answer, so its stream ends here.
                if let Some(i) = msg
                    .cancelled_id()
                    .and_then(|id| r.pending.iter().position(|p| p.id == id))
                {
                    r.pending.remove(i).outbox.finish(None);
                }
            }
            _ => {}
        }
        // A program that isn't running isn't started for a notification: it would come before the
        // request that needs it, or concern one that is gone.
        if let Some(p) = &r.process {
            p.send(msg.raw.clone());
        }
    }
}

/// A program ended, by itself or stopped by us.
fn ended(
    bridge: &Weak<Bridge>,
    session: &Weak<Session>,
    generation: u64,
    how: &str,
    stopped: bool,
) {
    let Some(b) = bridge.upgrade() else { return };
    if let Some(s) = session.upgrade() {
        let mut over = false;
        {
            let mut r = lock(&s.running);
            if r.generation == generation {
                r.process = None;
                r.handshake = None;
                for p in r.pending.drain(..) {
                    p.fail("The program stopped before it answered. It starts again with the next request, without what it had in memory.");
                }
                if !stopped {
                    log::error(&format!("the program stopped by itself ({how})."));
                    let now = Instant::now();
                    r.crashes.push_back(now);
                    let window = b.timing.crash_window;
                    r.crashes.retain(|t| now.duration_since(*t) < window);
                    over = r.crashes.len() >= MAX_CRASHES;
                }
            }
        }
        if over {
            log::error("it stopped 3 times in a minute: that session ended.");
            b.forget(&s);
        }
    }
}

fn described(answer: &Message) -> (Option<Json>, Option<Json>) {
    let result = answer.json.get("result");
    (
        result.and_then(|r| r.get("protocolVersion")).cloned(),
        result.and_then(|r| r.get("capabilities")).cloned(),
    )
}

pub fn too_large() -> Reply {
    refuse(
        413,
        "null",
        -32600,
        "Messages are limited to 10 MiB, and `initialize` to 64 KiB.",
    )
}

/// Too many large messages at once.
pub fn too_many_large() -> Reply {
    let mut r = refuse(
        503,
        "null",
        -32000,
        "Too many large messages at once. Try again.",
    );
    if let Reply::Full { headers, .. } = &mut r {
        headers.push(("retry-after", "2".into()));
    }
    r
}

fn stopping_now() -> Reply {
    refuse(503, "null", -32000, "This server is stopping.")
}

/// 128 random bits, in hex.
fn new_id() -> Option<String> {
    let mut b = [0u8; 16];
    SystemRandom::new().fill(&mut b).ok()?;
    Some(b.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(test)]
#[path = "bridge_test.rs"]
mod bridge_test;
#[cfg(test)]
#[path = "stateless_test.rs"]
mod stateless_test;
