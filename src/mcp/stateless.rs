//! The bridge for callers of MCP 2026-07-28, which has no sessions (the messages are in [`super::modern`]).
//!
//! - **One program per caller and client.** Nothing in this version says which conversation a request belongs to.
//! - **A program that knows sessions** gets our `initialize`, and we translate. Its questions to the person or the
//!   model become the answer "input required"; the call they belong to is held, and goes on when the caller comes back
//!   with the answers. Its news go to who subscribed.
//! - **A program that doesn't** gets each request as it is, rebuilt and under our own id.

use super::message::{self, Kind, Message};
use super::modern::{self, Answer, Asked, Client, Described, Filter, Method, Refusal};
use super::outbox::Outbox;
use super::process::Process;
use super::{
    full, lock, new_id, refuse, Bridge, Events, Pending, Reply, Request, Running, Session,
    StartError, MAX_SESSIONS,
};
use crate::log;
use crate::protocol::sanitize_terminal_text;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Calls of one program that wait for a person.
const MAX_HELD: usize = 16;
/// Questions of one call at a time.
const MAX_QUESTIONS: usize = 8;
const MAX_LISTENS: usize = 32;

/// The caller's side of a request that runs.
pub(super) struct Call {
    /// The caller's own id and progress token, as JSON.
    pub id: String,
    progress: Option<String>,
    method: &'static Method,
    same: [u8; 32],
    logs: bool,
    pub held: Option<Held>,
}

/// The caller was asked something, and comes back with a new request.
pub(super) struct Held {
    state: String,
    questions: Vec<Question>,
    since: Instant,
    /// The program answered without waiting for them.
    late: Option<Message>,
}

struct Question {
    key: String,
    /// The program's id, as JSON.
    id: String,
    sampling: bool,
    request: String,
}

/// One `subscriptions/listen`.
pub(super) struct Listening {
    /// The caller's id, as JSON.
    id: String,
    /// Ours, to a program of this version.
    ours: Option<u64>,
    honored: Filter,
    outbox: Arc<Outbox>,
}

impl Listening {
    pub fn open(&self) -> bool {
        self.outbox.open()
    }

    pub fn end(&self) {
        let last = modern::unsubscribed(&self.id);
        self.outbox.finish(Some(message::event(&last)));
    }
}

fn json(status: u16, body: Vec<u8>) -> Reply {
    full(status, "application/json", body)
}

fn refusal(id: &str, r: Refusal) -> Reply {
    let Refusal(status, code, text, data) = r;
    let mut body = message::error(id, code, &text);
    if let Some(data) = data {
        // `…"message":"…"}}`: into the inner object.
        body.truncate(body.len() - 2);
        body.extend_from_slice(format!(",\"data\":{data}}}}}").as_bytes());
    }
    json(status, body)
}

fn result(id: &str, raw: &str) -> Vec<u8> {
    format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{raw}}}").into_bytes()
}

impl Running {
    fn next_id(&mut self) -> u64 {
        self.last_id += 1;
        self.last_id
    }

    /// The program's subscriptions, for the listeners there are: after its start, or for one more.
    fn subscribe(&mut self, p: &Process, client: &Client, speaks: bool, from: usize) {
        for i in from..self.listens.len() {
            if speaks {
                let n = self.next_id();
                let l = &mut self.listens[i];
                l.ours = Some(n);
                if l.honored != Filter::default() {
                    p.send(modern::listen(n, client, &l.honored));
                }
                continue;
            }
            for uri in self.listens[i].honored.uris.clone() {
                if !self.wanted(&uri, i) {
                    let n = self.next_id();
                    p.send(modern::subscribe(n, true, &uri));
                }
            }
        }
    }

    /// Whether one of the first `n` listeners wants news of `uri`.
    fn wanted(&self, uri: &str, n: usize) -> bool {
        self.listens[..n]
            .iter()
            .any(|l| l.honored.uris.iter().any(|u| u == uri))
    }

    /// Puts a question of the program to the caller of the call it most likely belongs to. stdio doesn't say which one
    /// that is: the newest that runs, because tools ask soon after they are called and an older caller may have left;
    /// else one that waits for an answer already. The program gets the answer by the id of its question, so another of
    /// this caller's calls does too. False when there is nobody to ask.
    fn ask(&mut self, id: &str, sampling: bool, msg: &Message) -> bool {
        let held = self.pending.iter().filter(|p| p.held()).count();
        let calls = || {
            let all = self.pending.iter().enumerate().rev();
            all.filter_map(|(i, p)| Some((i, p, p.call.as_ref()?)))
        };
        let running = calls()
            .find(|(_, p, c)| c.method.asks && c.held.is_none() && p.outbox.open())
            .filter(|_| held < MAX_HELD);
        let waiting = || {
            calls().find(|(_, _, c)| {
                let h = c.held.as_ref();
                h.is_some_and(|h| h.late.is_none() && h.questions.len() < MAX_QUESTIONS)
            })
        };
        let Some(i) = running.or_else(waiting).map(|(i, _, _)| i) else {
            return false;
        };
        let (Some(request), Some(state)) = (modern::question(msg), new_id()) else {
            return false;
        };
        let key = format!("question-{}", self.next_id());
        let p = &mut self.pending[i];
        let Some(call) = p.call.as_mut() else {
            return false;
        };
        let question = Question {
            key,
            id: id.to_string(),
            sampling,
            request,
        };
        match &mut call.held {
            Some(h) => h.questions.push(question),
            None => {
                let h = Held {
                    state,
                    questions: vec![question],
                    since: Instant::now(),
                    late: None,
                };
                p.outbox.finish(Some(message::event(&h.ask(&call.id))));
                call.held = Some(h);
            }
        }
        true
    }
}

impl Held {
    fn ask(&self, id: &str) -> Vec<u8> {
        let all: Vec<_> = self
            .questions
            .iter()
            .map(|q| (q.key.clone(), q.request.clone()))
            .collect();
        modern::input_required(id, &all, &self.state)
    }
}

impl Call {
    fn new(asked: &Asked) -> Call {
        Call {
            id: asked.id.clone(),
            progress: asked.progress.clone(),
            method: asked.method,
            same: asked.same,
            logs: asked.wants_logs,
            held: None,
        }
    }

    /// The program's answer, for this caller.
    fn answer(&self, msg: &Message, speaks: bool) -> Vec<u8> {
        modern::answer(msg, &self.id, self.method, speaks).unwrap_or_else(|()| {
            message::error(&self.id, -32603, "The program's answer can't be read.")
        })
    }
}

impl Session {
    /// A message of the program, in a session for callers of this version.
    pub(super) fn on_modern(&self, r: &mut Running, client: &Client, msg: Message) {
        match &msg.kind {
            Kind::Response { id } => {
                if let Some(i) = r.pending.iter().position(|p| p.id == *id) {
                    let held = r.pending[i].call.as_mut().and_then(|c| c.held.as_mut());
                    if let Some(h) = held {
                        h.questions.clear();
                        h.late = Some(msg);
                        return;
                    }
                    let p = r.pending.remove(i);
                    if let Some(call) = &p.call {
                        let answer = call.answer(&msg, self.speaks);
                        p.outbox.finish(Some(message::event(&answer)));
                    }
                } else if let Some(i) = r
                    .listens
                    .iter()
                    .position(|l| l.ours.is_some_and(|n| n.to_string() == *id))
                {
                    r.listens.remove(i).end();
                }
            }
            Kind::Notification { method } => match method.as_str() {
                "notifications/progress" => {
                    let token = msg.progress_token();
                    let p = r.pending.iter().find(|p| Some(&p.id) == token.as_ref());
                    let to = p.and_then(|p| Some((p, p.call.as_ref()?.progress.as_ref()?)));
                    if let Some((p, token)) = to {
                        if let Some(e) = modern::progress(&msg, token) {
                            p.outbox.push(message::event(&e));
                        }
                    }
                }
                // Only for who asked for them. stdio doesn't say which request one belongs to.
                "notifications/message" => {
                    let wants = |p: &&Pending| p.call.as_ref().is_some_and(|c| c.logs);
                    if let Some(p) = r.pending.iter().filter(wants).find(|p| p.outbox.open()) {
                        p.outbox.push(msg.event());
                    }
                }
                // The end of a subscription, by the program.
                "notifications/cancelled" => {
                    let id = msg.cancelled_id();
                    let ours = |l: &Listening| l.ours.map(|n| n.to_string());
                    if let Some(i) = r.listens.iter().position(|l| id.is_some() && ours(l) == id) {
                        r.listens.remove(i).end();
                    }
                }
                method => {
                    let uri = msg.json.get("params").and_then(|p| p.get_str("uri"));
                    let theirs = modern::subscription(&msg);
                    for l in &r.listens {
                        let same = !self.speaks || l.ours.map(|n| n.to_string()) == theirs;
                        if same && l.honored.wants(method, uri) {
                            let e = modern::changed(method, &l.id, uri);
                            l.outbox.push(message::event(&e));
                        }
                    }
                }
            },
            Kind::Request { id, method } => {
                let sampling = method == "sampling/createMessage";
                let may = match method.as_str() {
                    "sampling/createMessage" => client.sampling,
                    "elicitation/create" => client.form || client.url,
                    _ => false,
                };
                let answer = if method == "ping" {
                    result(id, "{}")
                } else if method == "roots/list" {
                    // Answered here, never by the caller: see [`Message::for_the_program`].
                    message::no_roots(id)
                } else if self.speaks || !may {
                    message::error(id, -32601, "This client can't do that.")
                } else if r.ask(id, sampling, &msg) {
                    return;
                } else {
                    message::error(id, -32000, "Nobody is there to ask.")
                };
                if let Some(p) = &r.process {
                    p.send(answer);
                }
            }
        }
    }

    /// The caller closed the stream of a request: in this version, that cancels it.
    pub(super) fn left(&self, outbox: &Arc<Outbox>) {
        let mut r = lock(&self.running);
        let running = |p: &Pending| Arc::ptr_eq(&p.outbox, outbox) && !p.held();
        if let Some(i) = r.pending.iter().position(running) {
            let p = r.pending.remove(i);
            if let (Some(process), Ok(n)) = (&r.process, p.id.parse()) {
                process.send(modern::cancelled(n));
            }
        }
        let this = |l: &Listening| Arc::ptr_eq(&l.outbox, outbox);
        if let Some(i) = r.listens.iter().position(this) {
            let l = r.listens.remove(i);
            let Some(process) = r.process.clone() else {
                return;
            };
            if let Some(n) = l.ours {
                process.send(modern::cancelled(n));
                return;
            }
            for uri in &l.honored.uris {
                if !r.wanted(uri, r.listens.len()) {
                    let n = r.next_id();
                    process.send(modern::subscribe(n, false, uri));
                }
            }
        }
    }

    /// Gives up calls whose questions nobody answered.
    pub(super) fn give_up(&self, after: Duration) {
        let mut r = lock(&self.running);
        let process = r.process.clone();
        r.pending.retain(|p| {
            let held = p.call.as_ref().and_then(|c| c.held.as_ref());
            let Some(h) = held.filter(|h| h.since.elapsed() >= after) else {
                return true;
            };
            if let Some(process) = &process {
                for q in &h.questions {
                    process.send(if q.sampling {
                        message::error(&q.id, -1, "Nobody answered.")
                    } else {
                        result(&q.id, "{\"action\":\"cancel\"}")
                    });
                }
                if let Ok(n) = p.id.parse() {
                    process.send(modern::cancelled(n));
                }
            }
            false
        });
    }
}

/// A client that speaks both kinds of version comes back within this time.
const COMES_BACK: Duration = Duration::from_secs(10);
/// Callers remembered, at most.
const MAX_TURNED_AWAY: usize = 64;

impl Bridge {
    pub(super) fn serves_newer(&self) -> bool {
        self.newer || self.speaks.load(Ordering::SeqCst)
    }

    /// The plain 400 that makes a client use sessions if it can. It names the way for one that can't.
    pub(super) fn turn_away(&self, req: &Request, msg: &Message) -> Reply {
        let app = modern::read(msg, &|h| req.header(h)).map(|a| a.client.name().to_string());
        let mut all = lock(&self.turned_away);
        let caller = req.caller();
        if all.len() < MAX_TURNED_AWAY && !all.iter().any(|(c, ..)| *c == caller) {
            all.push((
                caller,
                app.unwrap_or_else(|_| "unknown".into()),
                Instant::now(),
            ));
        }
        refuse(
            400,
            "null",
            -32600,
            "This server speaks the MCP versions with sessions, up to 2025-11-25: send `initialize`. A client that speaks only 2026-07-28 can use it if its owner shares it with --mcp-new.",
        )
    }

    /// Tells the owner of a client that never came back with a session: it speaks nothing else.
    pub(super) fn tell_who_stayed_away(&self) {
        lock(&self.turned_away).retain(|(_, app, since)| {
            let waits = since.elapsed() < COMES_BACK;
            if !waits {
                log::warn(&format!(
                    "a client ({}) that speaks only MCP 2026-07-28 couldn't connect. --mcp-new lets it in; all conversations of one person in one app then share a program.",
                    sanitize_terminal_text(app)
                ));
            }
            waits
        });
    }

    /// A request of the version without sessions.
    pub(super) fn stateless(self: &Arc<Self>, req: &Request, msg: &Message) -> Reply {
        let id = match &msg.kind {
            Kind::Request { id, .. } => id,
            _ => return refuse(400, "null", -32600, "Only requests are sent this way."),
        };
        let asked = match modern::read(msg, &|h| req.header(h)) {
            Ok(a) => a,
            Err(r) => return refusal(id, r),
        };
        if !req.accepts_events() {
            return refuse(406, id, -32000, "Accept must include text/event-stream.");
        }
        let Some(s) = self.modern_session(req.caller(), &asked.client) else {
            return self.not_started(StartError::Busy);
        };
        let (process, described) = match self.ready(&s) {
            Ok(p) => p,
            Err(r) => return r,
        };
        if let Err(r) = described.allows(asked.method) {
            return refusal(id, r);
        }
        match asked.method.name {
            modern::DISCOVER => json(200, described.discovered(id)),
            modern::LISTEN => Self::listen(&s, &asked, &process, &described),
            _ if !s.speaks && (asked.state.is_some() || !asked.answers.is_empty()) => {
                Self::go_on(&s, &asked)
            }
            _ => Self::ask(&s, &asked, &process),
        }
    }

    /// The caller's session for this client, new or not.
    fn modern_session(&self, caller: String, client: &Client) -> Option<Arc<Session>> {
        // No `Mcp-Session-Id` holds a line break.
        let id = format!("\n{caller}\n{client:?}");
        let mut st = lock(&self.state);
        if let Some(s) = st.sessions.get(&id) {
            s.touch();
            return Some(s.clone());
        }
        let mut forgotten = None;
        if st.sessions.len() >= MAX_SESSIONS {
            let least = st.least_needed(&caller)?;
            forgotten = st.sessions.remove(&least);
        }
        let speaks = self.speaks.load(Ordering::SeqCst);
        let s = Session::modern(id.clone(), caller, client.clone(), speaks)?;
        st.sessions.insert(id, s.clone());
        drop(st);
        if let Some(o) = forgotten {
            o.end();
        }
        Some(s)
    }

    /// The program, started if it isn't running, and what it said about itself.
    #[allow(clippy::result_large_err)]
    fn ready(self: &Arc<Self>, s: &Arc<Session>) -> Result<(Arc<Process>, Described), Reply> {
        let _one = lock(&s.starting);
        let mut before = false;
        {
            let r = lock(&s.running);
            if r.ended {
                return Err(refuse(503, "null", -32000, "It is ending. Try again."));
            }
            if let (Some(p), Some(d)) = (&r.process, &r.described) {
                return Ok((p.clone(), d.clone()));
            }
            before |= r.described.is_some();
        }
        let client = s.client.as_ref();
        let failed = |why: &str| StartError::Failed(why.to_string());
        let started = self.start(s, self.timing.handshake).and_then(|answer| {
            let refused = || failed("it refused the MCP handshake");
            let described = Described::read(&answer).ok_or_else(refused)?;
            if described.modern != s.speaks {
                return Err(refused());
            }
            let mut r = lock(&s.running);
            let process = r.process.clone().ok_or_else(|| failed("it stopped"))?;
            r.described = Some(described.clone());
            if !s.speaks {
                process.send(br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.to_vec());
            }
            if let Some(client) = client {
                r.subscribe(&process, client, s.speaks, 0);
            }
            Ok((process, described))
        });
        match started {
            Ok(ready) => {
                *lock(&self.failed_starts) = 0;
                let name = client.map(Client::name).unwrap_or_default();
                log::info(&format!(
                    "Started {}{} for {} ({} of {} running).",
                    self.name(),
                    if before { " again" } else { "" },
                    sanitize_terminal_text(name),
                    lock(&self.state).taken(),
                    self.max_programs
                ));
                Ok(ready)
            }
            Err(e) => {
                let process = lock(&s.running).process.take();
                if let Some(p) = process {
                    p.stop();
                }
                Err(self.not_started(e))
            }
        }
    }

    fn ask(s: &Arc<Session>, asked: &Asked, process: &Arc<Process>) -> Reply {
        let outbox = Arc::new(Outbox::default());
        {
            let mut r = lock(&s.running);
            let n = r.next_id();
            r.pending.push(Pending {
                id: n.to_string(),
                progress: None,
                outbox: outbox.clone(),
                call: Some(Call::new(asked)),
            });
            // Under the lock: the end of this program fails every request it finds here.
            let same = r.process.as_ref().is_some_and(|p| Arc::ptr_eq(p, process));
            if !same || !process.send(asked.for_the_program(n, s.speaks)) {
                r.pending.pop();
                let why = "The program doesn't read its messages.";
                return refuse(503, &asked.id, -32603, why);
            }
        }
        Reply::Events(Events::of(s, outbox, false))
    }

    /// The caller comes back to a call that was held, with the answers.
    fn go_on(s: &Arc<Session>, asked: &Asked) -> Reply {
        let mut r = lock(&s.running);
        let process = r.process.clone();
        let this = |p: &Pending| {
            p.call.as_ref().is_some_and(|c| {
                let state = c.held.as_ref().map(|h| format!("\"{}\"", h.state));
                state.is_some() && state == asked.state && c.same == asked.same
            })
        };
        let (Some(i), Some(process)) = (r.pending.iter().position(this), process) else {
            // Never the call again from its start: it may have done something already.
            let why = "This question was answered already, or it is too old. Nothing was done with the answer.";
            return refuse(400, &asked.id, -32602, why);
        };
        let p = &mut r.pending[i];
        let Some(call) = p.call.as_mut() else {
            return refuse(400, &asked.id, -32602, "No question is open.");
        };
        call.id = asked.id.clone();
        call.progress = call.progress.take().and(asked.progress.clone());
        let Some(mut held) = call.held.take() else {
            return refuse(400, &asked.id, -32602, "No question is open.");
        };
        if let Some(late) = held.late {
            let answer = call.answer(&late, s.speaks);
            r.pending.remove(i);
            return json(200, answer);
        }
        held.questions.retain(|q| {
            let given = asked.answers.iter().find(|(k, _)| *k == q.key);
            let raw = given.and_then(|(_, a)| match a {
                Answer::Sampled(raw) if q.sampling => Some(raw),
                Answer::Elicited(raw) if !q.sampling => Some(raw),
                _ => None,
            });
            if let Some(raw) = raw {
                process.send(result(&q.id, raw));
            }
            raw.is_none()
        });
        if !held.questions.is_empty() {
            let Some(state) = new_id() else {
                return refuse(500, &asked.id, -32603, "No random numbers.");
            };
            held.state = state;
            held.since = Instant::now();
            let again = held.ask(&call.id);
            call.held = Some(held);
            return json(200, again);
        }
        let outbox = Arc::new(Outbox::default());
        p.outbox = outbox.clone();
        drop(r);
        Reply::Events(Events::of(s, outbox, false))
    }

    fn listen(s: &Arc<Session>, asked: &Asked, p: &Arc<Process>, d: &Described) -> Reply {
        let outbox = Arc::new(Outbox::default());
        let honored = d.honored(&asked.filter);
        outbox.push(message::event(&honored.acknowledged(&asked.id)));
        {
            let mut r = lock(&s.running);
            r.listens.retain(Listening::open);
            if r.listens.len() >= MAX_LISTENS {
                return refuse(503, &asked.id, -32000, "Too many subscriptions are open.");
            }
            r.listens.push(Listening {
                id: asked.id.clone(),
                ours: None,
                honored,
                outbox: outbox.clone(),
            });
            let last = r.listens.len() - 1;
            r.subscribe(p, &asked.client, s.speaks, last);
        }
        Reply::Events(Events::of(s, outbox, true))
    }
}
