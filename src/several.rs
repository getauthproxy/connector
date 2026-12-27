//! One connector, several apps: one key, one process, one connection per app.
//!
//! Once a minute the connector asks AuthProxy which apps it serves (`POST /v1/connector/apps`) and reads the
//! list on this machine ([`crate::apps`]). An app that is in both gets a connection of its own, on a thread of its
//! own, through the same [`Supervisor`] as a connector with one app. So an app that is added, switched off, on
//! again or given another address needs no restart, and what goes wrong with one ends only that one.
//!
//! - AuthProxy tells names and ids, never an address. We tell it only whether an app it named has a line here.
//! - Two programs with one key: the one that started last serves, the other waits and says so.
//! - Only a refused key and a version that is too old end the program.

use crate::apps::{App, List, Source};
use crate::config::{self, EnvConfig};
use crate::httpcore::{Http, HttpRequest, TransportFn};
use crate::json::{self, Json};
use crate::log;
use crate::protocol::sanitize_terminal_text;
use crate::proxy::Outbound;
use crate::supervisor::{exit, Cause, Credential, End, Supervisor};
use crate::tls;
use crate::trust::Trust;
use crate::tunnel::{Control, Local, RunConfig};
use ring::rand::{SecureRandom, SystemRandom};
use std::collections::{BTreeMap, BTreeSet};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_STREAMS: u32 = 64;
/// Between two questions that something urged; the regular ones are a minute apart.
const ASK_AGAIN: Duration = Duration::from_secs(5);
/// An app that somebody else holds, or that AuthProxy refused.
const REFUSED_WAIT: Duration = Duration::from_secs(60);
/// Between two starts, so that many apps don't connect in the same moment.
const SPREAD: Duration = Duration::from_millis(100);
/// The file is read once more after this long before a change counts: programs empty a file before they write it again.
const SETTLE: Duration = Duration::from_secs(2);
/// A connection that ended sooner after its start counts as a fault, whoever ended it.
const SHORT_LIVED: Duration = Duration::from_secs(60);
/// Streams in flight get 10 s at a shutdown ([`crate::tunnel`]).
const STOP_WAIT: Duration = Duration::from_secs(12);

/// This start of the program: 130 random bits.
pub fn new_start_id() -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut b = [0u8; 26];
    // Without randomness, two starts could share an id and both serve: worth stopping for.
    SystemRandom::new()
        .fill(&mut b)
        .expect("the system has no random numbers");
    let id: String = b
        .iter()
        .map(|x| ALPHABET[(x & 31) as usize] as char)
        .collect();
    format!("cs_{id}")
}

/// Where the relay answers the question: next to the address the tunnel connects to.
pub fn apps_url(tunnel_url: &str) -> String {
    let http = match tunnel_url.split_once("://") {
        Some((s, rest)) if s.eq_ignore_ascii_case("ws") => format!("http://{rest}"),
        Some((_, rest)) => format!("https://{rest}"),
        None => tunnel_url.to_string(),
    };
    let base = http.strip_suffix("/connect").unwrap_or(&http);
    format!("{}/connector/apps", base.trim_end_matches('/'))
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum AppState {
    On,
    Off,
    /// Given to another connector, which isn't ready yet: this one goes on until then.
    Leaving,
}

#[derive(Debug, Clone, PartialEq)]
struct Assigned {
    id: String,
    name: String,
    state: AppState,
}

#[derive(Debug, PartialEq)]
struct Answer {
    connector: String,
    /// False: another start of this connector serves.
    serving: bool,
    /// False: AuthProxy couldn't write down that this start serves, so we say again that we are new.
    noted: bool,
    poll: Duration,
    apps: Vec<Assigned>,
}

#[derive(Debug, PartialEq)]
enum Asked {
    Answer(Answer),
    /// The key was refused: the end.
    Refused(String),
    /// Ask again after this long; what serves goes on.
    Later(Duration, String),
}

fn is_id(s: &str) -> bool {
    s.len() == 36 && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

/// The relay's answer. Anything we don't know is left out: a newer relay must not break an older connector.
fn read_answer(body: &Json) -> Option<Answer> {
    let apps = body.get("apps")?.as_array()?;
    Some(Answer {
        connector: sanitize_terminal_text(body.get_str("connector").unwrap_or("connector")),
        serving: body.get_str("state") != Some("waiting"),
        noted: body.get("noted").and_then(Json::as_bool) != Some(false),
        poll: Duration::from_secs(
            body.get("poll")
                .and_then(Json::as_i64)
                .unwrap_or(60)
                .clamp(10, 600) as u64,
        ),
        apps: apps
            .iter()
            .filter_map(|a| {
                let (id, name) = (a.get_str("id")?, a.get_str("name")?);
                (is_id(id) && crate::apps::is_name(name)).then(|| Assigned {
                    id: id.to_string(),
                    name: name.to_string(),
                    state: match a.get_str("state") {
                        Some("on") => AppState::On,
                        Some("leaving") => AppState::Leaving,
                        _ => AppState::Off,
                    },
                })
            })
            .collect(),
    })
}

fn ask(
    transport: &TransportFn,
    url: &str,
    key: &str,
    start: &str,
    first: bool,
    lines: &BTreeMap<String, bool>,
) -> Asked {
    let body = Json::Obj(vec![
        ("start".into(), Json::Str(start.into())),
        ("first".into(), Json::Bool(first)),
        ("cli".into(), Json::Str(config::cli_version())),
        ("os".into(), Json::Str(config::platform())),
        (
            "lines".into(),
            Json::Obj(
                lines
                    .iter()
                    .map(|(k, v)| (k.clone(), Json::Bool(*v)))
                    .collect(),
            ),
        ),
    ]);
    let req = HttpRequest {
        url: url.to_string(),
        method: "POST".into(),
        headers: vec![
            ("Authorization".into(), format!("Bearer {key}")),
            ("Content-Type".into(), "application/json".into()),
            ("Accept".into(), "application/json".into()),
            ("User-Agent".into(), config::user_agent()),
        ],
        body: Some(body.to_compact()),
    };
    let wait = Duration::from_secs(60);
    let res = match transport(&req) {
        Ok(r) => r,
        Err(e) => {
            return Asked::Later(
                Duration::from_secs(15),
                format!("Can't reach AuthProxy: {e}"),
            )
        }
    };
    let parsed = json::parse(&res.body).unwrap_or(Json::Null);
    if res.status == 200 {
        return match read_answer(&parsed) {
            Some(a) => Asked::Answer(a),
            None => Asked::Later(
                wait,
                "AuthProxy's answer isn't a list of apps. Asking again in a minute.".into(),
            ),
        };
    }
    let reason = sanitize_terminal_text(parsed.get_str("reason").unwrap_or(""));
    // Only AuthProxy's own refusal of the key may end the program: not a proxy's page on the way.
    if res.status == 401 && parsed.get_str("error").is_some() {
        return Asked::Refused(match reason.as_str() {
            "revoked" => {
                "This connector's key was revoked. Create a new one on its page in the dashboard."
                    .into()
            }
            "unknown_key" => {
                "This connector's key doesn't exist any more (was the connector deleted?).".into()
            }
            "bad_tag" | "malformed" => {
                "This connector's key is invalid; copy it again or create a new one.".into()
            }
            other => format!("This connector's key was refused ({other})."),
        });
    }
    let wait = res
        .header("retry-after")
        .and_then(|s| s.trim().parse().ok())
        .map_or(wait, |s: u64| Duration::from_secs(s.clamp(10, 600)));
    let why = match (res.status, reason.as_str()) {
        (503, "connectors_off") => {
            "Connectors with several apps are switched off at AuthProxy right now.".into()
        }
        (s, "") => format!("AuthProxy answered HTTP {s} to the question which apps to serve."),
        (s, r) => format!("AuthProxy answered HTTP {s} to the question which apps to serve ({r})."),
    };
    Asked::Later(wait, why)
}

/// What an ended app means for the program and for its next try.
#[derive(Debug, PartialEq)]
enum Follow {
    /// Ends the program.
    Exit(i32),
    /// Not before this long. `ask`: the reason may already show in the list, so look at once.
    Again { after: Duration, ask: bool },
}

/// `faults`: how many times in a row it ended soon after its start, this one included. Every connect counts against a limit that all apps share.
fn follow(end: &End, faults: u32) -> Follow {
    let again = |after, ask| Follow::Again { after, ask };
    let longer_each_time = ASK_AGAIN * faults.clamp(1, 12);
    match &end.cause {
        _ if end.exit == exit::UPGRADE => Follow::Exit(exit::UPGRADE),
        Cause::Stopped => again(Duration::ZERO, false),
        // Closed from the dashboard: revoked, switched off, moved, or only disconnected. The list tells which.
        Cause::Closed(4004 | 4006) | Cause::Refused(401, _) => again(longer_each_time, true),
        // Another start of this connector took it, or somebody holds it.
        Cause::Closed(4003) | Cause::Refused(409, _) => again(REFUSED_WAIT, true),
        Cause::Refused(..) => again(REFUSED_WAIT, false),
        Cause::Closed(_) | Cause::Other => again(longer_each_time, false),
    }
}

struct Running {
    ctl: Arc<Control>,
    line: App,
    since: Instant,
    stopping: bool,
}

enum Event {
    Ended(String, End),
    Asked(Asked),
    Stop,
}

/// Everything about one app that outlives its connection.
#[derive(Default)]
struct Memory {
    not_before: Option<Instant>,
    faults: u32,
    /// The last thing said about its end: the same refusal every minute is said once.
    said: Option<String>,
}

/// The list on this machine as far as we believe it.
struct Here {
    source: Source,
    text: Option<String>,
    /// Read once and different: it counts when a read [`SETTLE`] later says the same.
    maybe: Option<(String, Instant)>,
    list: List,
    trouble: Option<String>,
}

impl Here {
    /// Reads it. The answer: when to read it again, because it may be in the middle of being saved.
    fn look(&mut self, now: Instant) -> Option<Instant> {
        let text = match self.source.text() {
            // An editor, or a full disk, that empties the file must not end every app.
            Ok(t)
                if t.trim_start_matches('\u{feff}').trim().is_empty()
                    && !self.list.apps.is_empty() =>
            {
                self.trouble = Some("The list of apps is empty now. The apps go on as before; to end the last one, leave a comment line (#) in the file, or take it off on the connector's page.".into());
                self.maybe = None;
                return None;
            }
            Ok(t) => t,
            // The last good list goes on: a file that is being saved can be missing for a moment.
            Err(e) => {
                self.trouble = Some(e);
                self.maybe = None;
                return None;
            }
        };
        self.trouble = None;
        if self.text.as_ref() == Some(&text) {
            self.maybe = None;
            return None;
        }
        if self.text.is_some() {
            // A question can come right after another one: two equal reads count only with time between them.
            let since = match self.maybe.take() {
                Some((t, since)) if t == text => since,
                _ => now,
            };
            if now < since + SETTLE {
                self.maybe = Some((text, since));
                return Some(since + SETTLE);
            }
        }
        self.list = crate::apps::parse(&text);
        self.text = Some(text);
        None
    }
}

/// What every app's thread uses.
pub struct Shared<'a> {
    pub env: EnvConfig,
    pub key: String,
    pub access_log: bool,
    pub trust: &'a Trust,
    pub outbound: &'a Outbound,
}

pub struct Several<'a> {
    pub shared: Shared<'a>,
    pub source: Source,
    pub ctl: Arc<Control>,
}

/// Says a thing when it becomes true, not every minute while it stays true.
#[derive(Default)]
struct Said(BTreeSet<String>);

impl Said {
    /// `now`: everything that is true now. Returns what wasn't true the last time.
    fn news(&mut self, now: BTreeSet<String>) -> Vec<String> {
        let new = now.difference(&self.0).cloned().collect();
        self.0 = now;
        new
    }
}

impl Several<'_> {
    /// Runs until it is stopped, the key is refused, or this version is too old. Then the process ends: nothing here waits for a thread that
    /// is still connecting or asking.
    pub fn run(&self) -> ! {
        let (tx, rx) = mpsc::channel();
        std::thread::scope(|scope| {
            // Turns Ctrl-C into an event, so the loop below waits for one thing only.
            let (stop_tx, main_ctl) = (tx.clone(), self.ctl.clone());
            scope.spawn(move || {
                while !main_ctl.sleep(Duration::from_secs(3600)) {}
                let _ = stop_tx.send(Event::Stop);
            });
            let code = catch_unwind(AssertUnwindSafe(|| {
                self.serve(scope, &self.shared, &tx, &rx)
            }))
            .unwrap_or_else(|_| {
                // Half alive would be worse: nobody would ask for the list, and whatever starts this program again wouldn't.
                log::error("An internal fault ended the connector. Please report it.");
                exit::ERROR
            });
            std::process::exit(code)
        })
    }
}

impl Shared<'_> {
    /// Asks on a thread of its own: an answer that takes long holds up neither a stop nor the other apps.
    fn ask<'scope, 'env: 'scope>(
        &'env self,
        scope: &'scope std::thread::Scope<'scope, 'env>,
        tx: &Sender<Event>,
        start: &str,
        first: bool,
        lines: BTreeMap<String, bool>,
    ) {
        let (answer_to, start) = (tx.clone(), start.to_string());
        let spawned = std::thread::Builder::new()
            .name("list".into())
            .spawn_scoped(scope, move || {
                let asked = catch_unwind(AssertUnwindSafe(|| {
                    let transport =
                        |req: &HttpRequest| tls::transport(req, self.trust, self.outbound);
                    let url = apps_url(&self.env.tunnel_url);
                    ask(&transport, &url, &self.key, &start, first, &lines)
                }))
                .unwrap_or_else(|_| {
                    Asked::Later(
                        REFUSED_WAIT,
                        "An internal fault ended the question which apps to serve. Please report it.".into(),
                    )
                });
                let _ = answer_to.send(Event::Asked(asked));
            });
        if spawned.is_err() {
            let _ = tx.send(Event::Asked(Asked::Later(
                REFUSED_WAIT,
                "No more threads on this machine.".into(),
            )));
        }
    }

    fn start<'scope, 'env: 'scope>(
        &'env self,
        scope: &'scope std::thread::Scope<'scope, 'env>,
        tx: &Sender<Event>,
        app: &Assigned,
        line: &App,
        start: &str,
        delay: Duration,
    ) -> Option<Running> {
        let ctl = Control::new();
        let cfg = Arc::new(RunConfig {
            local: Local::Http(line.target.clone()),
            host_mode: line.host_mode,
            local_insecure_tls: line.local_insecure_tls,
            access_log: self.access_log,
            max_streams: MAX_STREAMS,
            label: Some(app.name.clone()),
            shown: Default::default(),
        });
        let credential = Credential::App {
            key: self.key.clone(),
            app: app.id.clone(),
            start: start.to_string(),
        };
        let (thread_ctl, tx, id, name) =
            (ctl.clone(), tx.clone(), app.id.clone(), app.name.clone());
        let spawned = std::thread::Builder::new().name(format!("app-{name}")).spawn_scoped(scope, move || {
            log::set_label(Some(&name));
            let end = catch_unwind(AssertUnwindSafe(|| {
                if thread_ctl.sleep(delay) {
                    return End { exit: exit::OK, cause: Cause::Stopped };
                }
                // Of this thread alone: the caller's can't be shared between threads. Never used, an app's key needs no sign-in.
                let transport = |req: &HttpRequest| tls::transport(req, self.trust, self.outbound);
                Supervisor {
                    env: self.env.clone(),
                    credential,
                    takeover: false,
                    cfg,
                    ctl: thread_ctl.clone(),
                    http: &Http { transport: &transport, verbose: false },
                    now_ms: &crate::clock_now_ms,
                    trust: self.trust,
                    outbound: self.outbound,
                }
                .run_until_end()
            }))
            .unwrap_or_else(|_| {
                log::error("An internal fault ended this app's connection. The other apps go on. Please report it.");
                End { exit: exit::ERROR, cause: Cause::Other }
            });
            let _ = tx.send(Event::Ended(id, end));
        });
        if spawned.is_err() {
            log::error(&format!("{}: no more threads on this machine.", app.name));
            return None;
        }
        Some(Running {
            ctl,
            line: line.clone(),
            since: Instant::now(),
            stopping: false,
        })
    }
}

impl Several<'_> {
    fn serve<'scope, 'env: 'scope>(
        &self,
        scope: &'scope std::thread::Scope<'scope, 'env>,
        shared: &'env Shared<'env>,
        tx: &Sender<Event>,
        rx: &Receiver<Event>,
    ) -> i32 {
        let start = new_start_id();
        let mut running: BTreeMap<String, Running> = BTreeMap::new();
        let mut memory: BTreeMap<String, Memory> = BTreeMap::new();
        let mut here = Here {
            source: self.source.clone(),
            text: None,
            maybe: None,
            list: List::default(),
            trouble: None,
        };
        let mut answer: Option<Answer> = None;
        let mut first = true;
        // What we last said about which apps have a line.
        let mut told: BTreeMap<String, bool> = BTreeMap::new();
        let mut said = Said::default();
        let mut trouble: Option<String> = None;
        let mut asking = false;
        let mut next_ask = Instant::now();
        let mut read_again: Option<Instant> = None;
        let mut last_ask: Option<Instant> = None;
        // Asked again at once, to tell which of the apps we just heard of have a line. Not twice in a row.
        let mut again = false;

        loop {
            let now = Instant::now();
            let ask_now = !asking && now >= next_ask;
            if ask_now || read_again.is_some_and(|t| now >= t) {
                read_again = here.look(now);
            }
            if let Some(a) = &answer {
                if !ask_now && lines_of(a, &here.list) != told {
                    // A line came or went: AuthProxy's page should say so now, not in a minute.
                    let soon = last_ask.map_or(now, |t| t + ASK_AGAIN).max(now);
                    if !again {
                        next_ask = next_ask.min(soon);
                    }
                }
            }
            if ask_now {
                if let Some(a) = &answer {
                    told = lines_of(a, &here.list);
                }
                asking = true;
                last_ask = Some(now);
                shared.ask(scope, tx, &start, first, told.clone());
            }

            let mut news: BTreeSet<String> = here.list.problems.iter().cloned().collect();
            news.extend(here.trouble.clone());
            if let Some(a) = &answer {
                news.extend(self.remarks(a, &here.list));
            }
            for line in said.news(news) {
                log::warn(&line);
            }

            let mut soonest = read_again.unwrap_or(now + REFUSED_WAIT);
            if !asking {
                soonest = soonest.min(next_ask);
            }
            if let Some(a) = &answer {
                settle(
                    scope,
                    shared,
                    tx,
                    a,
                    &here.list,
                    &start,
                    &mut running,
                    &memory,
                    &mut soonest,
                );
            }

            match rx.recv_timeout(soonest.saturating_duration_since(Instant::now())) {
                Err(RecvTimeoutError::Timeout) => {}
                Ok(Event::Stop) | Err(RecvTimeoutError::Disconnected) => {
                    log::info("Stopping.");
                    stop_all(&mut running, rx);
                    return exit::OK;
                }
                Ok(Event::Asked(asked)) => {
                    asking = false;
                    match asked {
                        Asked::Refused(why) => {
                            log::error(&why);
                            stop_all(&mut running, rx);
                            return exit::REFUSED;
                        }
                        Asked::Later(wait, why) => {
                            next_ask = Instant::now() + wait;
                            if trouble.as_ref() != Some(&why) {
                                log::warn(&why);
                                trouble = Some(why);
                            }
                        }
                        Asked::Answer(a) => {
                            if trouble.take().is_some() {
                                log::info("AuthProxy answers again.");
                            }
                            if answer.is_none() {
                                log::info(&format!(
                                    "✓ Connector {}: {}",
                                    a.connector,
                                    count(a.apps.len())
                                ));
                            }
                            first = !a.noted;
                            again = !again && lines_of(&a, &here.list) != told;
                            next_ask = Instant::now() + if again { Duration::ZERO } else { a.poll };
                            answer = Some(a);
                        }
                    }
                }
                Ok(Event::Ended(id, end)) => {
                    let ended = running.remove(&id);
                    let wanted = ended.as_ref().is_some_and(|r| r.stopping);
                    let m = memory.entry(id.clone()).or_default();
                    let short = ended.is_some_and(|r| r.since.elapsed() < SHORT_LIVED);
                    if !short {
                        m.said = None;
                    }
                    m.faults = match end.cause {
                        Cause::Stopped => 0,
                        _ if short => m.faults + 1,
                        _ => 1,
                    };
                    match follow(&end, m.faults) {
                        Follow::Exit(code) => {
                            log::error("This connector version is no longer supported. Upgrade authproxy-connector.");
                            stop_all(&mut running, rx);
                            return code;
                        }
                        Follow::Again { after, ask } => {
                            m.not_before = Some(Instant::now() + after);
                            let why = why(&end.cause);
                            if !wanted && m.said.as_ref() != Some(&why) {
                                let name = answer
                                    .as_ref()
                                    .and_then(|a| a.apps.iter().find(|x| x.id == id))
                                    .map_or("An app", |x| x.name.as_str());
                                log::warn(&format!("{name}: {why}"));
                                m.said = Some(why);
                            }
                            if ask {
                                let earliest =
                                    last_ask.map_or_else(Instant::now, |t| t + ASK_AGAIN);
                                next_ask = next_ask.min(earliest.max(Instant::now()));
                            }
                        }
                    }
                }
            }
        }
    }

    /// What a person has to do, or should know.
    fn remarks(&self, a: &Answer, list: &List) -> Vec<String> {
        let mut out = Vec::new();
        if !a.serving {
            out.push("Another program started later with this connector's key and serves its apps. This one waits, and takes over within about five minutes if the other one stops. If you didn't start it, revoke the key on the connector's page in the dashboard.".to_string());
        }
        for app in &a.apps {
            if app.state == AppState::Off {
                out.push(format!(
                    "{}: switched off in the dashboard. It comes back by itself.",
                    app.name
                ));
            } else if list.get(&app.name).is_none() {
                out.push(format!(
                    "{0}: where does it run? Add this line {1}, with the right port:  {0} = http://localhost:PORT",
                    app.name,
                    self.source.place()
                ));
            }
        }
        for line in &list.apps {
            if !a.apps.iter().any(|x| x.name == line.name) {
                out.push(format!("{}: has a line here, but AuthProxy doesn't give this connector such an app. The line does nothing now; it would serve an app of that name.", line.name));
            }
        }
        out
    }
}

/// Which of the apps AuthProxy named have a line here. The only thing about this machine that is sent.
fn lines_of(a: &Answer, list: &List) -> BTreeMap<String, bool> {
    a.apps
        .iter()
        .map(|x| (x.id.clone(), list.get(&x.name).is_some()))
        .collect()
}

/// Starts and stops connections until they are what the two lists say. `soonest`: when an app that has to wait may start.
#[allow(clippy::too_many_arguments)]
fn settle<'scope, 'env: 'scope>(
    scope: &'scope std::thread::Scope<'scope, 'env>,
    shared: &'env Shared<'env>,
    tx: &Sender<Event>,
    answer: &Answer,
    list: &List,
    start: &str,
    running: &mut BTreeMap<String, Running>,
    memory: &BTreeMap<String, Memory>,
    soonest: &mut Instant,
) {
    let line_of = |id: &str| {
        answer
            .apps
            .iter()
            .find(|a| a.id == id && a.state != AppState::Off)
            .and_then(|a| list.get(&a.name))
    };
    for (id, r) in running.iter_mut() {
        if !r.stopping && line_of(id) != Some(&r.line) {
            // Gone, off, without a line, or with another address: then it starts again when this one has ended.
            r.stopping = true;
            r.ctl.request_stop();
        }
    }
    // While another start serves, what is still connected goes on until it is replaced, and nothing new begins.
    if !answer.serving {
        return;
    }
    let mut begun = 0;
    for app in &answer.apps {
        let Some(line) = line_of(&app.id) else {
            continue;
        };
        if running.contains_key(&app.id) {
            continue;
        }
        if let Some(t) = memory
            .get(&app.id)
            .and_then(|m| m.not_before)
            .filter(|t| *t > Instant::now())
        {
            *soonest = (*soonest).min(t);
            continue;
        }
        if let Some(r) = shared.start(scope, tx, app, line, start, SPREAD * begun) {
            running.insert(app.id.clone(), r);
            begun += 1;
        }
    }
}

fn count(n: usize) -> String {
    match n {
        0 => "no app yet. Give it one on its page in the dashboard.".into(),
        1 => "1 app.".into(),
        n => format!("{n} apps."),
    }
}

fn why(cause: &Cause) -> String {
    match cause {
        Cause::Stopped => "stopped.".into(),
        Cause::Closed(4003) => "another program serves it now.".into(),
        Cause::Closed(4004) => "ended from the dashboard. Asking what applies now.".into(),
        Cause::Closed(4006) => "deleted.".into(),
        Cause::Closed(code) => format!("the relay closed its connection ({code}). Trying again."),
        Cause::Refused(409, _) => {
            "somebody else is connected for it. Trying again in a minute.".into()
        }
        Cause::Refused(_, r) if r == "tunnel_cap" => {
            "over the organization's limit of apps served by connectors. Trying again in a minute."
                .into()
        }
        Cause::Refused(_, r) if r == "site_disabled" => {
            "switched off in the dashboard. It comes back by itself.".into()
        }
        Cause::Refused(s, r) => {
            format!("AuthProxy refused its connection (HTTP {s}, {r}). Trying again.")
        }
        Cause::Other => "its connection ended with an error. Trying again.".into(),
    }
}

/// Asks every app to stop and waits for the requests in flight.
fn stop_all(running: &mut BTreeMap<String, Running>, rx: &Receiver<Event>) {
    for r in running.values() {
        r.ctl.request_stop();
    }
    let deadline = Instant::now() + STOP_WAIT;
    while !running.is_empty() {
        match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(Event::Ended(id, _)) => {
                running.remove(&id);
            }
            Ok(Event::Stop | Event::Asked(_)) => {}
            Err(_) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::httpcore::HttpResponse;

    const ID: &str = "0b9f3c1e-8a2d-4c5b-9e7f-1a2b3c4d5e6f";

    #[test]
    fn a_start_id_is_what_the_relay_accepts_and_never_the_same() {
        let (a, b) = (new_start_id(), new_start_id());
        assert_ne!(a, b);
        assert_eq!(a.len(), 29);
        assert!(a
            .strip_prefix("cs_")
            .unwrap()
            .bytes()
            .all(|c| c.is_ascii_lowercase() || (b'2'..=b'7').contains(&c)));
    }

    #[test]
    fn asks_next_to_the_tunnel() {
        assert_eq!(
            apps_url("wss://tunnel.authproxy.app/v1/connect"),
            "https://tunnel.authproxy.app/v1/connector/apps"
        );
        assert_eq!(
            apps_url("ws://127.0.0.1:8787/v1/connect"),
            "http://127.0.0.1:8787/v1/connector/apps"
        );
    }

    fn asked(status: u16, body: &str, headers: Vec<(String, String)>) -> (Asked, HttpRequest) {
        let seen = std::cell::RefCell::new(None);
        let transport = |r: &HttpRequest| {
            *seen.borrow_mut() = Some(r.clone());
            Ok(HttpResponse {
                status,
                body: body.into(),
                headers: headers.clone(),
            })
        };
        let lines = BTreeMap::from([(ID.to_string(), true)]);
        let a = ask(
            &transport,
            "https://t/v1/connector/apps",
            "aptk2_k",
            "cs_x",
            true,
            &lines,
        );
        (a, seen.into_inner().unwrap())
    }

    #[test]
    fn says_which_apps_have_a_line_and_no_address() {
        let (_, req) = asked(503, "", vec![]);
        let body = req.body.unwrap();
        assert!(
            body.contains(&format!("\"lines\":{{\"{ID}\":true}}")),
            "{body}"
        );
        assert!(
            body.contains("\"first\":true") && !body.contains("http"),
            "{body}"
        );
        assert!(
            !req.url.contains("aptk2"),
            "the key goes in the header only"
        );
    }

    #[test]
    fn reads_the_list_and_leaves_out_what_it_does_not_know() {
        let body = format!(
            r#"{{"connector":"home\u001b[2J","state":"serving","noted":false,"poll":1,"new":1,"apps":[
              {{"id":"{ID}","name":"grafana","state":"on"}},{{"id":"{ID}","name":"server/x","state":"leaving"}},
              {{"id":"{ID}","name":"later","state":"something new"}},{{"id":"../etc","name":"a","state":"on"}},{{"id":"{ID}","name":"A B","state":"on"}},{{"name":"x"}}]}}"#
        );
        let (Asked::Answer(a), _) = asked(200, &body, vec![]) else {
            panic!()
        };
        assert!(!a.connector.contains('\u{1b}'));
        assert!(a.serving && !a.noted);
        assert_eq!(a.poll, Duration::from_secs(10));
        let apps: Vec<_> = a.apps.iter().map(|x| (x.name.as_str(), x.state)).collect();
        assert_eq!(
            apps,
            [
                ("grafana", AppState::On),
                ("server/x", AppState::Leaving),
                ("later", AppState::Off)
            ]
        );
    }

    #[test]
    fn only_a_refusal_of_the_key_by_authproxy_ends_the_program() {
        let own = |r: &str| format!(r#"{{"error":"unauthorized","reason":"{r}"}}"#);
        assert!(
            matches!(asked(401, &own("revoked"), vec![]).0, Asked::Refused(m) if m.contains("revoked"))
        );
        assert!(matches!(
            asked(401, "<html>log in to the network</html>", vec![]).0,
            Asked::Later(..)
        ));
        for status in [403, 404, 429, 500, 502, 503] {
            assert!(
                matches!(asked(status, &own("x"), vec![]).0, Asked::Later(..)),
                "{status}"
            );
        }
        assert!(matches!(asked(200, "[]", vec![]).0, Asked::Later(..)));
        let (Asked::Later(d, _), _) = asked(503, "{}", vec![("Retry-After".into(), "20".into())])
        else {
            panic!()
        };
        assert_eq!(d, Duration::from_secs(20));
    }

    #[test]
    fn what_ends_one_app_does_not_end_the_others() {
        let end = |cause| End {
            exit: exit::REFUSED,
            cause,
        };
        let of = |cause| follow(&end(cause), 1);
        let again = |s, ask| Follow::Again {
            after: Duration::from_secs(s),
            ask,
        };
        assert_eq!(of(Cause::Closed(4004)), again(5, true));
        assert_eq!(of(Cause::Closed(4006)), again(5, true));
        assert_eq!(of(Cause::Refused(401, "revoked".into())), again(5, true));
        assert_eq!(of(Cause::Closed(4003)), again(60, true));
        assert_eq!(of(Cause::Refused(409, String::new())), again(60, true));
        assert_eq!(
            of(Cause::Refused(403, "site_disabled".into())),
            again(60, false)
        );
        assert_eq!(follow(&end(Cause::Other), 1), again(5, false));
        assert_eq!(follow(&end(Cause::Other), 99), again(60, false));
        // Whoever ends it: an app that never stays may not use up the connects of the others.
        assert_eq!(follow(&end(Cause::Closed(4000)), 6), again(30, false));
        assert_eq!(
            follow(&end(Cause::Refused(401, "x".into())), 99),
            again(60, true)
        );
        for cause in [Cause::Closed(4010), Cause::Refused(426, String::new())] {
            assert_eq!(
                follow(
                    &End {
                        exit: exit::UPGRADE,
                        cause
                    },
                    0
                ),
                Follow::Exit(exit::UPGRADE)
            );
        }
    }

    #[test]
    fn a_file_in_the_middle_of_being_saved_changes_nothing() {
        let _lock = crate::testutil::env_lock();
        crate::testutil::with_temp_config_dir(|dir| {
            let path = dir.join("apps");
            let write = |t: &str| std::fs::write(&path, t).unwrap();
            let mut here = Here {
                source: Source::File(path.to_string_lossy().into_owned()),
                text: None,
                maybe: None,
                list: List::default(),
                trouble: None,
            };
            let port = |h: &Here| h.list.get("grafana").map(|a| a.target.port);
            let t = Instant::now();
            let at = |s: u64| t + Duration::from_secs(s);
            write("grafana = http://localhost:3000\n");
            assert_eq!(here.look(t), None);
            assert_eq!(port(&here), Some(3000), "the first read counts at once");
            write("\u{feff}  \n");
            assert_eq!(here.look(t), None);
            assert_eq!(here.look(at(60)), None);
            assert!(
                here.trouble.is_some() && port(&here) == Some(3000),
                "an empty file ends nothing"
            );
            for half in ["grafana", "grafana = http://localhost:40"] {
                write(half);
                assert_eq!(here.look(t), Some(at(2)));
                assert_eq!(here.look(at(1)), Some(at(2)), "too soon after the first");
                assert_eq!(port(&here), Some(3000));
            }
            // The last line taken out on purpose: the rest of the file is still there.
            write("# none now\n");
            here.look(at(2));
            here.look(at(4));
            assert!(here.trouble.is_none() && port(&here).is_none());
            write("grafana = http://localhost:3000\n");
            here.look(at(6));
            here.look(at(8));
            write("grafana = http://localhost:4000\n");
            assert_eq!(here.look(at(12)), Some(at(14)));
            assert_eq!(port(&here), Some(3000));
            assert_eq!(here.look(at(14)), None);
            assert_eq!(port(&here), Some(4000));
            std::fs::remove_file(&path).unwrap();
            assert_eq!(here.look(at(15)), None);
            assert!(here.trouble.is_some() && port(&here) == Some(4000));
        });
    }

    #[test]
    fn a_remark_is_made_once_while_it_is_true() {
        let set = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<BTreeSet<_>>();
        let mut said = Said::default();
        assert_eq!(said.news(set(&["a", "b"])), ["a", "b"]);
        assert_eq!(said.news(set(&["a", "b"])), Vec::<String>::new());
        assert_eq!(said.news(set(&["b"])), Vec::<String>::new());
        assert_eq!(said.news(set(&["a", "b"])), ["a"]);
    }
}
