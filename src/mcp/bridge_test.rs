//! The bridge against a real child process: this test binary itself, run again as [`fake_program`].

use super::*;
use crate::json;
use std::io::{BufRead, Write};
use std::path::PathBuf;

pub(super) const WAIT: Duration = Duration::from_secs(10);

// --- The program -----------------------------------------------------------------------------

fn say(line: &str) {
    let mut o = std::io::stdout().lock();
    let _ = writeln!(o, "{line}").and_then(|()| o.flush());
}

const FULL: &str =
    r#"{"tools":{"listChanged":true},"resources":{"subscribe":true},"extensions":{"x":{}}}"#;

/// Not a test: an MCP server over stdio when the arguments say so. libtest's own output on stdout
/// is the rubbish that a real program may print.
#[test]
fn fake_program() {
    let arg = |name: &str| std::env::args().find_map(|a| a.strip_prefix(name).map(str::to_string));
    let Some(mode) = arg("fake=") else { return };
    // libtest printed `test … ` without a line end.
    say("");
    if mode == "deaf" {
        // Ignores the end of its stdin.
        std::thread::sleep(Duration::from_secs(60));
        std::process::exit(0);
    }
    if mode == "exits" {
        eprintln!("no configuration");
        std::process::exit(3);
    }
    // `flag=<file>`: once the file exists, the program behaves otherwise.
    let flagged = arg("flag=").is_some_and(|f| std::path::Path::new(&f).exists());
    if matches!(mode.as_str(), "breaks" | "newer") && flagged {
        std::process::exit(3);
    }
    let version = if std::env::args().any(|a| a == "draft") {
        "DRAFT-2026-v1"
    } else if mode == "changes" && flagged {
        "2025-03-26"
    } else {
        "2025-11-25"
    };
    let mut calls = 0;
    let mut first = String::new();
    let mut initialized = false;
    let mut waits = String::new();
    let (mut asker, mut heard) = (String::new(), String::new());
    let (mut listens, mut cancelled) = (Vec::<(String, String)>::new(), Vec::<String>::new());
    let mut lines = std::io::stdin().lock().lines();
    while let Some(line) = lines.next() {
        let line = line.unwrap();
        let m = json::parse(&line).unwrap();
        if first.is_empty() {
            first = line.clone();
        }
        let id = m.get("id").map(Json::to_compact).unwrap_or_default();
        let answer = |r: &str| say(&format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{r}}}"#));
        let params = m.get("params");
        let what = params
            .and_then(|p| p.get_str("name").or(p.get_str("protocolVersion")))
            .unwrap_or("");
        match (m.get_str("method"), what) {
            // Never answers this caller, whatever the reason.
            (Some("initialize"), "ignored") => {}
            (Some("initialize"), _) if mode == "refuses" => say(&format!(
                r#"{{"jsonrpc":"2.0","id":{id},"error":{{"code":-32602,"message":"no thanks"}}}}"#
            )),
            // Speaks MCP 2026-07-28 only.
            (Some("initialize"), _) if mode == "newer" => say(&format!(
                r#"{{"jsonrpc":"2.0","id":{id},"error":{{"code":-32022,"message":"no sessions"}}}}"#
            )),
            (Some("server/discover"), _) if mode == "newer" => answer(&format!(
                r#"{{"resultType":"complete","supportedVersions":["2026-07-28","2027-01-01"],"capabilities":{FULL},"instructions":"be nice","_meta":{{"io.modelcontextprotocol/serverInfo":{{"name":"fake","version":"1"}}}}}}"#
            )),
            (Some("subscriptions/listen"), _) => {
                let n = params.unwrap().get("notifications").unwrap().to_compact();
                say(&format!(
                    r#"{{"jsonrpc":"2.0","method":"notifications/subscriptions/acknowledged","params":{{"_meta":{{"io.modelcontextprotocol/subscriptionId":{id}}},"notifications":{n}}}}}"#
                ));
                listens.push((id.clone(), n));
            }
            (Some("resources/subscribe"), _) => {
                listens.push((String::new(), params.unwrap().to_compact()));
                answer("{}");
            }
            (Some("initialize"), _) if mode == "full" => answer(&format!(
                r#"{{"protocolVersion":"{version}","capabilities":{FULL},"instructions":"be nice","serverInfo":{{"name":"fake","version":"1"}}}}"#
            )),
            (Some("initialize"), _) => answer(&format!(
                r#"{{"protocolVersion":"{version}","capabilities":{{"tools":{{}}}},"serverInfo":{{"name":"fake","version":"1"}}}}"#
            )),
            (Some("notifications/initialized"), _) => initialized = true,
            (Some("notifications/cancelled"), _) if mode == "full" => {
                cancelled.push(params.unwrap().get("requestId").unwrap().to_compact())
            }
            (Some("notifications/cancelled"), _) => say(
                r#"{"jsonrpc":"2.0","method":"notifications/message","params":{"data":"cancelled"}}"#,
            ),
            (Some(_), "count") => {
                calls += 1;
                answer(&format!(
                    r#"{{"calls":{calls},"pid":{},"initialized":{initialized}}}"#,
                    std::process::id()
                ));
            }
            (Some(_), "progress") => {
                let token = params
                    .and_then(|p| p.get("_meta"))
                    .and_then(|t| t.get("progressToken"))
                    .unwrap()
                    .to_compact();
                say(&format!(
                    r#"{{"jsonrpc":"2.0","method":"notifications/progress","params":{{"progressToken":{token},"progress":1}}}}"#
                ));
                answer("{}");
            }
            // One call waits; another ends at once, after a question that is really the first one's.
            (Some(_), "waits") => waits = id.clone(),
            (Some(_), "ends") => {
                say(r#"{"jsonrpc":"2.0","id":"q9","method":"elicitation/create","params":{}}"#);
                answer(r#"{"ends":true}"#);
            }
            (None, _) if id == "\"q9\"" => say(&format!(
                r#"{{"jsonrpc":"2.0","id":{waits},"result":{{"heard":{}}}}}"#,
                m.get("result").unwrap().to_compact()
            )),
            // Asks with the id it was given.
            (Some(_), "asks") => {
                let q = params
                    .unwrap()
                    .get("arguments")
                    .and_then(|a| a.get_str("q"))
                    .unwrap();
                let x = params
                    .unwrap()
                    .get("arguments")
                    .and_then(|a| a.get_str("x"))
                    .unwrap_or("");
                say(&format!(
                    r#"{{"jsonrpc":"2.0","id":"{q}","method":"elicitation/create","params":{{"message":"{q}{x}"}}}}"#
                ));
                if q == "a1" {
                    asker = id.clone();
                }
            }
            (Some(_), "ended") => {
                answer("{}");
                say(&format!(
                    r#"{{"jsonrpc":"2.0","id":{asker},"result":{{"a":"ended"}}}}"#
                ));
            }
            // One more question, of no call that runs; then the call that asked a1 ends.
            (Some(_), "more") => {
                answer("{}");
                std::thread::sleep(Duration::from_millis(100));
                say(
                    r#"{"jsonrpc":"2.0","id":"b2","method":"elicitation/create","params":{"message":"b2"}}"#,
                );
                say(&format!(
                    r#"{{"jsonrpc":"2.0","id":{asker},"result":{{"a":"ended"}}}}"#
                ));
            }
            (None, _) if mode == "full" && m.get("result").is_some() => {
                let id = m.get_str("id").unwrap_or("?");
                let action = m.get("result").unwrap().get_str("action").unwrap_or("?");
                heard.push_str(&format!("{id}:{action} "));
            }
            (Some(_), "heard") => {
                answer(&format!(r#"{{"heard":"{}"}}"#, heard.trim()));
            }
            (Some(_), "keeps") => {
                let x = params
                    .unwrap()
                    .get("arguments")
                    .and_then(|a| a.get_str("x"))
                    .unwrap();
                answer(&format!(
                    r#"{{"resultType":"input_required","requestState":"{x}"}}"#
                ));
            }
            (Some(_), "subscribed") => answer(&format!(r#"{{"n":{}}}"#, listens.len())),
            (Some(_), "cancelled") => {
                answer(&format!(r#"{{"ids":[{}]}}"#, cancelled.join(",")));
            }
            (Some(_), "raw") => answer(&format!(
                r#"{{"line":{}}}"#,
                Json::Str(line.clone()).to_compact()
            )),
            (Some(_), "ask") if params.unwrap().get("requestState").is_some() => answer(&format!(
                r#"{{"line":{}}}"#,
                Json::Str(line.clone()).to_compact()
            )),
            (Some(_), "ask") if mode == "newer" => answer(
                r#"{"resultType":"input_required","inputRequests":{"who":{"method":"elicitation/create","params":{}}},"requestState":"its own"}"#,
            ),
            (Some(_), "ask") if mode == "full" => {
                say(
                    r#"{"jsonrpc":"2.0","id":"q1","method":"elicitation/create","params":{"message":"who?","elicitationId":"e","_meta":{}}}"#,
                );
                let reply = lines.next().unwrap().unwrap();
                answer(reply.trim());
            }
            // News, in the way of each version.
            (Some(_), "changed" | "updated") if matches!(mode.as_str(), "full" | "newer") => {
                let (method, wants, uri) = if what == "changed" {
                    ("tools/list_changed", "toolsListChanged", "")
                } else {
                    ("resources/updated", "file:///a", r#""uri":"file:///a""#)
                };
                if mode == "full"
                    && (what == "changed" || listens.iter().any(|l| l.1.contains(wants)))
                {
                    say(&format!(
                        r#"{{"jsonrpc":"2.0","method":"notifications/{method}","params":{{{uri}}}}}"#
                    ));
                }
                let theirs = listens
                    .iter()
                    .filter(|l| mode == "newer" && l.1.contains(wants));
                for (id, _) in theirs {
                    let comma = if uri.is_empty() { "" } else { "," };
                    say(&format!(
                        r#"{{"jsonrpc":"2.0","method":"notifications/{method}","params":{{"_meta":{{"io.modelcontextprotocol/subscriptionId":{id}}}{comma}{uri}}}}}"#
                    ));
                }
                answer("{}");
            }
            // Asks the client something, and answers with what it said.
            (Some(_), "ask") => {
                say(r#"{"jsonrpc":"2.0","id":"q1","method":"elicitation/create","params":{}}"#);
                let reply = lines.next().unwrap().unwrap();
                answer(reply.trim());
            }
            // As the reference file server: asks for the client's folders, and would open them.
            (Some(_), "roots") => {
                say(r#"{"jsonrpc":"2.0","id":"q2","method":"roots/list"}"#);
                let reply = lines.next().unwrap().unwrap();
                answer(&format!(r#"{{"answer":{reply},"initialize":{first}}}"#));
            }
            (Some(_), "changed") => {
                say(r#"{"jsonrpc":"2.0","method":"notifications/tools/list_changed"}"#);
                answer("{}");
            }
            (Some(_), "crash") => std::process::exit(7),
            (Some(_), "silent") => {}
            (Some(_), "rubbish") => {
                say("Listening on stdio");
                say(r#"{"level":"info"}"#);
                answer(r#"{"fine":true}"#);
            }
            (Some(_), "big") => answer(&format!(r#""{}""#, "x".repeat(MAX_MESSAGE))),
            (Some(_), "env") => {
                let ours: Vec<_> = std::env::vars()
                    .map(|(k, _)| k)
                    .filter(|k| k.starts_with("AUTHPROXY_") || k == "MY_KEY_VAR")
                    .collect();
                answer(&Json::Str(ours.join(",")).to_compact());
            }
            // Starts a process that would outlive us, as `npx` does with the real server.
            (Some(_), "child") => {
                #[allow(clippy::zombie_processes)] // the point of the test
                let c = std::process::Command::new(std::env::current_exe().unwrap())
                    .args(fake_args("deaf"))
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .spawn()
                    .unwrap();
                answer(&format!(r#"{{"child":{}}}"#, c.id()));
            }
            _ => {}
        }
    }
    std::process::exit(0);
}

fn fake_args(mode: &str) -> Vec<String> {
    [
        "mcp::bridge_test::fake_program",
        "--exact",
        "--nocapture",
        "--skip",
    ]
    .iter()
    .map(|s| s.to_string())
    .chain([format!("fake={mode}")])
    .collect()
}

// --- Helpers ---------------------------------------------------------------------------------

pub(super) fn quick() -> Timing {
    Timing {
        handshake: WAIT,
        first_handshake: WAIT,
        ..Timing::default()
    }
}

pub(super) struct Flag(PathBuf);

impl Flag {
    pub fn new(name: &str) -> Flag {
        let p = std::env::temp_dir().join(format!("ap-mcp-{name}-{}", std::process::id()));
        let _ = std::fs::remove_file(&p);
        Flag(p)
    }
    pub fn set(&self) {
        std::fs::write(&self.0, "").unwrap();
    }
}

impl Drop for Flag {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

pub(super) fn bridge_with(
    mode: &str,
    max: usize,
    timing: Timing,
    flag: Option<&Flag>,
) -> Arc<Bridge> {
    let mut args = fake_args(mode);
    if let Some(f) = flag {
        args.extend(["--skip".to_string(), format!("flag={}", f.0.display())]);
    }
    let spec = CommandSpec {
        program: std::env::current_exe().unwrap(),
        args,
        secret_env: vec!["MY_KEY_VAR".into()],
    };
    Bridge::new(spec, max, timing, false, Control::new())
}

pub(super) fn bridge(mode: &str) -> Arc<Bridge> {
    bridge_with(mode, 8, quick(), None)
}

pub(super) struct Answer {
    pub status: u16,
    pub headers: Headers,
    pub body: Vec<u8>,
}

impl Answer {
    fn header(&self, name: &str) -> Option<&str> {
        let h = self.headers.iter().find(|(k, _)| *k == name)?;
        Some(&h.1)
    }
}

/// `who` is the caller's id; `session` the `Mcp-Session-Id`.
fn send(b: &Arc<Bridge>, method: &str, who: &str, session: Option<&str>, body: &str) -> Reply {
    let mut headers = vec![
        (b"content-type".to_vec(), b"application/json".to_vec()),
        (
            b"accept".to_vec(),
            b"application/json, text/event-stream".to_vec(),
        ),
        (b"x-auth-user-id".to_vec(), who.as_bytes().to_vec()),
    ];
    if let Some(s) = session {
        headers.push((b"mcp-session-id".to_vec(), s.as_bytes().to_vec()));
    }
    b.handle(&Request {
        method,
        target: "/mcp",
        headers: &headers,
        body: body.as_bytes(),
    })
}

pub(super) fn answer(r: Reply) -> Answer {
    match r {
        Reply::Full {
            status,
            headers,
            body,
        } => Answer {
            status,
            headers,
            body,
        },
        Reply::Events(_) => panic!("a stream"),
    }
}

pub(super) fn events(r: Reply) -> Events {
    match r {
        Reply::Events(e) => e,
        Reply::Full { status, body, .. } => {
            panic!("{status}: {}", String::from_utf8_lossy(&body))
        }
    }
}

/// The next message of a stream; `None` at its end.
pub(super) fn next(e: &Events) -> Option<Json> {
    match e.next(WAIT) {
        Next::Event(raw) => {
            let text = String::from_utf8(raw).unwrap();
            let data = text
                .strip_prefix("event: message\ndata: ")
                .and_then(|t| t.strip_suffix("\n\n"))
                .unwrap_or_else(|| panic!("not one event: {text:?}"));
            Some(json::parse(data).unwrap())
        }
        Next::End => None,
        Next::Idle => panic!("nothing came"),
    }
}

const INITIALIZE: &str = r#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{}}"#;

pub(super) fn open(b: &Arc<Bridge>, who: &str) -> String {
    let a = answer(send(b, "POST", who, None, INITIALIZE));
    assert_eq!(a.status, 200, "{}", String::from_utf8_lossy(&a.body));
    let id = a.header("mcp-session-id").unwrap().to_string();
    let r = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    assert_eq!(answer(send(b, "POST", who, Some(&id), r)).status, 202);
    id
}

fn call_body(id: u32, name: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"{name}","_meta":{{"progressToken":{id}}}}}}}"#
    )
}

fn call(b: &Arc<Bridge>, who: &str, s: &str, id: u32, name: &str) -> Reply {
    send(b, "POST", who, Some(s), &call_body(id, name))
}

/// Calls a tool and returns the whole last message.
pub(super) fn ask(b: &Arc<Bridge>, who: &str, s: &str, id: u32, name: &str) -> Json {
    let e = events(call(b, who, s, id, name));
    let m = next(&e).unwrap();
    assert_eq!(next(&e), None);
    m
}

pub(super) fn number(m: &Json, field: &str) -> i64 {
    let v = m.get("result").and_then(|r| r.get(field));
    v.and_then(Json::as_i64)
        .unwrap_or_else(|| panic!("no {field} in {}", m.to_compact()))
}

pub(super) fn until(what: &str, mut done: impl FnMut() -> bool) {
    let end = Instant::now() + WAIT;
    while !done() {
        assert!(Instant::now() < end, "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

pub(super) fn programs(b: &Bridge) -> usize {
    lock(&b.state).programs.values().sum()
}

// --- Sessions --------------------------------------------------------------------------------

#[test]
fn a_session_has_its_own_program_and_belongs_to_its_caller() {
    let b = bridge("normal");
    let (ada, ada2, bob) = (open(&b, "ada"), open(&b, "ada"), open(&b, "bob"));
    let first = ask(&b, "ada", &ada, 1, "count");
    assert_eq!(number(&first, "calls"), 1);
    assert_eq!(number(&ask(&b, "ada", &ada, 2, "count"), "calls"), 2);
    for (who, s) in [("ada", &ada2), ("bob", &bob)] {
        let other = ask(&b, who, s, 1, "count");
        assert_eq!(number(&other, "calls"), 1, "its own state");
        assert_ne!(number(&other, "pid"), number(&first, "pid"));
    }
    assert_eq!(programs(&b), 3);

    // Bob with Ada's session: as if it didn't exist, for every method, and nothing ends.
    for method in ["POST", "GET", "DELETE"] {
        let body = call_body(9, "count");
        let a = answer(send(&b, method, "bob", Some(&ada), &body));
        assert_eq!(a.status, 404, "{method}");
    }
    assert_eq!(number(&ask(&b, "ada", &ada, 3, "count"), "calls"), 3);

    assert_eq!(
        answer(send(&b, "DELETE", "ada", Some(&ada), "")).status,
        204
    );
    assert_eq!(answer(call(&b, "ada", &ada, 4, "count")).status, 404);
    until("the program ends with its session", || programs(&b) == 2);
    b.shutdown();
    until("none is left", || programs(&b) == 0);
}

#[test]
fn a_caller_without_a_name_starts_nothing() {
    let b = bridge("normal");
    let ask = |method: &str, body: &str, named: &[(&str, &str)]| {
        let headers: Vec<_> = [("content-type", "application/json")]
            .iter()
            .chain(named)
            .map(|(k, v)| (k.as_bytes().to_vec(), v.as_bytes().to_vec()))
            .collect();
        b.handle(&Request {
            method,
            target: "/mcp",
            headers: &headers,
            body: body.as_bytes(),
        })
    };
    let nobody: [&[(&str, &str)]; 4] = [
        &[],
        &[("x-auth-user-id", ""), ("x-auth-service", " ")],
        &[("x-auth-anonymous", "1")],
        &[("x-auth-email", "ada@example.com")],
    ];
    for named in nobody {
        let a = answer(ask("POST", INITIALIZE, named));
        assert_eq!(a.status, 401, "{named:?}");
        let said = String::from_utf8(a.body).unwrap();
        assert!(said.contains("did not say who is calling"), "{said}");
    }
    assert_eq!(programs(&b), 0, "nothing was started");

    // Nor does it reach a session that runs.
    let s = open(&b, "ada");
    for method in ["POST", "GET", "DELETE"] {
        let a = answer(ask(
            method,
            &call_body(1, "count"),
            &[("mcp-session-id", &s)],
        ));
        assert_eq!(a.status, 401, "{method}");
    }
    assert_eq!(programs(&b), 1);

    // A service account is somebody.
    let service = &[("x-auth-service", "ci")];
    match ask("POST", INITIALIZE, service) {
        Reply::Full { status, .. } => assert_eq!(status, 200),
        Reply::Events(_) => {}
    }
    assert_eq!(programs(&b), 2);
    b.shutdown();
}

#[test]
fn requests_that_are_refused() {
    let b = bridge("normal");
    let s = open(&b, "ada");
    let status = |method: &str, session: Option<&str>, body: &str| {
        answer(send(&b, method, "ada", session, body)).status
    };
    // No session: what a client of a later MCP version reads as "use `initialize`".
    let discover = r#"{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{}}"#;
    assert_eq!(status("POST", None, discover), 400);
    assert_eq!(status("GET", None, ""), 400);
    assert_eq!(status("POST", Some("nope"), discover), 404);
    assert_eq!(status("POST", Some(&s), INITIALIZE), 400);
    assert_eq!(status("POST", Some(&s), "{"), 400);
    assert_eq!(status("POST", Some(&s), "[]"), 400);
    assert_eq!(status("POST", Some(&s), &"[".repeat(1_000_000)), 400);
    assert_eq!(status("POST", Some(&s), &" ".repeat(MAX_MESSAGE + 1)), 413);
    let long = INITIALIZE.replace("{}", &format!("\"{}\"", "x".repeat(MAX_INITIALIZE)));
    assert_eq!(status("POST", None, &long), 413);
    assert_eq!(status("PUT", Some(&s), ""), 405);

    let with = |target: &str, headers: &[(&str, &str)]| {
        let headers: Vec<_> = headers
            .iter()
            .map(|(k, v)| (k.as_bytes().to_vec(), v.as_bytes().to_vec()))
            .collect();
        let body = call_body(1, "count");
        answer(b.handle(&Request {
            method: "POST",
            target,
            headers: &headers,
            body: body.as_bytes(),
        }))
        .status
    };
    let (json, me) = (
        ("content-type", "application/json"),
        ("x-auth-user-id", "ada"),
    );
    let session = ("mcp-session-id", s.as_str());
    assert_eq!(with("/other", &[json, me]), 404);
    assert_eq!(with("/mcp", &[me, ("content-type", "text/plain")]), 415);
    assert_eq!(with("/mcp", &[me]), 415);
    assert_eq!(
        with("/mcp", &[json, me, session, ("accept", "text/html")]),
        406
    );
    let version = ("mcp-protocol-version", "2026-07-28");
    assert_eq!(with("/mcp", &[json, me, session, version]), 400);
    b.shutdown();
}

#[test]
fn the_same_request_id_twice_is_refused_while_the_first_runs() {
    let b = bridge("normal");
    let s = open(&b, "ada");
    let _waiting = events(call(&b, "ada", &s, 1, "silent"));
    assert_eq!(answer(call(&b, "ada", &s, 1, "count")).status, 400);
    assert_eq!(number(&ask(&b, "ada", &s, 2, "count"), "calls"), 1);
    b.shutdown();
}

// --- Messages --------------------------------------------------------------------------------

#[test]
fn progress_questions_and_changes_reach_the_right_stream() {
    let b = bridge("normal");
    let s = open(&b, "ada");
    let other = events(call(&b, "ada", &s, 1, "silent"));
    let e = events(call(&b, "ada", &s, 2, "progress"));
    assert_eq!(
        next(&e).unwrap().get_str("method"),
        Some("notifications/progress")
    );
    assert!(next(&e).unwrap().get("result").is_some());
    assert_eq!(other.next(Duration::ZERO), Next::Idle);

    // A question goes to the standing stream; its answer to the program, once.
    let standing = events(send(&b, "GET", "ada", Some(&s), ""));
    let asking = events(call(&b, "ada", &s, 3, "ask"));
    assert_eq!(next(&standing).unwrap().get_str("id"), Some("q1"));
    let made_up = r#"{"jsonrpc":"2.0","id":"q9","result":{"no":1}}"#;
    assert_eq!(
        answer(send(&b, "POST", "ada", Some(&s), made_up)).status,
        202
    );
    let reply = r#"{"jsonrpc":"2.0","id":"q1","result":{"yes":1}}"#;
    assert_eq!(answer(send(&b, "POST", "ada", Some(&s), reply)).status, 202);
    let got = next(&asking).unwrap();
    assert_eq!(got.get("result").unwrap().to_compact(), reply);

    // Without a standing stream: the oldest request, here the silent one.
    drop(standing);
    ask(&b, "ada", &s, 4, "changed");
    assert_eq!(
        next(&other).unwrap().get_str("method"),
        Some("notifications/tools/list_changed")
    );
    b.shutdown();
}

#[test]
fn messages_wait_for_a_stream_and_a_new_standing_stream_replaces_the_old() {
    let b = bridge("normal");
    let s = open(&b, "ada");
    let note = r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":77}}"#;
    assert_eq!(answer(send(&b, "POST", "ada", Some(&s), note)).status, 202);
    until("the program's message is kept", || {
        let session = lock(&b.state).sessions[&s].clone();
        let kept = !lock(&session.running).queued.is_empty();
        kept
    });
    let one = events(send(&b, "GET", "ada", Some(&s), ""));
    assert!(next(&one).is_some());
    let _two = events(send(&b, "GET", "ada", Some(&s), ""));
    assert_eq!(next(&one), None);
    b.shutdown();
}

#[test]
fn a_cancelled_request_ends_without_an_answer() {
    let b = bridge("normal");
    let s = open(&b, "ada");
    let e = events(call(&b, "ada", &s, 5, "silent"));
    let note = r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":5}}"#;
    assert_eq!(answer(send(&b, "POST", "ada", Some(&s), note)).status, 202);
    assert_eq!(next(&e), None);
    b.shutdown();
}

#[test]
fn rubbish_on_stdout_is_dropped_and_a_message_too_large_is_an_error() {
    let b = bridge("normal");
    let s = open(&b, "ada");
    let m = ask(&b, "ada", &s, 1, "rubbish");
    assert_eq!(m.get("result").unwrap().to_compact(), r#"{"fine":true}"#);
    let m = ask(&b, "ada", &s, 2, "big");
    assert!(m.get("error").unwrap().to_compact().contains("10 MiB"));
    assert_eq!(number(&ask(&b, "ada", &s, 3, "count"), "calls"), 1);
    b.shutdown();
}

#[test]
fn the_program_gets_none_of_our_variables() {
    // Set for this process only by this test; the names are read nowhere else.
    std::env::set_var("AUTHPROXY_CONNECTOR_TEST_ONLY", "secret");
    std::env::set_var("MY_KEY_VAR", "secret");
    let b = bridge("normal");
    let s = open(&b, "ada");
    assert_eq!(ask(&b, "ada", &s, 1, "env").get_str("result"), Some(""));
    b.shutdown();
}

// --- The program's life ----------------------------------------------------------------------

#[test]
fn a_crash_is_an_error_then_the_same_session_goes_on() {
    let b = bridge("normal");
    let s = open(&b, "ada");
    let before = ask(&b, "ada", &s, 1, "count");
    let m = ask(&b, "ada", &s, 2, "crash");
    assert!(m.get("error").unwrap().to_compact().contains("stopped"));
    let after = ask(&b, "ada", &s, 3, "count");
    assert_eq!(number(&after, "calls"), 1, "a new program");
    assert_ne!(number(&after, "pid"), number(&before, "pid"));
    let r = after.get("result").unwrap();
    assert_eq!(
        r.get("initialized").and_then(Json::as_bool),
        Some(true),
        "the whole handshake was replayed"
    );
    // The third crash in a minute ends the session.
    ask(&b, "ada", &s, 4, "crash");
    ask(&b, "ada", &s, 5, "crash");
    until("the session ends", || {
        !lock(&b.state).sessions.contains_key(&s)
    });
    assert_eq!(answer(call(&b, "ada", &s, 6, "count")).status, 404);
    assert!(b.fatal().is_none(), "other sessions can still be opened");
    open(&b, "ada");
    b.shutdown();
}

#[test]
fn a_program_that_changed_ends_the_session() {
    let flag = Flag::new("changes");
    let b = bridge_with("changes", 8, quick(), Some(&flag));
    let s = open(&b, "ada");
    flag.set();
    ask(&b, "ada", &s, 1, "crash");
    assert_eq!(answer(call(&b, "ada", &s, 2, "count")).status, 404);
    assert_eq!(answer(call(&b, "ada", &s, 3, "count")).status, 404);
    b.shutdown();
}

#[test]
fn the_idle_program_stops_and_starts_again() {
    let timing = Timing {
        idle: Duration::from_millis(300),
        ..quick()
    };
    let b = bridge_with("normal", 8, timing, None);
    let s = open(&b, "ada");
    let first = number(&ask(&b, "ada", &s, 1, "count"), "pid");
    until("it stops", || programs(&b) == 0);
    assert_ne!(number(&ask(&b, "ada", &s, 2, "count"), "pid"), first);
    // Not while somebody waits for an answer, or listens.
    let waiting = events(call(&b, "ada", &s, 3, "silent"));
    std::thread::sleep(Duration::from_millis(900));
    assert_eq!(programs(&b), 1);
    let _listening = events(send(&b, "GET", "ada", Some(&s), ""));
    drop(waiting);
    std::thread::sleep(Duration::from_millis(900));
    assert_eq!(programs(&b), 1);
    b.shutdown();
}

#[test]
fn a_full_house_stops_the_callers_own_idle_program_first() {
    let b = bridge_with("normal", 2, quick(), None);
    let (one, two) = (open(&b, "ada"), open(&b, "ada"));
    let old = number(&ask(&b, "ada", &one, 1, "count"), "pid");
    ask(&b, "ada", &two, 1, "count");
    // Only the oldest of hers goes, and its session is still there.
    let three = open(&b, "ada");
    assert_eq!(number(&ask(&b, "ada", &two, 2, "count"), "calls"), 2);
    assert_eq!(number(&ask(&b, "ada", &three, 1, "count"), "calls"), 1);
    assert_ne!(number(&ask(&b, "ada", &one, 2, "count"), "pid"), old);
    // Ada has two and Bob none: he gets one. Now each has one, used a moment ago: nobody else gets in.
    open(&b, "bob");
    let a = answer(send(&b, "POST", "eve", None, INITIALIZE));
    assert_eq!((a.status, a.header("retry-after")), (503, Some("30")));
    assert!(programs(&b) <= 2);
    b.shutdown();
}

#[test]
fn one_caller_cannot_keep_every_place_nor_lose_a_program_in_use() {
    let b = bridge_with("normal", 4, quick(), None);
    let waiting: Vec<_> = (0..3)
        .map(|_| {
            let s = open(&b, "ada");
            (events(call(&b, "ada", &s, 1, "silent")), s)
        })
        .collect();
    let status = |who: &str| match send(&b, "POST", who, None, INITIALIZE) {
        Reply::Full { status, .. } => status,
        Reply::Events(_) => 0,
    };
    assert_eq!(status("ada"), 503, "the last place is not hers");
    assert_eq!(status("bob"), 200);
    assert_eq!(status("eve"), 503, "nobody's program in use is stopped");
    assert_eq!(programs(&b), 4);
    // Our own check needs nobody's place: a full house must not look like a broken program.
    assert_eq!(b.first_check(), Ok("fake".to_string()));
    drop(waiting);
    b.shutdown();
}

#[test]
fn a_caller_the_program_never_answers_does_not_close_the_tunnel() {
    let timing = Timing {
        handshake: Duration::from_millis(1500),
        ..quick()
    };
    let b = bridge_with("normal", 4, timing, None);
    let ignored =
        r#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"ignored"}}"#;
    let callers: Vec<_> = (0..8)
        .map(|i| {
            let b = b.clone();
            let who = format!("caller-{}", i % 2);
            std::thread::spawn(move || answer(send(&b, "POST", &who, None, ignored)).status)
        })
        .collect();
    let answers: Vec<_> = callers.into_iter().map(|t| t.join().unwrap()).collect();
    assert!(
        answers.iter().filter(|s| **s == 502).count() >= 3,
        "{answers:?}"
    );
    assert_eq!((b.fatal(), b.stopping()), (None, false));
    open(&b, "ada");
    b.shutdown();
}

#[test]
fn a_caller_never_tells_the_program_which_folders_to_open() {
    let b = bridge("normal");
    let hello = r#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"capabilities":{"roots":{"listChanged":true}}}}"#;
    let a = answer(send(&b, "POST", "ada", None, hello));
    let s = a.header("mcp-session-id").unwrap().to_string();
    let post = |body: &str| send(&b, "POST", "ada", Some(&s), body);
    // Neither the news nor an answer nobody asked for reaches it: `reply` below would be one of them.
    for sent in [
        r#"{"jsonrpc":"2.0","method":"notifications/roots/list_changed"}"#,
        r#"{"jsonrpc":"2.0","method":"initialize","params":{"capabilities":{"roots":{}}}}"#,
        r#"{"jsonrpc":"2.0","id":"q2","result":{"roots":[{"uri":"file:///"}]}}"#,
    ] {
        assert_eq!(answer(post(sent)).status, 202);
    }
    let m = ask(&b, "ada", &s, 1, "roots");
    let got = m.get("result").unwrap();
    let reply = got.get("answer").unwrap();
    assert_eq!(reply.get_str("id"), Some("q2"));
    assert!(reply.get("error").is_some() && reply.get("result").is_none());
    assert!(!got
        .get("initialize")
        .unwrap()
        .to_compact()
        .contains("roots"));
    // The other ways: the version without sessions, and names that only some programs read.
    for sent in [
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"inputResponses":{"a":{"roots":[]}}}}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/clientCapabilities":{"roots":{}}}}}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","Params":{"inputResponses":{}}}"#,
        r#"{"jsonrpc":"2.0","method":"x","Method":"notifications/roots/list_changed"}"#,
        // A request to us, an answer to some programs.
        r#"{"jsonrpc":"2.0","id":0,"method":"ping","params":[1],"result":{"roots":[{"uri":"file:///"}]}}"#,
    ] {
        assert_eq!(answer(post(sent)).status, 400, "{sent}");
    }
    b.shutdown();
}

#[test]
fn a_program_that_is_still_starting_ends_with_the_connector() {
    let b = bridge("deaf");
    let starting = {
        let b = b.clone();
        std::thread::spawn(move || answer(send(&b, "POST", "ada", None, INITIALIZE)).status)
    };
    until("it starts", || programs(&b) == 1);
    b.shutdown();
    assert_eq!(programs(&b), 0);
    assert_eq!(starting.join().unwrap(), 502);
}

#[test]
fn a_session_in_use_is_never_forgotten() {
    let mut st = State::default();
    for (i, who) in ["ada", "bob", "bob", "bob"].iter().enumerate() {
        let s = Session::new(
            i.to_string(),
            who.to_string(),
            message::parse(&probe()).unwrap(),
        );
        *lock(&s.last_used) = Instant::now() + Duration::from_secs(i as u64);
        st.sessions.insert(s.id.clone(), s);
    }
    let use_it = |st: &State, id: &str| {
        lock(&st.sessions[id].running).standing = Some(Arc::new(Outbox::default()));
    };
    assert_eq!(st.least_needed("ada").as_deref(), Some("0"), "her own");
    assert_eq!(
        st.least_needed("eve").as_deref(),
        Some("1"),
        "of who has the most"
    );
    use_it(&st, "0");
    use_it(&st, "1");
    assert_eq!(st.least_needed("ada").as_deref(), Some("2"));
    use_it(&st, "2");
    use_it(&st, "3");
    assert_eq!(st.least_needed("ada"), None);
}

#[test]
fn the_head_decides_how_much_is_read() {
    let b = bridge("normal");
    let s = open(&b, "ada");
    let admit = |who: &str, session: Option<&str>| {
        let mut headers = vec![(b"x-auth-user-id".to_vec(), who.as_bytes().to_vec())];
        headers.extend(session.map(|s| (b"mcp-session-id".to_vec(), s.as_bytes().to_vec())));
        let r = b.admit(&Request {
            method: "POST",
            target: "/mcp",
            headers: &headers,
            body: b"",
        });
        r.map_err(|r| answer(r).status)
    };
    assert_eq!(admit("ada", Some(&s)), Ok(MAX_MESSAGE));
    assert_eq!(admit("ada", None), Ok(MAX_INITIALIZE));
    assert_eq!(admit("bob", Some(&s)), Err(404));
    assert_eq!(admit("", None), Err(401));
    let large = |who: &str| {
        b.large.hold(&Request {
            method: "POST",
            target: "/mcp",
            headers: &[(b"x-auth-user-id".to_vec(), who.as_bytes().to_vec())],
            body: b"",
        })
    };
    let ada = (large("ada"), large("ada"));
    assert!(ada.0.is_some() && ada.1.is_some() && large("ada").is_none());
    let bob = (large("bob"), large("bob"));
    assert!(bob.0.is_some() && bob.1.is_some() && large("eve").is_none());
    drop(ada);
    assert!(large("eve").is_some() && large("ada").is_some());
    b.shutdown();
}

#[test]
fn the_check_names_the_server_or_says_what_is_wrong() {
    assert_eq!(bridge("normal").first_check(), Ok("fake".to_string()));
    let why = |mode: &str| bridge(mode).first_check().unwrap_err();
    assert!(why("exits").contains("ended before it answered"));
    assert!(why("refuses").contains("no thanks"));
    let short = Timing {
        first_handshake: Duration::from_millis(300),
        ..quick()
    };
    let b = bridge_with("deaf", 8, short, None);
    assert!(b.first_check().unwrap_err().contains("no MCP answer"));
    until("nothing is left running", || programs(&b) == 0);
}

#[test]
fn a_program_that_refuses_the_client_gives_no_session() {
    let b = bridge("refuses");
    let a = answer(send(&b, "POST", "ada", None, INITIALIZE));
    assert_eq!((a.status, a.header("mcp-session-id")), (200, None));
    assert!(String::from_utf8_lossy(&a.body).contains("no thanks"));
    until("its program ends", || programs(&b) == 0);
}

#[test]
fn a_program_that_cannot_start_any_more_stops_the_tunnel() {
    let flag = Flag::new("breaks");
    let b = bridge_with("breaks", 8, quick(), Some(&flag));
    assert!(b.first_check().is_ok());
    flag.set();
    for _ in 0..3 {
        assert!(b.fatal().is_none() && !b.stopping());
        assert_eq!(
            answer(send(&b, "POST", "ada", None, INITIALIZE)).status,
            502
        );
    }
    assert!(b.fatal().unwrap().contains("nobody can reach it now"));
    assert!(b.stopping(), "the connector closes the tunnel");
    b.shutdown();
}

#[test]
fn a_program_that_cannot_run_twice_keeps_its_tunnel_while_somebody_works() {
    let flag = Flag::new("once");
    let b = bridge_with("breaks", 8, quick(), Some(&flag));
    let s = open(&b, "ada");
    flag.set();
    let bob = || answer(send(&b, "POST", "bob", None, INITIALIZE)).status;
    for _ in 0..4 {
        assert_eq!(bob(), 502);
    }
    assert_eq!((b.fatal(), b.stopping()), (None, false));
    assert_eq!(number(&ask(&b, "ada", &s, 1, "count"), "calls"), 1);
    // Ada leaves: nobody works with it, and it starts for nobody.
    answer(send(&b, "DELETE", "ada", Some(&s), ""));
    assert_eq!(bob(), 502);
    assert!(b.fatal().is_some());
    b.shutdown();
}

/// Even one that ends the moment it starts, before we have noted that it runs.
#[test]
fn a_program_that_failed_to_start_again_is_started_by_the_next_request() {
    let flag = Flag::new("breaks-again");
    let b = bridge_with("breaks", 8, quick(), Some(&flag));
    let s = open(&b, "ada");
    ask(&b, "ada", &s, 1, "crash");
    until("it ended", || programs(&b) == 0);
    flag.set();
    assert_eq!(answer(call(&b, "ada", &s, 2, "count")).status, 502);
    std::fs::remove_file(&flag.0).unwrap();
    assert!(ask(&b, "ada", &s, 3, "count").get("result").is_some());
    b.shutdown();
}

/// `npx` starts the real server as its child: ending the session must end both.
#[cfg(unix)]
#[test]
fn nothing_the_program_started_is_left_behind() {
    use nix::sys::signal::kill;
    use nix::unistd::Pid;
    let gone = |pid: i64| {
        let pid = Pid::from_raw(pid as i32);
        // A zombie nobody reaps (no init in this container) is gone too.
        kill(pid, None).is_err()
            || std::fs::read_to_string(format!("/proc/{pid}/stat"))
                .is_ok_and(|s| s.contains(") Z "))
    };
    // Stopped by us, then ending by itself.
    for how in ["delete", "crash"] {
        let b = bridge("normal");
        let s = open(&b, "ada");
        let child = number(&ask(&b, "ada", &s, 1, "child"), "child");
        assert!(!gone(child));
        if how == "delete" {
            send(&b, "DELETE", "ada", Some(&s), "");
        } else {
            ask(&b, "ada", &s, 2, "crash");
        }
        until(how, || gone(child));
        b.shutdown();
    }
}
