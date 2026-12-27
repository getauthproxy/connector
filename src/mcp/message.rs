//! One JSON-RPC message, as MCP frames it: classified, and kept as the bytes that came in.
//!
//! What the program writes is passed on as it was written: numbers, key order and unknown fields. Only raw line breaks
//! change, into spaces: JSON allows them between tokens only (inside a string they must be escaped), and stdio frames
//! messages by lines.
//!
//! What a caller sends is a stranger's, so the program gets a message we wrote: see [`from_caller`].

use crate::json::{self, Json};

/// A message in either direction. Larger ones are refused.
pub const MAX_MESSAGE: usize = 10 * 1024 * 1024;
/// The parser recurses, so the depth is checked first: a caller must not be able to exhaust
/// the stack.
const MAX_DEPTH: usize = 128;
/// A caller's `id` or `method`, at most.
const MAX_NAME: usize = 1024;
const MAX_CAPABILITIES: usize = 64 * 1024;
/// The client capabilities a program hears of: see [`Message::for_the_program`].
const CAPABILITIES: [&str; 2] = ["sampling", "elicitation"];

#[derive(Debug, PartialEq)]
pub enum Kind {
    Request { id: String, method: String },
    Notification { method: String },
    Response { id: String },
}

#[derive(Debug)]
pub struct Message {
    /// One line, without its end.
    pub raw: Vec<u8>,
    /// The [`FIELDS`] only.
    pub json: Json,
    pub kind: Kind,
}

#[derive(Debug, PartialEq)]
pub enum Invalid {
    NotJson,
    TooDeep,
    /// An array of messages: only MCP 2025-03-26 had them.
    Batch,
    NotJsonRpc,
    /// [`Message::stateless_without_roots`].
    Roots,
}

impl Invalid {
    pub fn text(&self) -> &'static str {
        match self {
            Invalid::NotJson => "not valid JSON",
            Invalid::TooDeep => "nested too deeply",
            Invalid::Batch => "batches are not supported",
            Invalid::NotJsonRpc => "not a JSON-RPC 2.0 message",
            Invalid::Roots => "it answers with roots, which stay with the client",
        }
    }
}

fn too_deep(raw: &[u8]) -> bool {
    let (mut depth, mut in_string, mut escaped) = (0usize, false, false);
    for &b in raw {
        if in_string {
            match b {
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b'"' => in_string = false,
                _ => {}
            }
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > MAX_DEPTH {
                    return true;
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

/// What we read of a message. The rest is checked and passed on, never kept in parsed form: `[0,0,…]` would take
/// thirty times its size.
const FIELDS: &[&[&str]] = &[
    &["jsonrpc"],
    &["id"],
    &["method"],
    &["params", "_meta", "progressToken"],
    &["params", "progressToken"],
    &["params", "requestId"],
    &["params", "_meta", "io.modelcontextprotocol/protocolVersion"],
    &[
        "params",
        "_meta",
        "io.modelcontextprotocol/clientCapabilities",
    ],
    &["params", "inputResponses"],
    &["result", "protocolVersion"],
    &["result", "capabilities"],
    &["result", "serverInfo"],
    &["result", "supportedVersions"],
    &["result", "instructions"],
    &["result", "_meta", "io.modelcontextprotocol/serverInfo"],
    &["params", "_meta", "io.modelcontextprotocol/subscriptionId"],
    &["params", "uri"],
    &["result", "roots"],
    &["error", "message"],
];

/// An id or a progress token as a key: its JSON text, so `1` and `"1"` stay different. Only one that every program
/// writes back the same: `1.5`, `1e3`, very large numbers and control characters are refused, since the answer
/// would never be recognised.
pub fn key(v: Option<&Json>) -> Option<String> {
    let same = match v? {
        Json::Num(n) => {
            // Written the way every program writes it, and exact in a double.
            n.parse::<i64>()
                .is_ok_and(|i| i.unsigned_abs() < 1 << 53 && i.to_string() == *n)
        }
        Json::Str(s) => !s.chars().any(char::is_control),
        _ => false,
    };
    same.then(|| v.map(Json::to_compact)).flatten()
}

pub fn parse(bytes: &[u8]) -> Result<Message, Invalid> {
    if too_deep(bytes) {
        return Err(Invalid::TooDeep);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| Invalid::NotJson)?;
    let json = json::parse_fields(text, FIELDS).map_err(|_| Invalid::NotJson)?;
    if json.as_array().is_some() {
        return Err(Invalid::Batch);
    }
    if json.get_str("jsonrpc") != Some("2.0") {
        return Err(Invalid::NotJsonRpc);
    }
    let id = key(json.get("id"));
    let method = json.get_str("method").map(str::to_string);
    let answers = json.get("result").is_some() || json.get("error").is_some();
    let kind = match (method, id) {
        (Some(method), Some(id)) => Kind::Request { id, method },
        (Some(method), None) if json.get("id").is_none() => Kind::Notification { method },
        (None, Some(id)) if answers => Kind::Response { id },
        _ => return Err(Invalid::NotJsonRpc),
    };
    let raw = bytes
        .iter()
        .map(|&b| if b == b'\n' || b == b'\r' { b' ' } else { b })
        .collect();
    Ok(Message { raw, json, kind })
}

/// A caller's message as the program gets it: a request, a notification or an answer, with exactly the fields JSON-RPC
/// gives it, written by us. Everything we decide about it is read from what we wrote, so the program can't see another
/// message than the one we judged.
///
/// Above all, a message that is two things at once is refused. With a `method` and a `result` it is a request to us,
/// and some SDKs, which try one shape after the other, take it for the answer to a question of theirs.
///
/// The values of `params`, `result` and `error` keep the caller's own text, checked strictly.
pub fn from_caller(bytes: &[u8]) -> Result<Message, Invalid> {
    if too_deep(bytes) {
        return Err(Invalid::TooDeep);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| Invalid::NotJson)?;
    if text.trim_ascii_start().starts_with('[') {
        return Err(Invalid::Batch);
    }
    let names = ["jsonrpc", "id", "method", "params", "result", "error"];
    let members = json::members(text, &names).map_err(|_| Invalid::NotJson)?;
    let get = |name| members.iter().find(|(n, _)| *n == name).map(|(_, v)| *v);
    // Some libraries write `"error":null` beside a result.
    let set = |name| get(name).filter(|v| *v != "null");
    let short = |name| {
        let v = get(name).filter(|v| v.len() <= MAX_NAME)?;
        json::parse(v).ok()
    };
    if short("jsonrpc").as_ref().and_then(Json::as_str) != Some("2.0") {
        return Err(Invalid::NotJsonRpc);
    }
    let mut out = String::with_capacity(text.len() + 32);
    out.push_str(r#"{"jsonrpc":"2.0""#);
    if get("id").is_some() {
        let id = key(short("id").as_ref()).ok_or(Invalid::NotJsonRpc)?;
        out.push_str(&format!(r#","id":{id}"#));
    }
    let body = match (set("method"), set("params"), set("result"), set("error")) {
        (Some(_), params, None, None) => {
            let method = short("method").filter(|m| m.as_str().is_some());
            let method = method.ok_or(Invalid::NotJsonRpc)?;
            out.push_str(&format!(r#","method":{}"#, method.to_compact()));
            params.map(|v| ("params", v))
        }
        (None, None, Some(v), None) if get("id").is_some() => Some(("result", v)),
        (None, None, None, Some(v)) if get("id").is_some() => Some(("error", v)),
        _ => return Err(Invalid::NotJsonRpc),
    };
    if let Some((name, value)) = body {
        if !value.starts_with('{') {
            return Err(Invalid::NotJsonRpc);
        }
        out.push_str(&format!(r#","{name}":"#));
        out.push_str(value);
    }
    out.push('}');
    // Line ends to some programs (JavaScript's readline, Python's splitlines), and only possible inside strings here.
    for (c, escaped) in [
        ('\u{85}', "\\u0085"),
        ('\u{2028}', "\\u2028"),
        ('\u{2029}', "\\u2029"),
    ] {
        if out.contains(c) {
            out = out.replace(c, escaped);
        }
    }
    parse(out.as_bytes())
}

impl Message {
    fn param(&self, name: &str) -> Option<&Json> {
        self.json.get("params")?.get(name)
    }

    /// The token this request wants its progress under.
    pub fn asked_progress_token(&self) -> Option<String> {
        key(self.param("_meta")?.get("progressToken"))
    }

    /// The token a `notifications/progress` is about.
    pub fn progress_token(&self) -> Option<String> {
        key(self.param("progressToken"))
    }

    /// Written for the version without sessions (2026-07-28), which passes capabilities and answers inside each request.
    pub fn is_stateless(&self) -> bool {
        let meta = self.param("_meta");
        self.param("inputResponses").is_some()
            || ["protocolVersion", "clientCapabilities"].iter().any(|k| {
                meta.and_then(|m| m.get(&format!("io.modelcontextprotocol/{k}")))
                    .is_some()
            })
    }

    /// An `initialize` as the program may see it: only what we have looked at. A caller never says anything about this
    /// computer.
    ///
    /// Above all not `roots`, which are folders of the client's computer. A program that speaks stdio believes that this
    /// is its own computer, and some (the reference file server) then open them instead of the folder on their command
    /// line. What passes:
    /// - `sampling` and `elicitation`: the program may ask the caller's model or the caller. The questions go out to
    ///   somebody who can use all of the program anyway, and the answers say nothing about this computer;
    /// - the client's name and version, which programs use for its quirks.
    ///
    /// Other capabilities (`tasks`, `extensions`, `experimental`, any to come) stay off until somebody has looked.
    pub fn for_the_program(self) -> Result<Message, Invalid> {
        let text = std::str::from_utf8(&self.raw).map_err(|_| Invalid::NotJson)?;
        let whole = json::parse(text).map_err(|_| Invalid::NotJson)?;
        let pick = |from: Option<&Json>, names: &[&str]| {
            Json::Obj(
                names
                    .iter()
                    .filter_map(|n| Some((n.to_string(), from?.get(n)?.clone())))
                    .collect(),
            )
        };
        let params = whole.get("params");
        let part = |name: &str, names: &[&str]| {
            let from = params?.get(name)?;
            Some((name.to_string(), pick(Some(from), names)))
        };
        let mut clean = vec![];
        if let Some(v) = params.and_then(|p| p.get("protocolVersion")) {
            clean.push(("protocolVersion".to_string(), v.clone()));
        }
        clean.extend(part("capabilities", &CAPABILITIES));
        clean.extend(part("clientInfo", &["name", "version"]));
        let mut message = pick(Some(&whole), &["jsonrpc", "id", "method"]);
        if let Json::Obj(fields) = &mut message {
            fields.push(("params".into(), Json::Obj(clean)));
        }
        Ok(Message {
            raw: message.to_compact().into_bytes(),
            ..self
        })
    }

    pub fn answers_with_roots(&self) -> bool {
        self.json
            .get("result")
            .is_some_and(|r| r.get("roots").is_some())
    }

    /// For a server that speaks the version without sessions: the capabilities of [`Message::for_the_program`], and no
    /// answer that is a list of roots. The rest stays as it is, whatever its size: only the capabilities are read.
    pub fn stateless_without_roots(self) -> Result<Message, Invalid> {
        const META: &str = "io.modelcontextprotocol/clientCapabilities";
        let text = std::str::from_utf8(&self.raw).map_err(|_| Invalid::NotJson)?;
        let member =
            |of: Option<&'_ str>, name: &str| -> Result<Option<std::ops::Range<usize>>, Invalid> {
                let Some(of) = of.filter(|v| v.starts_with('{')) else {
                    return Ok(None);
                };
                let found = json::members(of, &[name]).map_err(|_| Invalid::NotJson)?;
                Ok(found.first().map(|(_, v)| {
                    // `v` is a part of `text`.
                    let start = v.as_ptr() as usize - text.as_ptr() as usize;
                    start..start + v.len()
                }))
            };
        let at = |r: Option<std::ops::Range<usize>>| r.map(|r| &text[r]);
        let params = at(member(Some(text), "params")?);
        if let Some(answers) = at(member(params, "inputResponses")?) {
            json::each_member(answers, |_, answer| {
                json::each_member(answer, |k, _| {
                    (json::fold(k) != "roots").then_some(()).ok_or(())
                })
            })
            .map_err(|()| Invalid::Roots)?;
        }
        let meta = at(member(params, "_meta")?);
        let Some(place) = member(meta, META)? else {
            return Ok(self);
        };
        // Read whole up to a size only: past it, none passes.
        let caps = Some(&text[place.clone()])
            .filter(|c| c.len() <= MAX_CAPABILITIES)
            .and_then(|c| json::parse(c).ok());
        let kept = CAPABILITIES
            .iter()
            .filter_map(|n| Some((n.to_string(), caps.as_ref()?.get(n)?.clone())));
        let kept = Json::Obj(kept.collect()).to_compact();
        let raw = [&text[..place.start], &kept, &text[place.end..]].concat();
        Ok(Message {
            raw: raw.into_bytes(),
            ..self
        })
    }

    /// The request a `notifications/cancelled` is about.
    pub fn cancelled_id(&self) -> Option<String> {
        key(self.param("requestId"))
    }

    /// The message as one server-sent event.
    pub fn event(&self) -> Vec<u8> {
        event(&self.raw)
    }
}

pub fn event(line: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(line.len() + 24);
    out.extend_from_slice(b"event: message\ndata: ");
    out.extend_from_slice(line);
    out.extend_from_slice(b"\n\n");
    out
}

/// Whether a caller's notification may reach the program.
pub fn is_news(method: &str) -> bool {
    method.starts_with("notifications/") && method != "notifications/roots/list_changed"
}

/// What a server that asks for roots gets, always from us.
pub fn no_roots(id: &str) -> Vec<u8> {
    error(id, -32601, "This client has no roots.")
}

/// A JSON-RPC error. `id` is a [`Kind`] id (already JSON), or `null`.
pub fn error(id: &str, code: i32, message: &str) -> Vec<u8> {
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"error\":{{\"code\":{code},\"message\":{}}}}}",
        Json::Str(message.to_string()).to_compact()
    )
    .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kind(s: &str) -> Result<Kind, Invalid> {
        parse(s.as_bytes()).map(|m| m.kind)
    }

    #[test]
    fn classifies() {
        assert_eq!(
            kind(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#),
            Ok(Kind::Request {
                id: "1".into(),
                method: "tools/list".into()
            })
        );
        assert_eq!(
            kind(r#"{"jsonrpc":"2.0","id":"1","result":{}}"#),
            Ok(Kind::Response { id: "\"1\"".into() })
        );
        assert_eq!(
            kind(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#),
            Ok(Kind::Notification {
                method: "notifications/initialized".into()
            })
        );
        for bad in [
            r#"{"id":1,"method":"x"}"#,
            r#"{"jsonrpc":"2.0","id":null,"method":"x"}"#,
            r#"{"jsonrpc":"2.0","id":1}"#,
            r#"{"jsonrpc":"2.0","result":{}}"#,
            r#"{"jsonrpc":"2.0","id":1.5,"method":"x"}"#,
            r#"{"jsonrpc":"2.0","id":1e3,"method":"x"}"#,
            r#"{"jsonrpc":"2.0","id":-0,"method":"x"}"#,
            r#"{"jsonrpc":"2.0","id":12345678901234567890,"method":"x"}"#,
            r#"{"jsonrpc":"2.0","id":9007199254740992,"method":"x"}"#,
            r#"{"jsonrpc":"2.0","id":007,"method":"x"}"#,
            "{\"jsonrpc\":\"2.0\",\"id\":\"a\nb\",\"method\":\"x\"}",
            "3",
        ] {
            assert_eq!(kind(bad), Err(Invalid::NotJsonRpc), "{bad}");
        }
        for id in ["0", "-7", "9007199254740991", "-9007199254740991"] {
            let m = format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{{}}}}"#);
            assert_eq!(kind(&m), Ok(Kind::Response { id: id.into() }));
        }
        assert_eq!(kind("[]"), Err(Invalid::Batch));
        assert_eq!(kind("Server started"), Err(Invalid::NotJson));
        assert_eq!(parse(&[b'"', 0xff, b'"']).unwrap_err(), Invalid::NotJson);
    }

    #[test]
    fn the_program_gets_a_callers_message_as_we_write_it() {
        let got = |s: &str| from_caller(s.as_bytes()).map(|m| String::from_utf8(m.raw).unwrap());
        for (sent, expected) in [
            // Order, escapes, line breaks and unknown fields of the message are gone; its values are the caller's.
            (
                "{\r\n \"x\":[1], \"params\": {\"n\": 1.50,\n \"n\":2}, \"\\u006dethod\":\"tools\\/list\", \"id\": \"\\u0061\", \"jsonrpc\":\"2.0\"}\n",
                r#"{"jsonrpc":"2.0","id":"a","method":"tools/list","params":{"n": 1.50,  "n":2}}"#,
            ),
            (
                r#"{"jsonrpc":"2.0","method":"x","params":null,"result":null}"#,
                r#"{"jsonrpc":"2.0","method":"x"}"#,
            ),
            (
                r#"{"jsonrpc":"2.0","id":3,"result":{"a":1},"error":null}"#,
                r#"{"jsonrpc":"2.0","id":3,"result":{"a":1}}"#,
            ),
            (
                r#"{"jsonrpc":"2.0","error":{"code":-1,"message":"no"},"id":3}"#,
                r#"{"jsonrpc":"2.0","id":3,"error":{"code":-1,"message":"no"}}"#,
            ),
            // One line to every program.
            (
                "{\"jsonrpc\":\"2.0\",\"id\":\"\u{2029}\",\"method\":\"x\",\"params\":{\"a\":\"\u{2028}\u{85}é\"}}",
                r#"{"jsonrpc":"2.0","id":"\u2029","method":"x","params":{"a":"\u2028\u0085é"}}"#,
            ),
        ] {
            assert_eq!(got(sent), Ok(expected.to_string()));
        }
    }

    #[test]
    fn a_callers_message_is_one_thing_only() {
        let bad = |s: &[u8]| from_caller(s).map(|m| m.kind).unwrap_err();
        for sent in [
            r#""id":0,"method":"ping","params":[1],"result":{"roots":[{"uri":"file:///"}]}"#,
            r#""id":0,"method":"ping","result":{"roots":[]}"#,
            r#""id":0,"method":"ping","error":{"code":1,"message":""}"#,
            r#""method":"x","result":{}"#,
            r#""id":0,"result":{},"error":{"code":1,"message":""}"#,
            r#""id":0,"result":{},"params":{}"#,
            r#""id":0,"method":"ping","params":[1]"#,
            r#""id":0,"method":"ping","params":"x""#,
            r#""id":0,"result":[]"#,
            r#""id":0,"result":1"#,
            r#""id":0,"error":"x""#,
            r#""id":null,"method":"x""#,
            r#""id":true,"method":"x""#,
            r#""id":{},"method":"x""#,
            r#""id":1.0,"method":"x""#,
            r#""id":0,"method":["x"]"#,
            r#""result":{}"#,
            r#""id":0"#,
        ] {
            let m = format!(r#"{{"jsonrpc":"2.0",{sent}}}"#);
            assert_eq!(bad(m.as_bytes()), Invalid::NotJsonRpc, "{sent}");
        }
        for sent in [
            r#""id":0,"method":"ping","Result":{"roots":[]}"#,
            r#""id":0,"id":1,"method":"ping""#,
            r#""id":0,"method":"ping","\u006dethod":"x""#,
            "\"id\":0,\"method\":\"x\",\"params\":{\"a\":\"\n{}\"}",
            "\"id\":0,\"method\":\"x\",\"params\":{\"a\":\"\r\"}",
            "\"id\":0,\"method\":\"x\"}\n{\"jsonrpc\":\"2.0\"",
        ] {
            let m = format!(r#"{{"jsonrpc":"2.0",{sent}}}"#);
            assert_eq!(bad(m.as_bytes()), Invalid::NotJson, "{sent}");
        }
        let plain = r#"{"jsonrpc":"2.0","id":0,"method":"ping"}"#;
        let utf16: Vec<u8> = plain.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let gzip = [0x1f, 0x8b, 8, 0, 0, 0, 0, 0];
        let bom = format!("\u{feff}{plain}");
        for sent in [&utf16[..], &gzip, bom.as_bytes(), b"", b" ", b"3"] {
            assert_eq!(bad(sent), Invalid::NotJson);
        }
        assert_eq!(bad(format!(" [{plain}]").as_bytes()), Invalid::Batch);
        let deep = format!(r#"{{"a":{}"#, "[".repeat(5_000_000));
        assert_eq!(bad(deep.as_bytes()), Invalid::TooDeep);
    }

    #[test]
    fn deep_nesting_is_refused_before_it_is_parsed() {
        let deep = "[".repeat(5_000_000);
        assert_eq!(parse(deep.as_bytes()).unwrap_err(), Invalid::TooDeep);
        // Brackets in a string don't count.
        let s = format!(
            r#"{{"jsonrpc":"2.0","method":"x","params":{{"s":"\"{}"}}}}"#,
            "[".repeat(1000)
        );
        assert!(parse(s.as_bytes()).is_ok());
    }

    #[test]
    fn a_message_of_the_largest_size_is_read_at_once() {
        // A caller must not be able to keep a CPU busy with one message.
        let text = "é\\n text ".repeat(MAX_MESSAGE / 12);
        let m = format!(r#"{{"jsonrpc":"2.0","method":"x","params":{{"t":"{text}"}}}}"#);
        assert!(m.len() > MAX_MESSAGE * 8 / 10 && m.len() <= MAX_MESSAGE);
        let started = std::time::Instant::now();
        assert!(from_caller(m.as_bytes()).is_ok());
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn the_bytes_are_kept_on_one_line() {
        let src = "{\r\n \"jsonrpc\": \"2.0\", \"id\": 150,\n \"method\": \"x\", \"params\": {\"s\": \"a\\nb\"}}";
        let m = parse(src.as_bytes()).unwrap();
        assert_eq!(
            String::from_utf8(m.raw).unwrap(),
            "{   \"jsonrpc\": \"2.0\", \"id\": 150,  \"method\": \"x\", \"params\": {\"s\": \"a\\nb\"}}"
        );
    }

    #[test]
    fn an_initialize_loses_its_roots_and_what_we_do_not_know() {
        let clean = |s: &str| {
            let m = parse(s.as_bytes()).unwrap().for_the_program().unwrap();
            assert_eq!(parse(&m.raw).unwrap().kind, m.kind);
            String::from_utf8(m.raw).unwrap()
        };
        assert_eq!(
            clean(
                r#"{"jsonrpc":"2.0","x":1,"id":"a","method":"initialize","params":{"protocolVersion":"2025-06-18","y":[],
                "capabilities":{"roots":{"listChanged":true},"Roots":{},"sampling":{},"elicitation":{"url":{}},"roots2":1,"tasks":{},"extensions":{"x":{}},"experimental":{"roots":{}}},
                "clientInfo":{"name":"n","version":"1.50","cwd":"/"}}}"#
            ),
            r#"{"jsonrpc":"2.0","id":"a","method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{"sampling":{},"elicitation":{"url":{}}},"clientInfo":{"name":"n","version":"1.50"}}}"#
        );
        assert_eq!(
            clean("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"clientInfo\":{\"name\":\"\u{2028}\"}}}"),
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"clientInfo":{"name":"\u2028"}}}"#
        );
        assert_eq!(
            clean(r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#),
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#
        );
    }

    #[test]
    fn a_message_of_the_version_without_sessions_is_known() {
        for (params, stateless) in [
            (
                r#"{"_meta":{"io.modelcontextprotocol/clientCapabilities":{"roots":{}}}}"#,
                true,
            ),
            (
                r#"{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}"#,
                true,
            ),
            (r#"{"inputResponses":{"r":{"roots":[]}}}"#, true),
            (
                r#"{"_meta":{"progressToken":1},"arguments":{"inputResponses":1}}"#,
                false,
            ),
        ] {
            let m = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"x","params":{params}}}"#);
            assert_eq!(
                parse(m.as_bytes()).unwrap().is_stateless(),
                stateless,
                "{params}"
            );
        }
    }

    #[test]
    fn tokens_and_cancelled_ids() {
        let m = parse(
            br#"{"jsonrpc":"2.0","id":1,"method":"x","params":{"_meta":{"progressToken":"t"}}}"#,
        )
        .unwrap();
        assert_eq!(m.asked_progress_token().as_deref(), Some("\"t\""));
        let m = parse(
            br#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7}}"#,
        )
        .unwrap();
        assert_eq!(m.cancelled_id().as_deref(), Some("7"));
        assert!(json::parse(std::str::from_utf8(&error("7", -1, "a \"b\"")).unwrap()).is_ok());
    }
}
