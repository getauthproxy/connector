//! MCP 2026-07-28, the version without sessions, between a caller and a program: only the messages, no state.
//!
//! Every request carries its version, the client and what the client can do. There is no `initialize`, a program can't
//! send requests (it answers "input required", and the client asks again with the answers), and closing a response
//! stream cancels its request. See the specification: basic/versioning, basic/patterns/mrtr, basic/patterns/subscriptions.
//!
//! As in [`super::message::from_caller`], a program never gets a caller's message as it was sent. It gets one of the
//! [`METHODS`], with the fields listed there and nothing else.

use super::message::{key, Kind, Message};
use crate::config;
use crate::json::{self, Json};

pub const VERSION: &str = "2026-07-28";
/// What we speak with a program that only knows the versions with sessions.
const OLDER: &str = "2025-11-25";

const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const META_CLIENT: &str = "io.modelcontextprotocol/clientInfo";
const META_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
const META_LOG_LEVEL: &str = "io.modelcontextprotocol/logLevel";
const META_SERVER: &str = "io.modelcontextprotocol/serverInfo";
const META_SUBSCRIPTION: &str = "io.modelcontextprotocol/subscriptionId";
/// Tracing, which programs may continue. Nothing else of `_meta` passes.
const TRACING: [&str; 3] = ["traceparent", "tracestate", "baggage"];

/// The parts of a message we read as values, not as text to pass on, are held to this.
const MAX_READ: usize = 64 * 1024;
const MAX_REQUEST_STATE: usize = 256 * 1024;
const MAX_ANSWERS: usize = 32;
const MAX_RESOURCES: usize = 100;

/// A method a caller may use. An unknown one is refused, whatever the program would do with it.
#[derive(Debug, PartialEq)]
pub struct Method {
    pub name: &'static str,
    /// The capability of the program that it needs.
    needs: Option<&'static str>,
    /// The field that `Mcp-Name` repeats.
    named: Option<&'static str>,
    params: &'static [&'static str],
    /// It may be answered with questions.
    pub asks: bool,
    /// Its result must say how long it may be kept.
    cached: bool,
}

const fn list(name: &'static str, needs: &'static str) -> Method {
    Method {
        name,
        needs: Some(needs),
        named: None,
        params: &["cursor"],
        asks: false,
        cached: true,
    }
}

pub const DISCOVER: &str = "server/discover";
pub const LISTEN: &str = "subscriptions/listen";

static METHODS: [Method; 10] = [
    Method {
        name: "tools/call",
        needs: Some("tools"),
        named: Some("name"),
        params: &["name", "arguments"],
        asks: true,
        cached: false,
    },
    list("tools/list", "tools"),
    list("resources/list", "resources"),
    list("resources/templates/list", "resources"),
    Method {
        name: "resources/read",
        needs: Some("resources"),
        named: Some("uri"),
        params: &["uri"],
        asks: true,
        cached: true,
    },
    list("prompts/list", "prompts"),
    Method {
        name: "prompts/get",
        needs: Some("prompts"),
        named: Some("name"),
        params: &["name", "arguments"],
        asks: true,
        cached: false,
    },
    Method {
        name: "completion/complete",
        needs: Some("completions"),
        named: None,
        params: &["ref", "argument", "context"],
        asks: false,
        cached: false,
    },
    Method {
        name: DISCOVER,
        needs: None,
        named: None,
        params: &[],
        asks: false,
        cached: true,
    },
    Method {
        name: LISTEN,
        needs: None,
        named: None,
        params: &["notifications"],
        asks: false,
        cached: false,
    },
];

/// Who calls, with which abilities. A program is started for each.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Client {
    name: String,
    version: String,
    pub form: bool,
    pub url: bool,
    pub sampling: bool,
    sampling_context: bool,
    sampling_tools: bool,
}

impl Client {
    pub fn name(&self) -> &str {
        &self.name
    }

    fn read(info: Option<&Json>, capabilities: &Json) -> Client {
        let text = |name: &str, default: &str| {
            let v = info.and_then(|i| i.get_str(name)).unwrap_or(default);
            v.chars()
                .filter(|c| !c.is_control())
                .take(100)
                .collect::<String>()
        };
        let elicitation = capabilities.get("elicitation").filter(|e| e.is_object());
        let has = |of: Option<&Json>, name: &str| of.is_some_and(|o| o.get(name).is_some());
        let sampling = capabilities.get("sampling").filter(|e| e.is_object());
        Client {
            name: text("name", "unknown"),
            version: text("version", "0"),
            // An empty `elicitation` means forms.
            form: elicitation.is_some() && (has(elicitation, "form") || !has(elicitation, "url")),
            url: has(elicitation, "url"),
            sampling: sampling.is_some(),
            sampling_context: has(sampling, "context"),
            sampling_tools: has(sampling, "tools"),
        }
    }

    /// The abilities, as [`Message::for_the_program`] lets them pass: never `roots`, nor any we haven't looked at.
    fn capabilities(&self) -> String {
        let mut all = vec![];
        let of = |parts: &[(bool, &str)]| {
            let on: Vec<_> = parts.iter().filter(|p| p.0).map(|p| p.1).collect();
            format!(
                "{{{}}}",
                on.iter()
                    .map(|n| format!("\"{n}\":{{}}"))
                    .collect::<Vec<_>>()
                    .join(",")
            )
        };
        if self.sampling {
            let parts = [
                (self.sampling_context, "context"),
                (self.sampling_tools, "tools"),
            ];
            all.push(format!("\"sampling\":{}", of(&parts)));
        }
        if self.form || self.url {
            let parts = [(self.form, "form"), (self.url, "url")];
            all.push(format!("\"elicitation\":{}", of(&parts)));
        }
        format!("{{{}}}", all.join(","))
    }

    fn info(&self) -> String {
        let text = |s: &str| Json::Str(s.to_string()).to_compact();
        format!(
            "{{\"name\":{},\"version\":{}}}",
            text(&self.name),
            text(&self.version)
        )
    }

    fn meta(&self) -> String {
        format!(
            "\"{META_VERSION}\":\"{VERSION}\",\"{META_CLIENT}\":{},\"{META_CAPABILITIES}\":{}",
            self.info(),
            self.capabilities()
        )
    }

    /// The first message to a program that speaks this version.
    pub fn discover(&self, id: &str) -> Vec<u8> {
        format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"{DISCOVER}\",\"params\":{{\"_meta\":{{{}}}}}}}",
            self.meta()
        )
        .into_bytes()
    }

    /// The first message to one that doesn't.
    pub fn initialize(&self, id: &str) -> Vec<u8> {
        format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"initialize\",\"params\":{{\"protocolVersion\":\"{OLDER}\",\
             \"capabilities\":{},\"clientInfo\":{}}}}}",
            self.capabilities(),
            self.info()
        )
        .into_bytes()
    }
}

/// The connector itself, for its check at the start.
pub fn ourselves() -> Client {
    let info = json::parse(&format!(
        r#"{{"name":"authproxy-connector","version":"{}"}}"#,
        config::cli_version()
    ));
    Client::read(info.ok().as_ref(), &Json::Obj(vec![]))
}

/// Refused before the program hears of it: the HTTP status, the code, the text, and `data` as JSON.
#[derive(Debug, PartialEq)]
pub struct Refusal(pub u16, pub i32, pub String, pub Option<String>);

fn invalid(why: &str) -> Refusal {
    Refusal(400, -32602, format!("Invalid params: {why}."), None)
}

fn mismatch(header: &str) -> Refusal {
    Refusal(
        400,
        -32020,
        format!(
            "Header mismatch: the {header} header is missing or does not match the request body."
        ),
        None,
    )
}

/// What a caller wants to hear of.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Filter {
    pub tools: bool,
    pub prompts: bool,
    pub resources: bool,
    pub uris: Vec<String>,
}

/// A caller's request, looked at.
#[derive(Debug)]
pub struct Asked {
    pub method: &'static Method,
    /// The caller's id, as JSON.
    pub id: String,
    pub client: Client,
    /// The caller's progress token, as JSON.
    pub progress: Option<String>,
    pub wants_logs: bool,
    /// `"name":…,"arguments":…`: the parameters that pass.
    params: String,
    /// What a repetition of this request must be equal to.
    pub same: [u8; 32],
    tracing: String,
    log_level: Option<String>,
    /// The `requestState`, as JSON, and the answers.
    pub state: Option<String>,
    pub answers: Vec<(String, Answer)>,
    pub filter: Filter,
}

/// What a person or a model said, rebuilt.
#[derive(Debug, Clone, PartialEq)]
pub enum Answer {
    Elicited(String),
    Sampled(String),
}

impl Answer {
    pub fn raw(&self) -> &str {
        match self {
            Answer::Elicited(r) | Answer::Sampled(r) => r,
        }
    }

    /// The two kinds there are, told apart by the field each must have. Roots have neither.
    fn read(text: &str) -> Option<Answer> {
        const ALL: [&str; 6] = ["action", "content", "role", "model", "stopReason", "roots"];
        let m = json::members(text, &ALL).ok()?;
        let has = |name: &str| m.iter().any(|(n, _)| *n == name);
        let pick = |names: &[&str]| {
            let kept: Vec<_> = m
                .iter()
                .filter(|(n, _)| names.contains(n))
                .map(|(n, v)| format!("\"{n}\":{v}"))
                .collect();
            format!("{{{}}}", kept.join(","))
        };
        if has("roots") || has("action") == has("role") {
            return None;
        }
        if has("role") {
            return Some(Answer::Sampled(pick(&[
                "role",
                "content",
                "model",
                "stopReason",
            ])));
        }
        let action = m.iter().find(|(n, _)| *n == "action")?.1;
        let known = ["accept", "decline", "cancel"];
        let action = json::parse(action).ok()?;
        known
            .contains(&action.as_str()?)
            .then(|| Answer::Elicited(pick(&["action", "content"])))
    }
}

/// `=?base64?…?=`, as values that a header can't hold are sent.
fn header_value(v: &str) -> Option<String> {
    let Some(b64) = v
        .strip_prefix("=?base64?")
        .and_then(|r| r.strip_suffix("?="))
    else {
        return Some(v.to_string());
    };
    let digits = b64.trim_end_matches('=');
    if b64.len() % 4 != 0 || b64.len() - digits.len() > 2 {
        return None;
    }
    let (mut out, mut bits, mut n) = (Vec::new(), 0u32, 0);
    for b in digits.bytes() {
        let six = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        bits = bits << 6 | u32::from(six);
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
            bits &= (1 << n) - 1;
        }
    }
    (bits == 0).then(|| String::from_utf8(out).ok()).flatten()
}

/// Reads a request that isn't one of the versions with sessions. `msg` comes from [`super::message::from_caller`].
pub fn read(msg: &Message, header: &dyn Fn(&str) -> Option<String>) -> Result<Asked, Refusal> {
    let Kind::Request { id, method } = &msg.kind else {
        return Err(invalid("not a request"));
    };
    let bad = |_| invalid("not valid JSON");
    let text = std::str::from_utf8(&msg.raw).map_err(|_| invalid("not valid JSON"))?;
    let top = json::members(text, &["params"]).map_err(bad)?;
    let params = top.first().map_or("{}", |(_, v)| *v);
    let all = [
        "_meta",
        "inputResponses",
        "requestState",
        "name",
        "arguments",
        "uri",
        "cursor",
        "ref",
        "argument",
        "context",
        "notifications",
    ];
    let given = json::members(params, &all).map_err(bad)?;
    let param = |name: &str| given.iter().find(|(n, _)| *n == name).map(|(_, v)| *v);
    let small = |v: &str, max: usize| {
        (v.len() <= max)
            .then(|| json::parse(v).ok())
            .flatten()
            .ok_or_else(|| invalid("a field is too large or malformed"))
    };

    // Who, and which version.
    let meta = param("_meta").unwrap_or("{}");
    let names = [
        META_VERSION,
        META_CLIENT,
        META_CAPABILITIES,
        META_LOG_LEVEL,
        "progressToken",
        TRACING[0],
        TRACING[1],
        TRACING[2],
    ];
    let meta = json::members(meta, &names).map_err(bad)?;
    let of_meta = |name: &str| meta.iter().find(|(n, _)| *n == name).map(|(_, v)| *v);
    let version = of_meta(META_VERSION)
        .map(|v| small(v, MAX_READ))
        .transpose()?;
    let version = version
        .as_ref()
        .and_then(Json::as_str)
        .ok_or_else(|| invalid(&format!("_meta[\"{META_VERSION}\"] is required")))?;
    let capabilities = of_meta(META_CAPABILITIES)
        .map(|v| small(v, MAX_READ))
        .transpose()?
        .filter(Json::is_object)
        .ok_or_else(|| invalid(&format!("_meta[\"{META_CAPABILITIES}\"] is required")))?;
    // Two sources that disagree are refused: what stands in front of us may have read the other one.
    if header("mcp-protocol-version").as_deref() != Some(version) {
        return Err(mismatch("MCP-Protocol-Version"));
    }
    if header("mcp-method").as_deref() != Some(method) {
        return Err(mismatch("Mcp-Method"));
    }
    if version != VERSION {
        let data = format!(
            "{{\"supported\":[\"{VERSION}\"],\"requested\":{}}}",
            Json::Str(version.to_string()).to_compact()
        );
        return Err(Refusal(
            400,
            -32022,
            "Unsupported protocol version".into(),
            Some(data),
        ));
    }
    let Some(method) = METHODS.iter().find(|m| m.name == method) else {
        return Err(unknown_method());
    };
    if let Some(field) = method.named {
        let name = param(field).map(|v| small(v, MAX_READ)).transpose()?;
        let name = name
            .as_ref()
            .and_then(Json::as_str)
            .ok_or_else(|| invalid(&format!("`{field}` is required")))?;
        if header("mcp-name").and_then(|v| header_value(&v)).as_deref() != Some(name) {
            return Err(mismatch("Mcp-Name"));
        }
    }

    let info = of_meta(META_CLIENT)
        .and_then(|v| small(v, MAX_READ).ok())
        .filter(Json::is_object);
    let client = Client::read(info.as_ref(), &capabilities);
    let passing: Vec<_> = method
        .params
        .iter()
        .filter_map(|n| Some(format!("\"{n}\":{}", param(n)?)))
        .collect();
    let params = passing.join(",");
    let mut same = [0u8; 32];
    let digest = ring::digest::digest(
        &ring::digest::SHA256,
        format!("{}\n{params}", method.name).as_bytes(),
    );
    same.copy_from_slice(digest.as_ref());
    let tracing = TRACING
        .iter()
        .filter_map(|n| {
            let v = of_meta(n).filter(|v| v.starts_with('"') && v.len() <= 8 * 1024)?;
            Some(format!(",\"{n}\":{v}"))
        })
        .collect();
    let progress = of_meta("progressToken")
        .map(|v| key(small(v, MAX_READ).ok().as_ref()).ok_or_else(|| invalid("`progressToken`")))
        .transpose()?;
    let levels = [
        "debug",
        "info",
        "notice",
        "warning",
        "error",
        "critical",
        "alert",
        "emergency",
    ];
    let log_level = of_meta(META_LOG_LEVEL)
        .and_then(|v| small(v, 100).ok())
        .and_then(|v| v.as_str().map(str::to_string))
        .filter(|v| levels.contains(&v.as_str()));

    let state = param("requestState")
        .map(|v| {
            (v.starts_with('"') && v.len() <= MAX_REQUEST_STATE)
                .then(|| v.to_string())
                .ok_or_else(|| invalid("`requestState`"))
        })
        .transpose()?;
    let mut answers: Vec<(String, Answer)> = vec![];
    if let Some(given) = param("inputResponses") {
        json::each_member(given, |k, v| {
            let twice = answers.iter().any(|(n, _)| n == k);
            let a = Answer::read(v).filter(|_| !twice && answers.len() < MAX_ANSWERS);
            answers.push((k.to_string(), a.ok_or(())?));
            Ok(())
        })
        .map_err(|()| {
            invalid("`inputResponses` may hold answers of a person or a model, nothing else")
        })?;
    }
    if !method.asks && (state.is_some() || !answers.is_empty()) {
        return Err(invalid("this method asks no questions"));
    }
    let filter = match param("notifications").filter(|_| method.name == LISTEN) {
        Some(v) => read_filter(&small(v, MAX_READ)?),
        None => Filter::default(),
    };
    Ok(Asked {
        method,
        id: id.clone(),
        client,
        progress,
        wants_logs: log_level.is_some(),
        params,
        same,
        tracing,
        log_level,
        state,
        answers,
        filter,
    })
}

fn unknown_method() -> Refusal {
    Refusal(404, -32601, "Method not found".into(), None)
}

fn read_filter(v: &Json) -> Filter {
    let on = |name: &str| v.get(name).and_then(Json::as_bool) == Some(true);
    let mut uris: Vec<String> = vec![];
    for u in v
        .get("resourceSubscriptions")
        .and_then(Json::as_array)
        .unwrap_or_default()
    {
        let Some(u) = u.as_str() else { continue };
        if uris.len() < MAX_RESOURCES && !uris.iter().any(|k| k == u) {
            uris.push(u.to_string());
        }
    }
    Filter {
        tools: on("toolsListChanged"),
        prompts: on("promptsListChanged"),
        resources: on("resourcesListChanged"),
        uris,
    }
}

impl Asked {
    /// The request as the program gets it, under our own `id`: two conversations of one person may use the same.
    /// `state` is the program's own, when the caller brought back what we gave for it.
    pub fn for_the_program(&self, id: u64, modern: bool, state: Option<&str>) -> Vec<u8> {
        let mut meta = if modern {
            self.client.meta()
        } else {
            String::new()
        };
        let mut add = |s: &str| {
            let s = s.trim_start_matches(',');
            if !s.is_empty() {
                if !meta.is_empty() {
                    meta.push(',');
                }
                meta.push_str(s);
            }
        };
        if let Some(level) = self.log_level.as_ref().filter(|_| modern) {
            add(&format!("\"{META_LOG_LEVEL}\":\"{level}\""));
        }
        if self.progress.is_some() {
            add(&format!("\"progressToken\":{id}"));
        }
        add(&self.tracing);
        let mut params: Vec<String> = vec![];
        if !self.params.is_empty() {
            params.push(self.params.clone());
        }
        if modern {
            if let Some(s) = state {
                params.push(format!("\"requestState\":{s}"));
            }
            if !self.answers.is_empty() {
                let all: Vec<_> = self
                    .answers
                    .iter()
                    .map(|(k, a)| format!("{}:{}", Json::Str(k.clone()).to_compact(), a.raw()))
                    .collect();
                params.push(format!("\"inputResponses\":{{{}}}", all.join(",")));
            }
        }
        if !meta.is_empty() {
            params.push(format!("\"_meta\":{{{meta}}}"));
        }
        request(id, self.method.name, &params.join(","))
    }
}

/// `params` without its braces.
fn request(id: u64, method: &str, params: &str) -> Vec<u8> {
    format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"{method}\",\"params\":{{{params}}}}}")
        .into_bytes()
}

/// `resources/subscribe` or `resources/unsubscribe`, for a program with sessions.
pub fn subscribe(id: u64, on: bool, uri: &str) -> Vec<u8> {
    let method = if on {
        "resources/subscribe"
    } else {
        "resources/unsubscribe"
    };
    let uri = Json::Str(uri.to_string()).to_compact();
    request(id, method, &format!("\"uri\":{uri}"))
}

/// `subscriptions/listen`, for one without.
pub fn listen(id: u64, client: &Client, honored: &Filter) -> Vec<u8> {
    let params = format!(
        "\"notifications\":{},\"_meta\":{{{}}}",
        honored.to_json(),
        client.meta()
    );
    request(id, LISTEN, &params)
}

pub fn cancelled(id: u64) -> Vec<u8> {
    format!("{{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{{\"requestId\":{id}}}}}")
        .into_bytes()
}

// --- What a program says about itself ---------------------------------------------------------

/// From its answer to `server/discover` or `initialize`.
#[derive(Debug, Clone, PartialEq)]
pub struct Described {
    pub modern: bool,
    capabilities: Json,
    info: Option<Json>,
    instructions: Option<Json>,
}

impl Described {
    /// `None` when it isn't an answer that lets us go on.
    pub fn read(answer: &Message) -> Option<Described> {
        let result = answer.json.get("result")?;
        let of_meta = result.get("_meta").and_then(|m| m.get(META_SERVER));
        let modern = match result.get("supportedVersions") {
            Some(v) => {
                let known = v.as_array()?.iter().any(|v| v.as_str() == Some(VERSION));
                known.then_some(true)?
            }
            None => {
                result.get_str("protocolVersion")?;
                false
            }
        };
        Some(Described {
            modern,
            capabilities: result
                .get("capabilities")
                .cloned()
                .unwrap_or(Json::Obj(vec![])),
            info: of_meta.or(result.get("serverInfo")).cloned(),
            instructions: result.get("instructions").cloned(),
        })
    }

    pub fn name(&self) -> Option<&str> {
        self.info.as_ref()?.get_str("name")
    }

    fn can(&self, what: &str, option: &str) -> bool {
        self.capabilities
            .get(what)
            .and_then(|c| c.get(option))
            .and_then(Json::as_bool)
            == Some(true)
    }

    fn has(&self, what: &str) -> bool {
        self.capabilities.get(what).is_some_and(Json::is_object)
    }

    pub fn allows(&self, method: &Method) -> Result<(), Refusal> {
        match method.needs {
            Some(n) if !self.has(n) => Err(unknown_method()),
            _ => Ok(()),
        }
    }

    /// The part of a filter this program can serve.
    pub fn honored(&self, f: &Filter) -> Filter {
        Filter {
            tools: f.tools && self.can("tools", "listChanged"),
            prompts: f.prompts && self.can("prompts", "listChanged"),
            resources: f.resources && self.can("resources", "listChanged"),
            uris: if self.can("resources", "subscribe") {
                f.uris.clone()
            } else {
                vec![]
            },
        }
    }

    /// The answer to `server/discover`. Only the capabilities whose methods pass are named.
    pub fn discovered(&self, id: &str) -> Vec<u8> {
        let mut caps = vec![];
        for (what, options) in [
            ("tools", &["listChanged"][..]),
            ("resources", &["subscribe", "listChanged"]),
            ("prompts", &["listChanged"]),
            ("completions", &[]),
            ("logging", &[]),
        ] {
            if self.has(what) {
                let on: Vec<_> = options
                    .iter()
                    .filter(|o| self.can(what, o))
                    .map(|o| format!("\"{o}\":true"))
                    .collect();
                caps.push(format!("\"{what}\":{{{}}}", on.join(",")));
            }
        }
        let mut result = format!(
            "\"supportedVersions\":[\"{VERSION}\"],\"capabilities\":{{{}}}",
            caps.join(",")
        );
        if let Some(i) = self.instructions.as_ref().filter(|i| i.as_str().is_some()) {
            result.push_str(&format!(",\"instructions\":{}", i.to_compact()));
        }
        if let Some(i) = self.info.as_ref().filter(|i| i.is_object()) {
            result.push_str(&format!(
                ",\"_meta\":{{\"{META_SERVER}\":{}}}",
                i.to_compact()
            ));
        }
        complete(id, &format!("{},{result}", CACHE))
    }
}

/// "Ask again, and for this caller only": what a caller may use can change at any time.
const CACHE: &str = "\"ttlMs\":0,\"cacheScope\":\"private\"";

/// `fields` without braces.
fn complete(id: &str, fields: &str) -> Vec<u8> {
    let comma = if fields.is_empty() { "" } else { "," };
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"resultType\":\"complete\"{comma}{fields}}}}}"
    )
    .into_bytes()
}

// --- From the program to the caller -----------------------------------------------------------

/// The members of an object without some of them, without braces.
fn without(object: &str, names: &[&str]) -> Result<String, ()> {
    let mut out = String::with_capacity(object.len());
    json::each_member(object, |k, v| {
        if !names.contains(&k) {
            if !out.is_empty() {
                out.push(',');
            }
            out.push_str(&Json::Str(k.to_string()).to_compact());
            out.push(':');
            out.push_str(v);
        }
        Ok(())
    })?;
    Ok(out)
}

/// The program's answer as the caller gets it. `Err`: it isn't one.
pub fn answer(msg: &Message, id: &str, method: &Method, modern: bool) -> Result<Vec<u8>, ()> {
    let text = std::str::from_utf8(&msg.raw).map_err(drop)?;
    let m = json::members(text, &["result", "error"])?;
    let get = |name: &str| m.iter().find(|(n, _)| *n == name).map(|(_, v)| *v);
    if let Some(error) = get("error").filter(|e| *e != "null") {
        let old = json::members(error, &["code"])?;
        let not_found =
            method.name == "resources/read" && old.first().map(|c| c.1) == Some("-32002");
        let rest = without(error, &["code"])?;
        let code = if not_found {
            "-32602"
        } else {
            old.first().map_or("-32603", |c| c.1)
        };
        let comma = if rest.is_empty() { "" } else { "," };
        return Ok(format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"error\":{{\"code\":{code}{comma}{rest}}}}}"
        )
        .into_bytes());
    }
    let result = get("result").ok_or(())?;
    if modern {
        if !result.starts_with('{') {
            return Err(());
        }
        return Ok(format!("{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{result}}}").into_bytes());
    }
    let mut fields = without(result, &["resultType", "ttlMs", "cacheScope"])?;
    if method.cached {
        let comma = if fields.is_empty() { "" } else { "," };
        fields = format!("{CACHE}{comma}{fields}");
    }
    Ok(complete(id, &fields))
}

/// The program's `requestState` in an answer, as JSON, and the answer with `ours` in its place. A caller must not be able
/// to make one up: a program may keep in it what it decided, or the folders it opens.
pub fn exchange_state(answer: &[u8], ours: &str) -> Option<(String, Vec<u8>)> {
    let text = std::str::from_utf8(answer).ok()?;
    let top = json::members(text, &["id", "result"]).ok()?;
    let get = |name: &str| top.iter().find(|(n, _)| *n == name).map(|(_, v)| *v);
    let result = get("result")?;
    let theirs = json::members(result, &["requestState"]).ok()?.first()?.1;
    let rest = without(result, &["requestState"]).ok()?;
    let comma = if rest.is_empty() { "" } else { "," };
    let answer = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{{rest}{comma}\"requestState\":\"{ours}\"}}}}",
        get("id")?
    );
    Some((theirs.to_string(), answer.into_bytes()))
}

/// A question of the program: its method and its parameters, without what this version doesn't have.
pub fn question(msg: &Message) -> Option<String> {
    let text = std::str::from_utf8(&msg.raw).ok()?;
    let m = json::members(text, &["method", "params"]).ok()?;
    let get = |name: &str| m.iter().find(|(n, _)| *n == name).map(|(_, v)| *v);
    let params = without(
        get("params").unwrap_or("{}"),
        &["_meta", "elicitationId", "task"],
    )
    .ok()?;
    Some(format!(
        "{{\"method\":{},\"params\":{{{params}}}}}",
        get("method")?
    ))
}

/// "Input required", with `questions` by key. The state is ours, and an opaque word to the caller.
pub fn input_required(id: &str, questions: &[(String, String)], state: &str) -> Vec<u8> {
    let all: Vec<_> = questions
        .iter()
        .map(|(k, q)| format!("\"{k}\":{q}"))
        .collect();
    format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"resultType\":\"input_required\",\"inputRequests\":{{{}}},\"requestState\":\"{state}\"}}}}",
        all.join(",")
    )
    .into_bytes()
}

/// A progress notification under the caller's own token.
pub fn progress(msg: &Message, token: &str) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(&msg.raw).ok()?;
    let m = json::members(text, &["params"]).ok()?;
    let rest = without(m.first()?.1, &["progressToken"]).ok()?;
    let comma = if rest.is_empty() { "" } else { "," };
    Some(
        format!("{{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{{\"progressToken\":{token}{comma}{rest}}}}}")
            .into_bytes(),
    )
}

impl Filter {
    fn to_json(&self) -> String {
        let mut all = vec![];
        for (on, name) in [
            (self.tools, "toolsListChanged"),
            (self.prompts, "promptsListChanged"),
            (self.resources, "resourcesListChanged"),
        ] {
            if on {
                all.push(format!("\"{name}\":true"));
            }
        }
        if !self.uris.is_empty() {
            let uris = Json::Arr(self.uris.iter().cloned().map(Json::Str).collect());
            all.push(format!("\"resourceSubscriptions\":{}", uris.to_compact()));
        }
        format!("{{{}}}", all.join(","))
    }

    /// Whether somebody who asked for this hears of `method` (about `uri`).
    pub fn wants(&self, method: &str, uri: Option<&str>) -> bool {
        match method {
            "notifications/tools/list_changed" => self.tools,
            "notifications/prompts/list_changed" => self.prompts,
            "notifications/resources/list_changed" => self.resources,
            "notifications/resources/updated" => {
                uri.is_some_and(|u| self.uris.iter().any(|k| k == u))
            }
            _ => false,
        }
    }

    /// The first message of a subscription.
    pub fn acknowledged(&self, id: &str) -> Vec<u8> {
        news(
            "notifications/subscriptions/acknowledged",
            id,
            &format!("\"notifications\":{}", self.to_json()),
        )
    }
}

fn news(method: &str, id: &str, params: &str) -> Vec<u8> {
    let comma = if params.is_empty() { "" } else { "," };
    format!(
        "{{\"jsonrpc\":\"2.0\",\"method\":\"{method}\",\"params\":{{\"_meta\":{{\"{META_SUBSCRIPTION}\":{id}}}{comma}{params}}}}}"
    )
    .into_bytes()
}

/// A change the program told of, for one subscription. `method` is one that [`Filter::wants`].
pub fn changed(method: &str, id: &str, uri: Option<&str>) -> Vec<u8> {
    let uri = uri.map(|u| format!("\"uri\":{}", Json::Str(u.to_string()).to_compact()));
    news(method, id, &uri.unwrap_or_default())
}

/// The end of a subscription that we end.
pub fn unsubscribed(id: &str) -> Vec<u8> {
    complete(id, &format!("\"_meta\":{{\"{META_SUBSCRIPTION}\":{id}}}"))
}

/// The subscription of the program that a notification belongs to, as JSON.
pub fn subscription(msg: &Message) -> Option<String> {
    key(msg.json.get("params")?.get("_meta")?.get(META_SUBSCRIPTION))
}
