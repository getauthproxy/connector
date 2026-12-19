//! Runs the shared `authproxy-tunnel.v1` vectors (`vectors/*.json`, format in
//! `vectors/README.md`) against the Rust port. Mirrors the TypeScript runner
//! (`packages/tunnel-protocol/test/runner.ts` and `vectors.test.ts`). Only `role: "connector"`
//! scenarios run: the relay engine is not ported. Feature `ws` (ADR-052 §3.1) is covered the same
//! way: its frames, tables and header vectors, and every connector `ws-` scenario.
//!
//! `cargo test --test vectors -- --nocapture` prints how many vectors each file ran.

use authproxy_connector::json::{self, Json};
use authproxy_connector::protocol::{
    clamp_windows, close_action, conn_window_for, decode_frame_with, decode_request_head,
    decode_response_head, decode_ws_accept_head, encode_data, encode_goaway, encode_head,
    encode_open, encode_reset, encode_window, encode_ws_accept, encode_ws_close, encode_ws_message,
    encode_ws_open, format_notice, frame_type, is_keepalive_token, is_sendable_ws_close_code,
    parse_notice, reset_code_info, sanitize_terminal_text, strip_relay_request_headers,
    strip_request_headers, strip_response_headers, strip_websocket_handshake_headers, timeouts,
    CloseAction, ConnectorSession, Event, Frame, HeadFailure, Header, HelloFields, RelayError,
    RequestHead, ResponseHead, SendHeadError, StreamState, CLOSE_CODES, CONNECT_ERRORS,
    EXTENSION_TYPE_MIN, FEATURE_WS, FLAG_WS_BINARY, FLAG_WS_MORE, FRAME_HEADER_SIZE,
    KEEPALIVE_PREFIX, KEEPALIVE_REPLY_PREFIX, KEEPALIVE_TOKEN_PATTERN, MAX_HANDSHAKE_PAYLOAD,
    MAX_HEAD, MAX_HEADERS, MAX_HEADER_NAME, MAX_HEADER_VALUE, MAX_MESSAGE, MAX_METHOD,
    MAX_NOTICE_PAYLOAD, MAX_PAYLOAD, MAX_REASON_BYTES, MAX_STATUS, MAX_STREAM_ID, MAX_TARGET,
    MAX_WINDOW, MAX_WS_CLOSE_REASON, MAX_WS_MESSAGE, MIN_STATUS, MIN_WINDOW, PROTOCOL_VERSION,
    RESERVED_TYPES, RESET_CODES, STREAM_WINDOW, SUBPROTOCOL, TIER_FREE, TIER_PRO, WS_ACCEPT_STATUS,
    WS_CLOSE_CODES,
};
use std::collections::BTreeSet;
use std::path::Path;

// ---- helpers --------------------------------------------------------------------------------

fn load(file: &str) -> Json {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("vectors")
        .join(file);
    let text =
        std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    json::parse(&text).unwrap_or_else(|()| panic!("{file} is not valid JSON"))
}

fn list<'a>(doc: &'a Json, key: &str) -> &'a [Json] {
    doc.get(key)
        .and_then(Json::as_array)
        .unwrap_or_else(|| panic!("no `{key}` array"))
}

fn name_of(v: &Json) -> String {
    v.get_str("name").unwrap_or("?").to_string()
}

/// A JSON number as u64 (vectors only use non-negative integers).
fn u(j: &Json) -> u64 {
    j.as_f64()
        .filter(|f| *f >= 0.0 && f.fract() == 0.0)
        .unwrap_or_else(|| panic!("not a non-negative integer: {}", j.to_compact())) as u64
}

fn field(j: &Json, key: &str) -> u64 {
    u(j.get(key)
        .unwrap_or_else(|| panic!("missing `{key}` in {}", j.to_compact())))
}

fn num(n: impl Into<u64>) -> Json {
    Json::Num(n.into().to_string())
}

fn s(text: &str) -> Json {
    Json::Str(text.to_string())
}

fn obj(pairs: Vec<(&str, Json)>) -> Json {
    Json::Obj(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn hex_decode(hex: &str) -> Vec<u8> {
    assert!(hex.len() % 2 == 0, "odd hex length");
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("invalid hex"))
        .collect()
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A byte spec: a hex string, or an array of hex strings and `{"fill": [byte, count]}`.
fn bytes_of(spec: &Json) -> Vec<u8> {
    match spec {
        Json::Str(hex) => hex_decode(hex),
        Json::Arr(parts) => {
            let mut out = Vec::new();
            for p in parts {
                match p {
                    Json::Str(hex) => out.extend(hex_decode(hex)),
                    _ => out.extend(fill(p.get("fill").expect("fill part"))),
                }
            }
            out
        }
        _ => panic!("bad byte spec {}", spec.to_compact()),
    }
}

fn fill(f: &Json) -> Vec<u8> {
    let a = f.as_array().expect("fill array");
    vec![u(&a[0]) as u8; u(&a[1]) as usize]
}

/// A byte string: each code point U+0000–U+00FF is one byte.
fn byte_str(text: &str) -> Vec<u8> {
    text.chars()
        .map(|c| u8::try_from(u32::from(c)).expect("byte string char above U+00FF"))
        .collect()
}

fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| b as char).collect()
}

fn headers_from(j: &Json) -> Vec<Header> {
    j.as_array()
        .expect("header list")
        .iter()
        .map(|pair| {
            let p = pair.as_array().expect("header pair");
            (
                byte_str(p[0].as_str().expect("name")),
                byte_str(p[1].as_str().expect("value")),
            )
        })
        .collect()
}

fn headers_json(headers: &[Header]) -> Json {
    Json::Arr(
        headers
            .iter()
            .map(|(n, v)| Json::Arr(vec![s(&latin1(n)), s(&latin1(v))]))
            .collect(),
    )
}

/// Semantic equality: numbers by value, objects as unordered maps (vitest `toEqual`).
fn json_eq(a: &Json, b: &Json) -> bool {
    match (a, b) {
        (Json::Num(x), Json::Num(y)) => x.parse::<f64>().ok() == y.parse::<f64>().ok(),
        (Json::Arr(x), Json::Arr(y)) => {
            x.len() == y.len() && x.iter().zip(y).all(|(p, q)| json_eq(p, q))
        }
        (Json::Obj(x), Json::Obj(y)) => {
            let last = |o: &[(String, Json)], k: &str| {
                o.iter()
                    .rev()
                    .find(|(kk, _)| kk == k)
                    .map(|(_, v)| v.clone())
            };
            let kx: BTreeSet<&str> = x.iter().map(|(k, _)| k.as_str()).collect();
            let ky: BTreeSet<&str> = y.iter().map(|(k, _)| k.as_str()).collect();
            kx == ky
                && kx.iter().all(|k| match (last(x, k), last(y, k)) {
                    (Some(p), Some(q)) => json_eq(&p, &q),
                    _ => false,
                })
        }
        _ => a == b,
    }
}

#[derive(Default)]
struct Fails(Vec<String>);

impl Fails {
    fn check(&mut self, ok: bool, msg: impl FnOnce() -> String) -> bool {
        if !ok {
            self.0.push(msg());
        }
        ok
    }

    fn finish(self, what: &str) {
        assert!(
            self.0.is_empty(),
            "{} {what} failure(s):\n{}",
            self.0.len(),
            self.0.join("\n")
        );
    }
}

// ---- frames.json ----------------------------------------------------------------------------

fn frame_view(f: &Frame<'_>, want: &Json) -> Json {
    match f {
        Frame::Hello(h) => {
            let mut hello = vec![
                ("v", num(h.v)),
                ("cli", s(&h.cli)),
                ("os", s(&h.os)),
                (
                    "features",
                    Json::Arr(h.features.iter().map(|x| s(x)).collect()),
                ),
            ];
            if let Some(w) = h.window {
                hello.push(("window", num(w)));
            }
            if let Some(w) = h.conn_window {
                hello.push(("connWindow", num(w)));
            }
            if let Some(k) = &h.keepalive {
                hello.push(("keepalive", s(k)));
            }
            obj(vec![("type", s("hello")), ("hello", obj(hello))])
        }
        Frame::Welcome(w) => {
            let mut welcome = vec![
                ("connectorId", s(&w.connector_id)),
                ("siteUrl", s(&w.site_url)),
                ("maxStreams", num(w.max_streams)),
                ("window", num(w.window)),
                ("connWindow", num(w.conn_window)),
                ("maxFrame", num(w.max_frame)),
                ("pingSeconds", num(w.ping_seconds)),
                ("maxFramesPerSec", num(w.max_frames_per_sec)),
                (
                    "features",
                    Json::Arr(w.features.iter().map(|x| s(x)).collect()),
                ),
            ];
            if w.deprecated {
                welcome.push(("deprecated", Json::Bool(true)));
            }
            if let Some(v) = &w.latest_version {
                welcome.push(("latestVersion", s(v)));
            }
            if let Some(v) = &w.minimum_version {
                welcome.push(("minimumVersion", s(v)));
            }
            obj(vec![("type", s("welcome")), ("welcome", obj(welcome))])
        }
        Frame::GoAway {
            last_stream_id,
            code,
            message,
        } => obj(vec![
            ("type", s("goaway")),
            ("lastStreamId", num(*last_stream_id)),
            ("code", num(*code)),
            ("message", s(message)),
        ]),
        Frame::Notice(json) => obj(vec![("type", s("notice")), ("json", json.clone())]),
        Frame::Open { stream, end, .. } => obj(vec![
            ("type", s("open")),
            ("stream", num(*stream)),
            ("end", Json::Bool(*end)),
        ]),
        Frame::Head { stream, end, .. } => obj(vec![
            ("type", s("head")),
            ("stream", num(*stream)),
            ("end", Json::Bool(*end)),
        ]),
        Frame::Data { stream, end, data } => {
            let body = if want.get("dataHex").is_some() {
                ("dataHex", s(&hex_encode(data)))
            } else {
                ("dataLen", num(data.len() as u64))
            };
            obj(vec![
                ("type", s("data")),
                ("stream", num(*stream)),
                ("end", Json::Bool(*end)),
                body,
            ])
        }
        Frame::Reset {
            stream,
            code,
            message,
        } => obj(vec![
            ("type", s("reset")),
            ("stream", num(*stream)),
            ("code", num(*code)),
            ("message", s(message)),
        ]),
        Frame::Window { stream, increment } => obj(vec![
            ("type", s("window")),
            ("stream", num(*stream)),
            ("increment", num(*increment)),
        ]),
        Frame::WsOpen { stream, .. } => obj(vec![("type", s("ws_open")), ("stream", num(*stream))]),
        Frame::WsAccept { stream, .. } => {
            obj(vec![("type", s("ws_accept")), ("stream", num(*stream))])
        }
        Frame::WsMessage {
            stream,
            binary,
            more,
            data,
        } => {
            let body = if want.get("dataHex").is_some() {
                ("dataHex", s(&hex_encode(data)))
            } else {
                ("dataLen", num(data.len() as u64))
            };
            obj(vec![
                ("type", s("ws_message")),
                ("stream", num(*stream)),
                ("binary", Json::Bool(*binary)),
                ("more", Json::Bool(*more)),
                body,
            ])
        }
        Frame::WsClose {
            stream,
            code,
            reason,
        } => obj(vec![
            ("type", s("ws_close")),
            ("stream", num(*stream)),
            ("code", num(*code)),
            ("reason", s(reason)),
        ]),
        Frame::Extension { .. } => obj(vec![("type", s("extension"))]),
    }
}

fn request_head_view(h: &RequestHead) -> Json {
    obj(vec![
        ("method", s(&h.method)),
        ("target", s(&h.target)),
        ("headers", headers_json(&h.headers)),
    ])
}

fn response_head_view(h: &ResponseHead) -> Json {
    obj(vec![
        ("status", num(h.status)),
        ("headers", headers_json(&h.headers)),
    ])
}

#[test]
fn frames_json() {
    let doc = load("frames.json");
    let vectors = list(&doc, "vectors");
    let mut fails = Fails::default();
    let mut seen_types = BTreeSet::new();
    for v in vectors {
        let name = name_of(v);
        let bytes = bytes_of(v.get("hex").expect("hex"));
        if bytes.len() >= FRAME_HEADER_SIZE && bytes.len() <= MAX_MESSAGE {
            seen_types.insert(bytes[0]);
        }
        let want = v.get("expect").expect("expect");
        let ws = v.get("ws").and_then(Json::as_bool) == Some(true);
        let decoded = decode_frame_with(&bytes, ws);
        if let Some(close) = want.get("close") {
            let got = decoded.as_ref().err().map(|e| u64::from(e.close));
            fails.check(got == Some(u(close)), || {
                format!("{name}: want close {}, got {decoded:?}", u(close))
            });
            continue;
        }
        let f = match decoded {
            Ok(f) => f,
            Err(e) => {
                fails.check(false, || format!("{name}: want a frame, got {e}"));
                continue;
            }
        };
        if want.get("ignored").and_then(Json::as_bool) == Some(true) {
            fails.check(matches!(f, Frame::Extension { .. }), || {
                format!("{name}: want an ignored extension, got {f:?}")
            });
            continue;
        }
        let wf = want.get("frame").expect("frame");
        let view = frame_view(&f, wf);
        fails.check(json_eq(&view, wf), || {
            format!(
                "{name}: frame\n  want {}\n  got  {}",
                wf.to_compact(),
                view.to_compact()
            )
        });
        if let Frame::WsAccept { head, .. } = &f {
            match (
                want.get("wsAcceptError").and_then(Json::as_str),
                decode_ws_accept_head(head),
            ) {
                (Some(kind), Err(e)) => {
                    fails.check(e.kind.as_str() == kind, || {
                        format!("{name}: want WS_ACCEPT head error {kind}, got {e}")
                    });
                }
                (None, Ok(protocol)) => {
                    let got = obj(vec![(
                        "protocol",
                        protocol.as_deref().map_or(Json::Null, s),
                    )]);
                    let wa = want.get("wsAccept").expect("wsAccept");
                    fails.check(json_eq(&got, wa), || {
                        format!(
                            "{name}: WS_ACCEPT head\n  want {}\n  got  {}",
                            wa.to_compact(),
                            got.to_compact()
                        )
                    });
                }
                (w, got) => {
                    fails.check(false, || {
                        format!("{name}: WS_ACCEPT head want {w:?}, got {got:?}")
                    });
                }
            }
        }
        let head: Option<Result<Json, HeadFailure>> = match &f {
            Frame::Open { head, .. } | Frame::WsOpen { head, .. } => {
                Some(decode_request_head(head).map(|h| request_head_view(&h)))
            }
            Frame::Head { head, .. } => {
                Some(decode_response_head(head).map(|h| response_head_view(&h)))
            }
            _ => None,
        };
        if let Some(head) = head {
            match (want.get("headError").and_then(Json::as_str), &head) {
                (Some(kind), Err(e)) => {
                    fails.check(e.kind.as_str() == kind, || {
                        format!("{name}: want head error {kind}, got {e}")
                    });
                }
                (None, Ok(h)) => {
                    let wh = want.get("head").expect("head");
                    fails.check(json_eq(h, wh), || {
                        format!(
                            "{name}: head\n  want {}\n  got  {}",
                            wh.to_compact(),
                            h.to_compact()
                        )
                    });
                }
                (w, got) => {
                    fails.check(false, || format!("{name}: head want {w:?}, got {got:?}"));
                }
            }
        }
        // Non-JSON frames re-encode to the same bytes (the encoding is canonical).
        let again = match &f {
            Frame::Open { stream, end, head } => Some(encode_open(*stream, head, *end)),
            Frame::Head { stream, end, head } => Some(encode_head(*stream, head, *end)),
            Frame::Data { stream, end, data } => Some(encode_data(*stream, data, *end)),
            Frame::Reset {
                stream,
                code,
                message,
            } => Some(encode_reset(*stream, *code, message)),
            Frame::Window { stream, increment } => Some(encode_window(*stream, *increment)),
            Frame::GoAway {
                last_stream_id,
                code,
                message,
            } => Some(encode_goaway(*last_stream_id, *code, message)),
            Frame::WsOpen { stream, head } => Some(encode_ws_open(*stream, head)),
            Frame::WsAccept { stream, head } => Some(encode_ws_accept(*stream, head)),
            Frame::WsMessage {
                stream,
                binary,
                more,
                data,
            } => Some(encode_ws_message(*stream, data, *binary, *more)),
            Frame::WsClose {
                stream,
                code,
                reason,
            } => Some(encode_ws_close(*stream, *code, reason)),
            _ => None,
        };
        if let Some(again) = again {
            let again = again.map(|b| hex_encode(&b));
            fails.check(again.as_deref() == Ok(hex_encode(&bytes).as_str()), || {
                format!("{name}: re-encode differs: {again:?}")
            });
        }
    }
    // Covers every type byte: known, reserved, unknown and extension.
    for (n, t) in frame_type::ALL {
        fails.check(seen_types.contains(&t), || format!("no vector for {n}"));
    }
    for t in [0x00, 0x05, 0x15, 0x30, 0x33, 0x7f, 0x80, 0xff] {
        fails.check(seen_types.contains(&t), || {
            format!("no vector for type {t:#04x}")
        });
    }
    println!("frames.json: {} vectors", vectors.len());
    assert!(!vectors.is_empty());
    fails.finish("frames.json");
}

// ---- headers.json, notice.json, sanitize.json, clamp.json -----------------------------------

#[test]
fn headers_json_vectors() {
    let doc = load("headers.json");
    let vectors = list(&doc, "vectors");
    let mut fails = Fails::default();
    let mut counts = [0usize; 4];
    for v in vectors {
        let name = name_of(v);
        let input = headers_from(v.get("in").expect("in"));
        let want = headers_from(v.get("out").expect("out"));
        let got = match v.get_str("fn") {
            Some("response") => {
                counts[0] += 1;
                strip_response_headers(&input)
            }
            Some("request") => {
                counts[1] += 1;
                strip_request_headers(&input)
            }
            Some("relay") => {
                counts[2] += 1;
                strip_relay_request_headers(&input)
            }
            Some("ws") => {
                counts[3] += 1;
                strip_websocket_handshake_headers(&input)
            }
            other => panic!("{name}: unknown fn {other:?}"),
        };
        fails.check(got == want, || {
            format!(
                "{name}: want {}, got {}",
                headers_json(&want).to_compact(),
                headers_json(&got).to_compact()
            )
        });
    }
    println!(
        "headers.json: {} vectors (response {}, request {}, relay {}, ws {})",
        vectors.len(),
        counts[0],
        counts[1],
        counts[2],
        counts[3]
    );
    assert!(!vectors.is_empty());
    fails.finish("headers.json");
}

#[test]
fn notice_json() {
    let doc = load("notice.json");
    let vectors = list(&doc, "vectors");
    let mut fails = Fails::default();
    for v in vectors {
        let name = name_of(v);
        let got = parse_notice(v.get("json").expect("json")).map(|n| format_notice(&n));
        let want = v.get("line").and_then(Json::as_str).map(str::to_string);
        fails.check(got == want, || {
            format!("{name}: want {want:?}, got {got:?}")
        });
    }
    println!("notice.json: {} vectors", vectors.len());
    assert!(!vectors.is_empty());
    fails.finish("notice.json");
}

/// Unicode categories Cc, Cf, Co, Cs, Zl and Zp (Unicode 16), written out independently of the
/// library's table. Cs can't occur in a Rust `char`.
fn in_forbidden_category(c: char) -> bool {
    let cp = u32::from(c);
    let cc = cp <= 0x1f || (0x7f..=0x9f).contains(&cp);
    let cf = [
        0x00ad..=0x00ad,
        0x0600..=0x0605,
        0x061c..=0x061c,
        0x06dd..=0x06dd,
        0x070f..=0x070f,
        0x0890..=0x0891,
        0x08e2..=0x08e2,
        0x180e..=0x180e,
        0x200b..=0x200f,
        0x202a..=0x202e,
        0x2060..=0x2064,
        0x2066..=0x206f,
        0xfeff..=0xfeff,
        0xfff9..=0xfffb,
        0x110bd..=0x110bd,
        0x110cd..=0x110cd,
        0x13430..=0x1343f,
        0x1bca0..=0x1bca3,
        0x1d173..=0x1d17a,
        0xe0001..=0xe0001,
        0xe0020..=0xe007f,
    ]
    .iter()
    .any(|r| r.contains(&cp));
    let co = (0xe000..=0xf8ff).contains(&cp)
        || (0xf0000..=0xffffd).contains(&cp)
        || (0x100000..=0x10fffd).contains(&cp);
    let zl_zp = cp == 0x2028 || cp == 0x2029;
    cc || cf || co || zl_zp
}

#[test]
fn sanitize_json() {
    let doc = load("sanitize.json");
    let vectors = list(&doc, "vectors");
    let mut fails = Fails::default();
    for v in vectors {
        let name = name_of(v);
        let input = v.get_str("in").expect("in");
        let want = v.get_str("out").expect("out");
        let got = sanitize_terminal_text(input);
        fails.check(got == want, || {
            format!("{name}: want {want:?}, got {got:?}")
        });
        // Idempotent, and nothing printable-unsafe is left (the contract).
        fails.check(sanitize_terminal_text(want) == want, || {
            format!("{name}: not idempotent")
        });
        fails.check(!want.chars().any(in_forbidden_category), || {
            format!("{name}: expected output keeps a forbidden code point")
        });
        fails.check(!got.chars().any(in_forbidden_category), || {
            format!("{name}: output keeps a forbidden code point")
        });
    }
    // The invariant over every code point, and over escape-heavy mixes.
    let all: String = (0u32..=0x10_ffff).filter_map(char::from_u32).collect();
    let out = sanitize_terminal_text(&all);
    fails.check(!out.chars().any(in_forbidden_category), || {
        "all code points: a forbidden code point is left".into()
    });
    for c in (0u32..0x100).filter_map(char::from_u32) {
        let mix = format!("a\u{1b}{c}b\u{9b}{c}c\u{1b}]{c}\u{7}d");
        let out = sanitize_terminal_text(&mix);
        fails.check(!out.chars().any(in_forbidden_category), || {
            format!("mix {c:?}: forbidden code point left in {out:?}")
        });
    }
    println!("sanitize.json: {} vectors", vectors.len());
    assert!(!vectors.is_empty());
    fails.finish("sanitize.json");
}

#[test]
fn clamp_json() {
    let doc = load("clamp.json");
    let vectors = list(&doc, "vectors");
    let mut fails = Fails::default();
    for v in vectors {
        let name = name_of(v);
        let hello = v.get("hello").expect("hello");
        let opt = |k: &str| hello.get(k).map(|j| u(j) as u32);
        let got = clamp_windows(
            opt("window"),
            opt("connWindow"),
            field(v, "maxStreams") as u32,
        );
        let want = v.get("expect").expect("expect");
        let ok =
            got.window == field(want, "window") && got.conn_window == field(want, "connWindow");
        fails.check(ok, || {
            format!("{name}: want {}, got {got:?}", want.to_compact())
        });
    }
    println!("clamp.json: {} vectors", vectors.len());
    assert!(!vectors.is_empty());
    fails.finish("clamp.json");
}

// ---- tables.json ----------------------------------------------------------------------------

#[test]
fn tables_json() {
    let t = load("tables.json");
    let mut fails = Fails::default();
    let checks = std::cell::Cell::new(0usize);
    let eq = |fails: &mut Fails, what: &str, got: u64, want: Option<&Json>| {
        checks.set(checks.get() + 1);
        let want = want.map(u);
        fails.check(want == Some(got), || {
            format!("{what}: table {want:?}, code {got}")
        });
    };

    fails.check(t.get_str("subprotocol") == Some(SUBPROTOCOL), || {
        "subprotocol".into()
    });
    eq(
        &mut fails,
        "version",
        u64::from(PROTOCOL_VERSION),
        t.get("version"),
    );

    let types = t
        .get("frameTypes")
        .and_then(Json::as_object)
        .expect("frameTypes");
    fails.check(types.len() == frame_type::ALL.len(), || {
        "frameTypes count".into()
    });
    for (n, ty) in frame_type::ALL {
        eq(
            &mut fails,
            n,
            u64::from(ty),
            t.get("frameTypes").and_then(|f| f.get(n)),
        );
    }
    eq(
        &mut fails,
        "extensionTypeMin",
        u64::from(EXTENSION_TYPE_MIN),
        t.get("extensionTypeMin"),
    );
    let reserved: Vec<u64> = list(&t, "reservedTypes").iter().map(u).collect();
    fails.check(
        reserved
            == RESERVED_TYPES
                .iter()
                .map(|&b| u64::from(b))
                .collect::<Vec<_>>(),
        || "reservedTypes".into(),
    );

    // ADR-052 §3.1: feature `ws`.
    let ws = t.get("ws").expect("ws");
    fails.check(ws.get_str("feature") == Some(FEATURE_WS), || {
        "ws.feature".into()
    });
    let ws_types: Vec<u64> = list(ws, "frameTypes").iter().map(u).collect();
    fails.check(
        ws_types
            == frame_type::WS
                .iter()
                .map(|&b| u64::from(b))
                .collect::<Vec<_>>(),
        || "ws.frameTypes".into(),
    );
    let flags = ws.get("flags").expect("ws.flags");
    eq(
        &mut fails,
        "ws.flags.binary",
        u64::from(FLAG_WS_BINARY),
        flags.get("binary"),
    );
    eq(
        &mut fails,
        "ws.flags.more",
        u64::from(FLAG_WS_MORE),
        flags.get("more"),
    );
    eq(
        &mut fails,
        "ws.acceptStatus",
        u64::from(WS_ACCEPT_STATUS),
        ws.get("acceptStatus"),
    );
    eq(
        &mut fails,
        "ws.maxMessage",
        MAX_WS_MESSAGE as u64,
        ws.get("maxMessage"),
    );
    eq(
        &mut fails,
        "ws.maxCloseReasonBytes",
        MAX_WS_CLOSE_REASON as u64,
        ws.get("maxCloseReasonBytes"),
    );
    fails.check(
        ws.get_str("keepaliveTokenPattern") == Some(KEEPALIVE_TOKEN_PATTERN),
        || "ws.keepaliveTokenPattern".into(),
    );
    fails.check(
        ws.get_str("keepalivePrefix") == Some(KEEPALIVE_PREFIX)
            && ws.get_str("keepaliveReplyPrefix") == Some(KEEPALIVE_REPLY_PREFIX),
        || "ws keepalive prefixes".into(),
    );
    eq(
        &mut fails,
        "ws.lifetimeSeconds",
        timeouts::WS_LIFETIME_SECONDS,
        ws.get("lifetimeSeconds"),
    );
    eq(
        &mut fails,
        "ws.idleSeconds",
        timeouts::WS_IDLE_SECONDS,
        ws.get("idleSeconds"),
    );
    let ws_codes = ws
        .get("closeCodes")
        .and_then(Json::as_object)
        .expect("ws.closeCodes");
    let keys: Vec<&str> = ws_codes.iter().map(|(k, _)| k.as_str()).collect();
    let ours: Vec<&str> = WS_CLOSE_CODES.iter().map(|(n, _)| *n).collect();
    fails.check(keys == ours, || {
        format!("ws.closeCodes keys {keys:?} vs {ours:?}")
    });
    for (n, code) in WS_CLOSE_CODES {
        eq(
            &mut fails,
            n,
            u64::from(code),
            ws.get("closeCodes").and_then(|c| c.get(n)),
        );
    }
    // "1000-1003, 1007-1014, 3000-4999", checked over every u16.
    let ranges: Vec<(u16, u16)> = ws
        .get_str("sendableCloseCodes")
        .expect("ws.sendableCloseCodes")
        .split(',')
        .map(|r| {
            let (a, b) = r.trim().split_once('-').expect("range");
            (a.parse().expect("code"), b.parse().expect("code"))
        })
        .collect();
    for code in 0..=u16::MAX {
        let listed = ranges.iter().any(|(a, b)| (*a..=*b).contains(&code));
        if listed != is_sendable_ws_close_code(code) {
            fails.check(false, || format!("ws close code {code} sendable mismatch"));
        }
    }
    // The pattern, against the implementation.
    for (token, ok) in [
        ("AAAAAAAAAAAAAAAAAAAAAA", true),
        ("abcdefghijklmnopqrs-_9", true),
        ("AAAAAAAAAAAAAAAAAAAAA", false),
        ("AAAAAAAAAAAAAAAAAAAAAAA", false),
        ("AAAAAAAAAAAAAAAAAAAAA+", false),
        ("AAAAAAAAAAAAAAAAAAAAA=", false),
    ] {
        fails.check(is_keepalive_token(token) == ok, || {
            format!("keepalive token {token:?}")
        });
    }

    let limits = t.get("limits").expect("limits");
    let ours: [(&str, u64); 18] = [
        ("frameHeader", FRAME_HEADER_SIZE as u64),
        ("maxPayload", MAX_PAYLOAD as u64),
        ("maxMessage", MAX_MESSAGE as u64),
        ("maxHandshakePayload", MAX_HANDSHAKE_PAYLOAD as u64),
        ("maxNoticePayload", MAX_NOTICE_PAYLOAD as u64),
        ("maxReasonBytes", MAX_REASON_BYTES as u64),
        ("maxHead", MAX_HEAD as u64),
        ("maxHeaders", MAX_HEADERS as u64),
        ("maxHeaderName", MAX_HEADER_NAME as u64),
        ("maxHeaderValue", MAX_HEADER_VALUE as u64),
        ("maxTarget", MAX_TARGET as u64),
        ("maxMethod", MAX_METHOD as u64),
        ("minStatus", u64::from(MIN_STATUS)),
        ("maxStatus", u64::from(MAX_STATUS)),
        ("streamWindow", u64::from(STREAM_WINDOW)),
        ("minWindow", u64::from(MIN_WINDOW)),
        ("maxWindow", u64::from(MAX_WINDOW)),
        ("maxStreamId", u64::from(MAX_STREAM_ID)),
    ];
    fails.check(
        limits.as_object().map(<[_]>::len) == Some(ours.len()),
        || "limits: key count differs".into(),
    );
    for (k, v) in ours {
        eq(&mut fails, k, v, limits.get(k));
    }

    for (tier, l) in [("free", TIER_FREE), ("pro", TIER_PRO)] {
        let tl = t.get("tiers").and_then(|x| x.get(tier)).expect("tier");
        eq(
            &mut fails,
            tier,
            u64::from(l.max_streams),
            tl.get("maxStreams"),
        );
        eq(
            &mut fails,
            tier,
            conn_window_for(l.max_streams),
            tl.get("connWindow"),
        );
        eq(
            &mut fails,
            tier,
            u64::from(l.max_frames_per_sec),
            tl.get("maxFramesPerSec"),
        );
        eq(
            &mut fails,
            tier,
            u64::from(l.stream_lifetime_seconds),
            tl.get("streamLifetimeSeconds"),
        );
    }

    let resets = t
        .get("resetCodes")
        .and_then(Json::as_object)
        .expect("resetCodes");
    let keys: Vec<String> = resets.iter().map(|(k, _)| k.clone()).collect();
    let ours: Vec<String> = RESET_CODES.iter().map(|r| r.code.to_string()).collect();
    fails.check(keys == ours, || {
        format!("resetCodes keys {keys:?} vs {ours:?}")
    });
    for (code, row) in resets {
        checks.set(checks.get() + 1);
        let info = code.parse::<u16>().ok().and_then(reset_code_info);
        let ok = info.is_some_and(|i| {
            row.get_str("name") == Some(i.name)
                && match (row.get("relayError"), i.relay_error) {
                    (Some(Json::Null), None) => true,
                    (Some(Json::Str(e)), Some(r)) => e == r.as_str(),
                    _ => false,
                }
        });
        fails.check(ok, || {
            format!("resetCodes {code}: {} vs {info:?}", row.to_compact())
        });
    }

    let relay = t
        .get("relayErrors")
        .and_then(Json::as_object)
        .expect("relayErrors");
    fails.check(relay.len() == RelayError::ALL.len(), || {
        "relayErrors count".into()
    });
    for e in RelayError::ALL {
        let row = t.get("relayErrors").and_then(|r| r.get(e.as_str()));
        eq(
            &mut fails,
            e.as_str(),
            u64::from(e.status()),
            row.and_then(|r| r.get("status")),
        );
        let retry = row.and_then(|r| r.get("retryAfter")).map(u);
        fails.check(retry == e.retry_after().map(u64::from), || {
            format!("relayErrors {}: retryAfter", e.as_str())
        });
    }

    let closes = t
        .get("closeCodes")
        .and_then(Json::as_object)
        .expect("closeCodes");
    let keys: Vec<String> = closes.iter().map(|(k, _)| k.clone()).collect();
    let ours: Vec<String> = CLOSE_CODES.iter().map(|(c, _, _)| c.to_string()).collect();
    fails.check(keys == ours, || {
        format!("closeCodes keys {keys:?} vs {ours:?}")
    });
    for (code, row) in closes {
        checks.set(checks.get() + 1);
        let ours = CLOSE_CODES.iter().find(|(c, _, _)| c.to_string() == *code);
        let ok = ours.is_some_and(|(c, n, a)| {
            row.get_str("name") == Some(*n)
                && row.get_str("cli") == Some(a.as_str())
                && close_action(*c) == *a
        });
        fails.check(ok, || {
            format!("closeCodes {code}: {} vs {ours:?}", row.to_compact())
        });
    }
    for unknown in [999, 1002, 1005, 1013, 3000, 4001, 4009, 4012, 4999] {
        fails.check(close_action(unknown) == CloseAction::Reconnect, || {
            format!("close {unknown} must reconnect")
        });
    }

    let goaway = t.get("goAwayCodes").expect("goAwayCodes");
    eq(&mut fails, "goaway NORMAL", 0, goaway.get("NORMAL"));
    eq(&mut fails, "goaway DRAINING", 1, goaway.get("DRAINING"));

    let connect = t
        .get("connectErrors")
        .and_then(Json::as_object)
        .expect("connectErrors");
    fails.check(connect.len() == CONNECT_ERRORS.len(), || {
        "connectErrors count".into()
    });
    for (status, meaning, action) in CONNECT_ERRORS {
        checks.set(checks.get() + 1);
        let row = t
            .get("connectErrors")
            .and_then(|c| c.get(&status.to_string()));
        let ok = row.is_some_and(|r| {
            r.get_str("meaning") == Some(meaning) && r.get_str("cli") == Some(action.as_str())
        });
        fails.check(ok, || format!("connectErrors {status}"));
    }

    println!("tables.json: {} table entries checked", checks.get());
    fails.finish("tables.json");
}

// ---- scenarios.json -------------------------------------------------------------------------

fn header8(t: u64, f: u64, s: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![t as u8, f as u8];
    out.extend_from_slice(&(s as u32).to_be_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(payload);
    out
}

/// The bytes a frame descriptor stands for (to feed the engine).
fn frame_bytes(d: &Json) -> Vec<u8> {
    if let Some(hex) = d.get("hex") {
        return bytes_of(hex);
    }
    let (t, f, st) = (field(d, "t"), field(d, "f"), field(d, "s"));
    if let Some(p) = d.get("p") {
        return header8(t, f, st, &bytes_of(p));
    }
    if let Some(fl) = d.get("fill") {
        return header8(t, f, st, &fill(fl));
    }
    if let Some(j) = d.get("json") {
        return header8(t, f, st, j.to_compact().as_bytes());
    }
    if let Some(r) = d.get("reset").or_else(|| d.get("wsClose")) {
        let mut p = (field(r, "code") as u16).to_be_bytes().to_vec();
        p.extend_from_slice(&[0, 0]);
        return header8(t, f, st, &p);
    }
    let g = d.get("goaway").expect("frame descriptor");
    let mut p = (field(g, "last") as u32).to_be_bytes().to_vec();
    p.extend_from_slice(&(field(g, "code") as u16).to_be_bytes());
    p.extend_from_slice(&[0, 0]);
    header8(t, f, st, &p)
}

/// Compares a frame the engine sent with a descriptor: JSON semantically, RESET / GOAWAY /
/// WS_CLOSE by code.
fn match_frame(actual: &[u8], d: &Json) -> Result<(), String> {
    let semantic = d.get("json").is_some()
        || d.get("reset").is_some()
        || d.get("goaway").is_some()
        || d.get("wsClose").is_some();
    if !semantic {
        let want = hex_encode(&frame_bytes(d));
        let got = hex_encode(actual);
        return if want == got {
            Ok(())
        } else {
            Err(format!("bytes: want {want}, got {got}"))
        };
    }
    if actual.len() < 8 {
        return Err(format!("short frame {}", hex_encode(actual)));
    }
    let head = [
        u64::from(actual[0]),
        u64::from(actual[1]),
        u64::from(u32::from_be_bytes([
            actual[2], actual[3], actual[4], actual[5],
        ])),
        u64::from(u16::from_be_bytes([actual[6], actual[7]])),
    ];
    let want_head = [field(d, "t"), field(d, "f"), field(d, "s"), 0];
    if head != want_head {
        return Err(format!("header: want {want_head:?}, got {head:?}"));
    }
    let p = &actual[8..];
    if let Some(j) = d.get("json") {
        let got = std::str::from_utf8(p)
            .ok()
            .and_then(|t| json::parse(t).ok())
            .ok_or_else(|| format!("payload is not JSON: {}", hex_encode(p)))?;
        return if json_eq(&got, j) {
            Ok(())
        } else {
            Err(format!(
                "json: want {}, got {}",
                j.to_compact(),
                got.to_compact()
            ))
        };
    }
    if let Some(r) = d.get("reset").or_else(|| d.get("wsClose")) {
        let code = p
            .get(0..2)
            .map(|c| u64::from(u16::from_be_bytes([c[0], c[1]])));
        return if code == Some(field(r, "code")) {
            Ok(())
        } else {
            Err(format!(
                "reset / WS_CLOSE code: want {}, got {code:?}",
                field(r, "code")
            ))
        };
    }
    let g = d.get("goaway").expect("goaway");
    let got = p.get(0..6).map(|b| {
        (
            u64::from(u32::from_be_bytes([b[0], b[1], b[2], b[3]])),
            u64::from(u16::from_be_bytes([b[4], b[5]])),
        )
    });
    if got == Some((field(g, "last"), field(g, "code"))) {
        Ok(())
    } else {
        Err(format!("goaway: want {}, got {got:?}", g.to_compact()))
    }
}

/// The vector form of an engine event.
fn event_view(e: &Event) -> Json {
    let ty = |t: &str| ("type", s(t));
    match e {
        Event::Welcome(_) => obj(vec![ty("welcome")]),
        Event::Pong => obj(vec![ty("pong")]),
        Event::Quiescent => obj(vec![ty("quiescent")]),
        Event::Open { stream, head, end } => obj(vec![
            ty("open"),
            ("stream", num(*stream)),
            ("method", s(&head.method)),
            ("target", s(&head.target)),
            ("headers", headers_json(&head.headers)),
            ("end", Json::Bool(*end)),
        ]),
        Event::Data { stream, data, end } => obj(vec![
            ty("data"),
            ("stream", num(*stream)),
            ("len", num(data.len() as u64)),
            ("end", Json::Bool(*end)),
        ]),
        Event::Reset {
            stream, code, by, ..
        } => obj(vec![
            ty("reset"),
            ("stream", num(*stream)),
            ("code", num(*code)),
            ("by", s(by.as_str())),
        ]),
        Event::Credit { stream } => obj(vec![ty("credit"), ("stream", num(*stream))]),
        Event::GoAway {
            last_stream_id,
            code,
            ..
        } => obj(vec![
            ty("goaway"),
            ("lastStreamId", num(*last_stream_id)),
            ("code", num(*code)),
        ]),
        Event::Notice(n) => obj(vec![ty("notice"), ("line", s(&format_notice(n)))]),
        Event::Close { code, .. } => obj(vec![ty("close"), ("code", num(*code))]),
        Event::WsOpen { stream, head } => obj(vec![
            ty("ws_open"),
            ("stream", num(*stream)),
            ("target", s(&head.target)),
            ("headers", headers_json(&head.headers)),
        ]),
        Event::WsMessage {
            stream,
            data,
            binary,
            more,
        } => obj(vec![
            ty("ws_message"),
            ("stream", num(*stream)),
            ("len", num(data.len() as u64)),
            ("binary", Json::Bool(*binary)),
            ("more", Json::Bool(*more)),
        ]),
        Event::WsClose {
            stream, code, by, ..
        } => obj(vec![
            ty("ws_close"),
            ("stream", num(*stream)),
            ("code", num(*code)),
            ("by", s(by.as_str())),
        ]),
    }
}

/// The keepalive token the scenarios negotiate `ws` with (ADR-052).
const VECTOR_KEEPALIVE: &str = "AAAAAAAAAAAAAAAAAAAAAA";

fn setup(sc: &Json) -> ConnectorSession {
    let mut session = ConnectorSession::default();
    if let Some(est) = sc.get("established") {
        let ws = est.get("ws").and_then(Json::as_bool) == Some(true);
        session
            .hello(HelloFields {
                cli: "vector".into(),
                os: "test".into(),
                features: if ws { vec![FEATURE_WS.into()] } else { vec![] },
                window: None,
                conn_window: None,
                keepalive: ws.then(|| VECTOR_KEEPALIVE.to_string()),
            })
            .expect("hello");
        let welcome = obj(vec![
            ("connectorId", s("tc_vector")),
            ("siteUrl", s("https://vector.on.authproxy.app")),
            ("pingSeconds", num(30u32)),
            ("maxFramesPerSec", num(2000u32)),
            ("maxStreams", num(field(est, "maxStreams"))),
            ("window", num(field(est, "window"))),
            ("connWindow", num(field(est, "connWindow"))),
            ("maxFrame", num(est.get("maxFrame").map_or(65_536, u))),
            (
                "features",
                Json::Arr(if ws { vec![s(FEATURE_WS)] } else { vec![] }),
            ),
        ]);
        session.receive(&header8(2, 0, 0, welcome.to_compact().as_bytes()));
        assert!(session.closed().is_none(), "{}: setup closed", name_of(sc));
        session.take_frames();
        session.take_events();
    }
    session
}

/// Runs one op; `Err` is the error code the vectors use.
fn run_op(session: &mut ConnectorSession, step: &Json) -> Result<(), String> {
    let usage = |e: authproxy_connector::protocol::UsageError| e.code().to_string();
    let op = step.get_str("op").expect("op");
    match op {
        "hello" => {
            let strs = |k: &str| {
                step.get(k)
                    .and_then(Json::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Json::as_str)
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default()
            };
            session
                .hello(HelloFields {
                    cli: step.get_str("cli").expect("cli").to_string(),
                    os: step.get_str("os").expect("os").to_string(),
                    features: strs("features"),
                    window: step.get("window").map(|j| u(j) as u32),
                    conn_window: step.get("connWindow").map(|j| u(j) as u32),
                    keepalive: step.get_str("keepalive").map(str::to_string),
                })
                .map_err(usage)
        }
        "sendHead" => session
            .send_head(
                field(step, "stream") as u32,
                ResponseHead {
                    status: field(step, "status") as u16,
                    headers: headers_from(step.get("headers").expect("headers")),
                },
                step.get("end").and_then(Json::as_bool).unwrap_or(false),
            )
            .map_err(|e| match e {
                SendHeadError::Usage(u) => usage(u),
                SendHeadError::Head(h) => format!("head:{}", h.as_str()),
            }),
        "sendData" => {
            let byte = step.get("fill").map_or(0x61, |j| u(j) as u8);
            let data = vec![byte; field(step, "len") as usize];
            session
                .send_data(
                    field(step, "stream") as u32,
                    &data,
                    step.get("end").and_then(Json::as_bool).unwrap_or(false),
                )
                .map_err(usage)
        }
        "endStream" => session
            .end_stream(field(step, "stream") as u32)
            .map_err(usage),
        "consume" => session
            .consume(field(step, "stream") as u32, field(step, "n"))
            .map_err(usage),
        "reset" => {
            session.reset_stream(field(step, "stream") as u32, field(step, "code") as u16, "");
            Ok(())
        }
        "cancel" => {
            session.cancel(field(step, "stream") as u32);
            Ok(())
        }
        "goAway" => session
            .go_away(field(step, "code") as u16, "")
            .map_err(usage),
        "acceptWs" => session
            .accept_websocket(field(step, "stream") as u32, step.get_str("protocol"))
            .map_err(|e| match e {
                SendHeadError::Usage(u) => usage(u),
                SendHeadError::Head(h) => format!("head:{}", h.as_str()),
            }),
        "sendWs" => {
            let byte = step.get("fill").map_or(0x61, |j| u(j) as u8);
            let data = vec![byte; field(step, "len") as usize];
            let flag = |k: &str| step.get(k).and_then(Json::as_bool).unwrap_or(false);
            session
                .send_ws_message(
                    field(step, "stream") as u32,
                    &data,
                    flag("binary"),
                    flag("more"),
                )
                .map_err(usage)
        }
        "closeWs" => session
            .close_websocket(field(step, "stream") as u32, field(step, "code") as u16, "")
            .map(|_| ())
            .map_err(usage),
        other => panic!("op {other} is not a connector op"),
    }
}

fn check_state(session: &ConnectorSession, want: &Json) -> Result<(), String> {
    for (k, v) in want.as_object().expect("expectState object") {
        let got: Json = match k.as_str() {
            "connSendCredit" => num(session.conn_send_credit()),
            "connRecvCredit" => num(session.conn_recv_credit()),
            "connPendingCredit" => num(session.conn_pending_credit()),
            "connUncredited" => num(session.conn_uncredited()),
            "activeStreams" => num(session.active_streams() as u64),
            "activeWsStreams" => num(session.active_ws_streams() as u64),
            "quiescent" => Json::Bool(session.is_quiescent()),
            "streams" => {
                for (id, sv) in v.as_object().expect("streams object") {
                    let id: u32 = id.parse().expect("stream id");
                    let info = session.stream_info(id);
                    let state = info.map_or(session.stream_state(id), |i| i.state);
                    let have = |key: &str| -> Json {
                        match key {
                            "state" => s(state.as_str()),
                            "held" => num(info.map_or(0, |i| i.held)),
                            "pending" => num(info.map_or(0, |i| i.pending)),
                            "recvCredit" => num(info.map_or(0, |i| i.recv_credit)),
                            "sendCredit" => num(info.map_or(0, |i| i.send_credit)),
                            "kind" => info.map_or(Json::Null, |i| s(i.kind.as_str())),
                            other => panic!("unknown stream state key {other}"),
                        }
                    };
                    for (sk, svv) in sv.as_object().expect("stream object") {
                        let h = have(sk);
                        if !json_eq(&h, svv) {
                            return Err(format!(
                                "stream {id} {sk}: want {}, got {}",
                                svv.to_compact(),
                                h.to_compact()
                            ));
                        }
                    }
                }
                continue;
            }
            other => panic!("unknown state key {other}"),
        };
        if !json_eq(&got, v) {
            return Err(format!(
                "{k}: want {}, got {}",
                v.to_compact(),
                got.to_compact()
            ));
        }
    }
    Ok(())
}

/// The §3.5 accounting invariant, checked after every step while open.
fn check_invariant(session: &ConnectorSession) -> Result<(), String> {
    let Some(limits) = session.limits() else {
        return Ok(());
    };
    if session.closed().is_some() {
        return Ok(());
    }
    let conn = u64::from(limits.conn_window);
    let sum = session.conn_recv_credit() + session.conn_held() + session.conn_pending_credit();
    if sum != conn {
        return Err(format!(
            "invariant: recv + held + pending = {sum} ≠ connWindow {conn}"
        ));
    }
    if session.conn_send_credit() > conn {
        return Err(format!(
            "send credit {} above the window {conn}",
            session.conn_send_credit()
        ));
    }
    Ok(())
}

fn run_scenario(sc: &Json) -> Result<usize, String> {
    let name = name_of(sc);
    let mut session = setup(sc);
    let steps = list(sc, "steps");
    for (i, step) in steps.iter().enumerate() {
        let compact = step.to_compact();
        let short: String = compact.chars().take(120).collect();
        let at = |msg: String| format!("{name} step {i} {short}: {msg}");
        if let Some(d) = step.get("recv") {
            session.receive(&frame_bytes(d));
        } else if let Some(t) = step.get("recvText") {
            session.receive_text(t.as_str().expect("recvText string"));
        } else if step.get("op").is_some() {
            let got = run_op(&mut session, step).err();
            let want = step.get("error").and_then(Json::as_str).map(str::to_string);
            if got != want {
                return Err(at(format!("error: want {want:?}, got {got:?}")));
            }
        } else if let Some(want) = step.get("expectSent") {
            let want = want.as_array().expect("expectSent array");
            let frames = session.take_frames();
            if frames.len() != want.len() {
                let got: Vec<String> = frames.iter().map(|f| hex_encode(f)).collect();
                return Err(at(format!(
                    "frame count: want {}, got {} {got:?}",
                    want.len(),
                    frames.len()
                )));
            }
            for (j, (f, d)) in frames.iter().zip(want).enumerate() {
                match_frame(f, d).map_err(|e| at(format!("frame {j}: {e}")))?;
            }
        } else if let Some(want) = step.get("expectEvents") {
            let got = Json::Arr(session.take_events().iter().map(event_view).collect());
            if !json_eq(&got, want) {
                return Err(at(format!(
                    "events\n  want {}\n  got  {}",
                    want.to_compact(),
                    got.to_compact()
                )));
            }
        } else if let Some(want) = step.get("expectState") {
            check_state(&session, want).map_err(at)?;
        } else if let Some(want) = step.get("expectClosed") {
            let got = session.closed().map(|c| u64::from(c.0));
            if got != Some(u(want)) {
                return Err(at(format!("closed: want {}, got {got:?}", u(want))));
            }
        } else {
            return Err(at("unknown step".into()));
        }
        check_invariant(&session).map_err(at)?;
    }
    // Every frame and event must be accounted for by the scenario.
    let frames = session.take_frames();
    if !frames.is_empty() {
        let got: Vec<String> = frames.iter().map(|f| hex_encode(f)).collect();
        return Err(format!("{name}: unexpected frames left: {got:?}"));
    }
    let events = session.take_events();
    if !events.is_empty() {
        let got: Vec<String> = events.iter().map(|e| event_view(e).to_compact()).collect();
        return Err(format!("{name}: unexpected events left: {got:?}"));
    }
    Ok(steps.len())
}

#[test]
fn scenarios_json() {
    let doc = load("scenarios.json");
    let scenarios = list(&doc, "scenarios");
    let mut fails = Fails::default();
    let (mut ran, mut skipped, mut steps) = (0usize, 0usize, 0usize);
    let connector_total = scenarios
        .iter()
        .filter(|sc| sc.get_str("role") == Some("connector"))
        .count();
    for sc in scenarios {
        match sc.get_str("role") {
            Some("connector") => {
                ran += 1;
                match run_scenario(sc) {
                    Ok(n) => steps += n,
                    Err(e) => {
                        fails.check(false, || e);
                    }
                }
            }
            Some("relay") => skipped += 1,
            other => panic!("{}: unknown role {other:?}", name_of(sc)),
        }
    }
    println!(
        "scenarios.json: {ran} connector scenarios run ({steps} steps), {skipped} relay scenarios \
         skipped, {} in all",
        scenarios.len()
    );
    assert!(ran > 0, "no connector scenario ran");
    assert_eq!(ran, connector_total);
    assert_eq!(
        ran + skipped,
        scenarios.len(),
        "a scenario was silently skipped"
    );

    // The cases ADR-040 §14 row 1 names are all present (both roles).
    let names: BTreeSet<String> = scenarios.iter().map(name_of).collect();
    for n in [
        "reset-credit",
        "reset-credit-sender",
        "reset-credit-cli-resets",
        "reset-credit-cli-resets-sender",
        "cancel-unpulled",
        "request-body-credit",
        "quiescence-flush",
        "late-frames-after-reset",
        "notice-valid",
        "notice-unknown-kind",
        "notice-escape-sequences",
        "notice-oversize",
        "open-header-injection",
        "head-header-injection",
        "head-too-large",
        "oversize-message-closes",
        "unknown-type-closes",
        "unknown-extension-ignored",
        // ADR-052 §9 PR 2
        "ws-open-accept",
        "ws-refused-head",
        "ws-fragment-credit",
        "ws-reset-credit",
        "ws-without-feature",
        "ws-message-too-big",
        "ws-credit-after-local-close",
    ] {
        fails.check(names.contains(n), || format!("missing scenario {n}"));
    }
    fails.finish("scenarios.json");
}

/// The other codes used across the crate stay what the vectors' tables say.
#[test]
fn state_names_match_the_readme() {
    let names: Vec<&str> = [
        StreamState::Idle,
        StreamState::Open,
        StreamState::HalfClosedLocal,
        StreamState::HalfClosedRemote,
        StreamState::Closed,
    ]
    .iter()
    .map(|s| s.as_str())
    .collect();
    assert_eq!(
        names,
        [
            "idle",
            "open",
            "half_closed_local",
            "half_closed_remote",
            "closed"
        ]
    );
}
