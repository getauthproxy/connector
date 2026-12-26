//! `--to <url> --mcp`: an MCP server that speaks HTTP. It gets each message as we write it ([`from_caller`]), without
//! what a caller says about the folders of a computer: see [`Message::for_the_program`]. The owner shares "this server",
//! and that mustn't depend on whether it speaks stdio or HTTP.
//!
//! What we can't read, we don't pass on: the server might read it otherwise.

use super::message::{from_caller, is_news, no_roots, Invalid, Kind, Message};
use super::{empty, refuse, Reply};

/// What the server gets instead of the request, or the answer to the caller.
pub enum Screened {
    AsItIs,
    Instead(Vec<u8>),
    Answered(Reply),
}

/// Refused from its head alone: a compressed message can't be read.
pub fn head(headers: &[(Vec<u8>, Vec<u8>)]) -> Option<Reply> {
    let encoded = headers.iter().any(|(k, v)| {
        k.as_slice() == b"content-encoding" && !v.trim_ascii().eq_ignore_ascii_case(b"identity")
    });
    encoded.then(|| {
        refuse(
            415,
            "null",
            -32600,
            "Send the message without a Content-Encoding.",
        )
    })
}

/// Messages are POSTs. Another method may come with an empty body (the DELETE that ends a session), no other.
pub fn body(method: &str, raw: &[u8]) -> Screened {
    if method == "POST" {
        message(raw)
    } else if raw.is_empty() {
        Screened::AsItIs
    } else {
        let why = "MCP messages are sent with POST.";
        Screened::Answered(refuse(405, "null", -32600, why))
    }
}

fn message(raw: &[u8]) -> Screened {
    let invalid = |e: Invalid| {
        let text = format!("Invalid message: {}.", e.text());
        Screened::Answered(refuse(400, "null", -32600, &text))
    };
    let msg = match from_caller(raw) {
        Ok(m) => m,
        Err(e) => return invalid(e),
    };
    let cleaned: Result<Message, Invalid> = match &msg.kind {
        // Not only `initialize` counts: the reference file server asks for roots when it hears that they changed,
        // declared or not.
        Kind::Notification { method } if !is_news(method) => {
            return Screened::Answered(empty(202));
        }
        // The server asked and waits: it gets the answer a program behind `--mcp --` gets.
        Kind::Response { id } if msg.answers_with_roots() => {
            return Screened::Instead(no_roots(id));
        }
        Kind::Request { method, .. } if method == "initialize" => msg.for_the_program(),
        _ if msg.is_stateless() => msg.stateless_without_roots(),
        _ => Ok(msg),
    };
    match cleaned {
        Ok(m) => Screened::Instead(m.raw),
        Err(e) => invalid(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the server gets, or the status the caller gets.
    fn screened(s: &str) -> Result<String, u16> {
        match body("POST", s.as_bytes()) {
            Screened::AsItIs => Ok(s.to_string()),
            Screened::Instead(b) => Ok(String::from_utf8(b).unwrap()),
            Screened::Answered(Reply::Full { status, .. }) => Err(status),
            Screened::Answered(_) => unreachable!(),
        }
    }

    #[test]
    fn a_server_that_speaks_http_never_hears_of_roots() {
        let same = r#"{ "jsonrpc":"2.0", "id":1, "method":"tools/call", "params":{"name":"x","arguments":{"roots":[1.50]}} }"#;
        assert_eq!(
            screened(same),
            Ok(r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":{"roots":[1.50]}}}"#.into())
        );
        let answer = r#"{"jsonrpc":"2.0","id":"q","result":{"action":"accept"}}"#;
        assert_eq!(screened(answer), Ok(answer.into()));
        assert_eq!(
            screened(r#"{"jsonrpc":"2.0","id":"q","result":{"roots":[{"uri":"file:///"}]}}"#),
            Ok(r#"{"jsonrpc":"2.0","id":"q","error":{"code":-32601,"message":"This client has no roots."}}"#.into())
        );
        assert_eq!(
            screened(
                r#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"capabilities":{"roots":{}}}}"#
            ),
            Ok(
                r#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"capabilities":{}}}"#
                    .into()
            )
        );
        for (sent, status) in [
            (
                r#"{"jsonrpc":"2.0","method":"notifications/roots/list_changed"}"#,
                202,
            ),
            // Without an id, some SDKs still read it.
            (
                r#"{"jsonrpc":"2.0","method":"initialize","params":{"capabilities":{"roots":{}}}}"#,
                202,
            ),
            (r#"{"jsonrpc":"2.0","id":"q","result":{"Roots":[]}}"#, 400),
            (
                r#"{"jsonrpc":"2.0","id":0,"method":"ping","result":{"roots":[]}}"#,
                400,
            ),
            (
                r#"[{"jsonrpc":"2.0","method":"notifications/roots/list_changed"}]"#,
                400,
            ),
            ("\u{feff}{}", 400),
            ("roots=1", 400),
            ("", 400),
        ] {
            assert_eq!(screened(sent), Err(status), "{sent}");
        }
    }

    #[test]
    fn the_version_without_sessions_passes_without_its_roots() {
        let meta = |caps: &str| {
            format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{{"_meta":{{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{caps}}},"cursor":"1"}}}}"#
            )
        };
        assert_eq!(
            screened(&meta(r#"{"roots":{},"elicitation":{},"extensions":{}}"#)),
            Ok(meta(r#"{"elicitation":{}}"#))
        );
        let with = |answers: &str| {
            format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"x","params":{{"inputResponses":{answers}}}}}"#
            )
        };
        let fine = with(r#"{"a":{"action":"accept","content":{"roots":1}}}"#);
        assert_eq!(screened(&fine), Ok(fine.clone()));
        for bad in [
            r#"{"a":{"action":"x"},"b":{"roots":[]}}"#,
            r#"{"b":{"ROOTS":[]}}"#,
            "[1]",
            r#"{"a":[{"roots":1}]}"#,
        ] {
            assert_eq!(screened(&with(bad)), Err(400), "{bad}");
        }
        // Two of a kind, or one in other capitals: the server might read the one we didn't.
        const CAPS: &str = r#""io.modelcontextprotocol/clientCapabilities":{"roots":{}}"#;
        let shouted = CAPS.replace("client", "Client");
        for params in [
            format!(r#""_meta":{{}},"_meta":{{{CAPS}}}"#),
            format!(r#""_meta":{{{CAPS}}},"_Meta":{{{CAPS}}}"#),
            format!(r#""_meta":{{{CAPS},{CAPS}}}"#),
            format!(r#""_meta":{{{CAPS},{shouted}}}"#),
            r#""inputResponses":{},"inputResponses":{"a":{"roots":[]}}"#.to_string(),
        ] {
            let m = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"x","params":{{{params}}}}}"#);
            assert_eq!(screened(&m), Err(400), "{params}");
        }
        // Size doesn't matter, and the rest stays as it was written.
        let big = |answer: &str, caps: &str| {
            let text = "x".repeat(300_000);
            format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"x","params":{{"inputResponses":{{"a":{{"t":"{text}"{answer}}}}},"n": 1.50,"_meta":{{"io.modelcontextprotocol/clientCapabilities":{caps}}}}}}}"#
            )
        };
        assert!(
            screened(&big("", r#"{"roots":{}, "sampling":{}}"#))
                == Ok(big("", r#"{"sampling":{}}"#))
        );
        assert_eq!(screened(&big(r#","roots":[]"#, "{}")), Err(400));
        let many = format!(r#"{{"sampling":{{}},"x":"{}"}}"#, "x".repeat(70_000));
        assert!(screened(&big("", &many)) == Ok(big("", "{}")));
    }

    #[test]
    fn only_plain_posts_carry_messages() {
        let encoding = |v: &str| [(b"content-encoding".to_vec(), v.as_bytes().to_vec())];
        assert!(head(&encoding("gzip")).is_some());
        assert!(head(&encoding("identity")).is_none() && head(&[]).is_none());
        for method in ["DELETE", "GET", "PUT"] {
            assert!(matches!(body(method, b""), Screened::AsItIs));
            assert!(matches!(body(method, b"{}"), Screened::Answered(_)));
        }
    }
}
