//! JSON payloads off the wire (HELLO, WELCOME, NOTICE), read the way the TypeScript side's
//! `JSON.parse` reads them, on top of the crate's lenient `crate::json` parser.
//!
//! A strict pre-pass rejects what `JSON.parse` rejects and `crate::json` would accept (a raw
//! control character inside a string, a non-canonical number such as `01`, `1.` or `+1`, a short
//! `\u` escape), and rewrites a lone UTF-16 surrogate escape to U+FFFD: `JSON.parse` accepts those
//! and the TS validators then refuse the string, which they do for U+FFFD too. It also caps the
//! nesting depth, so a hostile payload can't recurse deeply in the parser (`JSON.parse` has a much
//! higher limit; the vectors pin no deep nesting). Duplicate keys: the last one wins, as in JS.

use crate::json::{self, Json};

/// Deepest nesting of objects and arrays accepted in a wire payload.
const MAX_DEPTH: usize = 64;

/// Strict UTF-8 → strict JSON → an object, or `None`. `max` is the payload limit in bytes.
pub(crate) fn parse_object(payload: &[u8], max: usize) -> Option<Json> {
    if payload.len() > max {
        return None;
    }
    // Strict: invalid UTF-8 fails, and a BOM stays in the text, so it fails to parse.
    let text = std::str::from_utf8(payload).ok()?;
    let prepared = prepare(text)?;
    let value = json::parse(&prepared).ok()?;
    if value.is_object() {
        Some(value)
    } else {
        None
    }
}

/// An own property of an object, the last one when the key repeats (`JSON.parse` semantics).
pub(crate) fn own<'a>(obj: &'a Json, key: &str) -> Option<&'a Json> {
    obj.as_object()?
        .iter()
        .rev()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v)
}

/// A JSON number as the f64 JS would hold (beyond the f64 range: ±infinity).
pub(crate) fn number(value: Option<&Json>) -> Option<f64> {
    match value? {
        Json::Num(text) => text.parse::<f64>().ok(),
        _ => None,
    }
}

/// `Number.isInteger(v) && min <= v <= max`, as an integer.
pub(crate) fn int_in(value: Option<&Json>, min: u64, max: u64) -> Option<u64> {
    let v = number(value)?;
    if !v.is_finite() || v.fract() != 0.0 || v < min as f64 || v > max as f64 {
        return None;
    }
    // In range and whole, so the cast is exact (every bound used is below 2^53).
    Some(v as u64)
}

/// Printable ASCII (0x21–0x7E), 1…max chars.
pub(crate) fn printable_id(value: Option<&Json>, max: usize) -> Option<&str> {
    let s = value?.as_str()?;
    if s.is_empty() || s.len() > max || !s.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return None;
    }
    Some(s)
}

/// The strict pre-pass (see the module comment). `None` when `JSON.parse` would throw, or the
/// nesting is deeper than `MAX_DEPTH`.
fn prepare(text: &str) -> Option<String> {
    let b = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < b.len() {
        let c = b[i];
        match c {
            b'"' => {
                out.push(c);
                i += 1;
                loop {
                    let c = *b.get(i)?;
                    match c {
                        b'"' => {
                            out.push(c);
                            i += 1;
                            break;
                        }
                        0x00..=0x1f => return None,
                        b'\\' => {
                            let e = *b.get(i + 1)?;
                            match e {
                                b'u' => {
                                    let cp = hex4(b, i + 2)?;
                                    if (0xd800..=0xdbff).contains(&cp) {
                                        let paired = b.get(i + 6) == Some(&b'\\')
                                            && b.get(i + 7) == Some(&b'u')
                                            && hex4(b, i + 8)
                                                .is_some_and(|lo| (0xdc00..=0xdfff).contains(&lo));
                                        if paired {
                                            out.extend_from_slice(&b[i..i + 12]);
                                            i += 12;
                                        } else {
                                            out.extend_from_slice(b"\\ufffd");
                                            i += 6;
                                        }
                                    } else if (0xdc00..=0xdfff).contains(&cp) {
                                        out.extend_from_slice(b"\\ufffd");
                                        i += 6;
                                    } else {
                                        out.extend_from_slice(&b[i..i + 6]);
                                        i += 6;
                                    }
                                }
                                b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {
                                    out.extend_from_slice(&b[i..i + 2]);
                                    i += 2;
                                }
                                _ => return None,
                            }
                        }
                        _ => {
                            out.push(c);
                            i += 1;
                        }
                    }
                }
            }
            b'{' | b'[' => {
                depth += 1;
                if depth > MAX_DEPTH {
                    return None;
                }
                out.push(c);
                i += 1;
            }
            b'}' | b']' => {
                depth = depth.saturating_sub(1);
                out.push(c);
                i += 1;
            }
            b'-' | b'0'..=b'9' => {
                let start = i;
                while i < b.len() && matches!(b[i], b'0'..=b'9' | b'+' | b'-' | b'.' | b'e' | b'E')
                {
                    i += 1;
                }
                let num = &b[start..i];
                if !is_json_number(num) {
                    return None;
                }
                out.extend_from_slice(num);
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
    // Only ASCII sequences were replaced in valid UTF-8, so this cannot fail; stay total anyway.
    String::from_utf8(out).ok()
}

/// Exactly four hex digits at `at`.
fn hex4(b: &[u8], at: usize) -> Option<u32> {
    let digits = b.get(at..at.checked_add(4)?)?;
    let mut v = 0u32;
    for &d in digits {
        let n = (d as char).to_digit(16)?;
        v = (v << 4) | n;
    }
    Some(v)
}

/// RFC 8259 number: `-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?`.
fn is_json_number(s: &[u8]) -> bool {
    let mut i = 0;
    if s.get(i) == Some(&b'-') {
        i += 1;
    }
    match s.get(i) {
        Some(b'0') => i += 1,
        Some(b'1'..=b'9') => {
            while matches!(s.get(i), Some(b'0'..=b'9')) {
                i += 1;
            }
        }
        _ => return false,
    }
    if s.get(i) == Some(&b'.') {
        i += 1;
        let start = i;
        while matches!(s.get(i), Some(b'0'..=b'9')) {
            i += 1;
        }
        if i == start {
            return false;
        }
    }
    if matches!(s.get(i), Some(b'e' | b'E')) {
        i += 1;
        if matches!(s.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        let start = i;
        while matches!(s.get(i), Some(b'0'..=b'9')) {
            i += 1;
        }
        if i == start {
            return false;
        }
    }
    i == s.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obj(text: &str) -> Option<Json> {
        parse_object(text.as_bytes(), usize::MAX)
    }

    #[test]
    fn canonical_objects_parse() {
        let v = obj(r#"{"a":1,"b":"x","c":[1,-2.5e3,0]}"#).unwrap();
        assert_eq!(number(own(&v, "a")), Some(1.0));
        assert_eq!(
            number(Some(&v.as_object().unwrap()[2].1.as_array().unwrap()[1])),
            Some(-2500.0)
        );
    }

    #[test]
    fn rejects_what_json_parse_rejects() {
        for bad in [
            "{\"a\":01}",
            "{\"a\":1.}",
            "{\"a\":.5}",
            "{\"a\":+1}",
            "{\"a\":1e}",
            "{\"a\":-}",
            "{\"a\":\"x\u{1b}y\"}",
            "{\"a\":\"\\u+041\"}",
            "{\"a\":\"\\u00\"}",
            "{\"a\":\"\\x\"}",
            "\u{feff}{}",
            "[1]",
            "\"s\"",
            "null",
            "{",
            "",
        ] {
            assert!(obj(bad).is_none(), "{bad:?}");
        }
        assert!(parse_object(b"{\"a\":\"\xff\"}", usize::MAX).is_none());
        assert!(parse_object(b"{}", 1).is_none());
    }

    #[test]
    fn lone_surrogates_become_replacement_chars() {
        let v =
            obj(r#"{"a":"x\ud800y","b":"\udc00","c":"\ud83d\ude00","d":"\ud800\u0041"}"#).unwrap();
        assert_eq!(own(&v, "a").and_then(Json::as_str), Some("x\u{fffd}y"));
        assert_eq!(own(&v, "b").and_then(Json::as_str), Some("\u{fffd}"));
        assert_eq!(own(&v, "c").and_then(Json::as_str), Some("\u{1f600}"));
        assert_eq!(own(&v, "d").and_then(Json::as_str), Some("\u{fffd}A"));
    }

    #[test]
    fn duplicate_keys_last_wins() {
        let v = obj(r#"{"k":1,"k":2}"#).unwrap();
        assert_eq!(number(own(&v, "k")), Some(2.0));
    }

    #[test]
    fn deep_nesting_is_refused_without_recursing() {
        let deep = format!("{{\"a\":{}{}}}", "[".repeat(100_000), "]".repeat(100_000));
        assert!(obj(&deep).is_none());
        let ok = format!("{{\"a\":{}{}}}", "[".repeat(63), "]".repeat(63));
        assert!(obj(&ok).is_some());
    }

    #[test]
    fn numbers_beyond_f64_are_infinite_not_errors() {
        let v = obj(r#"{"a":1e400,"b":-1e400,"c":1e-400}"#).unwrap();
        assert_eq!(number(own(&v, "a")), Some(f64::INFINITY));
        assert_eq!(number(own(&v, "b")), Some(f64::NEG_INFINITY));
        assert_eq!(number(own(&v, "c")), Some(0.0));
        assert_eq!(int_in(own(&v, "a"), 0, u64::MAX >> 12), None);
    }

    #[test]
    fn int_in_matches_number_is_integer() {
        let v = obj(r#"{"a":1.0,"b":1e5,"c":1.5,"d":-0,"e":"1"}"#).unwrap();
        assert_eq!(int_in(own(&v, "a"), 0, 10), Some(1));
        assert_eq!(int_in(own(&v, "b"), 0, 1_000_000), Some(100_000));
        assert_eq!(int_in(own(&v, "c"), 0, 10), None);
        assert_eq!(int_in(own(&v, "d"), 0, 10), Some(0));
        assert_eq!(int_in(own(&v, "e"), 0, 10), None);
    }
}
