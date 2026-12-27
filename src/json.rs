//! A tiny, dependency-free JSON value + parser + serializer (std only).
//!
//! The manifest and every API response are JSON; there is no serde here, so this
//! module is the one place JSON is understood. Numbers are kept as their original
//! source text (`Num(String)`) so `--json` output round-trips without precision
//! loss, and objects preserve insertion order (a `Vec` of pairs) so tables and
//! key/value renders match the server's field order.

use std::fmt::Write as _;

#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    /// The number's canonical source text, e.g. `"25"` or `"2.5"`.
    Num(String),
    Str(String),
    Arr(Vec<Json>),
    /// Order-preserving object.
    Obj(Vec<(String, Json)>),
}

impl Json {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Json::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            Json::Num(s) => s.parse::<f64>().ok(),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Json::Num(s) => s
                .parse::<i64>()
                .ok()
                .or_else(|| s.parse::<f64>().ok().map(|f| f as i64)),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Json]> {
        match self {
            Json::Arr(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&[(String, Json)]> {
        match self {
            Json::Obj(o) => Some(o),
            _ => None,
        }
    }

    pub fn is_object(&self) -> bool {
        matches!(self, Json::Obj(_))
    }

    /// Look up a key in an object (first match), else `None`.
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(o) => o.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// Convenience: a string field of an object.
    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(Json::as_str)
    }

    // -- serialization ------------------------------------------------------

    /// Compact JSON (no spaces), matching `JSON.stringify(x)`.
    pub fn to_compact(&self) -> String {
        let mut s = String::new();
        self.write_compact(&mut s);
        s
    }

    /// Pretty JSON with 2-space indentation, matching `JSON.stringify(x, null, 2)`.
    pub fn to_pretty(&self) -> String {
        let mut s = String::new();
        self.write_pretty(&mut s, 0);
        s
    }

    fn write_compact(&self, out: &mut String) {
        match self {
            Json::Null => out.push_str("null"),
            Json::Bool(true) => out.push_str("true"),
            Json::Bool(false) => out.push_str("false"),
            Json::Num(n) => out.push_str(n),
            Json::Str(s) => write_json_string(out, s),
            Json::Arr(a) => {
                out.push('[');
                for (i, v) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    v.write_compact(out);
                }
                out.push(']');
            }
            Json::Obj(o) => {
                out.push('{');
                for (i, (k, v)) in o.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_json_string(out, k);
                    out.push(':');
                    v.write_compact(out);
                }
                out.push('}');
            }
        }
    }

    fn write_pretty(&self, out: &mut String, depth: usize) {
        match self {
            Json::Arr(a) if !a.is_empty() => {
                out.push_str("[\n");
                for (i, v) in a.iter().enumerate() {
                    if i > 0 {
                        out.push_str(",\n");
                    }
                    indent(out, depth + 1);
                    v.write_pretty(out, depth + 1);
                }
                out.push('\n');
                indent(out, depth);
                out.push(']');
            }
            Json::Obj(o) if !o.is_empty() => {
                out.push_str("{\n");
                for (i, (k, v)) in o.iter().enumerate() {
                    if i > 0 {
                        out.push_str(",\n");
                    }
                    indent(out, depth + 1);
                    write_json_string(out, k);
                    out.push_str(": ");
                    v.write_pretty(out, depth + 1);
                }
                out.push('\n');
                indent(out, depth);
                out.push('}');
            }
            // Scalars and empty containers render the same as compact.
            _ => self.write_compact(out),
        }
    }
}

fn indent(out: &mut String, depth: usize) {
    for _ in 0..depth {
        out.push_str("  ");
    }
}

fn write_json_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            // The last three end a line for some programs, and MCP over stdio is one message a line.
            c if (c as u32) < 0x20 || matches!(c, '\u{85}' | '\u{2028}' | '\u{2029}') => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

// -- parsing ---------------------------------------------------------------

/// Parse a JSON document. Returns `Err(())` on any malformed input (the callers
/// only need success/failure, never a parse-position diagnostic).
#[allow(clippy::result_unit_err)]
pub fn parse(input: &str) -> Result<Json, ()> {
    let mut p = Parser {
        b: input.as_bytes(),
        i: 0,
        strict: false,
    };
    p.skip_ws();
    let v = p.parse_value()?;
    p.skip_ws();
    if p.i != p.b.len() {
        return Err(());
    }
    Ok(v)
}

/// Without regard to case, as Go compares names: `ſ` is an `s` there, and the Kelvin sign a `k`.
pub fn fold(key: &str) -> String {
    key.to_lowercase().replace('ſ', "s")
}

/// A field [`parse_fields`] keeps is at most this long in the source; a longer one reads as `null`.
const MAX_FIELD: usize = 64 * 1024;

/// Reads a whole document but keeps only the fields named, by path, so that its size in memory doesn't depend on
/// what a stranger sends. `result` is there, empty, when only `result.x` is asked for. An array reads as an empty
/// one. A kept field named twice is an error: two readers could each believe another one. So is one spelled with other
/// capitals (`Params`), because some languages read it as the same.
#[allow(clippy::result_unit_err)]
pub fn parse_fields(text: &str, keep: &[&[&str]]) -> Result<Json, ()> {
    let mut p = Parser {
        b: text.as_bytes(),
        i: 0,
        strict: false,
    };
    let v = p.parse_fields(keep)?;
    p.skip_ws();
    if p.i == p.b.len() {
        Ok(v)
    } else {
        Err(())
    }
}

/// The members of an object that are named in `names`, as they were written. A name given twice or with other capitals is
/// an error, as is what [`each_member`] refuses.
#[allow(clippy::result_unit_err)]
pub fn members<'t, 'n>(text: &'t str, names: &[&'n str]) -> Result<Vec<(&'n str, &'t str)>, ()> {
    let mut found: Vec<(&str, &str)> = Vec::new();
    each_member(text, |key, value| {
        let folded = fold(key);
        if let Some(name) = names.iter().find(|n| fold(n) == folded) {
            if *name != key || found.iter().any(|(n, _)| n == name) {
                return Err(());
            }
            found.push((name, value));
        }
        Ok(())
    })?;
    Ok(found)
}

/// Shows each member of an object, its value as it was written, and keeps none. Nothing is lenient here, unlike in
/// [`parse`]: what another program reads must be what we read, so raw control characters in strings and numbers such as
/// `007` or `1.` are errors.
#[allow(clippy::result_unit_err)]
pub fn each_member<'t>(
    text: &'t str,
    mut see: impl FnMut(&str, &'t str) -> Result<(), ()>,
) -> Result<(), ()> {
    let mut p = Parser {
        b: text.as_bytes(),
        i: 0,
        strict: true,
    };
    p.skip_ws();
    if p.peek() != Some(b'{') {
        return Err(());
    }
    p.i += 1;
    p.skip_ws();
    if p.peek() == Some(b'}') {
        p.i += 1;
    } else {
        loop {
            let key = p.parse_key()?;
            p.skip_ws();
            let start = p.i;
            p.skip_value()?;
            see(&key, &text[start..p.i])?;
            if p.parse_separator(b'}')? {
                break;
            }
        }
    }
    p.skip_ws();
    if p.i == p.b.len() {
        Ok(())
    } else {
        Err(())
    }
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
    /// See [`each_member`].
    strict: bool,
}

/// As the grammar of JSON has it: no leading zero, digits on both sides of the point.
fn exact_number(n: &str) -> bool {
    let n = n.strip_prefix('-').unwrap_or(n);
    let digits = n.bytes().take_while(u8::is_ascii_digit).count();
    let zero = n.starts_with('0') && digits > 1;
    let fraction = n[digits..].strip_prefix('.');
    digits > 0 && !zero && fraction.is_none_or(|f| f.starts_with(|c: char| c.is_ascii_digit()))
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(c) = self.peek() {
            if c == b' ' || c == b'\t' || c == b'\n' || c == b'\r' {
                self.i += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self) -> Result<Json, ()> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => Ok(Json::Str(self.parse_string()?)),
            Some(b't') => self.parse_lit("true", Json::Bool(true)),
            Some(b'f') => self.parse_lit("false", Json::Bool(false)),
            Some(b'n') => self.parse_lit("null", Json::Null),
            Some(c) if c == b'-' || c.is_ascii_digit() => self.parse_number(),
            _ => Err(()),
        }
    }

    /// Checks a value and keeps nothing of it.
    fn skip_value(&mut self) -> Result<(), ()> {
        self.skip_ws();
        let end = match self.peek() {
            Some(b'{') => b'}',
            Some(b'[') => b']',
            Some(b'"') => return self.parse_string().map(drop),
            _ => return self.parse_value().map(drop),
        };
        self.i += 1;
        self.skip_ws();
        if self.peek() == Some(end) {
            self.i += 1;
            return Ok(());
        }
        loop {
            if end == b'}' {
                self.parse_key()?;
            }
            self.skip_value()?;
            if self.parse_separator(end)? {
                return Ok(());
            }
        }
    }

    fn parse_key(&mut self) -> Result<String, ()> {
        self.skip_ws();
        if self.peek() != Some(b'"') {
            return Err(());
        }
        let key = self.parse_string()?;
        self.skip_ws();
        if self.peek() != Some(b':') {
            return Err(());
        }
        self.i += 1;
        Ok(key)
    }

    /// `,` (false) or the end of the array or object (true).
    fn parse_separator(&mut self, end: u8) -> Result<bool, ()> {
        self.skip_ws();
        let c = self.peek().ok_or(())?;
        self.i += 1;
        match c {
            b',' => Ok(false),
            _ if c == end => Ok(true),
            _ => Err(()),
        }
    }

    /// `keep`: paths under the value being read.
    fn parse_fields(&mut self, keep: &[&[&str]]) -> Result<Json, ()> {
        self.skip_ws();
        if self.peek() != Some(b'{') {
            let array = self.peek() == Some(b'[');
            self.skip_value()?;
            return Ok(if array {
                Json::Arr(Vec::new())
            } else {
                Json::Null
            });
        }
        self.i += 1;
        let mut fields: Vec<(String, Json)> = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            return Ok(Json::Obj(fields));
        }
        loop {
            let key = self.parse_key()?;
            let under: Vec<&[&str]> = keep
                .iter()
                .filter(|path| path.first() == Some(&key.as_str()))
                .map(|path| &path[1..])
                .collect();
            if under.is_empty() {
                let folded = fold(&key);
                if keep
                    .iter()
                    .any(|p| p.first().is_some_and(|k| fold(k) == folded))
                {
                    return Err(());
                }
                self.skip_value()?;
            } else {
                if fields.iter().any(|(k, _)| *k == key) {
                    return Err(());
                }
                let value = if under.iter().any(|path| path.is_empty()) {
                    self.skip_ws();
                    let start = self.i;
                    self.skip_value()?;
                    if self.i - start <= MAX_FIELD {
                        self.i = start;
                        self.parse_value()?
                    } else {
                        Json::Null
                    }
                } else {
                    self.parse_fields(&under)?
                };
                fields.push((key, value));
            }
            if self.parse_separator(b'}')? {
                return Ok(Json::Obj(fields));
            }
        }
    }

    fn parse_lit(&mut self, lit: &str, val: Json) -> Result<Json, ()> {
        let bytes = lit.as_bytes();
        if self.b.len() >= self.i + bytes.len() && &self.b[self.i..self.i + bytes.len()] == bytes {
            self.i += bytes.len();
            Ok(val)
        } else {
            Err(())
        }
    }

    fn parse_number(&mut self) -> Result<Json, ()> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        let mut saw_digit = false;
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() {
                saw_digit = true;
                self.i += 1;
            } else {
                break;
            }
        }
        if self.peek() == Some(b'.') {
            self.i += 1;
            while let Some(c) = self.peek() {
                if c.is_ascii_digit() {
                    saw_digit = true;
                    self.i += 1;
                } else {
                    break;
                }
            }
        }
        if let Some(c) = self.peek() {
            if c == b'e' || c == b'E' {
                self.i += 1;
                if let Some(s) = self.peek() {
                    if s == b'+' || s == b'-' {
                        self.i += 1;
                    }
                }
                let mut exp_digit = false;
                while let Some(c) = self.peek() {
                    if c.is_ascii_digit() {
                        exp_digit = true;
                        self.i += 1;
                    } else {
                        break;
                    }
                }
                if !exp_digit {
                    return Err(());
                }
            }
        }
        if !saw_digit {
            return Err(());
        }
        // Safe: the number slice is ASCII.
        let text = std::str::from_utf8(&self.b[start..self.i]).map_err(|_| ())?;
        if self.strict && !exact_number(text) {
            return Err(());
        }
        Ok(Json::Num(text.to_string()))
    }

    fn parse_string(&mut self) -> Result<String, ()> {
        // Assumes current byte is the opening quote.
        self.i += 1;
        let mut out = String::new();
        loop {
            let c = self.peek().ok_or(())?;
            self.i += 1;
            match c {
                b'"' => return Ok(out),
                b'\\' => {
                    let e = self.peek().ok_or(())?;
                    self.i += 1;
                    match e {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{08}'),
                        b'f' => out.push('\u{0c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let cp = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&cp) {
                                // High surrogate; expect a following \uXXXX low surrogate.
                                if self.peek() == Some(b'\\') {
                                    self.i += 1;
                                    if self.peek() == Some(b'u') {
                                        self.i += 1;
                                        let low = self.parse_hex4()?;
                                        if (0xDC00..=0xDFFF).contains(&low) {
                                            let c =
                                                0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                                            out.push(char::from_u32(c).ok_or(())?);
                                            continue;
                                        }
                                    }
                                }
                                return Err(());
                            } else if (0xDC00..=0xDFFF).contains(&cp) {
                                return Err(());
                            } else {
                                out.push(char::from_u32(cp).ok_or(())?);
                            }
                        }
                        _ => return Err(()),
                    }
                }
                // A raw control char inside a string is technically invalid JSON,
                // but we accept it (lenient) since callers sanitize on output.
                _ => {
                    // Everything up to the next quote or escape, at once. Both are ASCII, so the run is whole
                    // characters. (One character at a time re-checked the rest of the document each time.)
                    let start = self.i - 1;
                    while self.peek().is_some_and(|b| b != b'"' && b != b'\\') {
                        self.i += 1;
                    }
                    if self.strict && self.b[start..self.i].iter().any(|b| *b < 0x20) {
                        return Err(());
                    }
                    out.push_str(std::str::from_utf8(&self.b[start..self.i]).map_err(|_| ())?);
                }
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u32, ()> {
        if self.i + 4 > self.b.len() {
            return Err(());
        }
        if !self.b[self.i..self.i + 4].iter().all(u8::is_ascii_hexdigit) {
            return Err(()); // `from_str_radix` would take a sign.
        }
        let slice = std::str::from_utf8(&self.b[self.i..self.i + 4]).map_err(|_| ())?;
        let v = u32::from_str_radix(slice, 16).map_err(|_| ())?;
        self.i += 4;
        Ok(v)
    }

    fn parse_array(&mut self) -> Result<Json, ()> {
        self.i += 1; // [
        let mut arr = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.i += 1;
            return Ok(Json::Arr(arr));
        }
        loop {
            let v = self.parse_value()?;
            arr.push(v);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.i += 1;
                }
                Some(b']') => {
                    self.i += 1;
                    return Ok(Json::Arr(arr));
                }
                _ => return Err(()),
            }
        }
    }

    fn parse_object(&mut self) -> Result<Json, ()> {
        self.i += 1; // {
        let mut obj: Vec<(String, Json)> = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.i += 1;
            return Ok(Json::Obj(obj));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(());
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(());
            }
            self.i += 1;
            let val = self.parse_value()?;
            obj.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.i += 1;
                }
                Some(b'}') => {
                    self.i += 1;
                    return Ok(Json::Obj(obj));
                }
                _ => return Err(()),
            }
        }
    }
}

// -- small constructors used across the crate ------------------------------

pub fn num_from_i64(n: i64) -> Json {
    Json::Num(n.to_string())
}

pub fn num_from_f64(n: f64) -> Json {
    // Match JS: whole numbers print without a trailing `.0`.
    if n.fract() == 0.0 && n.is_finite() && n.abs() < 1e15 {
        Json::Num((n as i64).to_string())
    } else {
        Json::Num(format!("{}", n))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_large_document_is_read_in_linear_time() {
        // 4 MB in many strings. Quadratic, this took minutes; it takes milliseconds.
        let item = r#""é✓ some text \u00e9 \"quoted\" and more text to read""#;
        let n = 80_000;
        let doc = format!("[{}]", vec![item; n].join(","));
        let started = std::time::Instant::now();
        let v = parse(&doc).unwrap();
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        let items = v.as_array().unwrap();
        assert_eq!(items.len(), n);
        assert_eq!(
            items[n - 1].as_str(),
            Some("é✓ some text é \"quoted\" and more text to read")
        );
        assert!(parse("\"é").is_err() && parse("\"").is_err());
    }

    #[test]
    fn only_the_fields_asked_for_are_kept() {
        let keep: &[&[&str]] = &[&["id"], &["params", "t"], &["result", "v"]];
        let read = |s: &str| parse_fields(s, keep).map(|v| v.to_compact());
        assert_eq!(
            read(
                r#" {"x":[1,{"id":2}],"id":[1,"a"],"params":{"u":{},"t":{"k":null}},"result":7} "#
            ),
            Ok(r#"{"id":[1,"a"],"params":{"t":{"k":null}},"result":null}"#.into())
        );
        assert_eq!(read("{}"), Ok("{}".into()));
        assert_eq!(read("[1,2]"), Ok("[]".into()));
        let long = format!(r#"{{"id":"{}"}}"#, "x".repeat(MAX_FIELD));
        assert_eq!(read(&long), Ok(r#"{"id":null}"#.into()));
        for bad in [
            r#"{"id":1,"id":2}"#,
            r#"{"id":1,"ID":2}"#,
            r#"{"id":1,"\u0049d":2}"#,
            r#"{"paramſ":{}}"#,
            r#"{"x":1,}"#,
            r#"{"x" 1}"#,
            r#"{"x":[1,]}"#,
            r#"{"x":[1}"#,
            r#"{"x":tru}"#,
            r#"{"x":1} 2"#,
            r#"{"x":{"y":}}"#,
            "{",
            "",
        ] {
            assert!(read(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn members_are_read_strictly() {
        let read = |s: &str| {
            members(s, &["id", "params"])
                .map(|m| m.iter().map(|(k, v)| format!("{k}={v}")).collect())
        };
        assert_eq!(
            read(r#" { "x":1 , "params" : {"a": [1.50, -0, 2E+3]} ,"\u0069d":"é" } "#),
            Ok(vec![
                r#"params={"a": [1.50, -0, 2E+3]}"#.to_string(),
                r#"id="é""#.to_string()
            ])
        );
        assert_eq!(read("{}"), Ok(vec![]));
        for bad in [
            r#"{"id":1,"id":1}"#,
            r#"{"id":1,"ID":1}"#,
            r#"{"Params":1}"#,
            r#"{"x":007}"#,
            r#"{"x":-01}"#,
            r#"{"x":1.}"#,
            r#"{"x":1.e3}"#,
            r#"{"x":.5}"#,
            r#"{"x":-}"#,
            r#"{"x":NaN}"#,
            "{\"x\":\"a\nb\"}",
            "{\"x\n\":1}",
            "{\"x\":\"\0\"}",
            "{\u{a0}}",
            "\u{feff}{}",
            r#"{"x":"\u+061"}"#,
            "{} {}",
            "{",
            "[]",
            "",
        ] {
            assert!(read(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn round_trips_scalars_and_containers() {
        let v = parse(r#"{"a":1,"b":[true,null,"x"],"c":2.5}"#).unwrap();
        assert_eq!(v.get("a").unwrap().as_i64(), Some(1));
        assert_eq!(v.get("c").unwrap().as_f64(), Some(2.5));
        let arr = v.get("b").unwrap().as_array().unwrap();
        assert_eq!(arr[0], Json::Bool(true));
        assert_eq!(arr[1], Json::Null);
        assert_eq!(arr[2], Json::Str("x".into()));
    }

    #[test]
    fn preserves_object_order() {
        let v = parse(r#"{"z":1,"a":2,"m":3}"#).unwrap();
        let keys: Vec<&str> = v
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, _)| k.as_str())
            .collect();
        assert_eq!(keys, vec!["z", "a", "m"]);
    }

    #[test]
    fn compact_and_pretty() {
        let v = parse(r#"{"a":[1,2],"b":{}}"#).unwrap();
        assert_eq!(v.to_compact(), r#"{"a":[1,2],"b":{}}"#);
        let pretty = v.to_pretty();
        assert!(pretty.contains("\n  \"a\": [\n"));
        // Empty object stays on one line.
        assert!(pretty.contains("\"b\": {}"));
    }

    #[test]
    fn decodes_escapes_and_surrogates() {
        let v = parse(r#""aA\né😀""#).unwrap();
        assert_eq!(v.as_str().unwrap(), "aA\né😀");
    }

    #[test]
    fn rejects_trailing_garbage() {
        assert!(parse("{} x").is_err());
        assert!(parse("[1,2,]").is_err());
        assert!(parse("").is_err());
    }

    #[test]
    fn number_text_is_preserved() {
        let v = parse(r#"{"big":100000000000000000001}"#).unwrap();
        assert_eq!(v.get("big").unwrap().to_compact(), "100000000000000000001");
    }
}
