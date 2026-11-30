//! NOTICE frames (ADR-040 §3.2) and terminal-safe text.
//!
//! The CLI never prints server-supplied strings as they are. [`parse_notice`] keeps only known
//! enum values and finite non-negative numbers, and [`format_notice`] builds the line from those
//! numbers. An unknown `kind` or `metric` is ignored silently, so new kinds need no version bump.
//! Anything from the wire that must be shown anyway (a RESET or GOAWAY message) goes through
//! [`sanitize_terminal_text`] first.

use super::wire_json::{number, own};
use crate::json::Json;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NoticeMetric {
    Awake,
    Transfer,
}

impl NoticeMetric {
    pub fn as_str(self) -> &'static str {
        match self {
            NoticeMetric::Awake => "awake",
            NoticeMetric::Transfer => "transfer",
        }
    }

    fn label(self) -> &'static str {
        match self {
            NoticeMetric::Awake => "tunnel awake time",
            NoticeMetric::Transfer => "tunnel transfer",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NoticeUnit {
    /// Seconds, shown in hours.
    Seconds,
    /// Bytes, shown in GB (10⁹).
    Bytes,
}

/// A `kind: "quota"` NOTICE, reduced to the fields a v1 CLI may use. Every number is finite, in
/// 0 … 10¹⁵.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct QuotaNotice {
    pub metric: NoticeMetric,
    pub pct: Option<f64>,
    pub used: Option<f64>,
    pub limit: Option<f64>,
    pub unit: Option<NoticeUnit>,
}

/// Numbers above 10¹⁵ are dropped: beyond that JS and Rust print floats differently, and no quota
/// gets near it.
const MAX_NOTICE_NUMBER: f64 = 1e15;

fn finite_non_negative(value: Option<&Json>) -> Option<f64> {
    // NaN and ±infinity (a JSON number beyond the f64 range) fail one of the comparisons.
    number(value).filter(|v| *v >= 0.0 && *v <= MAX_NOTICE_NUMBER)
}

/// A NOTICE object → the fields a v1 CLI may use, or `None` to ignore it silently (not an object,
/// an unknown kind or metric, or nothing numeric left to show).
pub fn parse_notice(json: &Json) -> Option<QuotaNotice> {
    if !json.is_object() || own(json, "kind").and_then(Json::as_str) != Some("quota") {
        return None;
    }
    let metric = match own(json, "metric").and_then(Json::as_str)? {
        "awake" => NoticeMetric::Awake,
        "transfer" => NoticeMetric::Transfer,
        _ => return None,
    };
    let unit = match own(json, "unit").and_then(Json::as_str) {
        Some("s") => Some(NoticeUnit::Seconds),
        Some("B") => Some(NoticeUnit::Bytes),
        _ => None,
    };
    let notice = QuotaNotice {
        metric,
        pct: finite_non_negative(own(json, "pct")),
        used: finite_non_negative(own(json, "used")),
        limit: finite_non_negative(own(json, "limit")),
        unit,
    };
    display_pct(&notice).map(|_| notice)
}

/// `pct`, or `used / limit` when the server sent no percentage; whole percent, rounded down.
fn display_pct(n: &QuotaNotice) -> Option<f64> {
    if let Some(pct) = n.pct {
        return Some(pct.floor());
    }
    match (n.used, n.limit) {
        (Some(used), Some(limit)) if limit >= 1.0 => {
            let pct = (used / limit * 100.0).floor();
            if pct <= MAX_NOTICE_NUMBER {
                Some(pct)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// JS `String(x)` for the values shown here: finite, 0 … 10¹⁵, so never in exponent form. Rust's
/// `Display` gives the same shortest round-trip digits; only −0 differs (JS prints "0").
fn js_number(x: f64) -> String {
    if x == 0.0 {
        return "0".to_string();
    }
    format!("{x}")
}

/// JS `Math.round` for x ≥ 0 (and −0): halves round up.
fn js_round(x: f64) -> f64 {
    let f = x.floor();
    if x - f >= 0.5 {
        f + 1.0
    } else {
        f
    }
}

/// One decimal at most, no trailing ".0": 128, 1.5.
fn one_decimal(x: f64) -> String {
    js_number(js_round(x * 10.0) / 10.0)
}

fn amount(value: f64, unit: NoticeUnit) -> String {
    match unit {
        NoticeUnit::Seconds => format!("{} h", one_decimal(value / 3_600.0)),
        NoticeUnit::Bytes => format!("{} GB", one_decimal(value / 1e9)),
    }
}

/// The terminal line for a parsed NOTICE, built from numbers and fixed text only, e.g.
/// "80 % of this month's tunnel awake time used (128 h of 160 h)".
pub fn format_notice(n: &QuotaNotice) -> String {
    // A QuotaNotice from parse_notice always has a percentage; a hand-built one may not.
    let pct = display_pct(n).unwrap_or(0.0);
    let mut line = format!(
        "{} % of this month's {} used",
        js_number(pct),
        n.metric.label()
    );
    if let (Some(used), Some(limit), Some(unit)) = (n.used, n.limit, n.unit) {
        line.push_str(&format!(
            " ({} of {})",
            amount(used, unit),
            amount(limit, unit)
        ));
    }
    line
}

// ---------------------------------------------------------------------------------------------
// Terminal sanitizer.

const ESC: u32 = 0x1b;
const BEL: u32 = 0x07;
const C1_ST: u32 = 0x9c;

/// Unicode general category Cf (format), as of Unicode 16.
const CF_RANGES: [(u32, u32); 20] = [
    (0x00ad, 0x00ad),
    (0x0600, 0x0605),
    (0x061c, 0x061c),
    (0x06dd, 0x06dd),
    (0x070f, 0x070f),
    (0x0890, 0x0891),
    (0x08e2, 0x08e2),
    (0x180e, 0x180e),
    (0x200b, 0x200f),
    (0x202a, 0x202e),
    (0x2060, 0x2064),
    (0x2066, 0x206f),
    (0xfeff, 0xfeff),
    (0xfff9, 0xfffb),
    (0x110bd, 0x110bd),
    (0x110cd, 0x110cd),
    (0x13430, 0x1343f),
    (0x1bca0, 0x1bca3),
    (0x1d173, 0x1d17a),
    (0xe0001, 0xe0001),
];

/// Whether a code point is in Cc, Cf, Co, Cs, Zl or Zp: the ones the sanitizer always drops
/// (controls, zero-width / BOM / soft hyphen / bidi / Unicode tags, private use, separators).
pub fn is_invisible(c: char) -> bool {
    let cp = u32::from(c);
    matches!(cp,
        0x00..=0x1f | 0x7f..=0x9f            // Cc
        | 0x2028 | 0x2029                    // Zl, Zp
        | 0xe0020..=0xe007f                  // Cf: tags
        | 0xe000..=0xf8ff | 0xf0000..=0xffffd | 0x100000..=0x10fffd // Co
    ) || CF_RANGES.iter().any(|&(lo, hi)| (lo..=hi).contains(&cp))
    // Cs (surrogates) can't occur in a Rust `char`.
}

/// Removes ANSI / ECMA-48 escape sequences (CSI, OSC, DCS, SOS, PM, APC, nF and two-character
/// escapes, in their 7-bit and C1 forms), then every remaining invisible code point
/// ([`is_invisible`]). What is left is printable on one line. An unterminated sequence swallows
/// the rest.
pub fn sanitize_terminal_text(text: &str) -> String {
    let cps: Vec<u32> = text.chars().map(u32::from).collect();
    let n = cps.len();
    let mut out = String::with_capacity(text.len());
    let mut i = 0usize;

    // Skips a control string body up to and including its terminator (ST, or BEL for OSC).
    fn skip_string(cps: &[u32], i: &mut usize, allow_bel: bool) {
        while *i < cps.len() {
            let c = cps[*i];
            *i += 1;
            if c == C1_ST || (allow_bel && c == BEL) {
                return;
            }
            if c == ESC && cps.get(*i) == Some(&0x5c) {
                *i += 1;
                return;
            }
        }
    }
    // CSI: parameter bytes 0x30–0x3F, intermediates 0x20–0x2F, one final byte 0x40–0x7E. A byte
    // outside those ranges ends a broken sequence and is processed as ordinary input.
    fn skip_csi(cps: &[u32], i: &mut usize) {
        while *i < cps.len() {
            let c = cps[*i];
            if (0x20..=0x3f).contains(&c) {
                *i += 1;
                continue;
            }
            if (0x40..=0x7e).contains(&c) {
                *i += 1;
            }
            return;
        }
    }

    while i < n {
        let c = cps[i];
        i += 1;
        if c == ESC {
            let Some(&next) = cps.get(i) else { break };
            i += 1;
            match next {
                0x5b => skip_csi(&cps, &mut i),          // ESC [
                0x5d => skip_string(&cps, &mut i, true), // ESC ]  OSC
                0x50 | 0x58 | 0x5e | 0x5f => skip_string(&cps, &mut i, false), // DCS SOS PM APC
                0x20..=0x2f => {
                    // nF: intermediates, then one final byte.
                    while i < n && (0x20..=0x2f).contains(&cps[i]) {
                        i += 1;
                    }
                    if i < n {
                        i += 1;
                    }
                }
                // 0x30–0x7E after ESC is a two-character escape (ESC c, ESC 7, …): both dropped.
                0x30..=0x7e => {}
                // Anything else is not part of an escape: drop only the ESC.
                _ => i -= 1,
            }
            continue;
        }
        match c {
            0x9b => skip_csi(&cps, &mut i),
            0x9d => skip_string(&cps, &mut i, true),
            0x90 | 0x98 | 0x9e | 0x9f => skip_string(&cps, &mut i, false),
            _ => {
                if let Some(ch) = char::from_u32(c) {
                    if !is_invisible(ch) {
                        out.push(ch);
                    }
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse;

    fn line(json: &str) -> Option<String> {
        parse_notice(&parse(json).unwrap()).map(|n| format_notice(&n))
    }

    #[test]
    fn negative_zero_prints_as_zero() {
        assert_eq!(
            line(r#"{"kind":"quota","metric":"awake","pct":-0,"used":-0,"limit":3600,"unit":"s"}"#)
                .as_deref(),
            Some("0 % of this month's tunnel awake time used (0 h of 1 h)")
        );
    }

    #[test]
    fn rounding_halves_up() {
        // 0.05 h = 180 s → 0.5 tenths → rounds to 0.1 h.
        assert_eq!(
            line(r#"{"kind":"quota","metric":"awake","pct":1,"used":180,"limit":3600,"unit":"s"}"#)
                .as_deref(),
            Some("1 % of this month's tunnel awake time used (0.1 h of 1 h)")
        );
    }

    #[test]
    fn non_objects_and_odd_numbers_are_ignored() {
        assert_eq!(parse_notice(&Json::Arr(vec![])), None);
        assert_eq!(
            line(r#"{"kind":"quota","metric":"awake","pct":1e400}"#),
            None
        );
        assert_eq!(
            line(r#"{"kind":"quota","metric":"awake","pct":1e-400}"#).as_deref(),
            Some("0 % of this month's tunnel awake time used")
        );
        // Duplicate keys: the last wins, as in JS.
        assert_eq!(
            line(r#"{"kind":"quota","metric":"nope","metric":"transfer","pct":5}"#).as_deref(),
            Some("5 % of this month's tunnel transfer used")
        );
    }

    #[test]
    fn largest_amounts_print_without_exponent() {
        assert_eq!(
            line(r#"{"kind":"quota","metric":"transfer","pct":1,"used":1e15,"limit":1e15,"unit":"B"}"#)
                .as_deref(),
            Some("1 % of this month's tunnel transfer used (1000000 GB of 1000000 GB)")
        );
    }

    #[test]
    fn sanitizer_escape_edges() {
        // 0x30–0x7E after ESC: a two-character escape, both dropped (ESC 0 … ESC ~).
        assert_eq!(sanitize_terminal_text("a\u{1b}0b\u{1b}7c\u{1b}~d"), "abcd");
        // ESC before 0x7F or a non-ASCII char drops only the ESC.
        assert_eq!(sanitize_terminal_text("a\u{1b}\u{7f}b\u{1b}éc"), "abéc");
        // A C1 ST inside a CSI is not a final byte: it ends the broken CSI, then is dropped.
        assert_eq!(sanitize_terminal_text("\u{1b}[1\u{9c}x"), "x");
        // ESC \ outside a string is a two-character escape.
        assert_eq!(sanitize_terminal_text("a\u{1b}\\b"), "ab");
    }

    #[test]
    fn sanitizer_strips_everything_invisible() {
        let all: String = (0u32..0x11_0000).filter_map(char::from_u32).collect();
        let out = sanitize_terminal_text(&all);
        assert!(out.chars().all(|c| !is_invisible(c)));
        assert_eq!(sanitize_terminal_text(&out), out);
    }
}
