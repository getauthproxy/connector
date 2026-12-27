//! Terminal output. Everything goes to the user's own terminal (or container log) and nowhere
//! else: the connector sends no telemetry (ADR-040 §6.7).
//!
//! Lines carry a UTC timestamp: `HH:MM:SS` on a terminal, RFC 3339 otherwise (container logs).
//! Status and access lines go to stdout, warnings and errors to stderr. Nothing printed here comes
//! raw from the network: relay strings pass the protocol's sanitizer first, and request targets
//! are printable ASCII by construction (§3.3).

use std::io::{IsTerminal, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

thread_local! {
    /// The app this thread works for, with several apps on one connector (`[grafana] …`).
    static LABEL: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// Every line this thread prints from now on names the app. A thread it starts sets its own.
pub fn set_label(label: Option<&str>) {
    LABEL.with(|l| *l.borrow_mut() = label.map(str::to_string));
}

fn labelled(line: &str) -> String {
    LABEL.with(|l| match l.borrow().as_deref() {
        Some(app) => format!("[{app}] {line}"),
        None => line.to_string(),
    })
}

static QUIET: AtomicBool = AtomicBool::new(false);
static DEBUG: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

/// `AUTHPROXY_CONNECTOR_DEBUG=1`: a trace of stream events (ids, codes, sizes, never contents).
pub fn debug_enabled() -> bool {
    *DEBUG.get_or_init(|| {
        std::env::var("AUTHPROXY_CONNECTOR_DEBUG").is_ok_and(|v| !v.is_empty() && v != "0")
    })
}

pub fn debug(line: &str) {
    if debug_enabled() {
        let ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() % 100_000)
            .unwrap_or(0);
        let mut e = std::io::stderr().lock();
        let _ = writeln!(e, "[debug {ms:05}] {line}");
    }
}

/// `--quiet`: no access log and no informational lines (warnings and errors still print).
pub fn set_quiet(q: bool) {
    QUIET.store(q, Ordering::Relaxed);
}

fn stamp(tty: bool) -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (y, mo, d) = civil_from_days((secs / 86_400) as i64);
    let rem = secs % 86_400;
    let (h, mi, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    if tty {
        format!("{h:02}:{mi:02}:{s:02}")
    } else {
        format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
    }
}

/// Days since 1970-01-01 → (year, month, day), proleptic Gregorian (H. Hinnant's algorithm).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn out(line: &str) {
    let mut o = std::io::stdout().lock();
    let tty = o.is_terminal();
    let _ = writeln!(o, "{} {}", stamp(tty), labelled(line));
}

fn err(line: &str) {
    let mut e = std::io::stderr().lock();
    let tty = e.is_terminal();
    let _ = writeln!(e, "{} {}", stamp(tty), labelled(line));
}

/// Connection status lines (`✓ connected`, `↻ reconnecting`).
pub fn info(line: &str) {
    if !QUIET.load(Ordering::Relaxed) {
        out(line);
    }
}

/// One line per request (§7.2), in the user's own terminal only.
pub fn access(line: &str) {
    if !QUIET.load(Ordering::Relaxed) {
        out(line);
    }
}

/// A line the owner's program wrote on stderr (`--mcp`), on ours. Not with `--quiet`.
pub fn program(name: &str, line: &str) {
    let line = crate::protocol::sanitize_terminal_text(line);
    if !QUIET.load(Ordering::Relaxed) && !line.trim().is_empty() {
        err(&format!("[{name}] {}", line.trim_end()));
    }
}

pub fn warn(line: &str) {
    err(&format!("⚠ {line}"));
}

pub fn error(line: &str) {
    err(&format!("✗ {line}"));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(19_723), (2024, 1, 1));
        assert_eq!(civil_from_days(20_787), (2026, 11, 30));
        assert_eq!(civil_from_days(11_016), (2000, 2, 29));
    }

    #[test]
    fn a_label_belongs_to_its_thread() {
        set_label(Some("grafana"));
        assert_eq!(labelled("x"), "[grafana] x");
        assert_eq!(std::thread::spawn(|| labelled("x")).join().unwrap(), "x");
        set_label(None);
        assert_eq!(labelled("x"), "x");
    }

    #[test]
    fn stamps() {
        assert_eq!(stamp(true).len(), 8);
        assert!(stamp(false).ends_with('Z'));
    }
}
