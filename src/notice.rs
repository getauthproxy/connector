//! "A newer connector is available" (AuthProxy ADR-071 §4), from the relay's WELCOME.
//!
//! - **Source:** WELCOME `latestVersion` / `minimumVersion` (validated by `protocol::validate_welcome`: anything but
//!   `X.Y.Z` is dropped there). No request of its own, nothing to GitHub.
//! - **When:** at the first connect of a run only (never on reconnects), in the connector's log (stderr), whether or
//!   not it is a terminal: the connector usually runs under Docker or systemd, where the log is the only place anyone
//!   sees it. `AUTHPROXY_NO_UPDATE_NOTICE` (anything but empty or `0`) turns it off.
//! - **How often:** "a newer version exists" at most once a day (`update-notice.json` in the config dir; when the
//!   stamp can't be written, e.g. a read-only container, every start), and hidden by `--quiet` like every info line.
//!   "No longer supported" is a warning at every start.
//! - A relay that sends `minimumVersion` replaces the old generic "deprecated" line; an older relay (no versions)
//!   keeps it.

use crate::json::{self, num_from_i64, Json};
use crate::protocol::Welcome;
use crate::update::{self, fmt_version, parse_version, Method, Version};
use std::path::Path;

pub const ENV_SILENCE: &str = "AUTHPROXY_NO_UPDATE_NOTICE";
const STAMP_FILE: &str = "update-notice.json";
const DAY_SECS: i64 = 24 * 3600;
const LEGACY_DEPRECATED: &str =
    "This connector version is deprecated. Upgrade authproxy-connector soon.";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Line {
    Info(String),
    Warn(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Outdated,
    Unsupported,
}

pub fn assess(current: Version, latest: Version, minimum: Version) -> Option<Level> {
    if current < minimum {
        Some(Level::Unsupported)
    } else if current < latest {
        Some(Level::Outdated)
    } else {
        None
    }
}

/// How to update, for the way this binary was installed.
pub fn update_hint(method: &Method, latest: Version) -> String {
    match method {
        Method::Container => format!(
            "pull the new image (docker pull ghcr.io/getauthproxy/connector:{}) and recreate the container",
            fmt_version(latest)
        ),
        Method::Homebrew => {
            "authproxy-connector update (runs: brew upgrade getauthproxy/tap/authproxy-connector)".into()
        }
        Method::Cargo => "authproxy-connector update (runs: cargo install … --force)".into(),
        Method::System => "your package manager".into(),
        Method::Unmanaged => "authproxy-connector update".into(),
    }
}

/// Whether a "newer version" notice for (current, latest, minimum) is due, given the stamp file's contents.
pub fn due(
    stamp: Option<&str>,
    now_s: i64,
    current: Version,
    latest: Version,
    minimum: Version,
) -> bool {
    let Some(text) = stamp else { return true };
    let Ok(j) = json::parse(text) else {
        return true;
    };
    let same =
        |k: &str, v: Version| j.get(k).and_then(Json::as_str) == Some(fmt_version(v).as_str());
    let shown = j.get("shownAt").and_then(Json::as_i64).unwrap_or(0);
    !(same("current", current) && same("latest", latest) && same("minimum", minimum))
        || now_s.saturating_sub(shown) >= DAY_SECS
        || shown > now_s
}

pub fn stamp_json(now_s: i64, current: Version, latest: Version, minimum: Version) -> String {
    Json::Obj(vec![
        ("shownAt".into(), num_from_i64(now_s)),
        ("current".into(), Json::Str(fmt_version(current))),
        ("latest".into(), Json::Str(fmt_version(latest))),
        ("minimum".into(), Json::Str(fmt_version(minimum))),
    ])
    .to_compact()
}

/// What to log for this WELCOME. `stamp` is the stamp file's contents; the returned flag says whether to write a
/// new stamp (a "newer version" line was logged).
pub fn lines_for(
    w: &Welcome,
    current: &str,
    is_first: bool,
    silenced: bool,
    method: &Method,
    stamp: Option<&str>,
    now_s: i64,
) -> (Vec<Line>, bool) {
    let versions = w
        .latest_version
        .as_deref()
        .and_then(parse_version)
        .zip(w.minimum_version.as_deref().and_then(parse_version));
    let Some((latest, minimum)) = versions else {
        // An older relay: the generic line, on every connect, as connectors always did.
        return (
            if w.deprecated && !silenced {
                vec![Line::Warn(LEGACY_DEPRECATED.into())]
            } else {
                vec![]
            },
            false,
        );
    };
    if !is_first || silenced {
        return (vec![], false);
    }
    let Some(current) = parse_version(current) else {
        return (vec![], false);
    };
    match assess(current, latest, minimum) {
        None => (vec![], false),
        Some(Level::Unsupported) => (
            vec![
                Line::Warn(format!(
                    "authproxy-connector {} is no longer supported (minimum {}) and may stop working.",
                    fmt_version(current),
                    fmt_version(minimum)
                )),
                Line::Warn(format!("Update now with: {}", update_hint(method, latest))),
            ],
            false,
        ),
        Some(Level::Outdated) if due(stamp, now_s, current, latest, minimum) => (
            vec![Line::Info(format!(
                "A newer authproxy-connector is available: {} → {}. Update with: {}",
                fmt_version(current),
                fmt_version(latest),
                update_hint(method, latest)
            ))],
            true,
        ),
        Some(Level::Outdated) => (vec![], false),
    }
}

/// Log the notice for this WELCOME (the supervisor's hook).
pub fn on_welcome(
    w: &Welcome,
    is_first: bool,
    now_s: i64,
    config_dir: &Path,
    env: &dyn Fn(&str) -> Option<String>,
) {
    let silenced = env(ENV_SILENCE).is_some_and(|v| !v.is_empty() && v != "0");
    let method = std::env::current_exe()
        .ok()
        .and_then(|p| std::fs::canonicalize(p).ok())
        .map(|p| update::detect_method(&p, env))
        .unwrap_or(Method::Unmanaged);
    let path = config_dir.join(STAMP_FILE);
    let stamp = std::fs::read_to_string(&path).ok();
    let current = crate::config::cli_version();
    let (lines, write) = lines_for(
        w,
        &current,
        is_first,
        silenced,
        &method,
        stamp.as_deref(),
        now_s,
    );
    for line in &lines {
        match line {
            Line::Info(s) => crate::log::info(s),
            Line::Warn(s) => crate::log::warn(s),
        }
    }
    if write {
        if let (Some(l), Some(m), Some(c)) = (
            w.latest_version.as_deref().and_then(parse_version),
            w.minimum_version.as_deref().and_then(parse_version),
            parse_version(&current),
        ) {
            if std::fs::create_dir_all(config_dir).is_ok() {
                let _ = crate::store::write_private_file(&path, &stamp_json(now_s, c, l, m));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn welcome(deprecated: bool, latest: Option<&str>, minimum: Option<&str>) -> Welcome {
        Welcome {
            connector_id: "tc_1".into(),
            site_url: "https://x.on.authproxy.app".into(),
            max_streams: 2,
            window: 65_536,
            conn_window: 524_288,
            max_frame: 1_024,
            ping_seconds: 30,
            max_frames_per_sec: 10,
            features: vec![],
            deprecated,
            latest_version: latest.map(str::to_string),
            minimum_version: minimum.map(str::to_string),
        }
    }
    const NOW: i64 = 1_800_000_000;

    #[test]
    fn an_older_relay_keeps_the_generic_line_on_every_connect() {
        let w = welcome(true, None, None);
        for first in [true, false] {
            let (lines, write) =
                lines_for(&w, "0.1.1", first, false, &Method::Unmanaged, None, NOW);
            assert_eq!(lines, [Line::Warn(LEGACY_DEPRECATED.into())]);
            assert!(!write);
        }
        assert!(
            lines_for(&w, "0.1.1", true, true, &Method::Unmanaged, None, NOW)
                .0
                .is_empty()
        );
        assert!(lines_for(
            &welcome(false, None, None),
            "0.1.1",
            true,
            false,
            &Method::Unmanaged,
            None,
            NOW
        )
        .0
        .is_empty());
    }

    #[test]
    fn below_the_minimum_warns_at_every_start_and_replaces_the_generic_line() {
        let w = welcome(true, Some("0.4.0"), Some("0.2.0"));
        let (lines, write) = lines_for(&w, "0.1.1", true, false, &Method::Unmanaged, None, NOW);
        assert_eq!(
            lines,
            [
                Line::Warn("authproxy-connector 0.1.1 is no longer supported (minimum 0.2.0) and may stop working.".into()),
                Line::Warn("Update now with: authproxy-connector update".into()),
            ]
        );
        assert!(!write);
        let stamp = stamp_json(NOW, (0, 1, 1), (0, 4, 0), (0, 2, 0));
        assert_eq!(
            lines_for(
                &w,
                "0.1.1",
                true,
                false,
                &Method::Unmanaged,
                Some(&stamp),
                NOW
            )
            .0
            .len(),
            2
        );
        assert!(
            lines_for(&w, "0.1.1", false, false, &Method::Unmanaged, None, NOW)
                .0
                .is_empty(),
            "not on reconnects"
        );
    }

    #[test]
    fn a_newer_version_is_info_once_a_day() {
        let w = welcome(false, Some("0.4.0"), Some("0.2.0"));
        let (lines, write) = lines_for(&w, "0.3.0", true, false, &Method::Container, None, NOW);
        assert_eq!(
            lines,
            [Line::Info(
                "A newer authproxy-connector is available: 0.3.0 → 0.4.0. Update with: pull the new image (docker pull ghcr.io/getauthproxy/connector:0.4.0) and recreate the container".into()
            )]
        );
        assert!(write);
        let stamp = stamp_json(NOW - 60, (0, 3, 0), (0, 4, 0), (0, 2, 0));
        assert!(lines_for(
            &w,
            "0.3.0",
            true,
            false,
            &Method::Unmanaged,
            Some(&stamp),
            NOW
        )
        .0
        .is_empty());
        assert_eq!(
            lines_for(
                &w,
                "0.3.0",
                true,
                false,
                &Method::Unmanaged,
                Some(&stamp),
                NOW + DAY_SECS
            )
            .0
            .len(),
            1
        );
        assert!(
            lines_for(&w, "0.4.0", true, false, &Method::Unmanaged, None, NOW)
                .0
                .is_empty(),
            "current"
        );
        assert!(
            lines_for(&w, "0.3.0-dev", true, false, &Method::Unmanaged, None, NOW)
                .0
                .is_empty(),
            "a dev build"
        );
        assert!(
            lines_for(&w, "0.3.0", true, true, &Method::Unmanaged, None, NOW)
                .0
                .is_empty(),
            "silenced"
        );
    }

    #[test]
    fn hints_follow_the_install_method() {
        assert_eq!(
            update_hint(&Method::Homebrew, (0, 4, 0)),
            "authproxy-connector update (runs: brew upgrade getauthproxy/tap/authproxy-connector)"
        );
        assert_eq!(
            update_hint(&Method::System, (0, 4, 0)),
            "your package manager"
        );
    }
}
