//! The reconnect loop (ADR-040 §3.7, §3.9, §5.3): connect, run until the connection ends, then
//! decide from the HTTP status or the close code whether to exit, retry at once, or back off.
//!
//! - Back-off: 0.5, 1, 2, 4, 8, 16, capped at 30 s, ±20 % jitter; reset after 60 s healthy.
//! - **1012 (the relay's drain) and 4007 (resync): reconnect at once, never exit, never count.**
//! - Exits only for what a retry can't fix: a refused credential, a revoked key, a deleted site,
//!   another connector's identity, an unsupported version.

use crate::api;
use crate::config::{self, EnvConfig};
use crate::error::AppError;
use crate::httpcore::Http;
use crate::log;
use crate::notice;
use crate::protocol::{self, close_action, sanitize_terminal_text, CloseAction, SUBPROTOCOL};
use crate::proxy::Outbound;
use crate::session;
use crate::store;
use crate::trust::Trust;
use crate::tunnel::{self, Control, Local, Outcome, RunConfig};
use crate::ws::{self, HandshakeError};
use ring::rand::{SecureRandom, SystemRandom};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Exit codes (documented in the README).
pub mod exit {
    pub const OK: i32 = 0;
    pub const ERROR: i32 = 1;
    pub const USAGE: i32 = 2;
    /// The credential was refused, revoked, or the site can't take a tunnel.
    pub const REFUSED: i32 = 3;
    /// Interactive: log in again.
    pub const RELOGIN: i32 = 4;
    /// Another connector holds the site (`--takeover`), or a newer one replaced this one.
    pub const CONFLICT: i32 = 5;
    /// This connector version is no longer supported: upgrade it.
    pub const UPGRADE: i32 = 6;
}

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const HEALTHY_AFTER: Duration = Duration::from_secs(60);

/// Where the bearer comes from.
pub enum Credential {
    /// A connector key: the same bearer every time.
    Key(String),
    /// A fresh ticket per connect, minted with the saved login.
    Ticket { org: String, site: String },
    /// One app of a connector that serves several ([`crate::several`]).
    App {
        key: String,
        /// The app's id, named in every connect.
        app: String,
        /// This start of the program.
        start: String,
    },
}

/// Why [`Supervisor::run_until_end`] came back, for whoever decides about the next step.
#[derive(Debug, Clone, PartialEq)]
pub enum Cause {
    /// Asked to stop.
    Stopped,
    /// The relay closed the tunnel for good, with this code.
    Closed(u16),
    /// The relay refused the connect: HTTP status and reason.
    Refused(u16, String),
    Other,
}

#[derive(Debug, Clone, PartialEq)]
pub struct End {
    pub exit: i32,
    pub cause: Cause,
}

/// The notice about a newer version is printed once, not once per app.
static NOTICED: AtomicBool = AtomicBool::new(false);

pub struct Supervisor<'a> {
    pub env: EnvConfig,
    pub credential: Credential,
    pub takeover: bool,
    pub cfg: Arc<RunConfig>,
    pub ctl: Arc<Control>,
    pub http: &'a Http<'a>,
    pub now_ms: &'a dyn Fn() -> i128,
    pub trust: &'a Trust,
    pub outbound: &'a Outbound,
}

/// 0.5 s × 2ⁿ, capped at 30 s, ±20 % jitter (§5.3).
pub struct Backoff {
    attempt: u32,
    rng: SystemRandom,
}

impl Default for Backoff {
    fn default() -> Self {
        Backoff {
            attempt: 0,
            rng: SystemRandom::new(),
        }
    }
}

impl Backoff {
    pub fn base(attempt: u32) -> Duration {
        let ms = 500u64.saturating_mul(1u64 << attempt.min(16));
        Duration::from_millis(ms.min(30_000))
    }

    pub fn next_delay(&mut self) -> Duration {
        let base = Self::base(self.attempt).as_millis() as f64;
        self.attempt = self.attempt.saturating_add(1);
        let mut b = [0u8; 2];
        let _ = self.rng.fill(&mut b);
        let unit = u16::from_be_bytes(b) as f64 / u16::MAX as f64; // 0..=1
        Duration::from_millis((base * (0.8 + 0.4 * unit)) as u64)
    }

    pub fn reset(&mut self) {
        self.attempt = 0;
    }
}

/// 0–1 s, for reconnects that skip the back-off (1012, 4007).
pub fn drain_jitter(rng: &SystemRandom) -> Duration {
    let mut b = [0u8; 2];
    let _ = rng.fill(&mut b);
    Duration::from_millis(u64::from(u16::from_be_bytes(b)) * 1000 / u64::from(u16::MAX))
}

/// What to do after a connection or a refused connect.
#[derive(Debug, PartialEq)]
pub enum Next {
    /// Reconnect now (1012 / 4007), no back-off.
    Now,
    /// Back off (the next step of the schedule), or wait at least this long.
    Backoff(Option<Duration>),
    /// Mint a new ticket and retry once (a 401 `ticket_*`).
    Remint,
    Exit(i32, String),
}

/// The close-code table of §3.9, with this connector's counters. `by_peer`: the relay sent the close
/// frame; false when this connector's own protocol engine closed the connection.
pub fn after_close(
    code: u16,
    by_peer: bool,
    protocol_errors: &mut u32,
    abuse_closes: &mut u32,
    we_shut_down: bool,
) -> Next {
    match close_action(code) {
        CloseAction::ReconnectNow => Next::Now,
        CloseAction::Reconnect => Next::Backoff(None),
        CloseAction::Exit => match code {
            1000 if we_shut_down => Next::Exit(exit::OK, String::new()),
            1000 => Next::Exit(exit::OK, "The relay closed the tunnel.".into()),
            // One close code for every dashboard action (the relay's `disconnect()`): a connector key
            // revoked, the site disabled, or its backend switched to a public URL. Same wording as
            // the dashboard's `tunnelCloseReason`: name all three rather than guess.
            4004 => Next::Exit(
                exit::REFUSED,
                "AuthProxy ended this tunnel: the share was stopped, the site was turned off, deleted or given a public URL, or a key was revoked."
                    .into(),
            ),
            4006 => Next::Exit(exit::REFUSED, "The site was deleted.".into()),
            4010 => Next::Exit(
                exit::UPGRADE,
                "This connector version is no longer supported. Upgrade authproxy-connector."
                    .into(),
            ),
            _ => Next::Exit(
                exit::ERROR,
                format!("The relay closed the tunnel ({code})."),
            ),
        },
        // A 4000/4002 this connector detected itself means the RELAY broke the protocol (a reused
        // stream id, a window overrun): a new connection starts from a clean state, so keep
        // reconnecting with the capped back-off. Only the relay's own 4000/4002, which says THIS
        // connector is broken, counts toward "twice in a row".
        CloseAction::ReconnectOnceThenExit if !by_peer => Next::Backoff(None),
        CloseAction::ReconnectOnceThenExit => {
            *protocol_errors += 1;
            if *protocol_errors > 1 {
                Next::Exit(
                    exit::ERROR,
                    format!(
                        "Tunnel protocol error ({code}) twice in a row. Please report it with your version: authproxy-connector {}.",
                        config::cli_version()
                    ),
                )
            } else {
                Next::Backoff(None)
            }
        }
        CloseAction::ExitUnlessOwnResume => Next::Exit(
            exit::CONFLICT,
            "Another connector replaced this one for the site (4003).".into(),
        ),
        CloseAction::RetryEvery60s => Next::Backoff(Some(Duration::from_secs(60))),
        CloseAction::BackOff60sExitAfter3 => {
            *abuse_closes += 1;
            if *abuse_closes >= 3 {
                Next::Exit(
                    exit::ERROR,
                    "The relay closed the tunnel 3 times for exceeding its frame-rate limit (4011).".into(),
                )
            } else {
                Next::Backoff(Some(Duration::from_secs(60)))
            }
        }
    }
}

/// The warning for a close the connector reconnects from: who closed the tunnel, and why.
fn close_message(code: u16, reason: &str, by_peer: bool) -> String {
    let why = if reason.is_empty() {
        code.to_string()
    } else {
        format!("{code}: {reason}")
    };
    if by_peer {
        format!("The relay closed the tunnel ({why}).")
    } else {
        format!("This connector closed the tunnel: the relay broke the tunnel protocol ({why}).")
    }
}

fn reason_message(reason: &str, ticket: bool) -> String {
    match reason {
        "malformed" => "That isn't an AuthProxy tunnel credential.".into(),
        "bad_tag" => "This connector key is invalid; copy it again or create a new one.".into(),
        "unknown_key" => "This connector key doesn't exist (deleted?).".into(),
        "revoked" => "This connector key was revoked.".into(),
        "site_mismatch" => "This key or ticket belongs to a different site.".into(),
        "kid_not_found" => {
            "This connector key was retired; create a new one in the dashboard.".into()
        }
        r if ticket && r.starts_with("ticket_") => "The connect ticket was refused twice.".into(),
        "" => "The tunnel credential was refused.".into(),
        other => format!("The tunnel credential was refused ({other})."),
    }
}

/// The relay's own refusals are JSON with an `error`; a proxy on the way answers something else.
fn from_relay(body: &crate::json::Json) -> bool {
    body.get_str("error").is_some()
}

/// A refusal (4xx) that something between here and the relay answered: a company proxy's block page,
/// say. It proves nothing about the credential, the site or this version. (429 is retried anyway.)
fn refused_on_the_way(status: u16, body: &crate::json::Json) -> bool {
    (400..500).contains(&status) && status != 429 && !from_relay(body)
}

/// The warning for a refusal the connector retries.
fn refusal_message(status: u16, body: &crate::json::Json, tunnel_url: &str) -> String {
    if refused_on_the_way(status, body) {
        let host = ws::parse_url(tunnel_url).map_or_else(|| tunnel_url.to_string(), |u| u.host);
        return if status == 426 {
            format!("HTTP 426, but not from AuthProxy: a proxy on this network refuses WebSockets, which the tunnel needs. Ask your network team to let WebSockets through to {host}, or to exempt it from TLS inspection.")
        } else {
            format!("HTTP {status}, but not from the AuthProxy relay: something on the way, probably a proxy or firewall on this network, refused the connection. Ask your network team to allow {host}, WebSockets included.")
        };
    }
    format!("The relay answered HTTP {status}.")
}

/// The pre-upgrade refusals of §3.7.
pub fn after_refusal(
    status: u16,
    body: &crate::json::Json,
    retry_after: Option<u64>,
    ticket: bool,
    reminted: bool,
) -> Next {
    let reason = sanitize_terminal_text(body.get_str("reason").unwrap_or(""));
    let wait = retry_after.map(|s| Duration::from_secs(s.clamp(1, 600)));
    // Only the relay's own answer may end the tunnel.
    if refused_on_the_way(status, body) {
        return Next::Backoff(wait);
    }
    match status {
        400 => Next::Exit(exit::ERROR, format!("The relay refused the connect request as malformed ({reason}).")),
        401 if ticket && reason.starts_with("ticket_") && !reminted => Next::Remint,
        401 => Next::Exit(exit::REFUSED, reason_message(&reason, ticket)),
        403 if reason == "has_connector" => Next::Exit(
            exit::REFUSED,
            "A connector of your organization serves this app now (Connectors page in the dashboard), so its own key or sign-in is refused. Stop this program, or take the app off that connector.".into(),
        ),
        403 => Next::Exit(
            exit::REFUSED,
            format!("This site can't accept a tunnel connection ({}). Check that it is a tunnel site, enabled, and within your plan.", if reason.is_empty() { "forbidden" } else { &reason }),
        ),
        409 => Next::Exit(
            exit::CONFLICT,
            "Another connector is active for this site. Run again with --takeover to replace it.".into(),
        ),
        426 => Next::Exit(exit::UPGRADE, "No common tunnel protocol version. Upgrade authproxy-connector.".into()),
        429 => Next::Backoff(wait.or(Some(Duration::from_secs(60)))),
        503 => Next::Backoff(wait.or(Some(Duration::from_secs(60)))),
        _ => Next::Backoff(wait),
    }
}

impl Supervisor<'_> {
    fn bearer(&self) -> Result<(String, Option<String>), AppError> {
        match &self.credential {
            Credential::Key(k) => Ok((k.clone(), api::key_site(k))),
            Credential::App { key, app, .. } => Ok((key.clone(), Some(app.clone()))),
            Credential::Ticket { org, site } => {
                let t = session::with_bearer(self.http, &self.env, (self.now_ms)(), |bearer| {
                    api::mint_ticket(self.http, &self.env, bearer, org, site)
                })?;
                Ok((t.ticket, t.site_id))
            }
        }
    }

    /// Runs until the tunnel must stop. Returns the process exit code.
    pub fn run(&self) -> i32 {
        self.run_until_end().exit
    }

    /// The same, with the cause. For one app of several, the reason is not printed: the caller says what follows from it.
    pub fn run_until_end(&self) -> End {
        let stopped = || End {
            exit: exit::OK,
            cause: Cause::Stopped,
        };
        let one_of_several = matches!(self.credential, Credential::App { .. });
        if let Some(proxy) = ws::parse_url(&self.env.tunnel_url)
            .filter(|u| u.tls)
            .and_then(|u| self.outbound.describe(&u.host, u.port))
        {
            log::info(&format!("Connecting through the proxy {proxy}."));
        }
        let mut backoff = Backoff::default();
        let mut protocol_errors = 0u32;
        let mut abuse_closes = 0u32;
        let mut reminted = false;
        let mut resume_mem: Option<(String, String)> = None; // (site, connectorId)
        let mut first = true;
        let ticket_mode = matches!(self.credential, Credential::Ticket { .. });

        loop {
            if self.ctl.stopping() {
                return stopped();
            }
            let (bearer, site_id) = match self.bearer() {
                Ok(b) => b,
                Err(AppError::Relogin(m)) if first => {
                    log::error(&m);
                    return End {
                        exit: exit::RELOGIN,
                        cause: Cause::Other,
                    };
                }
                Err(AppError::Relogin(m)) => {
                    // The tunnel was up; only the sign-in it reconnects with lapsed (a borrowed CLI
                    // token, say). Keep trying: signing in from another terminal resumes it.
                    log::warn(&format!("Can't reconnect: {m} Retrying every 60 s."));
                    if self.ctl.sleep(Duration::from_secs(60)) {
                        return stopped();
                    }
                    continue;
                }
                Err(AppError::Transient(m)) => {
                    let d = backoff.next_delay();
                    log::warn(&format!("{m}. Retrying in {:.1} s.", d.as_secs_f64()));
                    if self.ctl.sleep(d) {
                        return stopped();
                    }
                    continue;
                }
                Err(e) => {
                    log::error(&e.to_string());
                    return End {
                        exit: e.exit_code(),
                        cause: Cause::Other,
                    };
                }
            };
            let resume = site_id.as_ref().and_then(|s| {
                resume_mem
                    .as_ref()
                    .filter(|(ms, _)| ms == s)
                    .map(|(_, id)| id.clone())
                    .or_else(|| store::load_resume(&self.env.name, s))
            });

            let mut headers = vec![
                ("Authorization".to_string(), format!("Bearer {bearer}")),
                ("User-Agent".to_string(), config::user_agent()),
            ];
            if let Some(r) = &resume {
                headers.push(("X-AuthProxy-Tunnel-Resume".into(), r.clone()));
            }
            if let Credential::App { app, start, .. } = &self.credential {
                headers.push(("X-AuthProxy-Tunnel-App".into(), app.clone()));
                headers.push(("X-AuthProxy-Tunnel-Start".into(), start.clone()));
            }
            if self.takeover {
                headers.push(("X-AuthProxy-Tunnel-Takeover".into(), "1".into()));
            }

            let mut cause = Cause::Other;
            let next = match ws::connect(
                &self.env.tunnel_url,
                &headers,
                SUBPROTOCOL,
                CONNECT_TIMEOUT,
                self.trust,
                self.outbound,
            ) {
                Err(HandshakeError::Refused {
                    status,
                    body,
                    retry_after,
                }) => {
                    cause = Cause::Refused(
                        status,
                        sanitize_terminal_text(body.get_str("reason").unwrap_or("")),
                    );
                    let n = after_refusal(status, &body, retry_after, ticket_mode, reminted);
                    reminted = n == Next::Remint;
                    if let Next::Backoff(_) = n {
                        log::warn(&refusal_message(status, &body, &self.env.tunnel_url));
                    }
                    n
                }
                Err(e) => {
                    log::warn(&format!("Can't reach the AuthProxy relay: {e}"));
                    Next::Backoff(None)
                }
                Ok(conn) => {
                    reminted = false;
                    let target = self.cfg.local.to_string();
                    let path = match self.cfg.local {
                        Local::Mcp(_) => "/mcp",
                        Local::Http(_) | Local::McpHttp(..) => "",
                    };
                    let mut welcomed_at: Option<Instant> = None;
                    let is_first = first;
                    let mut on_welcome = |w: &protocol::Welcome| {
                        welcomed_at = Some(Instant::now());
                        if is_first {
                            log::info(&format!("✓ {}{path} → {}", w.site_url, target));
                            if !one_of_several {
                                log::info("  Press Ctrl-C to stop.");
                            }
                        } else {
                            log::info(&format!("✓ reconnected: {}{path} → {}", w.site_url, target));
                        }
                        // ADR-071: the relay's release versions (or, from an older relay, the generic line).
                        notice::on_welcome(
                            w,
                            is_first && !NOTICED.swap(true, Ordering::Relaxed),
                            i64::try_from(crate::clock_now_ms() / 1000).unwrap_or(0),
                            &store::config_dir(),
                            &|k: &str| std::env::var(k).ok(),
                        );
                        if let Some(site) = &site_id {
                            if store::is_connector_id(&w.connector_id) {
                                resume_mem = Some((site.clone(), w.connector_id.clone()));
                                let _ = store::save_resume(&self.env.name, site, &w.connector_id);
                            }
                        }
                    };
                    let s = tunnel::run(conn, &self.cfg, &self.ctl, &mut on_welcome);
                    if s.welcome.is_some() {
                        first = false;
                    }
                    if welcomed_at.is_some_and(|t| t.elapsed() >= HEALTHY_AFTER) {
                        backoff.reset();
                        protocol_errors = 0;
                        abuse_closes = 0;
                    }
                    match s.outcome {
                        Outcome::Shutdown => {
                            log::info("Tunnel closed.");
                            return stopped();
                        }
                        Outcome::Lost(why) => {
                            if self.ctl.stopping() {
                                return stopped();
                            }
                            log::warn(&format!("Lost the relay connection ({why})."));
                            Next::Backoff(None)
                        }
                        Outcome::Closed {
                            code,
                            reason,
                            by_peer,
                        } => {
                            cause = Cause::Closed(code);
                            let n = after_close(
                                code,
                                by_peer,
                                &mut protocol_errors,
                                &mut abuse_closes,
                                self.ctl.stopping(),
                            );
                            match &n {
                                Next::Now => log::info(&format!(
                                    "↻ The relay is restarting ({code}); reconnecting now."
                                )),
                                Next::Backoff(_) => {
                                    log::warn(&close_message(code, &reason, by_peer))
                                }
                                _ => {}
                            }
                            n
                        }
                    }
                }
            };

            match next {
                Next::Now => {
                    // "At once", but spread over up to a second so a relay drain doesn't bring
                    // every connector back in the same millisecond.
                    backoff.reset();
                    if self.ctl.sleep(drain_jitter(&backoff.rng)) {
                        return stopped();
                    }
                }
                Next::Remint => {
                    backoff.reset();
                }
                Next::Backoff(min) => {
                    let d = min.unwrap_or_else(|| backoff.next_delay());
                    log::info(&format!("Reconnecting in {:.1} s.", d.as_secs_f64()));
                    if self.ctl.sleep(d) {
                        return stopped();
                    }
                }
                Next::Exit(code, msg) => {
                    if !msg.is_empty() && !one_of_several {
                        if code == exit::OK {
                            log::info(&msg);
                        } else {
                            log::error(&msg);
                        }
                    }
                    return End { exit: code, cause };
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json;

    #[test]
    fn backoff_schedule() {
        let want = [500, 1000, 2000, 4000, 8000, 16000, 30000, 30000];
        for (i, w) in want.iter().enumerate() {
            assert_eq!(Backoff::base(i as u32), Duration::from_millis(*w));
        }
        let mut b = Backoff::default();
        for i in 0..10 {
            let d = b.next_delay().as_millis() as f64;
            let base = Backoff::base(i).as_millis() as f64;
            assert!(
                d >= base * 0.8 - 1.0 && d <= base * 1.2 + 1.0,
                "{d} vs {base}"
            );
        }
        b.reset();
        assert!(b.next_delay() <= Duration::from_millis(600));
    }

    #[test]
    fn drain_jitter_is_at_most_a_second() {
        let rng = SystemRandom::new();
        for _ in 0..100 {
            assert!(drain_jitter(&rng) <= Duration::from_secs(1));
        }
    }

    #[test]
    fn drain_1012_always_reconnects_now() {
        let (mut p, mut a) = (0, 0);
        for _ in 0..100 {
            assert_eq!(after_close(1012, true, &mut p, &mut a, false), Next::Now);
        }
        assert_eq!(after_close(4007, true, &mut p, &mut a, false), Next::Now);
        assert_eq!((p, a), (0, 0));
    }

    #[test]
    fn close_code_table() {
        let (mut p, mut a) = (0, 0);
        assert_eq!(
            after_close(1006, true, &mut p, &mut a, false),
            Next::Backoff(None)
        );
        assert_eq!(
            after_close(4008, true, &mut p, &mut a, false),
            Next::Backoff(None)
        );
        match after_close(4004, true, &mut p, &mut a, false) {
            Next::Exit(exit::REFUSED, m) => {
                // 4004 covers a revoked key, a disabled site and a switch to a public URL.
                assert!(m.contains("AuthProxy ended this tunnel"), "{m}");
                for cause in [
                    "a key was revoked",
                    "the share was stopped",
                    "turned off, deleted",
                    "given a public URL",
                ] {
                    assert!(m.contains(cause), "{m} lacks {cause}");
                }
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            after_close(4006, true, &mut p, &mut a, false),
            Next::Exit(exit::REFUSED, _)
        ));
        assert!(matches!(
            after_close(4003, true, &mut p, &mut a, false),
            Next::Exit(exit::CONFLICT, _)
        ));
        assert!(matches!(
            after_close(4010, true, &mut p, &mut a, false),
            Next::Exit(exit::UPGRADE, _)
        ));
        assert_eq!(
            after_close(1000, true, &mut p, &mut a, true),
            Next::Exit(exit::OK, String::new())
        );
        assert_eq!(
            after_close(4005, true, &mut p, &mut a, false),
            Next::Backoff(Some(Duration::from_secs(60)))
        );
        // 4000/4002: reconnect once, then exit.
        assert_eq!(
            after_close(4000, true, &mut p, &mut a, false),
            Next::Backoff(None)
        );
        assert!(matches!(
            after_close(4002, true, &mut p, &mut a, false),
            Next::Exit(exit::ERROR, _)
        ));
        // 4011: 60 s twice, exit on the third.
        assert_eq!(
            after_close(4011, true, &mut p, &mut a, false),
            Next::Backoff(Some(Duration::from_secs(60)))
        );
        assert_eq!(
            after_close(4011, true, &mut p, &mut a, false),
            Next::Backoff(Some(Duration::from_secs(60)))
        );
        assert!(matches!(
            after_close(4011, true, &mut p, &mut a, false),
            Next::Exit(exit::ERROR, _)
        ));
    }

    #[test]
    fn a_protocol_error_this_connector_detected_never_ends_the_tunnel() {
        // 2026-12-06: a relay that reused a stream id after a wake closed every reconnect with a
        // self-detected 4000, and "twice in a row" ended the tunnel. Those keep reconnecting.
        let (mut p, mut a) = (0, 0);
        for code in [4000, 4002, 4000, 4000, 4002] {
            assert_eq!(
                after_close(code, false, &mut p, &mut a, false),
                Next::Backoff(None)
            );
        }
        assert_eq!(p, 0);
        // The relay's own 4000 still counts: once, then exit.
        assert_eq!(
            after_close(4000, true, &mut p, &mut a, false),
            Next::Backoff(None)
        );
        assert_eq!(
            after_close(4000, false, &mut p, &mut a, false),
            Next::Backoff(None)
        );
        assert!(matches!(
            after_close(4000, true, &mut p, &mut a, false),
            Next::Exit(exit::ERROR, _)
        ));
    }

    #[test]
    fn the_close_warning_names_who_closed_the_tunnel() {
        let ours = close_message(4000, "OPEN with an even or reused stream id", false);
        assert!(!ours.contains("The relay closed"), "{ours}");
        assert!(
            ours.starts_with("This connector closed the tunnel"),
            "{ours}"
        );
        assert!(
            ours.contains("(4000: OPEN with an even or reused stream id)"),
            "{ours}"
        );
        assert_eq!(
            close_message(1006, "", true),
            "The relay closed the tunnel (1006)."
        );
        assert_eq!(
            close_message(4008, "stale keepalive", true),
            "The relay closed the tunnel (4008: stale keepalive)."
        );
    }

    #[test]
    fn refusal_table() {
        let body = |r: &str| json::parse(&format!(r#"{{"error":"x","reason":"{r}"}}"#)).unwrap();
        assert_eq!(
            after_refusal(401, &body("ticket_used"), None, true, false),
            Next::Remint
        );
        assert!(matches!(
            after_refusal(401, &body("ticket_used"), None, true, true),
            Next::Exit(exit::REFUSED, _)
        ));
        match after_refusal(401, &body("bad_tag"), None, false, false) {
            Next::Exit(exit::REFUSED, m) => assert!(m.contains("copy it again")),
            other => panic!("{other:?}"),
        }
        assert!(
            matches!(after_refusal(409, &body(""), None, false, false), Next::Exit(exit::CONFLICT, m) if m.contains("--takeover"))
        );
        assert!(matches!(
            after_refusal(426, &body(""), None, false, false),
            Next::Exit(exit::UPGRADE, _)
        ));
        // A page from a proxy in between says nothing about the key, the site or the version: every
        // status that ends the tunnel when the relay sends it is retried.
        for page in [json::Json::Null, json::parse(r#"{"code":"no"}"#).unwrap()] {
            for status in [400, 401, 403, 407, 409, 426] {
                for ticket in [true, false] {
                    assert_eq!(
                        after_refusal(status, &page, None, ticket, false),
                        Next::Backoff(None),
                        "{status}"
                    );
                }
                let m = refusal_message(status, &page, "wss://tunnel.example.com/v1/connect");
                assert!(
                    m.starts_with(&format!("HTTP {status}, but not from")),
                    "{m}"
                );
                assert!(m.contains(" tunnel.example.com,"), "{m}");
                assert_eq!(status == 426, m.contains("refuses WebSockets"), "{m}");
            }
        }
        assert_eq!(
            refusal_message(503, &json::Json::Null, "wss://t/"),
            "The relay answered HTTP 503."
        );
        assert!(matches!(
            after_refusal(403, &body("plan_cap"), None, false, false),
            Next::Exit(exit::REFUSED, _)
        ));
        assert_eq!(
            after_refusal(503, &body(""), Some(5), false, false),
            Next::Backoff(Some(Duration::from_secs(5)))
        );
        assert_eq!(
            after_refusal(503, &body(""), None, false, false),
            Next::Backoff(Some(Duration::from_secs(60)))
        );
        assert_eq!(
            after_refusal(429, &body(""), Some(30), false, false),
            Next::Backoff(Some(Duration::from_secs(30)))
        );
        assert_eq!(
            after_refusal(502, &body(""), None, false, false),
            Next::Backoff(None)
        );
        // A hostile reason can't reach the terminal raw.
        match after_refusal(403, &body("x\\u001b[2J"), None, false, false) {
            Next::Exit(_, m) => assert!(!m.contains('\u{1b}')),
            other => panic!("{other:?}"),
        }
    }
}
