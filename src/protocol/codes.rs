//! Error and close tables (ADR-040 §3.7, §3.9). `vectors/tables.json` carries the same tables;
//! `tests/vectors.rs` checks they are equal.

/// RESET codes (§3.9).
pub mod reset_code {
    pub const PROTOCOL_ERROR: u16 = 1;
    pub const INTERNAL: u16 = 2;
    pub const FLOW_CONTROL: u16 = 3;
    pub const REFUSED: u16 = 4;
    pub const CANCEL: u16 = 5;
    pub const TIMEOUT: u16 = 6;
    pub const STREAM_CLOSED: u16 = 7;
    pub const HEAD_TOO_LARGE: u16 = 8;
    pub const LIFETIME: u16 = 9;
    pub const LOCAL_CONNECT_FAILED: u16 = 100;
    pub const LOCAL_TIMEOUT: u16 = 101;
    pub const LOCAL_RESET: u16 = 102;
    pub const LOCAL_TLS: u16 = 103;
}

/// Who may send a RESET code (§3.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResetSentBy {
    Both,
    Cli,
    Do,
    CliDo,
}

/// The typed error `relay()` returns (§3.9); the proxy renders the branded page for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayError {
    Protocol,
    Internal,
    Busy,
    Timeout,
    LocalAppDown,
    LocalTimeout,
    LocalReset,
    LocalTls,
    Offline,
    Quota,
    AwakeQuota,
    HeadTooLarge,
}

impl RelayError {
    pub const ALL: [RelayError; 12] = [
        RelayError::Protocol,
        RelayError::Internal,
        RelayError::Busy,
        RelayError::Timeout,
        RelayError::LocalAppDown,
        RelayError::LocalTimeout,
        RelayError::LocalReset,
        RelayError::LocalTls,
        RelayError::Offline,
        RelayError::Quota,
        RelayError::AwakeQuota,
        RelayError::HeadTooLarge,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            RelayError::Protocol => "protocol",
            RelayError::Internal => "internal",
            RelayError::Busy => "busy",
            RelayError::Timeout => "timeout",
            RelayError::LocalAppDown => "local_app_down",
            RelayError::LocalTimeout => "local_timeout",
            RelayError::LocalReset => "local_reset",
            RelayError::LocalTls => "local_tls",
            RelayError::Offline => "offline",
            RelayError::Quota => "quota",
            RelayError::AwakeQuota => "awake_quota",
            RelayError::HeadTooLarge => "head_too_large",
        }
    }

    /// The HTTP status the proxy answers with.
    pub fn status(self) -> u16 {
        match self {
            RelayError::Protocol
            | RelayError::Internal
            | RelayError::LocalAppDown
            | RelayError::LocalReset
            | RelayError::LocalTls => 502,
            RelayError::Busy | RelayError::Offline => 503,
            RelayError::Timeout | RelayError::LocalTimeout => 504,
            RelayError::Quota | RelayError::AwakeQuota => 429,
            RelayError::HeadTooLarge => 431,
        }
    }

    /// `Retry-After` seconds, when the proxy sends one.
    pub fn retry_after(self) -> Option<u32> {
        match self {
            RelayError::Busy => Some(1),
            _ => None,
        }
    }
}

/// One row of the RESET table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResetCodeInfo {
    pub code: u16,
    pub name: &'static str,
    pub sent_by: ResetSentBy,
    /// The `relay()` error when this RESET arrives before HEAD; `None` = no response is owed.
    pub relay_error: Option<RelayError>,
}

const fn rc(
    code: u16,
    name: &'static str,
    sent_by: ResetSentBy,
    relay_error: Option<RelayError>,
) -> ResetCodeInfo {
    ResetCodeInfo {
        code,
        name,
        sent_by,
        relay_error,
    }
}

/// RESET codes (§3.9), in ascending order.
pub const RESET_CODES: [ResetCodeInfo; 13] = [
    rc(
        1,
        "PROTOCOL_ERROR",
        ResetSentBy::Both,
        Some(RelayError::Protocol),
    ),
    rc(2, "INTERNAL", ResetSentBy::Both, Some(RelayError::Internal)),
    rc(
        3,
        "FLOW_CONTROL",
        ResetSentBy::Both,
        Some(RelayError::Protocol),
    ),
    rc(4, "REFUSED", ResetSentBy::Cli, Some(RelayError::Busy)),
    rc(5, "CANCEL", ResetSentBy::Do, None),
    rc(6, "TIMEOUT", ResetSentBy::Both, Some(RelayError::Timeout)),
    rc(7, "STREAM_CLOSED", ResetSentBy::Both, None),
    rc(
        8,
        "HEAD_TOO_LARGE",
        ResetSentBy::CliDo,
        Some(RelayError::Protocol),
    ),
    rc(9, "LIFETIME", ResetSentBy::Do, None),
    rc(
        100,
        "LOCAL_CONNECT_FAILED",
        ResetSentBy::Cli,
        Some(RelayError::LocalAppDown),
    ),
    rc(
        101,
        "LOCAL_TIMEOUT",
        ResetSentBy::Cli,
        Some(RelayError::LocalTimeout),
    ),
    rc(
        102,
        "LOCAL_RESET",
        ResetSentBy::Cli,
        Some(RelayError::LocalReset),
    ),
    rc(
        103,
        "LOCAL_TLS",
        ResetSentBy::Cli,
        Some(RelayError::LocalTls),
    ),
];

/// The table row of a RESET code, if it is one this version knows.
pub fn reset_code_info(code: u16) -> Option<ResetCodeInfo> {
    RESET_CODES.iter().copied().find(|r| r.code == code)
}

/// The `relay()` error for a RESET that arrives before HEAD. An unknown code, and CANCEL,
/// STREAM_CLOSED and LIFETIME (no response at all), are `internal`.
pub fn relay_error_for_reset(code: u16) -> RelayError {
    reset_code_info(code)
        .and_then(|r| r.relay_error)
        .unwrap_or(RelayError::Internal)
}

/// WebSocket close codes (§3.9).
pub mod close_code {
    pub const NORMAL: u16 = 1000;
    pub const GOING_AWAY: u16 = 1001;
    pub const ABNORMAL: u16 = 1006;
    pub const INTERNAL: u16 = 1011;
    pub const RESTART: u16 = 1012;
    pub const PROTOCOL_ERROR: u16 = 4000;
    pub const FLOW_CONTROL: u16 = 4002;
    pub const REPLACED: u16 = 4003;
    pub const REVOKED: u16 = 4004;
    pub const TUNNELS_DISABLED: u16 = 4005;
    pub const SITE_DELETED: u16 = 4006;
    pub const RESYNC: u16 = 4007;
    pub const STALE: u16 = 4008;
    pub const VERSION_UNSUPPORTED: u16 = 4010;
    pub const ABUSE_LIMIT: u16 = 4011;
}

/// What the CLI does after each close code (§3.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseAction {
    Exit,
    Reconnect,
    ReconnectNow,
    ReconnectOnceThenExit,
    ExitUnlessOwnResume,
    RetryEvery60s,
    BackOff60sExitAfter3,
}

impl CloseAction {
    /// The `cli` value in `tables.json`.
    pub fn as_str(self) -> &'static str {
        match self {
            CloseAction::Exit => "exit",
            CloseAction::Reconnect => "reconnect",
            CloseAction::ReconnectNow => "reconnect_now",
            CloseAction::ReconnectOnceThenExit => "reconnect_once_then_exit",
            CloseAction::ExitUnlessOwnResume => "exit_unless_own_resume",
            CloseAction::RetryEvery60s => "retry_every_60s",
            CloseAction::BackOff60sExitAfter3 => "back_off_60s_exit_after_3",
        }
    }
}

/// Close codes (§3.9) with their name and the CLI's action, in ascending order.
pub const CLOSE_CODES: [(u16, &str, CloseAction); 15] = [
    (1000, "NORMAL", CloseAction::Exit),
    (1001, "GOING_AWAY", CloseAction::Reconnect),
    (1006, "ABNORMAL", CloseAction::Reconnect),
    (1011, "INTERNAL", CloseAction::Reconnect),
    // ADR-040 PR 2b: the drain's close.
    (1012, "RESTART", CloseAction::ReconnectNow),
    (4000, "PROTOCOL_ERROR", CloseAction::ReconnectOnceThenExit),
    (4002, "FLOW_CONTROL", CloseAction::ReconnectOnceThenExit),
    (4003, "REPLACED", CloseAction::ExitUnlessOwnResume),
    (4004, "REVOKED", CloseAction::Exit),
    (4005, "TUNNELS_DISABLED", CloseAction::RetryEvery60s),
    (4006, "SITE_DELETED", CloseAction::Exit),
    (4007, "RESYNC", CloseAction::ReconnectNow),
    (4008, "STALE", CloseAction::Reconnect),
    (4010, "VERSION_UNSUPPORTED", CloseAction::Exit),
    (4011, "ABUSE_LIMIT", CloseAction::BackOff60sExitAfter3),
];

/// The CLI's action for a close code. Unlisted codes reconnect: the standard 1xxx codes the table
/// leaves out are transient, and an unknown 4xxx from a newer relay must not end the tunnel.
pub fn close_action(code: u16) -> CloseAction {
    CLOSE_CODES
        .iter()
        .find(|(c, _, _)| *c == code)
        .map(|(_, _, a)| *a)
        .unwrap_or(CloseAction::Reconnect)
}

/// GOAWAY codes (§3.9): 0 normal, 1 draining or id space exhausted; 4xxx mirror the close codes.
pub mod goaway_code {
    pub const NORMAL: u16 = 0;
    pub const DRAINING: u16 = 1;
}

/// What the CLI does on an HTTP refusal before the upgrade (§3.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectAction {
    Exit,
    MintOnceOrExit,
    ExitSuggestTakeover,
    ExitUpgradeCli,
    BackOff,
    RetryEvery60s,
}

impl ConnectAction {
    /// The `cli` value in `tables.json`.
    pub fn as_str(self) -> &'static str {
        match self {
            ConnectAction::Exit => "exit",
            ConnectAction::MintOnceOrExit => "mint_once_or_exit",
            ConnectAction::ExitSuggestTakeover => "exit_suggest_takeover",
            ConnectAction::ExitUpgradeCli => "exit_upgrade_cli",
            ConnectAction::BackOff => "back_off",
            ConnectAction::RetryEvery60s => "retry_every_60s",
        }
    }
}

/// HTTP refusals before the upgrade (§3.7): status, meaning, the CLI's action.
pub const CONNECT_ERRORS: [(u16, &str, ConnectAction); 7] = [
    (400, "malformed request", ConnectAction::Exit),
    (
        401,
        "bad, expired or used ticket, or bad key",
        ConnectAction::MintOnceOrExit,
    ),
    (
        403,
        "not a tunnel site, disabled, plan cap or abuse-disabled",
        ConnectAction::Exit,
    ),
    (
        409,
        "another connector identity is active",
        ConnectAction::ExitSuggestTakeover,
    ),
    (426, "no common version", ConnectAction::ExitUpgradeCli),
    (429, "rate limited", ConnectAction::BackOff),
    (503, "tunnels disabled", ConnectAction::RetryEvery60s),
];

/// The CLI's action for an HTTP status refusing the upgrade, if the table lists it.
pub fn connect_error_action(status: u16) -> Option<ConnectAction> {
    CONNECT_ERRORS
        .iter()
        .find(|(s, _, _)| *s == status)
        .map(|(_, _, a)| *a)
}

/// RFC 6455 close codes carried by WS_CLOSE (ADR-052 §3.1): the ones this protocol itself uses. A
/// browser's or a local app's own code (3000–4999, or any other registered one) passes through.
pub mod ws_close_code {
    pub const NORMAL: u16 = 1000;
    pub const GOING_AWAY: u16 = 1001;
    pub const PROTOCOL_ERROR: u16 = 1002;
    pub const UNSUPPORTED_DATA: u16 = 1003;
    /// Never on the wire: a close frame without a code.
    pub const NO_STATUS: u16 = 1005;
    /// Never on the wire: the connection dropped without a close frame.
    pub const ABNORMAL: u16 = 1006;
    pub const INVALID_PAYLOAD: u16 = 1007;
    pub const POLICY_VIOLATION: u16 = 1008;
    pub const MESSAGE_TOO_BIG: u16 = 1009;
    pub const INTERNAL_ERROR: u16 = 1011;
    pub const SERVICE_RESTART: u16 = 1012;
    pub const TRY_AGAIN_LATER: u16 = 1013;
}

/// `tables.json` → `ws.closeCodes`, in its order.
pub const WS_CLOSE_CODES: [(&str, u16); 10] = [
    ("NORMAL", ws_close_code::NORMAL),
    ("GOING_AWAY", ws_close_code::GOING_AWAY),
    ("PROTOCOL_ERROR", ws_close_code::PROTOCOL_ERROR),
    ("UNSUPPORTED_DATA", ws_close_code::UNSUPPORTED_DATA),
    ("INVALID_PAYLOAD", ws_close_code::INVALID_PAYLOAD),
    ("POLICY_VIOLATION", ws_close_code::POLICY_VIOLATION),
    ("MESSAGE_TOO_BIG", ws_close_code::MESSAGE_TOO_BIG),
    ("INTERNAL_ERROR", ws_close_code::INTERNAL_ERROR),
    ("SERVICE_RESTART", ws_close_code::SERVICE_RESTART),
    ("TRY_AGAIN_LATER", ws_close_code::TRY_AGAIN_LATER),
];

/// Whether a close code may go on the wire (RFC 6455 §7.4): 1000–1003, 1007–1014 and 3000–4999.
/// 1004 is reserved, 1005 / 1006 / 1015 are never sent, 1016–2999 are reserved for the protocol.
pub fn is_sendable_ws_close_code(code: u16) -> bool {
    matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
}

/// The code to forward for a close the other side saw: 1005 (no status) → 1000, any other code
/// that must not be sent (1006 abnormal, 1015 TLS, …) → 1011.
pub fn forwardable_ws_close_code(code: u16) -> u16 {
    if is_sendable_ws_close_code(code) {
        code
    } else if code == ws_close_code::NO_STATUS {
        ws_close_code::NORMAL
    } else {
        ws_close_code::INTERNAL_ERROR
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ws_close_codes_forward_as_sendable_ones() {
        assert_eq!(forwardable_ws_close_code(1000), 1000);
        assert_eq!(forwardable_ws_close_code(4321), 4321);
        assert_eq!(forwardable_ws_close_code(1005), 1000);
        assert_eq!(forwardable_ws_close_code(1006), 1011);
        assert_eq!(forwardable_ws_close_code(1015), 1011);
        assert_eq!(forwardable_ws_close_code(1004), 1011);
        assert_eq!(forwardable_ws_close_code(0), 1011);
        for code in 0..=u16::MAX {
            assert!(is_sendable_ws_close_code(forwardable_ws_close_code(code)));
        }
    }
}
