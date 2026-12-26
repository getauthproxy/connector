//! The CLI's error taxonomy. Each variant maps to a distinct, stable exit code
//! (`AppError::exit_code`) so scripts can react: `2` usage, `3` oauth/permission,
//! `4` re-login required, `1` anything else.

use crate::supervisor::exit;
use std::fmt;

#[derive(Debug)]
pub enum AppError {
    /// No usable session — the user must run `authproxy-connector login` (exit 4).
    Relogin(String),
    /// Bad invocation: unknown/ missing flag, bad value (exit 2).
    Usage(String),
    /// OAuth flow failure, optionally carrying the RFC error code (exit 3).
    OAuth {
        message: String,
        code: Option<String>,
    },
    /// A failure worth retrying: the network, a 429 or a 5xx (the supervisor backs off).
    Transient(String),
    /// AuthProxy refused the credential or the request for this site or org (403), or knows no such site (404); exit 3.
    Refused(String),
    /// Anything else (exit 1).
    Generic(String),
}

impl AppError {
    /// The process exit code (documented in the README), before and after the tunnel was up.
    pub fn exit_code(&self) -> i32 {
        match self {
            AppError::Usage(_) => exit::USAGE,
            AppError::Relogin(_) => exit::RELOGIN,
            AppError::OAuth { .. } | AppError::Refused(_) => exit::REFUSED,
            AppError::Generic(_) | AppError::Transient(_) => exit::ERROR,
        }
    }
    pub fn oauth(message: impl Into<String>, code: Option<String>) -> Self {
        AppError::OAuth {
            message: message.into(),
            code,
        }
    }
    pub fn oauth_code(&self) -> Option<&str> {
        match self {
            AppError::OAuth { code, .. } => code.as_deref(),
            _ => None,
        }
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AppError::Relogin(m) => write!(f, "{m}"),
            AppError::Usage(m) => write!(f, "{m}"),
            AppError::OAuth { message, .. } => write!(f, "{message}"),
            AppError::Transient(m) => write!(f, "{m}"),
            AppError::Refused(m) => write!(f, "{m}"),
            AppError::Generic(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for AppError {}

impl From<std::io::Error> for AppError {
    fn from(e: std::io::Error) -> Self {
        AppError::Generic(e.to_string())
    }
}
