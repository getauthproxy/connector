//! Session helper: produce a valid bearer for API calls, refreshing transparently
//! when the cached access token is near expiry, and surfacing a clear "re-login"
//! signal when the refresh token is gone or rejected.

use crate::cli_store::{self, Unusable};
use crate::config::EnvConfig;
use crate::error::AppError;
use crate::httpcore::Http;
use crate::log;
use crate::oauth;
use crate::store::{self, Credentials};
use std::sync::atomic::{AtomicBool, Ordering};

/// Refresh when fewer than this many ms remain on the access token.
const REFRESH_SKEW_MS: i128 = 60_000;

/// Return valid credentials for an environment, refreshing the access token in
/// place if it is expired/near-expiry. Returns an `AppError::Relogin` if there is
/// no cached session or the refresh fails.
pub fn get_valid_credentials(
    http: &Http,
    env: &EnvConfig,
    now_ms: i128,
) -> Result<Credentials, AppError> {
    valid_credentials(http, env, now_ms, None)
}

/// `rejected`: an access token that the server just refused. It is refreshed whatever this computer's clock says: a
/// clock that was wrong at sign-in, or corrected since, makes an expired token look fresh for hours.
fn valid_credentials(
    http: &Http,
    env: &EnvConfig,
    now_ms: i128,
    rejected: Option<&str>,
) -> Result<Credentials, AppError> {
    let creds = store::load_credentials(&env.name).ok_or_else(|| {
        AppError::Relogin("Not logged in. Run `authproxy-connector login` first.".into())
    })?;

    // SECURITY (review M1): the token is audience-bound to the origins it was
    // minted for. If the active env's origins differ from what the token was
    // cached against (e.g. an AUTHPROXY_* override slipped into the shell), REFUSE
    // to send the bearer rather than leak it to the new (possibly hostile) host.
    if creds.as_base != env.as_base
        || creds.api_base != env.api_base
        || creds.resource != env.resource
    {
        return Err(AppError::Relogin(
            "The configured AuthProxy origins differ from your cached session. Run `authproxy-connector login` again (and check any AUTHPROXY_* override env vars)."
                .into(),
        ));
    }

    let fresh = now_ms < (creds.expires_at as i128) - REFRESH_SKEW_MS
        && rejected != Some(creds.access_token.as_str());
    if fresh {
        return Ok(creds);
    }

    let refresh_token = match &creds.refresh_token {
        Some(rt) => rt.clone(),
        None => {
            return Err(AppError::Relogin(
                "Your session has expired. Run `authproxy-connector login` to sign in again."
                    .into(),
            ))
        }
    };

    match oauth::refresh_access_token(http, env, &creds.client_id, &refresh_token) {
        Ok(refreshed) => {
            let updated = Credentials {
                access_token: refreshed.access_token,
                // The AS rotates refresh tokens; keep the new one (fall back to old).
                refresh_token: refreshed.refresh_token.or(Some(refresh_token)),
                scope: if refreshed.scope.is_empty() {
                    creds.scope.clone()
                } else {
                    refreshed.scope
                },
                expires_at: (now_ms + (refreshed.expires_in as i128) * 1000) as i64,
                ..creds
            };
            match store::save_credentials(&env.name, &updated) {
                Ok(()) => {}
                // The old refresh token is spent: use the new session while this process runs.
                Err(e) if rejected.is_some() => log::warn(&format!(
                    "Couldn't save the refreshed login ({}). You may have to sign in again after a restart.",
                    AppError::from(e)
                )),
                Err(e) => return Err(e.into()),
            }
            Ok(updated)
        }
        Err(AppError::OAuth { .. }) => Err(AppError::Relogin(
            "Your session has expired. Run `authproxy-connector login` to sign in again.".into(),
        )),
        Err(other) => Err(other),
    }
}

/// A new bearer after the server refused `rejected`, from the connector's own login. `None` when that login isn't
/// where the token came from (the CLI's session is read-only for us) or it can't be refreshed.
fn after_rejection(
    http: &Http,
    env: &EnvConfig,
    now_ms: i128,
    rejected: &str,
) -> Result<Option<String>, AppError> {
    if store::load_credentials(&env.name).is_none() {
        return Ok(None);
    }
    match valid_credentials(http, env, now_ms, Some(rejected)) {
        Ok(c) => Ok(Some(c.access_token).filter(|t| t != rejected)),
        Err(AppError::Relogin(_)) => Ok(None),
        Err(e) => Err(e),
    }
}

/// A login was refreshed because the server refused it, and nothing worked since. Not again before something does: a
/// 401 that isn't about the token would otherwise spend a refresh token at every retry.
static REFRESHED: AtomicBool = AtomicBool::new(false);

/// `call` with a bearer; once more with a refreshed one when the server refuses the first.
pub fn with_bearer<T>(
    http: &Http,
    env: &EnvConfig,
    now_ms: i128,
    call: impl Fn(&str) -> Result<T, AppError>,
) -> Result<T, AppError> {
    with_bearer_once(http, env, now_ms, &REFRESHED, call)
}

fn with_bearer_once<T>(
    http: &Http,
    env: &EnvConfig,
    now_ms: i128,
    refreshed: &AtomicBool,
    call: impl Fn(&str) -> Result<T, AppError>,
) -> Result<T, AppError> {
    let bearer = api_bearer(http, env, now_ms)?;
    let mut result = call(&bearer);
    if matches!(result, Err(AppError::Relogin(_))) && !refreshed.swap(true, Ordering::Relaxed) {
        if let Some(fresh) = after_rejection(http, env, now_ms, &bearer)? {
            result = call(&fresh);
        }
    }
    if result.is_ok() {
        refreshed.store(false, Ordering::Relaxed);
    }
    result
}

/// A bearer for the dashboard API (connect tickets, `<port>`'s site lookup), from, in order:
/// 1. the connector's own login (`authproxy-connector login`), refreshed as needed;
/// 2. the `authproxy` CLI's session, read-only and only while its access token is fresh
///    (see [`cli_store`]): whoever signed in with the CLI doesn't sign in again.
pub fn api_bearer(http: &Http, env: &EnvConfig, now_ms: i128) -> Result<String, AppError> {
    let mut own_problem = None;
    if store::load_credentials(&env.name).is_some() {
        match get_valid_credentials(http, env, now_ms) {
            Ok(c) => return Ok(c.access_token),
            Err(AppError::Relogin(m)) => own_problem = Some(m),
            Err(e) => return Err(e),
        }
    }
    match cli_store::access_token(env, now_ms) {
        Ok(token) => Ok(token),
        Err(why) => {
            let cli = match why {
                Unusable::Absent => None,
                Unusable::Expired => Some("Your `authproxy` CLI session has expired: run any `authproxy` command (it refreshes the session) or `authproxy login`."),
                Unusable::ReadOnly => Some("Your `authproxy` CLI session is read-only, and tunnels need `dashboard:write`: run `authproxy login` without `--read-only`."),
                Unusable::OtherOrigins => Some("Your `authproxy` CLI session is for other AuthProxy origins (check AUTHPROXY_* overrides and --staging)."),
                Unusable::Unsafe => Some("Not using the `authproxy` CLI's credentials: the file is a symlink, not yours, or readable by others (it should be 0600)."),
            };
            let mut msg = String::new();
            if let Some(m) = own_problem {
                msg.push_str(&m);
                msg.push(' ');
            }
            match cli {
                Some(c) => {
                    msg.push_str(c);
                    msg.push_str(" Or sign the connector in on its own: `authproxy-connector login`.");
                }
                None if msg.is_empty() => msg.push_str(
                    "Not signed in. Run `authproxy-connector login`, or sign in with the AuthProxy CLI (`authproxy login`): the connector uses its session too.",
                ),
                None => {}
            }
            Err(AppError::Relogin(msg.trim().to_string()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::EnvName;
    use crate::httpcore::{HttpRequest, HttpResponse};
    use std::cell::RefCell;

    fn env() -> EnvConfig {
        EnvConfig {
            name: EnvName::Prod,
            as_base: "https://authproxy.app".into(),
            api_base: "https://dash.authproxy.app".into(),
            resource: "https://dash.authproxy.app".into(),
            tunnel_url: "wss://tunnel.authproxy.app/v1/connect".into(),
        }
    }

    fn saved(access: &str, refresh: Option<&str>) {
        let e = env();
        store::save_credentials(
            &e.name,
            &Credentials {
                client_id: "c".into(),
                access_token: access.into(),
                refresh_token: refresh.map(Into::into),
                scope: "dashboard:write".into(),
                // An hour ahead: this computer's clock says that the token is fresh.
                expires_at: 3_600_000,
                resource: e.resource,
                as_base: e.as_base,
                api_base: e.api_base,
            },
        )
        .unwrap();
    }

    #[test]
    fn a_refused_token_is_refreshed_whatever_the_clock_says() {
        let _g = crate::testutil::env_lock();
        crate::testutil::with_temp_config_dir(|_| {
            let calls = RefCell::new(0);
            let transport = |_: &HttpRequest| {
                *calls.borrow_mut() += 1;
                Ok(HttpResponse {
                    status: 200,
                    body: r#"{"access_token":"new","refresh_token":"r2","expires_in":3600,"scope":"dashboard:write","token_type":"Bearer"}"#.into(),
                    headers: Vec::new(),
                })
            };
            let http = Http {
                transport: &transport,
                verbose: false,
            };
            // No login of our own (the CLI's session, say): nothing to refresh.
            assert_eq!(after_rejection(&http, &env(), 0, "old").unwrap(), None);

            saved("old", Some("r1"));
            assert_eq!(api_bearer(&http, &env(), 0).unwrap(), "old");
            assert_eq!(*calls.borrow(), 0);
            let fresh = after_rejection(&http, &env(), 0, "old").unwrap();
            assert_eq!(fresh.as_deref(), Some("new"));
            assert_eq!(*calls.borrow(), 1);
            // Another process refreshed meanwhile: its token, without a second refresh.
            let again = after_rejection(&http, &env(), 0, "old").unwrap();
            assert_eq!(again.as_deref(), Some("new"));
            assert_eq!(*calls.borrow(), 1);

            // A 401 that isn't about the token: one refresh, however often we try, until something works.
            let refreshed = AtomicBool::new(false);
            let refuse = |_: &str| Err::<(), _>(AppError::Relogin("no".into()));
            for _ in 0..5 {
                assert!(with_bearer_once(&http, &env(), 0, &refreshed, refuse).is_err());
            }
            assert_eq!(*calls.borrow(), 2);
            assert!(with_bearer_once(&http, &env(), 0, &refreshed, |_| Ok(())).is_ok());
            // And the case it is for: the first token refused, the second taken.
            saved("old", Some("r1"));
            let got = with_bearer_once(&http, &env(), 0, &refreshed, |b| {
                if b == "old" {
                    Err(AppError::Relogin("expired".into()))
                } else {
                    Ok(b.to_string())
                }
            });
            assert_eq!(got.unwrap(), "new");

            // Nothing to refresh with: the caller keeps its "log in again".
            saved("old", None);
            assert_eq!(after_rejection(&http, &env(), 0, "old").unwrap(), None);
        });
    }
}
