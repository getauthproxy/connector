//! OAuth 2.1 device-grant flow (RFC 8628) against the AuthProxy authorization server.
//!
//!   1. DCR a public device client (RFC 7591).
//!   2. POST /_as/device_authorization → user_code + verification_uri + device_code.
//!   3. Poll /_as/token with grant_type device_code until approved, honouring
//!      authorization_pending / slow_down / expired_token / access_denied.
//!
//! The poll loop takes injectable sleep/clock so it is testable without real time.

use crate::config::{self, EnvConfig};
use crate::error::AppError;
use crate::httpcore::Http;
use crate::json::Json;

const DEVICE_CODE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
/// A loopback redirect — the AS requires `redirect_uris` even for a device client.
const DEVICE_REDIRECT_URI: &str = "http://127.0.0.1/callback";

#[derive(Debug)]
pub struct DeviceClient {
    pub client_id: String,
}

#[derive(Debug)]
pub struct DeviceAuthorization {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: Option<String>,
    pub interval: i64,
    pub expires_in: i64,
}

#[derive(Debug)]
pub struct TokenResult {
    pub access_token: String,
    pub refresh_token: Option<String>,
    pub scope: String,
    pub expires_in: i64,
}

fn err_desc(body: &Json) -> String {
    body.get_str("error_description")
        .or_else(|| body.get_str("error"))
        .unwrap_or("unknown error")
        .to_string()
}

fn pairs(kv: &[(&str, &str)]) -> Vec<(String, String)> {
    kv.iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

/// Dynamic Client Registration of a public device client.
pub fn register_device_client(http: &Http, env: &EnvConfig) -> Result<DeviceClient, AppError> {
    let ep = config::as_endpoints(env);
    let payload = Json::Obj(vec![
        (
            "client_name".into(),
            Json::Str("AuthProxy Connector".into()),
        ),
        (
            "redirect_uris".into(),
            Json::Arr(vec![Json::Str(DEVICE_REDIRECT_URI.into())]),
        ),
        (
            "token_endpoint_auth_method".into(),
            Json::Str("none".into()),
        ),
        (
            "grant_types".into(),
            Json::Arr(vec![
                Json::Str("authorization_code".into()),
                Json::Str("refresh_token".into()),
                Json::Str(DEVICE_CODE_GRANT.into()),
            ]),
        ),
        (
            "response_types".into(),
            Json::Arr(vec![Json::Str("code".into())]),
        ),
    ]);
    let (status, body) = http
        .post_json(&ep.registration, &payload)
        .map_err(|e| AppError::Generic(e.to_string()))?;
    let client_id = body.get_str("client_id");
    if status != 201 || client_id.is_none() {
        return Err(AppError::oauth(
            format!("Client registration failed ({status}): {}", err_desc(&body)),
            body.get_str("error").map(|s| s.to_string()),
        ));
    }
    Ok(DeviceClient {
        client_id: client_id.unwrap().to_string(),
    })
}

fn clamp(n: f64, lo: i64, hi: i64) -> i64 {
    let floored = n.floor() as i64;
    floored.max(lo).min(hi)
}

/// Start a device authorization request for a client + scope + resource.
pub fn request_device_authorization(
    http: &Http,
    env: &EnvConfig,
    client_id: &str,
    scope: &str,
) -> Result<DeviceAuthorization, AppError> {
    let ep = config::as_endpoints(env);
    let (status, body) = http
        .post_form(
            &ep.device_authorization,
            &pairs(&[
                ("client_id", client_id),
                ("resource", &env.resource),
                ("scope", scope),
            ]),
        )
        .map_err(|e| AppError::Generic(e.to_string()))?;

    let device_code = body.get_str("device_code");
    let user_code = body.get_str("user_code");
    let verification_uri = body.get_str("verification_uri");
    if status != 200 || device_code.is_none() || user_code.is_none() || verification_uri.is_none() {
        return Err(AppError::oauth(
            format!(
                "Device authorization failed ({status}): {}",
                err_desc(&body)
            ),
            body.get_str("error").map(|s| s.to_string()),
        ));
    }
    Ok(DeviceAuthorization {
        device_code: device_code.unwrap().to_string(),
        user_code: user_code.unwrap().to_string(),
        verification_uri: verification_uri.unwrap().to_string(),
        verification_uri_complete: body
            .get_str("verification_uri_complete")
            .map(|s| s.to_string()),
        // Clamp server-supplied timing (review L5).
        interval: clamp(
            body.get("interval").and_then(Json::as_f64).unwrap_or(5.0),
            1,
            30,
        ),
        expires_in: clamp(
            body.get("expires_in")
                .and_then(Json::as_f64)
                .unwrap_or(600.0),
            1,
            900,
        ),
    })
}

/// Injectable sleep + clock + progress tick for the poll loop.
pub struct PollHooks<'a> {
    pub sleep: &'a dyn Fn(u64),
    pub now_ms: &'a dyn Fn() -> i128,
    pub on_tick: &'a dyn Fn(),
}

/// Poll the token endpoint until the user approves (or the code expires).
pub fn poll_for_token(
    http: &Http,
    env: &EnvConfig,
    client_id: &str,
    device: &DeviceAuthorization,
    hooks: &PollHooks,
) -> Result<TokenResult, AppError> {
    let ep = config::as_endpoints(env);
    let mut interval_sec = device.interval;
    let deadline = (hooks.now_ms)() + (device.expires_in as i128) * 1000;

    loop {
        if (hooks.now_ms)() >= deadline {
            return Err(AppError::oauth(
                "The login request expired before it was approved. Run `authproxy-connector login` again.",
                Some("expired_token".into()),
            ));
        }
        (hooks.sleep)((interval_sec as u64) * 1000);
        (hooks.on_tick)();

        let res = http.post_form(
            &ep.token,
            &pairs(&[
                ("grant_type", DEVICE_CODE_GRANT),
                ("device_code", &device.device_code),
                ("client_id", client_id),
            ]),
        );
        let (status, body) = match res {
            Ok(v) => v,
            // Transient network error → keep trying until the deadline (review L5).
            Err(_) => continue,
        };
        // Transient server failures (5xx / 429 / WAF HTML) are not RFC 8628 grant
        // errors — retry until the deadline.
        if status >= 500 || status == 429 {
            continue;
        }

        if status == 200 {
            let access_token = body
                .get_str("access_token")
                .ok_or_else(|| AppError::oauth("Token endpoint returned no access_token.", None))?;
            return Ok(TokenResult {
                access_token: access_token.to_string(),
                refresh_token: body.get_str("refresh_token").map(|s| s.to_string()),
                scope: body.get_str("scope").unwrap_or("").to_string(),
                expires_in: body
                    .get("expires_in")
                    .and_then(Json::as_i64)
                    .unwrap_or(3600),
            });
        }

        match body.get_str("error") {
            Some("authorization_pending") => continue,
            Some("slow_down") => {
                interval_sec += 5;
                continue;
            }
            Some("access_denied") => {
                return Err(AppError::oauth(
                    "Access was denied at the approval screen.",
                    Some("access_denied".into()),
                ))
            }
            Some("expired_token") => return Err(AppError::oauth(
                "The login request expired before it was approved. Run `authproxy-connector login` again.",
                Some("expired_token".into()),
            )),
            other => {
                return Err(AppError::oauth(
                    format!("Login failed ({status}): {}", err_desc(&body)),
                    other.map(|s| s.to_string()),
                ))
            }
        }
    }
}

/// Exchange a refresh token for a fresh access token (rotating refresh).
pub fn refresh_access_token(
    http: &Http,
    env: &EnvConfig,
    client_id: &str,
    refresh_token: &str,
) -> Result<TokenResult, AppError> {
    let ep = config::as_endpoints(env);
    let (status, body) = http
        .post_form(
            &ep.token,
            &pairs(&[
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh_token),
                ("client_id", client_id),
            ]),
        )
        .map_err(|e| AppError::Transient(format!("Can't reach AuthProxy: {e}")))?;
    if status == 429 || status >= 500 {
        return Err(AppError::Transient(format!(
            "AuthProxy is temporarily unavailable (HTTP {status})."
        )));
    }
    let access_token = body.get_str("access_token");
    if status != 200 || access_token.is_none() {
        return Err(AppError::oauth(
            format!("Token refresh failed ({status}): {}", err_desc(&body)),
            body.get_str("error").map(|s| s.to_string()),
        ));
    }
    Ok(TokenResult {
        access_token: access_token.unwrap().to_string(),
        refresh_token: body.get_str("refresh_token").map(|s| s.to_string()),
        scope: body.get_str("scope").unwrap_or("").to_string(),
        expires_in: body
            .get("expires_in")
            .and_then(Json::as_i64)
            .unwrap_or(3600),
    })
}

/// Best-effort RFC 7009 revocation of a token (used by `logout`).
pub fn revoke_token(http: &Http, env: &EnvConfig, client_id: &str, token: &str) {
    let ep = config::as_endpoints(env);
    let _ = http.post_form(
        &ep.revocation,
        &pairs(&[("token", token), ("client_id", client_id)]),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::httpcore::{HttpRequest, HttpResponse};
    use std::cell::RefCell;

    fn env() -> EnvConfig {
        EnvConfig {
            name: crate::config::EnvName::Prod,
            as_base: "https://authproxy.app".into(),
            api_base: "https://dash.authproxy.app".into(),
            resource: "https://dash.authproxy.app".into(),
            tunnel_url: "wss://tunnel.authproxy.app/v1/connect".into(),
        }
    }

    fn resp(status: u16, body: &str) -> HttpResponse {
        HttpResponse {
            status,
            body: body.to_string(),
            headers: Vec::new(),
        }
    }

    fn device() -> DeviceAuthorization {
        DeviceAuthorization {
            device_code: "ap_dc_abc".into(),
            user_code: "BCDF-GHJK".into(),
            verification_uri: "https://authproxy.app/_as/device".into(),
            verification_uri_complete: None,
            interval: 5,
            expires_in: 600,
        }
    }

    #[test]
    fn poll_waits_then_returns_token() {
        let replies = RefCell::new(vec![
            resp(400, r#"{"error":"authorization_pending"}"#),
            resp(400, r#"{"error":"slow_down"}"#),
            resp(
                200,
                r#"{"access_token":"ap_at_secret","refresh_token":"ap_rt_secret","expires_in":3600,"scope":"dashboard:read dashboard:write offline_access"}"#,
            ),
        ]);
        let calls = RefCell::new(0usize);
        let first_url = RefCell::new(String::new());
        let transport = |req: &HttpRequest| -> std::io::Result<HttpResponse> {
            *calls.borrow_mut() += 1;
            if first_url.borrow().is_empty() {
                *first_url.borrow_mut() = req.url.clone();
            }
            Ok(replies.borrow_mut().remove(0))
        };
        let http = Http {
            transport: &transport,
            verbose: false,
        };
        let sleep = |_ms: u64| {};
        let now = || 0i128;
        let tick = || {};
        let hooks = PollHooks {
            sleep: &sleep,
            now_ms: &now,
            on_tick: &tick,
        };
        let token = poll_for_token(&http, &env(), "client1", &device(), &hooks).unwrap();
        assert_eq!(token.access_token, "ap_at_secret");
        assert_eq!(token.refresh_token.as_deref(), Some("ap_rt_secret"));
        assert!(token.scope.contains("dashboard:write"));
        assert_eq!(*calls.borrow(), 3);
        assert_eq!(*first_url.borrow(), "https://authproxy.app/_as/token");
    }

    #[test]
    fn poll_aborts_on_access_denied() {
        let transport = |_req: &HttpRequest| Ok(resp(400, r#"{"error":"access_denied"}"#));
        let http = Http {
            transport: &transport,
            verbose: false,
        };
        let sleep = |_ms: u64| {};
        let now = || 0i128;
        let tick = || {};
        let hooks = PollHooks {
            sleep: &sleep,
            now_ms: &now,
            on_tick: &tick,
        };
        let e = poll_for_token(&http, &env(), "c", &device(), &hooks).unwrap_err();
        assert_eq!(e.oauth_code(), Some("access_denied"));
    }

    #[test]
    fn poll_stops_at_deadline() {
        let clock = RefCell::new(0i128);
        let transport = |_req: &HttpRequest| Ok(resp(400, r#"{"error":"authorization_pending"}"#));
        let http = Http {
            transport: &transport,
            verbose: false,
        };
        let sleep = |_ms: u64| {
            *clock.borrow_mut() += 1000;
        };
        let now = || *clock.borrow();
        let tick = || {};
        let hooks = PollHooks {
            sleep: &sleep,
            now_ms: &now,
            on_tick: &tick,
        };
        let mut short = device();
        short.expires_in = 2;
        short.interval = 1;
        let e = poll_for_token(&http, &env(), "c", &short, &hooks).unwrap_err();
        assert_eq!(e.oauth_code(), Some("expired_token"));
    }

    #[test]
    fn dcr_and_device_authorization() {
        let transport = |req: &HttpRequest| -> std::io::Result<HttpResponse> {
            if req.url.ends_with("/_as/register") {
                let b = req.body.clone().unwrap();
                assert!(b.contains("\"token_endpoint_auth_method\":\"none\""));
                assert!(b.contains("http://127.0.0.1/callback"));
                assert!(b.contains("urn:ietf:params:oauth:grant-type:device_code"));
                Ok(resp(201, r#"{"client_id":"ap_client_x"}"#))
            } else {
                panic!("unexpected {}", req.url);
            }
        };
        let http = Http {
            transport: &transport,
            verbose: false,
        };
        let client = register_device_client(&http, &env()).unwrap();
        assert_eq!(client.client_id, "ap_client_x");
    }

    #[test]
    fn device_authorization_sends_resource_and_scope() {
        let transport = |req: &HttpRequest| -> std::io::Result<HttpResponse> {
            assert!(req.url.ends_with("/_as/device_authorization"));
            let b = req.body.clone().unwrap();
            assert!(b.contains("resource=https%3A%2F%2Fdash.authproxy.app"));
            assert!(b.contains("scope=dashboard%3Aread+offline_access"));
            assert!(b.contains("client_id=ap_client_x"));
            Ok(resp(
                200,
                r#"{"device_code":"ap_dc_1","user_code":"BCDF-GHJK","verification_uri":"https://authproxy.app/_as/device","interval":5,"expires_in":600}"#,
            ))
        };
        let http = Http {
            transport: &transport,
            verbose: false,
        };
        let d = request_device_authorization(
            &http,
            &env(),
            "ap_client_x",
            "dashboard:read offline_access",
        )
        .unwrap();
        assert_eq!(d.user_code, "BCDF-GHJK");
        assert_eq!(d.interval, 5);
    }

    #[test]
    fn device_authorization_surfaces_error() {
        let transport = |_req: &HttpRequest| Ok(resp(400, r#"{"error":"invalid_scope"}"#));
        let http = Http {
            transport: &transport,
            verbose: false,
        };
        assert!(request_device_authorization(&http, &env(), "c", "bogus").is_err());
    }

    #[test]
    fn refresh_keeps_rotated_token() {
        let transport = |req: &HttpRequest| -> std::io::Result<HttpResponse> {
            let b = req.body.clone().unwrap();
            assert!(b.contains("grant_type=refresh_token"));
            assert!(b.contains("refresh_token=ap_rt_old"));
            Ok(resp(
                200,
                r#"{"access_token":"ap_at_new","refresh_token":"ap_rt_new","expires_in":3600,"scope":"dashboard:read"}"#,
            ))
        };
        let http = Http {
            transport: &transport,
            verbose: false,
        };
        let t = refresh_access_token(&http, &env(), "c", "ap_rt_old").unwrap();
        assert_eq!(t.access_token, "ap_at_new");
        assert_eq!(t.refresh_token.as_deref(), Some("ap_rt_new"));
    }
}
