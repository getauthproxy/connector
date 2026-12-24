//! Explicit outbound HTTP proxies: `HTTPS_PROXY`, `ALL_PROXY` and `NO_PROXY`, with HTTP `CONNECT`.
//!
//! The proxy only passes bytes on: TLS, and its verification ([`crate::trust`]), stay end to end
//! inside the tunnel it opens, and it resolves the name, not us. The local leg never comes here,
//! whatever the variables say. Only `http://` proxies: no TLS to the proxy, no SOCKS, no PAC file, and
//! no authentication but Basic.
//!
//! The credentials in the URL go to the proxy, in `Proxy-Authorization`, and nowhere else: no message
//! has them, and neither type here implements `Debug`.
//!
//! Self-contained, so that the `authproxy` CLI can carry the same file: from the rest of the crate it
//! needs a TCP connect with a timeout and its error type (`net`), base64, the terminal sanitizer and
//! the User-Agent.

use crate::config;
use crate::net::{self, ConnectError};
use crate::protocol::sanitize_terminal_text;
use crate::ws::base64;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

/// The proxy's answer to `CONNECT`, head only.
const MAX_HEAD: usize = 16 * 1024;

struct Proxy {
    host: String,
    port: u16,
    /// `user:password`, in base64.
    basic: Option<String>,
    /// The variable it comes from.
    var: &'static str,
}

/// How to reach a host: directly, or through the proxy that the environment names.
#[derive(Default)]
pub struct Outbound {
    proxy: Option<Proxy>,
    /// The variable that was set but can't be used, and why.
    ignored: Option<(&'static str, &'static str)>,
    no_proxy: String,
}

impl Outbound {
    /// No proxy, whatever the environment says.
    pub fn direct() -> Outbound {
        Outbound::default()
    }

    /// Reads the variables with `get`, lowercase first, as curl does. A setting that can't be used is
    /// ignored ([`Self::warning`], [`Self::note`]): connecting directly is what the connector did
    /// before it knew proxies.
    pub fn from_env(get: &dyn Fn(&str) -> Option<String>) -> Outbound {
        let set = |k: &str| get(k).filter(|v| !v.trim().is_empty());
        let Some((var, url)) = ["https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"]
            .into_iter()
            .find_map(|k| Some((k, set(k)?)))
        else {
            return Outbound::direct();
        };
        let (proxy, ignored) = match parse(url.trim(), var) {
            Ok(p) => (Some(p), None),
            Err(why) => (None, Some((var, why))),
        };
        Outbound {
            proxy,
            ignored,
            no_proxy: set("no_proxy")
                .or_else(|| set("NO_PROXY"))
                .unwrap_or_default(),
        }
    }

    fn proxy_for(&self, host: &str, port: u16) -> Option<&Proxy> {
        self.proxy
            .as_ref()
            .filter(|_| !is_loopback(host) && !bypasses(&self.no_proxy, host, port))
    }

    /// What to say at start about a setting that can't be used.
    pub fn warning(&self) -> Option<String> {
        self.ignored
            .map(|(var, why)| format!("Ignoring {var}: {why}. Connecting directly."))
    }

    /// The same, to end the error of a direct connection to `host` that failed; else empty.
    pub fn note(&self, host: &str, port: u16) -> String {
        match self.ignored {
            Some((var, why)) if !is_loopback(host) && !bypasses(&self.no_proxy, host, port) => {
                format!(" ({var} was ignored: {why})")
            }
            _ => String::new(),
        }
    }

    /// `proxy.corp:3128 (HTTPS_PROXY)`, for the log, when `host` is reached through it.
    pub fn describe(&self, host: &str, port: u16) -> Option<String> {
        self.proxy_for(host, port).map(Proxy::label)
    }

    /// A TCP stream to `host:port`, through the proxy when one applies. Each step (the connection, the
    /// proxy's answer) takes at most `timeout`; the caller sets the stream's own timeouts.
    pub fn connect(
        &self,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> Result<TcpStream, ConnectError> {
        let Some(p) = self.proxy_for(host, port) else {
            return net::connect_tcp(host, port, timeout);
        };
        let tcp = net::connect_tcp(&p.host, p.port, timeout).map_err(|e| {
            ConnectError::Proxy(format!("can't connect to the proxy {}: {e}", p.label()))
        })?;
        p.open(&tcp, host, port, timeout)
            .map_err(ConnectError::Proxy)?;
        Ok(tcp)
    }
}

impl Proxy {
    fn label(&self) -> String {
        format!("{}:{} ({})", bracketed(&self.host), self.port, self.var)
    }

    /// `CONNECT`: one request, one response head. The error is for the user.
    fn open(
        &self,
        mut tcp: &TcpStream,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> Result<(), String> {
        let broken = |e: io::Error| {
            if net::is_timeout(&e) {
                format!("the proxy {} didn't answer in time", self.label())
            } else {
                format!("the proxy {} gave no usable answer: {e}", self.label())
            }
        };
        let target = format!("{}:{port}", bracketed(host));
        if target.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
            return Err("invalid host name".into());
        }
        let mut req = format!(
            "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nUser-Agent: {}\r\n",
            config::user_agent()
        );
        if let Some(b) = &self.basic {
            req.push_str(&format!("Proxy-Authorization: Basic {b}\r\n"));
        }
        req.push_str("\r\n");
        tcp.set_write_timeout(Some(timeout)).map_err(broken)?;
        tcp.write_all(req.as_bytes()).map_err(broken)?;
        let head = read_head(tcp, Instant::now() + timeout).map_err(broken)?;
        let (status, headers) =
            parse_head(&head).ok_or_else(|| broken(io::Error::other("not HTTP")))?;
        match status {
            200..=299 => Ok(()),
            407 => Err(format!(
                "the proxy {} answered HTTP 407: {}",
                self.label(),
                self.auth_advice(&headers)
            )),
            403 => Err(format!(
                "the proxy {} refuses to connect to {target} (HTTP 403). Ask your network team to allow it",
                self.label()
            )),
            s => Err(format!(
                "the proxy {} couldn't connect to {target} (HTTP {s})",
                self.label()
            )),
        }
    }

    fn auth_advice(&self, headers: &[(String, String)]) -> String {
        let schemes: Vec<&str> = headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("proxy-authenticate"))
            .filter_map(|(_, v)| v.split_whitespace().next())
            .collect();
        if !schemes.is_empty() && !schemes.iter().any(|s| s.eq_ignore_ascii_case("basic")) {
            return format!(
                "it asks for {} authentication, and the connector only knows Basic",
                sanitize_terminal_text(&schemes.join(", "))
            );
        }
        if self.basic.is_some() {
            format!(
                "it doesn't accept the user name and password in {}",
                self.var
            )
        } else {
            format!(
                "it wants a user name and password. Put them in {}: http://user:password@{}:{}",
                self.var,
                bracketed(&self.host),
                self.port
            )
        }
    }
}

fn bracketed(host: &str) -> String {
    if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

/// `[http://][user[:password]@]host[:port][/]`. The error never repeats the value, which may hold a
/// password.
fn parse(url: &str, var: &'static str) -> Result<Proxy, &'static str> {
    const MALFORMED: &str = "it isn't http://[user:password@]host:port";
    let rest = match url.split_once("://") {
        Some((s, r)) if s.eq_ignore_ascii_case("http") => r,
        Some(_) => return Err("only http:// proxies are supported"),
        None => url,
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    let (auth, host_port) = match rest.rsplit_once('@') {
        Some((a, h)) => (Some(a), h),
        None => (None, rest),
    };
    let (host, port) = match host_port.strip_prefix('[') {
        Some(r) => {
            let (h, after) = r.split_once(']').ok_or(MALFORMED)?;
            (
                h,
                after.strip_prefix(':').or(after.is_empty().then_some("80")),
            )
        }
        None => match host_port.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (host_port, Some("80")),
        },
    };
    let port = port.and_then(|p| p.parse::<u16>().ok()).filter(|p| *p > 0);
    let host_ok = !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._:".contains(&b));
    let (Some(port), true) = (port, host_ok) else {
        return Err(MALFORMED);
    };
    let basic = match auth {
        None => None,
        Some(a) => {
            let (user, password) = a.split_once(':').unwrap_or((a, ""));
            let mut plain = percent_decode(user).ok_or(MALFORMED)?;
            plain.push(b':');
            plain.extend(percent_decode(password).ok_or(MALFORMED)?);
            Some(base64(&plain))
        }
    };
    Ok(Proxy {
        host: host.to_string(),
        port,
        basic,
        var,
    })
}

fn percent_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len());
    let mut bytes = s.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let hex = [bytes.next()?, bytes.next()?].map(|h| char::from(h).to_digit(16));
            let [Some(hi), Some(lo)] = hex else {
                return None;
            };
            out.push((hi * 16 + lo) as u8);
        } else {
            out.push(b);
        }
    }
    Some(out)
}

/// This machine is never reached through a proxy (a development override of AuthProxy's addresses).
fn is_loopback(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// `NO_PROXY`: `*`, or names separated by commas or spaces. A name covers itself and its subdomains;
/// a leading `.` or `*.` changes nothing; `name:port` covers that port only.
fn bypasses(no_proxy: &str, host: &str, port: u16) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    no_proxy
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|e| !e.is_empty())
        .any(|entry| {
            if entry == "*" {
                return true;
            }
            let (name, only) = split_port(entry);
            let name = name.strip_prefix('*').unwrap_or(name);
            let name = name.trim_matches('.').to_ascii_lowercase();
            only.is_none_or(|p| p == port)
                && !name.is_empty()
                && (host == name
                    || host
                        .strip_suffix(name.as_str())
                        .is_some_and(|h| h.ends_with('.')))
        })
}

/// `name[:port]`, `[v6][:port]`, or a bare IPv6 address.
fn split_port(entry: &str) -> (&str, Option<u16>) {
    if let Some((h, after)) = entry.strip_prefix('[').and_then(|r| r.split_once(']')) {
        return (h, after.strip_prefix(':').and_then(|p| p.parse().ok()));
    }
    match entry.split_once(':') {
        Some((h, p)) if !p.contains(':') => match p.parse() {
            Ok(p) => (h, Some(p)),
            Err(_) => (entry, None),
        },
        _ => (entry, None),
    }
}

/// Reads up to the blank line and not one byte further (what follows belongs to TLS), before
/// `deadline`, however slowly the bytes come.
fn read_head(mut tcp: &TcpStream, deadline: Instant) -> io::Result<Vec<u8>> {
    let mut head = Vec::new();
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= MAX_HEAD {
            return Err(io::Error::other("its answer is too long"));
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        tcp.set_read_timeout(Some(left))?;
        if tcp.read(&mut b)? == 0 {
            return Err(io::Error::other("it closed the connection"));
        }
        head.push(b[0]);
    }
    head.truncate(head.len() - 4);
    Ok(head)
}

fn parse_head(head: &[u8]) -> Option<(u16, Vec<(String, String)>)> {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let status = first
        .next()
        .filter(|v| v.starts_with("HTTP/1."))
        .and(first.next())?
        .parse()
        .ok()?;
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    Some((status, headers))
}

#[cfg(test)]
#[path = "proxy_test.rs"]
mod tests;
