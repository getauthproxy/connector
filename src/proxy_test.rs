//! `CONNECT` against small local proxies. The TLS server behind them is the one of
//! `trust_test.rs`, for `other.example`: a name that only the proxy can resolve.

use super::*;
use crate::httpcore::HttpRequest;
use crate::tls;
use crate::trust::tests::{opted, seen, server, Env, CA_PEM, LOCALHOST, OTHER_HOST};
use crate::trust::Trust;
use crate::ws::{self, HandshakeError};
use std::net::TcpListener;
use std::sync::mpsc::{self, Receiver};

const TIMEOUT: Duration = Duration::from_secs(10);
/// `us er:p@ss:w%rd`
const USERINFO: &str = "us%20er:p%40ss:w%25rd";

/// A proxy that answers each `CONNECT` with `answer`; on a 200, it relays to `127.0.0.1:upstream`.
/// Sends the request heads it got.
fn proxy(answer: &'static str, upstream: u16) -> (u16, Receiver<String>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for c in l.incoming() {
            let mut c = c.unwrap();
            let head = read_head(&c, Instant::now() + TIMEOUT).unwrap_or_default();
            let _ = tx.send(String::from_utf8(head).unwrap());
            c.set_read_timeout(None).unwrap();
            let _ = c.write_all(answer.as_bytes());
            if !answer.starts_with("HTTP/1.1 200") {
                continue;
            }
            let up = TcpStream::connect(("127.0.0.1", upstream)).unwrap();
            let halves = [(c.try_clone().unwrap(), up.try_clone().unwrap()), (up, c)];
            for (mut from, mut to) in halves {
                std::thread::spawn(move || {
                    let _ = io::copy(&mut from, &mut to);
                    let _ = to.shutdown(std::net::Shutdown::Write);
                });
            }
        }
    });
    (port, rx)
}

fn outbound(vars: &[(&str, &str)]) -> Outbound {
    Outbound::from_env(&|k| {
        vars.iter()
            .find(|(n, _)| *n == k)
            .map(|(_, v)| v.to_string())
    })
}

fn via(port: u16) -> Outbound {
    outbound(&[(
        "HTTPS_PROXY",
        &format!("http://{USERINFO}@127.0.0.1:{port}"),
    )])
}

fn refused(r: Result<TcpStream, ConnectError>) -> String {
    let m = r.map(|_| ()).unwrap_err().to_string();
    for secret in [
        "p@ss",
        "p%40ss",
        "us er",
        "us%20er",
        &base64(b"us er:p@ss:w%rd"),
    ] {
        assert!(!m.contains(secret), "{m:?} has the credentials");
    }
    m
}

fn https_get(host: &str, port: u16) -> HttpRequest {
    HttpRequest {
        url: format!("https://{host}:{port}/x"),
        method: "GET".into(),
        headers: vec![],
        body: None,
    }
}

#[test]
fn the_relay_the_api_and_update_go_through_the_proxy_with_tls_end_to_end() {
    let env = Env::new();
    std::env::set_var("SSL_CERT_FILE", env.file("ca.pem", CA_PEM));
    let (origin, requests) = server(OTHER_HOST);
    let (port, connects) = proxy(
        "HTTP/1.1 200 Connection established\r\nVia: x\r\n\r\n",
        origin,
    );
    let out = via(port);
    let trust = opted();

    // The relay's WebSocket. Two connections each time: the built-in roots, then the test CA.
    let auth = [(
        "Authorization".to_string(),
        "Bearer relay-secret".to_string(),
    )];
    let url = format!("wss://other.example:{origin}/v1/connect");
    ws::connect(&url, &auth, "p1", TIMEOUT, &trust, &out).unwrap();
    // The API, and `update`'s downloads.
    let get = https_get("other.example", origin);
    assert_eq!(tls::transport(&get, &trust, &out).unwrap().body, "ok");
    assert_eq!(
        tls::fetch_bytes(&get, 100, &trust, &out).unwrap().body,
        b"ok"
    );

    for _ in 0..6 {
        let c = connects.recv_timeout(TIMEOUT).unwrap();
        assert!(
            c.starts_with(&format!("CONNECT other.example:{origin} HTTP/1.1\r\n")),
            "{c}"
        );
        assert!(
            c.contains(&format!("\r\nHost: other.example:{origin}\r\n")),
            "{c}"
        );
        let basic = format!("Proxy-Authorization: Basic {}", base64(b"us er:p@ss:w%rd"));
        assert!(c.contains(&basic), "{c}");
        assert!(!c.contains("relay-secret"), "{c}");
    }
    // The proxy's credentials stop at the proxy.
    for _ in 0..3 {
        assert_eq!(seen(&requests), None);
        let r = seen(&requests).unwrap();
        assert!(!r.contains("Proxy-Authorization"), "{r}");
    }

    // A proxy changes nothing to what is trusted: not this CA by default, never for `update`, and
    // not a certificate for another host.
    for t in [Trust::new(), Trust::for_update()] {
        let e = tls::transport(&get, &t, &out).unwrap_err().to_string();
        assert!(e.contains("unknown issuer"), "{e}");
    }
    let (origin, _r) = server(LOCALHOST);
    let (port, _c) = proxy("HTTP/1.1 200 OK\r\n\r\n", origin);
    let e = tls::transport(&https_get("other.example", origin), &trust, &via(port)).unwrap_err();
    assert!(e.to_string().contains("not valid for name"), "{e}");
}

#[test]
fn refusals_name_the_proxy_and_what_to_do() {
    let ask = |answer: &'static str, out: &dyn Fn(u16) -> Outbound| {
        let (port, _rx) = proxy(answer, 0);
        let m = refused(out(port).connect("relay.example", 443, TIMEOUT));
        assert!(
            m.contains(&format!("127.0.0.1:{port} (HTTPS_PROXY)")),
            "{m}"
        );
        m
    };
    let no_auth = |p: u16| outbound(&[("HTTPS_PROXY", &format!("http://127.0.0.1:{p}"))]);
    const BASIC: &str =
        "HTTP/1.1 407 Auth\r\nProxy-Authenticate: Negotiate\r\nProxy-Authenticate: Basic realm=\"x\"\r\n\r\n";
    let m = ask(BASIC, &no_auth);
    assert!(
        m.contains("HTTP 407") && m.contains("http://user:password@"),
        "{m}"
    );
    let m = ask(BASIC, &via);
    assert!(
        m.contains("doesn't accept the user name and password"),
        "{m}"
    );
    let m = ask(
        "HTTP/1.1 407 Auth\r\nProxy-Authenticate: NTLM\r\n\r\n",
        &via,
    );
    assert!(m.contains("NTLM") && m.contains("only knows Basic"), "{m}");
    let m = ask("HTTP/1.1 403 Forbidden\r\n\r\n<h1>no</h1>", &no_auth);
    assert!(
        m.contains("relay.example:443 (HTTP 403)") && m.contains("allow it"),
        "{m}"
    );
    let m = ask("HTTP/1.1 502 Bad Gateway\r\n\r\n", &no_auth);
    assert!(m.contains("HTTP 502"), "{m}");
    let m = ask("SSH-2.0-x\r\n\r\n", &no_auth);
    assert!(m.contains("not HTTP"), "{m}");
}

/// One connection served by `f`, after its `CONNECT` was read.
fn raw(f: impl FnOnce(TcpStream) + Send + 'static) -> Outbound {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let (c, _) = l.accept().unwrap();
        read_head(&c, Instant::now() + TIMEOUT).unwrap();
        f(c);
    });
    via(port)
}

#[test]
fn a_slow_proxy_is_given_up_on_even_if_it_keeps_sending() {
    for drip in [false, true] {
        let out = raw(move |mut c| {
            let _ = c.write_all(b"HTTP/1.1 200 OK\r\nX: ");
            for _ in 0..50 {
                std::thread::sleep(Duration::from_millis(100));
                if drip && c.write_all(b"x").is_err() {
                    return;
                }
            }
        });
        let start = Instant::now();
        let m = refused(out.connect("relay.example", 443, Duration::from_millis(500)));
        assert!(m.contains("didn't answer in time"), "{m}");
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "{:?}",
            start.elapsed()
        );
    }
}

#[test]
fn an_oversized_or_cut_answer_is_refused() {
    let out = raw(|mut c| {
        let _ = c.write_all(b"HTTP/1.1 200 OK\r\nX: ");
        let _ = c.write_all(&vec![b'x'; MAX_HEAD * 2]);
        let _ = c.read(&mut [0u8; 1]);
    });
    let m = refused(out.connect("relay.example", 443, TIMEOUT));
    assert!(m.contains("too long"), "{m}");
    let out = raw(|mut c| {
        let _ = c.write_all(b"HTTP/1.1 200 OK\r\nX: y\r\n");
    });
    let m = refused(out.connect("relay.example", 443, TIMEOUT));
    assert!(m.contains("closed the connection"), "{m}");
}

#[test]
fn an_unreachable_proxy_is_named() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    let m = refused(via(port).connect("relay.example", 443, TIMEOUT));
    assert!(
        m.starts_with(&format!(
            "can't connect to the proxy 127.0.0.1:{port} (HTTPS_PROXY): "
        )),
        "{m}"
    );
    // And the supervisor's error is that, with nothing in front.
    let trust = Trust::new();
    match ws::connect(
        "wss://relay.example/",
        &[],
        "p1",
        TIMEOUT,
        &trust,
        &via(port),
    ) {
        Err(HandshakeError::Connect(m)) => {
            assert!(m.starts_with("can't connect to the proxy"), "{m}")
        }
        other => panic!("{:?}", other.map(|_| ())),
    }
}

#[test]
fn which_variable_wins() {
    let label = |vars: &[(&str, &str)]| outbound(vars).describe("h.example", 443);
    assert_eq!(label(&[]), None);
    let all = [
        ("ALL_PROXY", "http://d:4"),
        ("all_proxy", "http://c:3"),
        ("HTTPS_PROXY", "http://b:2"),
        ("https_proxy", "http://a:1"),
    ];
    assert_eq!(label(&all).unwrap(), "a:1 (https_proxy)");
    assert_eq!(label(&all[..3]).unwrap(), "b:2 (HTTPS_PROXY)");
    assert_eq!(label(&all[..2]).unwrap(), "c:3 (all_proxy)");
    assert_eq!(label(&all[..1]).unwrap(), "d:4 (ALL_PROXY)");
    // An empty one doesn't count; HTTP_PROXY is for http:// URLs, and there are none.
    assert_eq!(
        label(&[("https_proxy", " "), ("ALL_PROXY", "http://d:4")]).unwrap(),
        "d:4 (ALL_PROXY)"
    );
    assert_eq!(label(&[("HTTP_PROXY", "http://d:4")]), None);
    // This machine is never behind a proxy.
    for h in ["localhost", "127.0.0.1", "127.9.9.9", "::1"] {
        assert_eq!(outbound(&all).describe(h, 443), None, "{h}");
    }
}

#[test]
fn proxy_urls() {
    for (url, want) in [
        ("http://p.corp:3128", "p.corp:3128 (V)"),
        ("HTTP://p.corp:3128/", "p.corp:3128 (V)"),
        ("p.corp:3128", "p.corp:3128 (V)"),
        ("http://p.corp", "p.corp:80 (V)"),
        ("http://u:p@[::1]:8080", "[::1]:8080 (V)"),
    ] {
        assert_eq!(parse(url, "V").map(|p| p.label()), Ok(want.into()), "{url}");
    }
    let basic = |u| parse(u, "V").map(|p| p.basic).unwrap();
    assert_eq!(basic("http://u@h:1"), Some(base64(b"u:")));
    assert_eq!(basic("http://u:a@b@h:1"), Some(base64(b"u:a@b")));
    assert_eq!(basic("http://h:1"), None);
    // USER stands for a name and password (written out, they look like a leak to secret scanners).
    for bad in [
        "socks5://USER@h:1",
        "https://USER@h:1",
        "http://USER@h:port",
        "http://USER@h:0",
        "http://USER@",
        "http://USER%zz@h:1",
        "http://USER@h\r\nX:1",
        "http://USER@h:1/path",
    ] {
        let out = outbound(&[("HTTPS_PROXY", &bad.replace("USER", "u:hunter2"))]);
        let w = out.warning().unwrap();
        assert!(w.starts_with("Ignoring HTTPS_PROXY: "), "{w}");
        assert!(!w.contains("hunter2"), "{w}");
        assert_eq!(out.describe("h.example", 443), None);
    }
}

#[test]
fn a_direct_failure_repeats_that_the_proxy_was_ignored() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    let host = "relay.invalid";
    let out = outbound(&[("HTTPS_PROXY", "socks5://h:1")]);
    let url = format!("wss://{host}:{port}/");
    let m = match ws::connect(&url, &[], "p1", TIMEOUT, &Trust::new(), &out) {
        Err(HandshakeError::Connect(m)) => m,
        other => panic!("{:?}", other.map(|_| ())),
    };
    let note = "(HTTPS_PROXY was ignored: only http:// proxies are supported)";
    assert!(m.starts_with(host) && m.ends_with(note), "{m}");
    let e = tls::transport(&https_get(host, port), &Trust::new(), &out).unwrap_err();
    assert!(e.to_string().ends_with(note), "{e}");
    // Not where the proxy wouldn't have been used, nor when none was set.
    assert_eq!(out.note("localhost", 443), "");
    assert_eq!(via(1).note(host, 443), "");
}

#[test]
fn no_proxy_forms() {
    for (list, host, port, direct) in [
        ("*", "a.example", 443, true),
        ("a.example", "a.example", 443, true),
        ("A.Example", "a.eXample.", 443, true),
        ("example", "a.example", 443, true),
        (".example", "a.example", 443, true),
        ("*.b.example", "a.b.example", 443, true),
        (".a.example", "a.example", 443, true),
        ("x, a.example", "a.example", 443, true),
        ("x a.example", "a.example", 443, true),
        ("a.example:443", "a.example", 443, true),
        ("a.example:8443", "a.example", 443, false),
        ("a.example", "ba.example", 443, false),
        ("b.a.example", "a.example", 443, false),
        ("10.0.0.1", "10.0.0.1", 443, true),
        ("fd00::1", "fd00::1", 443, true),
        ("[fd00::1]:443", "fd00::1", 443, true),
        ("", "a.example", 443, false),
        (",. ,", "a.example", 443, false),
    ] {
        assert_eq!(bypasses(list, host, port), direct, "{list:?} {host}:{port}");
        let out = outbound(&[("HTTPS_PROXY", "http://p:1"), ("NO_PROXY", list)]);
        assert_eq!(out.describe(host, port).is_none(), direct, "{list:?}");
    }
    // Lowercase first, here too.
    let out = outbound(&[
        ("HTTPS_PROXY", "http://p:1"),
        ("no_proxy", "a.example"),
        ("NO_PROXY", "b.example"),
    ]);
    assert!(out.describe("a.example", 443).is_none());
    assert!(out.describe("b.example", 443).is_some());
}
