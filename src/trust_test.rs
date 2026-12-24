//! `--system-ca` against local rustls servers that present what a re-signing proxy would.
//! `SSL_CERT_FILE` stands for the system's store: rustls-native-certs treats it as one.

use super::*;
use crate::proxy::Outbound;
use crate::testutil::env_lock;
use crate::ws::{self, HandshakeError};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::mpsc::{self, Receiver};
use std::sync::MutexGuard;

pub(crate) const CA_PEM: &str = include_str!("../tests/fixtures/test-only-resigning-ca.pem");
pub(crate) const LOCALHOST: &[u8] =
    include_bytes!("../tests/fixtures/test-only-resigned-localhost.cert.der");
pub(crate) const OTHER_HOST: &[u8] =
    include_bytes!("../tests/fixtures/test-only-resigned-otherhost.cert.der");
const EXPIRED: &[u8] = include_bytes!("../tests/fixtures/test-only-resigned-expired.cert.der");
const KEY: &[u8] = include_bytes!("../tests/fixtures/test-only-resigned.key.der");
const VARS: [&str; 11] = [
    CERT_FILE,
    CERT_DIR,
    ENV_SYSTEM_CA,
    ENV_BUILTIN_ONLY,
    "HTTP_PROXY",
    "https_proxy",
    "HTTPS_PROXY",
    "all_proxy",
    "ALL_PROXY",
    "no_proxy",
    "NO_PROXY",
];
const TIMEOUT: Duration = Duration::from_secs(10);

/// The variables that this module and `proxy` read, cleared for one test and restored after it; and a directory.
pub(crate) struct Env {
    dir: PathBuf,
    before: Vec<(&'static str, Option<std::ffi::OsString>)>,
    _lock: MutexGuard<'static, ()>,
}

impl Env {
    pub(crate) fn new() -> Env {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let lock = env_lock();
        let before = VARS.map(|v| (v, std::env::var_os(v))).to_vec();
        VARS.iter().for_each(|v| std::env::remove_var(v));
        let dir = std::env::temp_dir().join(format!(
            "connector-trust-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Env {
            dir,
            before,
            _lock: lock,
        }
    }

    pub(crate) fn file(&self, name: &str, content: &str) -> PathBuf {
        let p = self.dir.join(name);
        std::fs::write(&p, content).unwrap();
        p
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        for (k, v) in &self.before {
            match v {
                Some(v) => std::env::set_var(k, v),
                None => std::env::remove_var(k),
            }
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// What the server saw of one connection: the request, or that the client refused its certificate.
pub(crate) type Seen = Option<String>;

/// Serves `cert` on every connection; answers a WebSocket upgrade, or `200 ok` to anything else.
pub(crate) fn server(cert: &'static [u8]) -> (u16, Receiver<Seen>) {
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    let _ = net::verified_config(false); // installs the crypto provider
    let cfg = Arc::new(
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(KEY)),
            )
            .unwrap(),
    );
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for sock in l.incoming() {
            let mut sock = sock.unwrap();
            let _ = sock.set_read_timeout(Some(TIMEOUT));
            let mut conn = rustls::ServerConnection::new(cfg.clone()).unwrap();
            let mut tls = rustls::Stream::new(&mut conn, &mut sock);
            let mut req = Vec::new();
            let mut b = [0u8; 1];
            while !req.ends_with(b"\r\n\r\n") && matches!(tls.read(&mut b), Ok(1)) {
                req.push(b[0]);
            }
            let req = String::from_utf8(req).unwrap();
            let reply = match req.lines().find_map(|l| l.strip_prefix("Sec-WebSocket-Key: ")) {
                Some(key) => format!(
                    "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\nSec-WebSocket-Protocol: p1\r\n\r\n",
                    ws::accept_for(key)
                ),
                None => "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".into(),
            };
            if !req.is_empty() {
                let _ = tls.write_all(reply.as_bytes());
                tls.conn.send_close_notify();
                let _ = tls.flush();
            }
            if tx.send((!req.is_empty()).then_some(req)).is_err() {
                return;
            }
        }
    });
    (port, rx)
}

/// One relay connect with a credential, as the supervisor makes it. The error's text on refusal.
fn relay(port: u16, trust: &Trust) -> Result<(), String> {
    let auth = [("Authorization".to_string(), "Bearer secret".to_string())];
    let url = format!("wss://localhost:{port}/v1/connect");
    match ws::connect(&url, &auth, "p1", TIMEOUT, trust, &Outbound::direct()) {
        Ok(_) => Ok(()),
        Err(HandshakeError::Connect(m)) => Err(m),
        Err(e) => panic!("unexpected {e:?}"),
    }
}

pub(crate) fn opted() -> Trust {
    let t = Trust::new();
    t.configure(true);
    t
}

pub(crate) fn seen(rx: &Receiver<Seen>) -> Seen {
    rx.recv_timeout(TIMEOUT).unwrap()
}

#[test]
fn an_unknown_ca_is_refused_by_default_even_with_ssl_cert_file() {
    let env = Env::new();
    std::env::set_var(CERT_FILE, env.file("ca.pem", CA_PEM));
    let (port, rx) = server(LOCALHOST);
    let trust = Trust::new();
    trust.configure(false);
    let m = relay(port, &trust).unwrap_err();
    for part in [
        "localhost's certificate is from an unknown issuer",
        "re-signing TLS",
        "exempt localhost from TLS inspection",
        "read and change this tunnel's traffic and use its credentials, run with --system-ca",
        "SSL_CERT_FILE is ignored without it",
    ] {
        assert!(m.contains(part), "{m:?} lacks {part:?}");
    }
    assert!(m.find("exempt").unwrap() < m.find("--system-ca").unwrap());
    assert_eq!(m.lines().count(), 2, "{m}");
    // The credential never left, and there was no second attempt.
    assert_eq!(seen(&rx), None);
    // The next refusals are one short line.
    let m = relay(port, &trust).unwrap_err();
    assert!(
        m.contains("unknown issuer") && m.lines().count() == 1,
        "{m}"
    );
    assert_eq!(seen(&rx), None);
    assert!(rx.try_recv().is_err());
}

#[test]
fn the_opt_in_accepts_ssl_cert_file_after_the_builtin_roots() {
    let env = Env::new();
    std::env::set_var(CERT_FILE, env.file("ca.pem", CA_PEM));
    let (port, rx) = server(LOCALHOST);
    let trust = opted();
    trust.check().unwrap();
    relay(port, &trust).unwrap();
    // First the built-in roots, which refuse it before anything is sent; then the request.
    assert_eq!(seen(&rx), None);
    assert!(seen(&rx).unwrap().contains("Authorization: Bearer secret"));
    assert!(trust.warned.load(Ordering::Relaxed));

    // The API calls (sign-in, tickets) follow the same rule.
    let req = crate::httpcore::HttpRequest {
        url: format!("https://localhost:{port}/api"),
        method: "GET".into(),
        headers: vec![],
        body: None,
    };
    assert_eq!(
        crate::tls::transport(&req, &trust, &Outbound::direct())
            .unwrap()
            .body,
        "ok"
    );
    let m = crate::tls::transport(&req, &Trust::new(), &Outbound::direct())
        .unwrap_err()
        .to_string();
    assert!(m.contains("--system-ca"), "{m}");
}

#[test]
fn ssl_cert_dir_works_too_and_a_stray_file_in_it_is_no_problem() {
    let env = Env::new();
    env.file("corp.pem", CA_PEM);
    env.file("README", "not a certificate");
    std::env::set_var(CERT_DIR, &env.dir);
    let (port, _rx) = server(LOCALHOST);
    relay(port, &opted()).unwrap();
    std::env::set_var(CERT_DIR, env.dir.join("absent"));
    let m = opted().check().unwrap_err().to_string();
    assert!(m.contains(CERT_DIR) && m.contains("absent"), "{m}");
}

#[test]
fn expired_and_wrong_host_certificates_are_refused_with_the_opt_in() {
    let env = Env::new();
    std::env::set_var(CERT_FILE, env.file("ca.pem", CA_PEM));
    for (cert, why) in [(EXPIRED, "expired"), (OTHER_HOST, "not valid for name")] {
        let (port, rx) = server(cert);
        for trust in [opted(), Trust::new()] {
            let m = relay(port, &trust).unwrap_err();
            if trust.system() {
                assert!(m.contains(why), "{m:?} lacks {why:?}");
                assert!(!m.contains("--system-ca"), "{m}");
            }
            assert!(!trust.warned.load(Ordering::Relaxed));
        }
        while let Ok(s) = rx.recv_timeout(Duration::from_millis(200)) {
            assert_eq!(s, None, "a request went out over a refused certificate");
        }
    }
}

#[test]
fn every_reconnect_applies_the_same_rule_to_the_current_store() {
    let env = Env::new();
    let ca = env.file("ca.pem", CA_PEM);
    std::env::set_var(CERT_FILE, &ca);
    let (port, rx) = server(LOCALHOST);
    let trust = opted();
    for _ in 0..3 {
        relay(port, &trust).unwrap();
        // The built-in roots come first on every connection, not only on the first.
        assert_eq!(seen(&rx), None);
        assert!(seen(&rx).is_some());
    }
    // The CA is withdrawn: nothing remembered from before lets the next connection through.
    std::fs::remove_file(&ca).unwrap();
    let m = relay(port, &trust).unwrap_err();
    assert!(m.contains("ca.pem"), "{m}");
    // It comes back (renewed, say): so does the tunnel, without a restart.
    env.file("ca.pem", CA_PEM);
    relay(port, &trust).unwrap();
    // And a connector without the opt-in still refuses, whatever happened before.
    relay(port, &Trust::new()).unwrap_err();
}

#[test]
fn a_ca_that_is_not_the_proxys_is_refused_and_says_where_to_add_it() {
    let env = Env::new();
    let other = ws::base64(include_bytes!("../tests/fixtures/test-only-ca.cert.der"));
    let pem = format!("-----BEGIN CERTIFICATE-----\n{other}\n-----END CERTIFICATE-----\n");
    std::env::set_var(CERT_FILE, env.file("other.pem", &pem));
    let (port, _rx) = server(LOCALHOST);
    let m = relay(port, &opted()).unwrap_err();
    assert!(
        m.contains("Add the CA") && m.contains("to SSL_CERT_FILE"),
        "{m}"
    );
}

#[test]
fn a_broken_ca_file_is_named() {
    let env = Env::new();
    let absent = env.dir.join("absent.pem");
    let bad = env.file(
        "bad.pem",
        "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n",
    );
    let half = env.file(
        "half.pem",
        &format!("{CA_PEM}-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n"),
    );
    let empty = env.file("empty.pem", "");
    let junk = env.file("junk.pem", &CA_PEM.replace("\nMII", "\nAAA"));
    for p in [absent, bad, half, empty, junk] {
        std::env::set_var(CERT_FILE, &p);
        // Nothing to say about a file that isn't used.
        Trust::new().check().unwrap();
        match opted().check() {
            Err(AppError::Usage(m)) => {
                assert!(m.contains(CERT_FILE), "{m}");
                assert!(m.contains(&p.display().to_string()), "{m}");
            }
            other => panic!("{}: {other:?}", p.display()),
        }
    }
}

#[test]
fn the_switches() {
    let _env = Env::new();
    for (value, on) in [
        ("1", true),
        ("true", true),
        ("", false),
        ("0", false),
        ("no", false),
    ] {
        std::env::set_var(ENV_SYSTEM_CA, value);
        let t = Trust::new();
        t.configure(false);
        assert_eq!(t.system(), on, "{ENV_SYSTEM_CA}={value}");
    }
    std::env::set_var(ENV_SYSTEM_CA, "1");
    for (value, wins) in [
        ("1", true),
        ("yes", true),
        ("", false),
        ("0", false),
        ("false", false),
    ] {
        std::env::set_var(ENV_BUILTIN_ONLY, value);
        assert_eq!(opted().system(), !wins, "{ENV_BUILTIN_ONLY}={value}");
    }
    std::env::set_var(ENV_BUILTIN_ONLY, "1");
    let m = opted().refusal("h");
    assert!(m.contains("unset AUTHPROXY_BUILTIN_CA_ONLY"), "{m}");
}

#[test]
fn update_never_accepts_another_ca() {
    let env = Env::new();
    std::env::set_var(CERT_FILE, env.file("ca.pem", CA_PEM));
    std::env::set_var(ENV_SYSTEM_CA, "1");
    let trust = Trust::for_update();
    trust.configure(true);
    let (port, _rx) = server(LOCALHOST);
    let m = relay(port, &trust).unwrap_err();
    assert!(m.contains("Homebrew or the installer script"), "{m}");
    assert!(!m.contains("--system-ca"), "{m}");
}
