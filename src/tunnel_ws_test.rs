//! End to end through [`super::run`] (ADR-052): a scripted relay on one side, a local WebSocket
//! echo app on the other, both on loopback with std sockets only.
//!
//! The relay speaks `authproxy-tunnel.v1` with feature `ws`; the app is a tiny RFC 6455 server:
//! it pings the connector first (the connector must answer it itself, never over the tunnel),
//! echoes every message, closes with 4001 when asked, and refuses `/refuse` with a 403.

use super::*;
use crate::protocol::{
    decode_frame_with, decode_ws_accept_head, encode_request_head, encode_welcome, encode_ws_close,
    encode_ws_message, encode_ws_open, frame_type, Frame, SUBPROTOCOL,
};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc::channel;

const TIMEOUT: Duration = Duration::from_secs(10);

// ---- server-side RFC 6455 framing (the connector is the client on both legs) -------------------

fn read_head(s: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    let mut b = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        s.read_exact(&mut b).unwrap();
        buf.push(b[0]);
    }
    String::from_utf8(buf).unwrap()
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

/// One client frame (it must be masked): (fin, opcode, payload).
fn read_frame(s: &mut TcpStream) -> (bool, u8, Vec<u8>) {
    let mut h = [0u8; 2];
    s.read_exact(&mut h).unwrap();
    assert_eq!(h[1] & 0x80, 0x80, "client frames are masked");
    let len = match h[1] & 0x7f {
        126 => {
            let mut b = [0u8; 2];
            s.read_exact(&mut b).unwrap();
            u16::from_be_bytes(b) as usize
        }
        127 => {
            let mut b = [0u8; 8];
            s.read_exact(&mut b).unwrap();
            u64::from_be_bytes(b) as usize
        }
        n => n as usize,
    };
    let mut mask = [0u8; 4];
    s.read_exact(&mut mask).unwrap();
    let mut p = vec![0u8; len];
    s.read_exact(&mut p).unwrap();
    for (i, b) in p.iter_mut().enumerate() {
        *b ^= mask[i & 3];
    }
    (h[0] & 0x80 != 0, h[0] & 0x0f, p)
}

fn write_frame(s: &mut TcpStream, fin: bool, opcode: u8, payload: &[u8]) {
    let mut out = vec![if fin { 0x80 } else { 0 } | opcode];
    if payload.len() < 126 {
        out.push(payload.len() as u8);
    } else if payload.len() <= 0xffff {
        out.push(126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    out.extend_from_slice(payload);
    s.write_all(&out).unwrap();
}

fn upgrade(s: &mut TcpStream, key: &str, protocol: Option<&str>) {
    let mut resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n",
        ws::accept_for(key)
    );
    if let Some(p) = protocol {
        resp.push_str(&format!("Sec-WebSocket-Protocol: {p}\r\n"));
    }
    resp.push_str("\r\n");
    s.write_all(resp.as_bytes()).unwrap();
}

// ---- the local app ------------------------------------------------------------------------------

/// What the app saw, for the test to check.
#[derive(Debug)]
enum AppSaw {
    Request(String),
    Pong(Vec<u8>),
    Close(u16),
}

fn echo_app(seen: Sender<AppSaw>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for conn in l.incoming() {
            let Ok(mut s) = conn else { return };
            let seen = seen.clone();
            std::thread::spawn(move || {
                s.set_read_timeout(Some(TIMEOUT)).unwrap();
                let req = read_head(&mut s);
                let _ = seen.send(AppSaw::Request(req.clone()));
                if req.starts_with("GET /refuse ") {
                    s.write_all(b"HTTP/1.1 403 Forbidden\r\ncontent-length: 2\r\n\r\nno")
                        .unwrap();
                    return;
                }
                let key = header(&req, "sec-websocket-key").unwrap().to_string();
                let offered = header(&req, "sec-websocket-protocol").unwrap_or("");
                let protocol = offered.split(',').map(str::trim).find(|p| *p == "chat");
                upgrade(&mut s, &key, protocol);
                // A ping first: the connector answers it itself.
                write_frame(&mut s, true, 0x9, b"are-you-there");
                // A chatty app: n small messages as fast as it can write them.
                if let Some(n) = req
                    .strip_prefix("GET /chatty?n=")
                    .and_then(|r| r.split(' ').next())
                {
                    for i in 0..n.parse::<u32>().unwrap() {
                        write_frame(&mut s, true, 0x1, format!("m{i}").as_bytes());
                    }
                }
                let mut msg: Option<(u8, Vec<u8>)> = None;
                loop {
                    let (fin, op, p) = read_frame(&mut s);
                    match op {
                        0xA => {
                            let _ = seen.send(AppSaw::Pong(p));
                        }
                        0x8 => {
                            let code = u16::from_be_bytes([p[0], p[1]]);
                            let _ = seen.send(AppSaw::Close(code));
                            write_frame(&mut s, true, 0x8, &p[..2]);
                            return;
                        }
                        0x0..=0x2 => {
                            let (first, mut data) = msg.take().unwrap_or((op, Vec::new()));
                            data.extend_from_slice(&p);
                            if !fin {
                                msg = Some((first, data));
                                continue;
                            }
                            if data == b"close-me" {
                                let mut c = 4001u16.to_be_bytes().to_vec();
                                c.extend_from_slice(b"done");
                                write_frame(&mut s, true, 0x8, &c);
                                continue;
                            }
                            // Echo it, in two frames when it is large.
                            if data.len() > 100_000 {
                                let (a, b) = data.split_at(70_000);
                                write_frame(&mut s, false, first, a);
                                write_frame(&mut s, true, 0x0, b);
                            } else {
                                write_frame(&mut s, true, first, &data);
                            }
                        }
                        _ => panic!("opcode {op}"),
                    }
                }
            });
        }
    });
    port
}

// ---- the relay ----------------------------------------------------------------------------------

struct Relay {
    s: TcpStream,
}

impl Relay {
    fn send(&mut self, frame: &[u8]) {
        write_frame(&mut self.s, true, 0x2, frame);
    }

    /// The next protocol frame from the connector, skipping WINDOW frames and keepalives.
    fn next(&mut self) -> Vec<u8> {
        loop {
            let (fin, op, p) = read_frame(&mut self.s);
            assert!(fin);
            if op == 0x2 && p[0] != frame_type::WINDOW {
                return p;
            }
        }
    }

    fn next_decoded(&mut self) -> Frame<'static> {
        let bytes: &'static [u8] = Box::leak(self.next().into_boxed_slice());
        decode_frame_with(bytes, true).unwrap()
    }

    /// A whole message from the connector's WS_MESSAGE fragments.
    fn message(&mut self, stream: u32) -> (bool, Vec<u8>) {
        let mut out = Vec::new();
        loop {
            match self.next_decoded() {
                Frame::WsMessage {
                    stream: s,
                    binary,
                    more,
                    data,
                } => {
                    assert_eq!(s, stream);
                    assert!(data.len() <= protocol::MAX_PAYLOAD);
                    out.extend_from_slice(data);
                    if !more {
                        return (binary, out);
                    }
                }
                other => panic!("want WS_MESSAGE, got {other:?}"),
            }
        }
    }

    /// Every message the connector sends from now on, with its opcode and when it arrived (read
    /// on a thread of its own, until the connector's close).
    fn collect(&self) -> Receiver<(Instant, u8, Vec<u8>)> {
        let mut reader = self.s.try_clone().unwrap();
        let (tx, rx) = channel();
        std::thread::spawn(move || loop {
            let (_, op, p) = read_frame(&mut reader);
            let at = Instant::now();
            if op == 0x8 || tx.send((at, op, p)).is_err() {
                return;
            }
        });
        rx
    }

    fn close(&mut self) {
        let mut close = 1000u16.to_be_bytes().to_vec();
        close.extend_from_slice(b"bye");
        write_frame(&mut self.s, true, 0x8, &close);
    }

    fn ws_open(&mut self, stream: u32, target: &str) {
        let head = encode_request_head(&RequestHead {
            method: "GET".into(),
            target: target.into(),
            headers: vec![
                (b"sec-websocket-protocol".to_vec(), b"chat, other".to_vec()),
                (
                    b"origin".to_vec(),
                    b"https://app-x7k.on.authproxy.app".to_vec(),
                ),
            ],
        })
        .unwrap();
        self.send(&encode_ws_open(stream, &head).unwrap());
    }
}

fn welcome(max_frames_per_sec: u32) -> Vec<u8> {
    encode_welcome(&Welcome {
        connector_id: "tc_test".into(),
        site_url: "https://app-x7k.on.authproxy.app".into(),
        max_streams: 64,
        window: 262_144,
        conn_window: 4_194_304,
        max_frame: 65_536,
        ping_seconds: 30,
        max_frames_per_sec,
        features: vec!["ws".into()],
        deprecated: false,
        latest_version: None,
        minimum_version: None,
    })
    .unwrap()
}

fn start_connector(app_port: u16) -> (Relay, std::thread::JoinHandle<Outcome>) {
    let (url, relay_rx) = start_relay();
    let conn = ws::connect(
        &url,
        &[],
        SUBPROTOCOL,
        TIMEOUT,
        &crate::trust::Trust::new(),
        &crate::proxy::Outbound::direct(),
    )
    .unwrap();
    let cfg = Arc::new(RunConfig {
        local: Local::Http(Target::parse(&format!("http://127.0.0.1:{app_port}")).unwrap()),
        host_mode: HostMode::Rewrite,
        local_insecure_tls: false,
        access_log: false,
        max_streams: 64,
        label: None,
        shown: Default::default(),
    });
    let ctl = Control::new();
    let runner = std::thread::spawn(move || run(conn, &cfg, &ctl, &mut |_| {}).outcome);
    (relay_rx.recv_timeout(TIMEOUT).unwrap(), runner)
}

fn start_relay() -> (String, Receiver<Relay>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        s.set_read_timeout(Some(TIMEOUT)).unwrap();
        let req = read_head(&mut s);
        let key = header(&req, "sec-websocket-key").unwrap().to_string();
        upgrade(&mut s, &key, Some(SUBPROTOCOL));
        let _ = tx.send(Relay { s });
    });
    (format!("ws://127.0.0.1:{port}/v1/connect"), rx)
}

#[test]
fn websockets_through_the_tunnel() {
    let (seen_tx, seen) = channel();
    let app_port = echo_app(seen_tx);
    let (mut relay, runner) = start_connector(app_port);

    // HELLO offers ws with a fresh keepalive token; WELCOME accepts it.
    let Frame::Hello(hello) = decode_frame_with(&relay.next(), false).unwrap() else {
        panic!("want HELLO");
    };
    assert_eq!(hello.features, vec!["ws".to_string()]);
    assert!(protocol::is_keepalive_token(
        hello.keepalive.as_deref().unwrap()
    ));
    relay.send(&welcome(2_000));

    // 1. A refusal comes back as an ordinary response.
    relay.ws_open(1, "/refuse");
    match relay.next_decoded() {
        Frame::Head { stream: 1, .. } => {}
        other => panic!("want HEAD, got {other:?}"),
    }
    let mut body = Vec::new();
    loop {
        match relay.next_decoded() {
            Frame::Data {
                stream: 1,
                end,
                data,
            } => {
                body.extend_from_slice(data);
                if end {
                    break;
                }
            }
            other => panic!("want DATA, got {other:?}"),
        }
    }
    assert_eq!(body, b"no");
    let Ok(AppSaw::Request(req)) = seen.recv_timeout(TIMEOUT) else {
        panic!()
    };
    assert!(req.starts_with("GET /refuse HTTP/1.1\r\n"));

    // 2. Accepted, with the subprotocol the app chose; Host and Origin rewritten.
    relay.ws_open(3, "/echo?x=1");
    match relay.next_decoded() {
        Frame::WsAccept { stream: 3, head } => {
            assert_eq!(decode_ws_accept_head(head).unwrap(), Some("chat".into()));
        }
        other => panic!("want WS_ACCEPT, got {other:?}"),
    }
    let Ok(AppSaw::Request(req)) = seen.recv_timeout(TIMEOUT) else {
        panic!()
    };
    assert!(req.starts_with("GET /echo?x=1 HTTP/1.1\r\n"), "{req}");
    assert_eq!(
        header(&req, "host"),
        Some(format!("127.0.0.1:{app_port}").as_str())
    );
    assert_eq!(
        header(&req, "origin"),
        Some(format!("http://127.0.0.1:{app_port}").as_str())
    );
    assert_eq!(
        header(&req, "x-forwarded-host"),
        Some(format!("127.0.0.1:{app_port}").as_str())
    );
    assert_eq!(header(&req, "x-forwarded-proto"), Some("https"));
    assert_eq!(header(&req, "sec-websocket-protocol"), Some("chat, other"));
    assert_eq!(header(&req, "sec-websocket-version"), Some("13"));
    assert!(header(&req, "sec-websocket-extensions").is_none());
    // The app's ping was answered locally.
    match seen.recv_timeout(TIMEOUT) {
        Ok(AppSaw::Pong(p)) => assert_eq!(p, b"are-you-there"),
        other => panic!("want the pong, got {other:?}"),
    }

    // A text message in two fragments, echoed.
    relay.send(&encode_ws_message(3, b"hel", false, true).unwrap());
    relay.send(&encode_ws_message(3, b"lo \xe2\x82", false, true).unwrap());
    relay.send(&encode_ws_message(3, b"\xac", false, false).unwrap());
    assert_eq!(relay.message(3), (false, "hello €".as_bytes().to_vec()));

    // A 200 KiB binary message: fragments both ways, credit both ways.
    let big: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let chunks: Vec<&[u8]> = big.chunks(65_536).collect();
    for (i, c) in chunks.iter().enumerate() {
        relay.send(&encode_ws_message(3, c, true, i + 1 < chunks.len()).unwrap());
    }
    assert_eq!(relay.message(3), (true, big));

    // 3. The app closes first: WS_CLOSE with its code; the relay's answer ends the stream.
    relay.send(&encode_ws_message(3, b"close-me", false, false).unwrap());
    match relay.next_decoded() {
        Frame::WsClose {
            stream: 3, code, ..
        } => assert_eq!(code, 4001),
        other => panic!("want WS_CLOSE, got {other:?}"),
    }
    relay.send(&encode_ws_close(3, 4001, "").unwrap());
    match seen.recv_timeout(TIMEOUT) {
        Ok(AppSaw::Close(code)) => assert_eq!(code, 4001), // the connector's echo
        other => panic!("want the close echo, got {other:?}"),
    }

    // 4. The client closes first, after a text message that is not UTF-8 on another socket.
    relay.ws_open(5, "/echo");
    assert!(matches!(
        relay.next_decoded(),
        Frame::WsAccept { stream: 5, .. }
    ));
    let _ = seen.recv_timeout(TIMEOUT); // request
    let _ = seen.recv_timeout(TIMEOUT); // pong
    relay.send(&encode_ws_message(5, b"\xff", false, false).unwrap());
    match relay.next_decoded() {
        Frame::WsClose {
            stream: 5, code, ..
        } => assert_eq!(code, 1007),
        other => panic!("want WS_CLOSE 1007, got {other:?}"),
    }
    match seen.recv_timeout(TIMEOUT) {
        Ok(AppSaw::Close(code)) => assert_eq!(code, 1007),
        other => panic!("want close 1007 at the app, got {other:?}"),
    }
    relay.send(&encode_ws_close(5, 1007, "").unwrap());

    relay.ws_open(7, "/echo");
    assert!(matches!(
        relay.next_decoded(),
        Frame::WsAccept { stream: 7, .. }
    ));
    let _ = seen.recv_timeout(TIMEOUT);
    let _ = seen.recv_timeout(TIMEOUT);
    relay.send(&encode_ws_close(7, 1001, "tab closed").unwrap());
    match seen.recv_timeout(TIMEOUT) {
        Ok(AppSaw::Close(code)) => assert_eq!(code, 1001),
        other => panic!("want close 1001 at the app, got {other:?}"),
    }
    // The app's echo goes back as the connector's WS_CLOSE.
    match relay.next_decoded() {
        Frame::WsClose {
            stream: 7, code, ..
        } => assert_eq!(code, 1001),
        other => panic!("want WS_CLOSE, got {other:?}"),
    }

    // The relay ends the connection.
    let mut close = 1000u16.to_be_bytes().to_vec();
    close.extend_from_slice(b"bye");
    write_frame(&mut relay.s, true, 0x8, &close);
    let outcome = runner.join().unwrap();
    assert!(
        matches!(
            outcome,
            Outcome::Closed {
                code: 1000,
                by_peer: true,
                ..
            }
        ),
        "{outcome:?}"
    );
}

/// S1: every app message is a frame the relay counts (ADR-040 §3.12): a chatty app must not push
/// the connector over WELCOME's `maxFramesPerSec` for long (the relay would close the whole
/// connection 4011), and must not keep another socket's frames waiting.
#[test]
fn a_chatty_app_is_paced_below_the_frame_rate() {
    const RATE: usize = 400;
    const N: usize = 1_200;
    let (seen_tx, _seen) = channel();
    let app_port = echo_app(seen_tx);
    let (mut relay, runner) = start_connector(app_port);
    let Frame::Hello(_) = decode_frame_with(&relay.next(), false).unwrap() else {
        panic!("want HELLO");
    };
    relay.send(&welcome(RATE as u32));

    // Every message the connector sends from now on, with when it arrived.
    let frames = relay.collect();
    let next = |sent_at: &mut Vec<Instant>| -> Frame<'static> {
        loop {
            let (at, op, p) = frames.recv_timeout(TIMEOUT).expect("a frame");
            sent_at.push(at);
            if op == 0x2 {
                let bytes: &'static [u8] = Box::leak(p.into_boxed_slice());
                return decode_frame_with(bytes, true).unwrap();
            }
        }
    };
    let mut sent_at: Vec<Instant> = Vec::new();
    let mut chatty: Vec<String> = Vec::new();
    let mut other_echo_before_chatty_end = false;

    relay.ws_open(1, &format!("/chatty?n={N}"));
    let mut opened_other = false;
    while chatty.len() < N {
        match next(&mut sent_at) {
            Frame::WsAccept { stream: 1, .. } => {}
            Frame::WsMessage {
                stream: 1,
                data,
                more: false,
                binary: false,
            } => {
                chatty.push(String::from_utf8(data.to_vec()).unwrap());
                // Mid-flood, another socket: its WS_ACCEPT and its echo must not wait for the flood.
                if chatty.len() == 50 && !opened_other {
                    opened_other = true;
                    relay.ws_open(3, "/echo");
                }
            }
            Frame::WsAccept { stream: 3, .. } => {
                relay.send(&encode_ws_message(3, b"hi", false, false).unwrap());
            }
            Frame::WsMessage {
                stream: 3, data, ..
            } => {
                assert_eq!(data, b"hi");
                other_echo_before_chatty_end = true;
            }
            Frame::Window { .. } => {}
            other => panic!("unexpected {other:?}"),
        }
    }
    // Everything, in order.
    let want: Vec<String> = (0..N).map(|i| format!("m{i}")).collect();
    assert_eq!(chatty, want);
    assert!(
        other_echo_before_chatty_end,
        "the other socket waited for the flood"
    );
    // The relay's bucket (2 s of frames, refilled at the rate, ADR-040 §3.12) never runs dry, so
    // it never starts its 5 s count to 4011.
    let mut tokens = 2.0 * RATE as f64;
    let mut last = sent_at[0];
    for (i, at) in sent_at.iter().enumerate() {
        tokens =
            (tokens + at.duration_since(last).as_secs_f64() * RATE as f64).min(2.0 * RATE as f64);
        last = *at;
        tokens -= 1.0;
        assert!(tokens >= 0.0, "the relay's bucket ran dry at frame {i}");
    }
    // Sustained: any N s carry at most the relay's 2 s bucket plus 90 % of the rate per further
    // second (the connector's bucket is 0.8 s of 90 % of the rate).
    for n in 1..=3u32 {
        let window = Duration::from_secs(u64::from(n));
        let most = 2 * RATE + RATE * 9 * (n as usize - 1) / 10;
        let mut j = 0;
        for i in 0..sent_at.len() {
            j = j.max(i);
            while j < sent_at.len() && sent_at[j].duration_since(sent_at[i]) < window {
                j += 1;
            }
            assert!(
                j - i <= most,
                "{} frames in the {n} s from frame {i}",
                j - i
            );
        }
    }
    let span = sent_at.last().unwrap().duration_since(sent_at[0]);
    assert!(span >= Duration::from_secs(2), "{span:?}");

    relay.close();
    let outcome = runner.join().unwrap();
    assert!(
        matches!(outcome, Outcome::Closed { code: 1000, .. }),
        "{outcome:?}"
    );
}

/// The names of this process's threads (Linux).
#[cfg(target_os = "linux")]
fn thread_names() -> Vec<String> {
    std::fs::read_dir("/proc/self/task")
        .unwrap()
        .filter_map(|t| std::fs::read_to_string(t.ok()?.path().join("comm")).ok())
        .map(|n| n.trim().to_string())
        .collect()
}

/// S2: the tunnel connection ends while a WebSocket is open and the app doesn't read. The worker
/// is stuck writing to the app; its close frame can't go out, so the app's socket must be closed
/// after a grace period, else both of the socket's threads and the socket leak at every reconnect.
#[cfg(target_os = "linux")]
#[test]
fn teardown_closes_a_websocket_whose_app_does_not_read() {
    const STREAM: u32 = 4097; // unique thread names: ws-4097, ws-up-4097
                              // An app that accepts the WebSocket, then never reads.
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let app_port = l.local_addr().unwrap().port();
    let (app_tx, app) = channel();
    std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let req = read_head(&mut s);
        let key = header(&req, "sec-websocket-key").unwrap().to_string();
        upgrade(&mut s, &key, None);
        let _ = app_tx.send(s);
    });
    let (mut relay, runner) = start_connector(app_port);
    let Frame::Hello(_) = decode_frame_with(&relay.next(), false).unwrap() else {
        panic!("want HELLO");
    };
    relay.send(&welcome(2_000));
    let frames = relay.collect();
    relay.ws_open(STREAM, "/deaf");
    let decoded = |p: Vec<u8>| -> Frame<'static> {
        decode_frame_with(Box::leak(p.into_boxed_slice()), true).unwrap()
    };
    loop {
        let (_, _, p) = frames.recv_timeout(TIMEOUT).unwrap();
        match decoded(p) {
            Frame::WsAccept { stream: STREAM, .. } => break,
            Frame::Window { .. } => {}
            other => panic!("want WS_ACCEPT, got {other:?}"),
        }
    }
    let _app_socket = app.recv_timeout(TIMEOUT).unwrap();

    // Messages for the app, as the credit allows, until the credit stops: the app's socket is full
    // and the worker is blocked writing to it.
    let chunk = vec![7u8; 65_536];
    let (mut credit, mut conn) = (262_144u64, 4_194_304u64);
    let mut sent = 0u64;
    loop {
        while credit >= chunk.len() as u64 && conn >= chunk.len() as u64 {
            relay.send(&encode_ws_message(STREAM, &chunk, true, false).unwrap());
            credit -= chunk.len() as u64;
            conn -= chunk.len() as u64;
            sent += chunk.len() as u64;
        }
        assert!(sent < 512 << 20, "the app's socket never filled");
        match frames.recv_timeout(Duration::from_millis(1_000)) {
            Ok((_, 0x2, p)) => {
                if let Frame::Window { stream, increment } = decoded(p) {
                    if stream == 0 {
                        conn += u64::from(increment);
                    } else {
                        credit += u64::from(increment);
                    }
                }
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    let alive = |name: &str| thread_names().iter().any(|n| n == name);
    assert!(alive(&format!("ws-{STREAM}")) && alive(&format!("ws-up-{STREAM}")));

    // The relay ends the connection: the connector tears down.
    relay.close();
    let outcome = runner.join().unwrap();
    assert!(
        matches!(outcome, Outcome::Closed { code: 1000, .. }),
        "{outcome:?}"
    );
    let deadline = Instant::now() + WS_TEARDOWN_GRACE + Duration::from_secs(3);
    while alive(&format!("ws-{STREAM}")) || alive(&format!("ws-up-{STREAM}")) {
        assert!(
            Instant::now() < deadline,
            "the socket's threads are still there: {:?}",
            thread_names()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// S1: pacing costs nothing to a burst a page load makes: 400 frames from a fresh connection at
/// the Free rate go at once (0.1.x sent them unpaced).
#[test]
fn a_fresh_connection_sends_a_burst_at_once() {
    const N: usize = 400;
    let (seen_tx, _seen) = channel();
    let app_port = echo_app(seen_tx);
    let (mut relay, runner) = start_connector(app_port);
    let Frame::Hello(_) = decode_frame_with(&relay.next(), false).unwrap() else {
        panic!("want HELLO");
    };
    relay.send(&welcome(2_000));
    let frames = relay.collect();
    relay.ws_open(1, &format!("/chatty?n={N}"));
    let (mut first, mut got) = (None, 0);
    let last = loop {
        let (at, op, p) = frames.recv_timeout(TIMEOUT).expect("a frame");
        if op != 0x2 {
            continue;
        }
        match decode_frame_with(&p, true).unwrap() {
            Frame::WsMessage { stream: 1, .. } => {
                first.get_or_insert(at);
                got += 1;
                if got == N {
                    break at;
                }
            }
            Frame::WsAccept { stream: 1, .. } | Frame::Window { .. } => {}
            other => panic!("unexpected {other:?}"),
        }
    };
    // Paced at 1,800/s from a 50 ms bucket, they took ~170 ms.
    let took = last.duration_since(first.unwrap());
    assert!(took < Duration::from_millis(100), "{took:?}");
    relay.close();
    let outcome = runner.join().unwrap();
    assert!(
        matches!(outcome, Outcome::Closed { code: 1000, .. }),
        "{outcome:?}"
    );
}

/// The local app is never reached through a proxy, whatever the environment says: neither a request
/// nor a WebSocket.
#[test]
fn the_local_leg_ignores_the_proxy_variables() {
    let _env = crate::trust::tests::Env::new();
    let trap = TcpListener::bind("127.0.0.1:0").unwrap();
    trap.set_nonblocking(true).unwrap();
    let url = format!("http://{}", trap.local_addr().unwrap());
    for v in [
        "HTTP_PROXY",
        "https_proxy",
        "HTTPS_PROXY",
        "all_proxy",
        "ALL_PROXY",
    ] {
        std::env::set_var(v, &url);
    }
    std::env::set_var("NO_PROXY", "");
    let (seen_tx, seen) = channel();
    let (mut relay, runner) = start_connector(echo_app(seen_tx));
    let _hello = relay.next();
    relay.send(&welcome(2_000));
    relay.ws_open(1, "/echo");
    let head = encode_request_head(&RequestHead {
        method: "GET".into(),
        target: "/refuse".into(),
        headers: vec![],
    })
    .unwrap();
    relay.send(&protocol::encode_open(3, &head, true).unwrap());
    let mut targets = Vec::new();
    while targets.len() < 2 {
        if let AppSaw::Request(r) = seen.recv_timeout(TIMEOUT).unwrap() {
            targets.push(r.split(' ').nth(1).unwrap().to_string());
        }
    }
    targets.sort();
    assert_eq!(
        targets,
        ["/echo", "/refuse"],
        "origin-form, straight to the app"
    );
    assert!(trap.accept().is_err(), "something went to the proxy");
    relay.close();
    runner.join().unwrap();
}
