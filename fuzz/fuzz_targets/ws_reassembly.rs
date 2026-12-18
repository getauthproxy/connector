//! WS_MESSAGE reassembly (ADR-052 §3.1) under hostile input: a relay that sends any sequence of
//! fragments, closes, resets and credit on an accepted WebSocket, while the connector consumes,
//! sends and closes at random. The engine must never panic, never deliver a message over 1 MiB,
//! and keep the §3.5 credit invariant after every step. The UTF-8 check the connector applies to
//! reassembled text must agree with `std::str::from_utf8` on the whole message, wherever the
//! fragments are cut.
#![no_main]

use authproxy_connector::protocol::{
    encode_request_head, encode_reset, encode_welcome, encode_window, encode_ws_close,
    encode_ws_message, encode_ws_open, ConnectorSession, Event, HelloFields, RequestHead, Welcome,
    MAX_PAYLOAD, MAX_WS_MESSAGE,
};
use authproxy_connector::wsleg::Utf8Stream;
use libfuzzer_sys::fuzz_target;

const KA: &str = "AAAAAAAAAAAAAAAAAAAAAA";

fn session() -> ConnectorSession {
    let mut s = ConnectorSession::with_caps(16, 8);
    s.hello(HelloFields {
        cli: "fuzz".into(),
        os: "fuzz".into(),
        features: vec!["ws".into()],
        window: None,
        conn_window: None,
        keepalive: Some(KA.into()),
    })
    .unwrap();
    s.receive(
        &encode_welcome(&Welcome {
            connector_id: "tc_fuzz".into(),
            site_url: "https://fuzz.on.authproxy.app".into(),
            max_streams: 16,
            window: 65_536,
            conn_window: 262_144,
            max_frame: 65_536,
            ping_seconds: 30,
            max_frames_per_sec: 2_000,
            features: vec!["ws".into()],
            deprecated: false,
        })
        .unwrap(),
    );
    s.take_frames();
    s.take_events();
    s
}

fn ws_open(id: u32) -> Vec<u8> {
    let head = encode_request_head(&RequestHead {
        method: "GET".into(),
        target: "/".into(),
        headers: vec![],
    })
    .unwrap();
    encode_ws_open(id, &head).unwrap()
}

fuzz_target!(|data: &[u8]| {
    // 1. The UTF-8 check across fragments: cut points from the first bytes.
    if let Some((&cuts, rest)) = data.split_first() {
        let mut u = Utf8Stream::default();
        let step = usize::from(cuts % 7) + 1;
        let mut ok = true;
        let chunks: Vec<&[u8]> = rest.chunks(step).collect();
        for (i, c) in chunks.iter().enumerate() {
            ok = u.push(c, i + 1 == chunks.len());
            if !ok {
                break;
            }
        }
        if chunks.is_empty() {
            ok = u.push(&[], true);
        }
        assert_eq!(ok, std::str::from_utf8(rest).is_ok());
    }

    // 2. The engine.
    let mut s = session();
    let mut next_id = 1u32;
    // Bytes of the message in progress, per stream.
    let mut in_msg = std::collections::HashMap::<u32, usize>::new();
    let mut i = 0usize;
    while i + 3 <= data.len() {
        let (op, a, b) = (data[i], data[i + 1], data[i + 2]);
        i += 3;
        let stream = if next_id > 1 {
            (u32::from(a) % (next_id - 1)) | 1
        } else {
            1
        };
        match op % 10 {
            0 => {
                s.receive(&ws_open(next_id));
                let _ = s.accept_websocket(next_id, None);
                next_id += 2;
            }
            1..=3 => {
                let len = (usize::from(b) * 257).min(MAX_PAYLOAD);
                s.receive(
                    &encode_ws_message(stream, &vec![b'x'; len], a & 1 != 0, a & 2 != 0).unwrap(),
                );
            }
            4 => s.receive(&encode_ws_close(stream, 1000, "").unwrap()),
            5 => s.receive(
                &encode_window(u32::from(a & 1) * stream, u32::from(b) * 1024 + 1).unwrap(),
            ),
            6 => s.receive(&encode_reset(stream, 5, "").unwrap()),
            7 => {
                let held = s.stream_info(stream).map_or(0, |i| i.held);
                let _ = s.consume(stream, held / (u64::from(b % 3) + 1));
            }
            8 => {
                let n = (s.send_window(stream) as usize).min(usize::from(b) * 100);
                let _ = s.send_ws_message(stream, &vec![1; n], a & 1 != 0, a & 2 != 0);
            }
            _ => {
                let _ = s.close_websocket(stream, 1000 + u16::from(b % 4), "");
            }
        }
        for e in s.take_events() {
            match e {
                Event::WsMessage {
                    stream, data, more, ..
                } => {
                    let n = in_msg.entry(stream).or_default();
                    *n += data.len();
                    assert!(*n <= MAX_WS_MESSAGE);
                    if !more {
                        in_msg.remove(&stream);
                    }
                }
                Event::WsClose { stream, .. } | Event::Reset { stream, .. } => {
                    in_msg.remove(&stream);
                }
                _ => {}
            }
        }
        s.take_frames();
        if s.closed().is_some() {
            return;
        }
        let window = u64::from(s.limits().unwrap().conn_window);
        assert_eq!(
            s.conn_recv_credit() + s.conn_held() + s.conn_pending_credit(),
            window
        );
    }
});
