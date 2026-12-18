# Shared test vectors: `authproxy-tunnel.v1`

The contract between the TypeScript relay (`TunnelRelay`, PR 2a) and the Rust CLI (PR 5a), from
ADR-040 §3 and §14 row 1. Both implementations run every file here; nothing in it is specific to
one language.

- **Source:** `build.ts` lays the bytes out by hand from §3 and writes every expectation as a
  literal. It imports nothing from `src/`. After editing it, run
  `pnpm --filter @authproxy/tunnel-protocol run vectors`; a test fails when the JSON is stale.
- **TS runner:** `test/vectors.test.ts` and `test/runner.ts`. The Rust runner should mirror them.

## Conventions

- **Bytes** are a lowercase hex string, or an array of parts concatenated in order: hex strings and
  `{"fill": [byte, count]}`. Runs of 64 or more equal bytes use `fill`.
- **Header names and values are byte strings:** each code point U+0000–U+00FF in the JSON string
  is one byte. `"café"` is the bytes `63 61 66 e9`, not UTF-8.
- Header lists are `[[name, value], …]`, in wire order, duplicates allowed.
- **JSON payloads are canonical:** integers as integer literals, no duplicate keys, no deep nesting.
  Both sides only ever produce that, and nothing here pins how a runner treats non-canonical JSON
  from a hostile peer (`1.0`, `1e5`, duplicate keys, lone surrogates). Reject it or accept it, but
  don't crash. `cli` and `os` in HELLO are printable ASCII with no space.

## Files

| File | Each vector | What to check |
|---|---|---|
| `frames.json` | `{name, hex, expect}` | Decode the one WebSocket message. `expect` is `{close: 4000}`, `{ignored: true}` (an extension frame), or `{frame, head?, headError?}`. `frame` holds the decoded fields; DATA has `dataHex` or `dataLen`. For OPEN/HEAD, decode the head: `head` is the result, or `headError` is `protocol` (RESET 1) or `too_large` (RESET 8). Non-JSON frames re-encode to the same bytes |
| `headers.json` | `{name, fn, in, out}` | `fn`: `response` (what the object strips from HEAD), `request` (what the CLI strips from OPEN), `relay` (what `relay()` strips before framing) |
| `notice.json` | `{name, json, line}` | Parse a NOTICE object; `line` is the exact terminal line, or `null` when the NOTICE is ignored |
| `sanitize.json` | `{name, in, out}` | Terminal sanitizer, for any wire string that must be printed. **The contract is the output invariant:** no code point in Unicode categories Cc, Cf, Co, Cs, Zl or Zp is left. The escape-sequence recovery details are illustrated by the vectors; a runner matches them exactly |
| `clamp.json` | `{name, maxStreams, hello, expect}` | HELLO window clamps |
| `tables.json` | — | Frame types, limits, tiers, RESET/close/GOAWAY codes and the `relay()` error → HTTP status table |
| `scenarios.json` | `{name, description, role, maxStreams?, established?, steps}` | The engine, step by step (below) |

## Scenarios

`role` is the engine under test: `relay` (the object) or `connector` (the CLI). The Rust CLI runs
the `connector` scenarios; the TS package runs all of them.

**Setup.** With `established: {maxStreams, window, connWindow, maxFrame?}`, bring the engine to an
open connection with exactly those limits and discard the handshake output:
- connector: send HELLO `{"v":1,"cli":"vector","os":"test","features":[]}`, then feed WELCOME
  `{"connectorId":"tc_vector","siteUrl":"https://vector.on.authproxy.app","maxStreams":…,"window":…,"connWindow":…,"maxFrame":… (default 65536),"pingSeconds":30,"maxFramesPerSec":2000,"features":[]}`;
- relay: create it with `maxStreams` (`scenario.maxStreams`, else `established.maxStreams`), feed a
  HELLO asking for `window` and `connWindow`, then send WELCOME with the fields above.

Without `established`, the engine starts fresh (a relay with `maxStreams`).

**Frame descriptors** (in `recv` and `expectSent`): `{t, f, s, …}` is type, flags and stream id,
with the reserved field 0 and one of:
- `p`: the payload bytes;
- `fill: [byte, count]`: a payload of `count` copies of `byte`;
- `json`: a JSON payload. Feed it compact (`JSON.stringify`); compare what was sent semantically;
- `reset: {code}`: a RESET with an empty message. Compare only type, flags, stream and code: the
  message text is the implementation's own;
- `goaway: {last, code}`: likewise for GOAWAY.

`{hex}` is a whole raw message (malformed input).

**Steps**, in order:

| Step | Meaning |
|---|---|
| `{recv: frame}` | Feed one binary message |
| `{recvText: "…"}` | Feed one text message |
| `{op: …, …args, error?}` | A local operation. `error` is the expected local refusal: a usage-error code (`no_credit`, `stream_not_writable`, `head_not_sent`, `head_already_sent`, `payload_too_large`, `over_consume`, `max_streams`, `going_away`, `not_ready`, `wrong_phase`, …) or `head:too_large` / `head:protocol`. A refused op changes nothing |
| `{expectSent: [frame…]}` | Exactly these frames, in order, were sent since the last `expectSent` |
| `{expectEvents: [event…]}` | Exactly these events, in order, since the last `expectEvents` |
| `{expectState: {…}}` | Partial state check (below) |
| `{expectClosed: code}` | The engine wants the WebSocket closed with this code |

At the end, no frame or event may be left unchecked.

**Ops:** `hello {cli, os, features, window?, connWindow?}` · `welcome {fields}` ·
`open {method, target, headers, end, expectId?}` · `sendHead {stream, status, headers, end}` ·
`sendData {stream, len, fill? (default 0x61), end?}` · `endStream {stream}` ·
`consume {stream, n}` (the consumer took `n` delivered bytes) · `reset {stream, code}` ·
`cancel {stream}` (RESET CANCEL) · `goAway {code}`.

**Events:** `open {stream, method, target, headers, end}` (headers after stripping) ·
`head {stream, status, headers, end}` (after stripping) · `data {stream, len, end}` ·
`reset {stream, code, by}` (`peer`: a RESET arrived; `engine`: the engine reset a stream the peer
broke, or refused an OPEN; `goaway`: the peer's GOAWAY excluded it) · `credit {stream}` (send credit
grew; 0 = connection) · `goaway {lastStreamId, code}` · `notice {line}` · `pong` · `hello {window,
connWindow}` (relay: the clamped windows) · `welcome` · `quiescent` (the last stream is gone and
its credit flushed; the relay emits it again whenever a WINDOW(0) arrives or a GOAWAY goes either
way while no stream is open, and the object rewrites its attachment each time) · `close {code}`.
A CLI drops its oldest closed-but-unconsumed stream once it tracks `2 × maxStreams` streams: event
`reset {code: 7 (STREAM_CLOSED), by: engine}` and no frame. A runner whose engine has no `credit` or `quiescent` event
may drop those from both lists before comparing.

**State keys:** `connSendCredit` (what this side may still send), `connRecvCredit` (what the peer
may still send), `connPendingCredit` (consumed or discarded, not yet sent in WINDOW(0)),
`connUncredited` (`connWindow − connRecvCredit`), `activeStreams` (streams not closed),
`quiescent` (no stream left), and `streams: {"<id>": {state, held, pending, recvCredit,
sendCredit}}`. `state` is `idle`, `open`, `half_closed_local`, `half_closed_remote` or `closed`;
`held` is delivered but not consumed.

**Rules the scenarios pin beyond §3:**
- WELCOME may lower HELLO's windows, never raise them (after the clamp), and `maxStreams` is at most
  the CLI's own cap (64) → otherwise close 4000. HELLO with another integer `v` → close 4010.
- A request `content-length` is one plain decimal. The DATA total must equal it: more, or END_STREAM
  short of it → RESET PROTOCOL_ERROR. OPEN with END_STREAM and a non-zero length is refused the same
  way.
- Responses to HEAD requests and 204 / 205 / 304 carry no DATA bytes (an empty END is fine) → RESET
  PROTOCOL_ERROR.
- A CLI shows each distinct NOTICE line once per connection, 16 at most.
- RESET and GOAWAY text in events is sanitized. Streams a GOAWAY refuses carry no text.

**Invariant** (check after every step while open): `connRecvCredit + Σ held + connPendingCredit
== connWindow`.

## Feature `ws` (ADR-052 §3.1)

WebSockets ride the same connection when **both** HELLO and WELCOME list `"ws"`. Everything above still
holds; this section adds what a `ws` peer must do. `tables.json` → `ws` has the numbers.

**Negotiation.** A connector that lists `ws` also sends `"keepalive": "<k>"` in HELLO: 16 random bytes,
base64url without padding (22 characters, `^[A-Za-z0-9_-]{22}$`), new for each connection. WELCOME may list
`ws` only when HELLO did (with a token), else the connector closes 4000. Once negotiated, the keepalive text
messages become `ka:<k>` (connector → relay) and `ka-ok:<k>` (relay → connector); `ping` / `pong` stay legal.

**Frames** (decoded only on a `ws` connection; elsewhere 0x30–0x33 are unknown types, close 4000). In
`frames.json`, a vector with `"ws": true` is decoded as on a `ws` connection.

| Type | Name | Flags | Payload |
|---|---|---|---|
| `0x30` | WS_OPEN (relay → connector) | 0 | A request head (the OPEN layout). Method `GET`. No `upgrade`, `connection`, `sec-websocket-key` / `-version` / `-extensions` / `-accept`: each end builds its own handshake. `sec-websocket-protocol` (the client's list) travels |
| `0x31` | WS_ACCEPT (connector → relay) | 0 | A response head with status **101** and at most one header, `sec-websocket-protocol` (one token). `frames.json`: `wsAccept: {protocol}` or `wsAcceptError` (`protocol` / `too_large`) |
| `0x32` | WS_MESSAGE (both ways) | bit1 binary (0 = text), bit2 more (the message continues); bit0 and bits 3–7 MUST be 0 | 0–65,536 bytes: one fragment. `frames.json`: `binary`, `more`, `dataHex` or `dataLen` |
| `0x33` | WS_CLOSE (both ways) | 0 | `u16 code, u16 reasonLen, reason` (≤ 123 B UTF-8, exactly filling the payload). Codes 1000–1003, 1007–1014, 3000–4999 only |

**Stream rules** (`scenarios.json`, names starting `ws-`):
- The relay opens a WebSocket stream with WS_OPEN (odd ids, the same counter as OPEN). Its request side
  has no body: the stream starts `half_closed_local` on the relay, `half_closed_remote` on the connector.
- The connector answers WS_ACCEPT (both sides then `open`), or **refuses** with an ordinary HEAD (200–599) +
  DATA + END_STREAM: the stream then ends exactly like an HTTP response.
- WebSocket streams count against their own cap (relay: `maxWsStreams`, the tier's; connector: its own, 128
  by default), never `maxStreams`. Over the relay's cap: op error `max_ws_streams`; over the connector's,
  RESET REFUSED. A non-GET WS_OPEN: RESET PROTOCOL_ERROR.
- WS_MESSAGE payload bytes use stream and connection credit exactly like DATA (same WINDOWs, same batching,
  the same §3.5 invariant). After this side sent WS_CLOSE, fragments that still arrive are dropped and
  credited on the stream **and** the connection, so a peer finishing a message reaches its own WS_CLOSE.
  After the peer's WS_CLOSE, no stream credit is owed any more.
- A message is at most **1 MiB** reassembled (16 full fragments); one byte more → the receiver sends WS_CLOSE
  **1009** (event `ws_close {by: engine}`), drops the fragment (credited). A continuation fragment of the
  other type → WS_CLOSE **1002** the same way.
- The stream ends when **both** sides sent WS_CLOSE (retired once its delivered bytes are consumed), or on
  RESET. RESET PROTOCOL_ERROR for: DATA on an accepted WebSocket; WS_ACCEPT twice or on an HTTP stream; a
  WS_MESSAGE or WS_CLOSE before WS_ACCEPT; a second WS_CLOSE; a WS_MESSAGE after the peer's WS_CLOSE.
- Text messages are UTF-8: the **consumer** checks each reassembled text message and closes with 1007 when
  it is not (the engine passes fragments through).

**More descriptors, ops, events, state:**
- frame descriptor `wsClose: {code}`: a WS_CLOSE; compare only type, flags, stream and code (the reason text
  is the implementation's own);
- `established.ws: true`: the setup's HELLO also lists `"features":["ws"]` with `"keepalive":"AAAAAAAAAAAAAAAAAAAAAA"`,
  WELCOME lists `"features":["ws"]`; a relay is created with `maxWsStreams` (`scenario.maxWsStreams`, default 4);
- ops: `hello {…, keepalive?}` · `openWs {target, headers, method? (GET), expectId?}` (relay) ·
  `acceptWs {stream, protocol}` (connector; `protocol` null for none) · `sendWs {stream, len, binary?, more?,
  fill?}` · `closeWs {stream, code}`. New usage errors: `ws_not_negotiated`, `max_ws_streams`,
  `feature_not_offered`, `message_too_large`, `ws_message_type`;
- events: `ws_open {stream, target, headers}` (after stripping the hop-by-hop and handshake headers) ·
  `ws_accept {stream, protocol}` · `ws_message {stream, len, binary, more}` · `ws_close {stream, code, by}`
  (`peer` or `engine`);
- state: `activeWsStreams`; `streams.<id>.kind` (`http` / `ws`). `activeStreams` counts HTTP streams only.
