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
