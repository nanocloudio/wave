# HTTP multi-connection architecture

A single `http` module instance serves many concurrent HTTP/1,
HTTP/2, and WebSocket connections within one process tick. Each
in-flight connection gets its own slot, its own phase, and a tick of
work per `step()`, so an idle peer costs the others nothing. All of them
share one channel in from the transport and one out: "The shared lane" says
what keeps one connection from holding either.

Source: `modules/foundation/http/server/mod.rs`, with
`modules/foundation/http/server/lane.rs` and
`modules/foundation/http/server/ahead.rs` for the lane; the fan-out paths
are `modules/foundation/http/server/ws.rs` and
`modules/foundation/http/server/app.rs`.

## State layout

`ServerState` holds the server-wide configuration: channel handles,
routes, the body cache and arena, telemetry variables, the
per-connection slot table, and the step iterator's bookkeeping.
Per-connection state lives in `ConnSlot`, one entry per slot.

A `ConnSlot` carries the conn id, phase, route match, request path
buffer, recv/send buffers (heap-allocated lazily on accept and
released on close), file/template/streaming state, WebSocket
fragmentation state, and an optional `H2State` (allocated only when
the conn upgrades to HTTP/2 — h1-only conns never pay the cost).

The active slot is identified by `ServerState::cur_slot`. Phase
handlers and their helpers (`cur_slot`, `cur_slot_mut`,
`cur_send_buf_mut_ptr`, `cur_conn_id`, …) read or mutate that slot.

## Per-target sizing

The buffer sizes live in the `abi::config::http` profile of the SDK the
modules build against, one profile per target class. The slot count and
the working set are the server's own (`modules/foundation/http/server/mod.rs` "Connection
slots"): the profile figure, floored at two wherever the TCP table has
room for two connections beside the listener and one other (a broker
session, an outbound dial):

| Profile | `MAX_CONCURRENT_CONNS` | `ARENA_WORKING_SET_CONNS` | `RECV_BUF_SIZE` | `SEND_BUF_SIZE` |
|---|---|---|---|---|
| aarch64 (bcm2712, Linux host) | 256 | 256 | 8192 | 4100 |
| wasm32 | 256 | 64 | 4096 | 4100 |
| embedded (rp2350) | 4 | 4 | 2048 | 4100 |
| embedded (rp2040) | 2 | 2 | 2048 | 4100 |

The two embedded rows are one profile that reads the silicon it is
building for: four slots cost about 24 KiB, which is a tenth of the
RP2350's arena and over a third of the RP2040's. The SDK gives the smaller
die one, and the server's floor lifts it to two: rp2040's four-connection
TCP table holds the listener, a broker session and two HTTP connections,
and the 12 KiB the second slot's buffers cost comes out of the 16 KiB the
WebSocket retention buffer no longer commits on a graph that does not wire
`ws_in`.

`MAX_CONCURRENT_CONNS` sits under fluxor's IP-module TCP connection
ceiling on host platforms. The slot table is the parallelism bound;
an idle slot costs only its table entry, because its heap
allocations are released on close. Per-slot `recv_buf`, `send_buf`,
and `H2State` (h2 only) all live on the module heap arena.

`alloc_free_slot` allocates `recv_buf` + `send_buf` on
`MSG_ACCEPTED`; `slot_release_buffers` returns them on close.
`H2State` is allocated lazily by `ensure_h2_state()` from
`h2::enter()`. `body_pool` grows via `heap_realloc` doubling each
time `parse_route_body` would overflow; `body_offset`, `body_len`,
`body_pool_cap`, and `body_pool_used` are all u32 so the pool can
exceed 64 KiB if app templates demand it.

`MODULE_ARENA_BYTES` reports
`2 × DEFAULT_BODY_POOL_SIZE +
ARENA_WORKING_SET_CONNS × (RECV_BUF_SIZE + SEND_BUF_SIZE +
size_of::<H2State>()) + per-alloc-overhead + slack`, so the kernel
allocates the right peak envelope at module-init time. Memory
scales with active connections, not with the slot table size.

## Step iterator

`step()` is O(active) via a `ready_bits: [u64; N]` bitmap on
`ServerState`. `alloc_free_slot` sets the slot's bit;
`slot_release_buffers` clears it. Each tick snapshots the bitmap,
starts at `step_cursor`, walks set bits via `trailing_zeros`, and
ticks each marked slot's phase. After the tick, `step_cursor`
advances by one so no slot starves the others.

Slot 0 asks for the server's port and is an ordinary slot from the answer on. A
port the transport refuses ends the module with an error, which the kernel
reports as a fault: there is nothing else for this server to do.

## Inbound demux

`demux_inbound` runs once per `step()` at the top, before any
per-slot work. It is the only reader of `net_in_chan`, from the bind to the end
of a drain, whatever phase any slot is in. It reads `NetProto` frames, looks up
the target slot by `conn_id`, and routes:

- `MSG_BOUND` → the server's own port is bound; any other is a dynamic
  listener's.
- `MSG_ACCEPTED` → `alloc_free_slot(s, conn_id)` → mark phase
  `RecvRequest`. If the slot table is full, actively close the new
  conn so the IP layer doesn't leak a TCP slot waiting for our
  timeout. Whoever went by the id until now has lost it (`retire_id`).
- `MSG_PEER` → keep the client's address in the slot, for a proxied
  request's `X-Forwarded-For`.
- `MSG_TRACE_CTX` → keep the trace of the stage below, for requests that name
  none themselves.
- `MSG_SEND_CREDIT` → raise how far the connection's sends may go.
- `MSG_CONNECTED` / `MSG_ERROR` → the answer to a proxy dial, for the slot
  whose dial it names. A connection no slot waits for any more is closed.
- `MSG_DATA` → `find_slot_by_conn_id(s, conn_id)` → append payload
  to that slot's `recv_buf`, as much of it as fits. The rest stays at
  the head of `net_in_chan` (`rx_rest`) and is taken as the slot makes
  room. The channel then fills, the transport's next write is refused,
  and it closes that connection's receive window. A backend's bytes go to the
  `send_buf` of the slot they are relayed through, and past that to the ring
  behind it (`Ahead`).
- `MSG_CLOSED` → set the target slot's `peer_closed`: the client has finished
  sending and may still read (`PEER_FIN`), or is gone (`PEER_GONE`) and is told
  nothing more. On HTTP/1.1 only an application's answer still goes to a client
  that has finished; any other is given up, and the connection is closed.

The demux processes up to 16 frames per tick, or the edge's declared
rate where that is more; anything left over rolls into the next call.

Other modules' frames come on the same channel where the graph fans it out, so a
frame for a connection this server does not know is read and dropped, and never
answered.

## The shared lane

Everything `net_in_chan` carries is in one order, so a full `recv_buf` keeps
every other connection's frames waiting, and the slot's own news with them. Most
connections make room by being served. For the others there is memory to put
their bytes by in, and rules for when that is used up.

**Reading ahead** (`modules/foundation/http/server/ahead.rs`). All slots
together have `RX_AHEAD_BUDGET` for it, which is 0 on the embedded targets. Half
of it goes to whoever comes first. The other half is kept for a slot that needs
something from behind its own bytes, and for one that has held the lane for
`LANE_STILL_MS`.

- *What a client sends* (`rx_ahead`). `recv_buf` grows to `RX_AHEAD_FIRST` once the
  lane has been held for `RX_AHEAD_WAIT_MS`, so an upload of the default size is
  put by whole. The steps of `RX_AHEAD_STEP` after that come from the second half.
  Each is more than the lane and the stages below it hold, so it reaches what the
  slot waits for there (`waits_on_lane`): send credit, the answer to a dial, or
  room on `net_out` that a stage below gives only once it has been read itself, as
  `tls` does. One step is all there is, but for a dial there are three
  (`RX_AHEAD_DIAL_MS`), with the lane held a little longer before each, for a
  backend that has not answered yet.
- *What a backend sends* (`relay_room`). A ring behind `send_buf` takes what its
  client has not read yet. It grows as soon as it is full, since the lane would
  otherwise move no faster than the slowest of all those clients reads.

**What nobody is going to read** is dropped, or its connection reset
(`hold_or_shed`):

| Connection | What happens |
|---|---|
| HTTP/1.1, its client not reading the response | once nothing more can be read ahead: later bytes are dropped, and it closes after the response in hand |
| HTTP/1.1, a whole request in hand and more behind it | the same, after `UNREAD_HOLD_MS` (250 ms) |
| HTTP/2, a WebSocket, or an upload answered as it arrives, its client not reading | reset after `UNREAD_HOLD_MS` |
| one that sends on before its upgrade is answered | reset after `UNREAD_HOLD_MS` |
| a request answered in full before all of it came | the rest is dropped at once |
| a proxied request waiting for a backend | 503 after `DIAL_HOLD_MS` (250 ms), or at once when the last step ahead is full too |
| anything else, such as an upload to a slow application | reset at `stall_ms` |

**It is in somebody's way, and the lane gets old** (`LaneAge`). A transport keeps
a closed connection's id for this server's close, or until five seconds after the
news of it was read (`net_proto`, "Release rule"), and then gives it to the next
client. Where `tls` is in front it is `tls` that has read the news, while it still
waits on the lane here, and what is sent under the id may reach that client. The
server cannot tell what is in front of it, so it keeps count of how old the news
on the lane can be, by the bytes it has read and by when it saw the lane empty.
Once that is `LANE_OLD_MS` (4 s), nothing is sent and nothing closed until the
lane has been read. That goes for the connection whose bytes are in front too,
though it may be what it is sent that would make room for them: it may be the one
that has gone. If anything waits
to be sent meanwhile, the slot those bytes are for is ended: after the lane has
stood still for `LANE_STILL_MS`, or been old for `LANE_SLOW_MS`.

Nobody is to blame for a lane that got old because `net_out` was full. Its holder
is left alone for as long as that lasts, up to `LANE_FULL_MS`, and once there is
room again has a turn of its own and the whole of the budget to read on with.

**It makes the others look silent.** What a connection says while the lane is
held is behind the bytes in front, so a deadline that passes meanwhile proves
nothing. Every limit on a peer's silence asks through `silent_for`, which starts
the time again if anything may be unread (`may_be_unheard`). The lane counts as
wanted from then on, so its holder is ended in the turn above and a connection
that really is silent is given up one limit later at the most.

**The transport could keep the bytes to itself** if it granted receive credit, as
it grants send credit. It does not, so an upload to a slow application can hold
up its neighbours for seconds. `demux_stalls` counts the passes that ended with
the lane held.

An id is freed by this server's close, so a close must not be lost either. One
that `net_out` has no room for, or that an old lane forbids, is owed
(`OwedCloses`, one bit for each id) and written as soon as it can be, or
forgotten when the id turns out to be another's.

## Every request dials for itself

Each dial has an id, and the answer names it (`Dials`, `modules/common/dials.rs`).
So a proxied request dials as soon as it is parsed, whoever else waits for a
backend, and a slot takes no answer but its own dial's. One that comes for a dial
nobody waits for any more, because its request gave up or its client left, is
either a refusal and of no interest, or a connection, which is closed at once with
an abort: nobody else would.

A dial cannot be taken back, and it holds a connection of the transport's until
that gives up on it, 15 s later. So there are never more of them out than the
server has slots, those given up included. A request that finds the count full
waits, inside the connect timeout it has anyway.

The server keeps no record of backends that did not answer. Each request that
picks one waits out its own timeout, and then has another backend of the route, if
there is one.

## Outbound

Per-slot phase handlers write into the active slot's `send_buf` and
call `net_send` to push CMD_SEND envelopes to `net_out_chan`.
`net_send` is atomic-FIFO: the channel either accepts the whole
envelope or rejects it, and rejection counts as backpressure rather
than partial delivery.

Every send stays inside the connection's send credit (`SendCredit`,
`stream_credit`) when the transport grants it. A peer that stops reading then
parks its own bytes in its slot, and not on the channel its neighbours use.
A server that relays asks for none (`bind_payload`): the reports come behind the
backend's bytes, which wait for the client to take what it was sent before.

The h1 phase machine (`Phase::SendHeaders` → `SendBody` →
`DrainSend`) emits headers and body chunks for static, template,
file, FS, stream, and proxy handlers. An h2 connection reads its client's
frames first and then gives its streams turns (`send_next`), each a
`send_buf` of `HEADERS` or `DATA` within the per-stream and per-connection
send windows. A stream with no window, or nothing to send yet, is passed
over, so a paused download holds up neither its siblings nor an upload.

## File-channel serialisation

`file_chan` is shared across slots — `HANDLER_FILE`,
`HANDLER_STREAM`, and `HANDLER_TEMPLATE`'s cache-fill path all
issue `FLUSH` + `SELECT` against it. To prevent two
concurrent slots racing on the channel state, `ServerState` carries
a `file_chan_owner: i16` slot-index lock:

- `try_acquire_file_chan` claims it. If another slot holds it,
  callers stall in `DispatchRoute` and retry on the next tick (or,
  for h2, mark the stream `Fetching` and let `drive_cache_fetch`
  retry).
- Released as soon as nothing more is read from it: when a cached body is in
  the pool, on `DrainSend`, when the response is finished
  (`release_body_source`), and in `slot_release_buffers` (any close path). A
  kept connection therefore never holds it between two requests.

`HANDLER_FS_FILE` (handler 7) bypasses this entirely via a per-slot
`fs_file` through the FS contract, and is the recommended path for
new deployments.

### A source that fails

A producer ends an item it could not give whole with ERR beside the HUP,
as does a producer that faults. `source_state` reads both bits in one
poll, and a failed item fails the requests for it alone:

- **Nothing on the wire yet.** The answer is a 500. `HANDLER_FILE` and
  `HANDLER_STREAM` hold their 200 head until the source yields a byte or
  ends (`Phase::AwaitSource`; h2 holds its HEADERS), so a file that cannot
  be opened is never a 200.
- **A cache fill.** The partial fill is dropped, so the next request
  selects the item again.
- **A body under way.** h1 resets the connection, since an orderly close
  is what ends a close-delimited body; h2 resets the stream with
  `INTERNAL_ERROR`. `HANDLER_FS_FILE` does the same when `FS_READ` fails.

## Body cache retention

Cache entries count their readers (`readers`). A cache hit
adds one on the way in (in `cache_try_or_fetch` and the inline h1
hit path), and so does a fill, for the request that made it. The end of the
response lets it go: `cache_release_for_slot` for h1, h2's `free_slot` for a
stream. Both keep a flag for it (`cache_retained`), so it is let go once.
`cache_alloc` evicts no entry that has readers, so another cache miss
can't trample the body_pool region a stream is still rendering from.
`cache_lookup` also requires the entry to be `Held::Whole`, so an
in-progress fill doesn't masquerade as a hit. Source:
`modules/foundation/http/server/cache.rs`.

## WebSocket fan-out

When a route's handler is `HANDLER_WEBSOCKET_FANOUT`, the slot's
`ws_fan_out` flag is set and outbound WS bytes flow through a pair
of typed channels:

- `ws_in` (in[3], `WsFrame`): the http server reads `WsFrame`
  envelopes here and queues them on the active slot's `send_buf`
  as wire frames.
- `ws_out` (out[2], `WsFrame`): inbound browser WS frames are
  emitted as `WsFrame` records for downstream consumers.

`ws_drain_fanout_input` routes envelopes by their `conn_id` field
to the target slot. The `WsFrame` envelope carries its conn id as a
u32, and `ws_stream` stamps a `u32::MAX` "unclaimed" sentinel on
outbound envelopes until it observes a real inbound frame; the
sentinel routes to the first available fan-out slot. A target that
still has a frame to send, or a message partly sent, keeps the
envelope, and the ones behind it, which are other clients', go on. It
keeps one: the next for it stays in the port, and those behind that
wait too. If other clients are open, that lasts for `FEED_HOLD_MS` (1 s)
at most, and then the client that has taken nothing is closed with 1013.

Fragmentation: when a `WsFrame` envelope's payload exceeds
`SEND_BUF_SIZE - WS_FRAG_HDR_RESERVE`, the message is split into a
`BINARY/fin=0` first fragment + N `CONTINUATION/fin=0` fragments +
a final `CONTINUATION/fin=1` (RFC 6455 §5.4). The source payload
is heap-allocated per-slot for the duration of fragmentation and
freed when the final fragment is queued (or on slot close).

## HTTP application fan-out

When a route's handler is `HANDLER_APP` (11), the request is handed
to a downstream module and its answer is served back. The symmetric
counterpart to WebSocket fan-out above: there the module owns the WS
envelope and something else owns the protocol inside it; here it
owns HTTP framing, connection state and bounded bodies, and
something else owns what the request means.

Source: `modules/foundation/http/server/app.rs`. The records are fluxor's
exchange contract (`abi::contracts::exchange`), in which this server is the
REQUESTER and the application the provider; its port pair is `request_out`
(`ExchangeRequest`) and `response_in` (`ExchangeResponse`).

### Records

Every record is `[kind u8][flags u8][id: 14 bytes]` then its payload. The id
names the exchange; this server packs it as `[origin u8][0][conn u32 LE]
[stream u64 LE]`, and the application treats it as opaque and echoes it.

| Direction | Kind | Payload |
|---|---|---|
| `request_out` | HEAD | `[method u8][target_len u16][hdr_len u16][peer_len u16][resp_credit u32]` target, header lines, peer fingerprint, then the first body bytes |
| both | BODY | body bytes; `MORE` unless it ends the body |
| both | ABORT | `[reason u8]` |
| both | CREDIT | `[bytes u32]` — response credit on `request_out`, request credit on `response_in` |
| both | DATAGRAM | `[context u64]` payload, an HTTP/3 datagram |
| `response_in` | HEAD | `[status u16][ct_len u8][hdr_len u16]` content type, header lines, body |
| `response_in` | LINK | `[state u8]`, id all zero — the application's link to whatever backs it |

`origin` is 1 for a TCP connection (h1 and h2) and 2 for a QUIC session (h3).
`stream` is not the wire's stream id but the exchange's own number, from one
count over all of them. The target is the request target as received, path and
query; header lines are `name: value\r\n`, and h2 and h3 add `host` from
`:authority`. Header fields are forwarded verbatim rather than filtered — an
application's API is defined in terms of headers a gateway cannot know in
advance — and a block past `MAX_FWD_HEADERS` is refused 431 rather than
forwarded short. So is an h2 request with a Huffman-coded field too long to
decode here (`HUFF_VALUE_SCRATCH`, 2048 bytes).

### Bodies in the HEAD

How much body a HEAD may carry is the application's to say: its
`request_in` declares `inline_body` (the contract's `PAYLOAD_MAX` when it
declares none) and `accepts_record`, and the composer writes the smallest of
each among the applications `request_out` feeds into `app_inline_body`
(param 135) and `app_record_limit` (param 136). `modules/foundation/http/server/app.rs` reads them
through `inline_max`, `record_limit` and `body_max`, which every generation's
HEAD and BODY writer goes through.

A request body already received whole that fits the inline room — what the
application takes inline, within the record bound beside the head's fields —
rides in the HEAD, with no `MORE`, and the application grants nothing for it.
One whose declared length (`Content-Length`) fits that room and `recv_buf`
but which is still arriving is waited for — under the stall deadline — and
then sent the same way; a chunked body goes inline only if it is already
whole. A client that asked for `100 Continue`, a tunnel (`CONNECT`), and a
body longer than the room get a HEAD with `MORE` at once, and their body
follows on the application's credit, in BODY records no larger than the
bound. An application declaring `inline_body = 0` (smtp does) hears of every
body before a byte of it arrives. A request whose head — target, header
fields, peer — cannot fit the bound with no body is answered 431 and never
reaches the application; the composer refuses an application accepting
records below `APP_RECORD_FLOOR` (1024), where that would turn away ordinary
requests.

### Correlation

`drain_responses` reads `response_in` once per step and hands each record to the
exchange its id names — never by connection alone, because h2 multiplexes
many requests over one connection and an application may answer them in any
order. The exchange's number in the id is never given out twice: a connection
that ends with an exchange open can be followed by a new peer with the same
connection id, over h2 and h3 with the same stream id too, and the number keeps
a late answer from reaching it. A record for an exchange that is no longer open
is dropped and counted (`app_records_stale`).

### Credit

One channel carries every exchange, so no exchange may be held back by
leaving the channel unread. Each direction runs on credit instead:

- request-body bytes go to the application only as far as it has granted
  CREDIT. Until it does, bytes stay in the connection's `recv_buf` (h1) or
  the stream's receive buffer inside its flow-control window (h2, h3), which
  is refilled only as bytes are forwarded — so a held body closes the
  client's window and nothing else;
- response-body bytes are accepted from the application up to the HEAD's
  `resp_credit` plus the CREDIT records sent back as bytes leave for the peer.
  What the application sent ahead of the connection is held in the exchange's
  record queue, never past its credit; a record past it is a violation, and
  the exchange is aborted (`app_violations`).

`100 Continue` is sent on the application's first request credit: credit is
the application's consent to receive the body.

### Ending

An exchange ends when both directions have, or when either side sends ABORT.
The module aborts toward the application when the peer goes, a body passes its
route ceiling or does not parse, the application lets its progress deadline
lapse (`APP_TIMEOUT_MS`, `HOLD_TIMEOUT_MS` for a held stream), or the server
drains; aborts that `request_out` cannot take yet are queued, no new exchange is
opened while one waits, and a drain is not complete until they are delivered.
A response that ends before the request ends the exchange, and the module
stops reading the request body.

A LINK DOWN from the application says every exchange it holds without a
complete response is unknowable. The server cannot issue a request whose body
it has already streamed a second time, so it answers each for the application:
502 before the response began, a cut-off response after.

**Graph wiring.** The two edges are framed, and the build gives each a mailbox
of its own, so one write is one whole record; a graph names the ports and
nothing else.

```yaml
- from: http.request_out
  to: app.request_in
- from: app.response_out
  to: http.response_in
```

## Limitations

- **Single-conn `legacy_mode`** — the routeless file-server
  fallback (`legacy_mode == 2`) serialises all requests through
  the slot phase machine. Multi-conn parallelism applies; the file
  channel is the bottleneck.
- **`MAX_CONCURRENT_CONNS` set to 256** — not a wire limit.
  `conn_id` is a u16 on the net-protocol surface, so the id space
  allows 65,535; the 256 is a memory decision (slot table plus
  `ARENA_WORKING_SET_CONNS` of buffers) and raising it is a sizing
  question. The two are worth keeping distinct: the shed counters
  report slot exhaustion and arena exhaustion separately precisely
  because they are different ceilings.
- **Per-instance `H2State`** is large (`MAX_STREAMS` ×
  `StreamSlot`). The embedded targets have two or four slots, so the
  cost is bounded; on host targets it scales with
  `ARENA_WORKING_SET_CONNS`.
