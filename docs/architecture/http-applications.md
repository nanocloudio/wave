# HTTP applications

`http` can hand a request, or an open WebSocket, to another module in the graph.
`http` keeps the protocol: framing, connections, timeouts and flow control. The
other module supplies what the request means. This document defines the records
that pass between them.

There are two paths. An application route carries requests as exchange records. A
WebSocket route carries frames.

## Application routes

A route with handler 11 sends its requests to the module wired to `request_out`
and serves what comes back on `response_in`:

```yaml
- { from: http.request_out, to: app.request_in }
- { from: app.response_out, to: http.response_in }
```

The records are those of Fluxor's exchange contract, in which `http` is the
requester and the application the provider. An application sees the same records
whichever HTTP version the client used.

<p align="center">
  <img src="../diagrams/exchange.svg"
       alt="A sequence between client, http and application. The request head becomes a HEAD record. For a body too long for the head, the application grants credit and the body follows in BODY records. The application answers with a HEAD carrying the status and BODY records within the response credit, and http grants more as bytes leave for the client. A BODY without MORE ends each direction."
       width="920">
</p>

### Records

Each record is one write of at most 8192 bytes. Integers are little-endian.

```text
[kind: u8][flags: u8][id: 14] payload
```

| Record | Sent by | Payload |
|---|---|---|
| HEAD, on `request_out` | `http` | `[op: u8][verb: u8][target_len: u16][meta_len: u16][peer_len: u16][resp_credit: u32]`, then target, meta, peer and body |
| HEAD, on `response_in` | application | `[outcome: u8][detail: u16][meta_len: u16]`, then meta and body |
| BODY | both | body bytes |
| CREDIT | both | `[bytes: u32]`, how many more body bytes the sender will take |
| ABORT | both | `[reason: u8]` |
| DATAGRAM | both | `[context: u64]`, then the payload of an HTTP/3 datagram |
| LINK | application | `[state: u8]`, with an id of zero |

- **`verb`** is the HTTP method. A WebSocket opened on an application route has
  the verb `WS_CONNECT`.
- **`target`** is the path and query as the client sent them.
- **`meta`** is a list of fields, each `[key_len: u8][key][val_len: u16][val]`.
  Keys are in lower case. HTTP/2 and HTTP/3 requests gain a `host` field from
  `:authority`. Fields are passed on without filtering.
- **`peer`** is the fingerprint of the client's key, where `tls` verified one,
  and is otherwise empty.
- **`detail`** is the HTTP status of the answer.
- **The `MORE` flag** on a HEAD or BODY says that more body follows. A record
  without it ends that direction.

### Exchange ids

The id names one request for as long as it is open. The application returns it
unchanged on every record and gives it no other meaning.

`http` never uses an id twice. A connection id can pass to a new client, and an
HTTP/2 or HTTP/3 stream id with it, so the id also carries a number counted
across all exchanges. An answer that arrives after its client has gone cannot
reach the next one: it is dropped and counted in `app_records_stale`.

Several requests may be open at once, and may be answered in any order.

### Bodies and credit

All requests share the two channels, so `http` cannot slow one of them by
leaving a channel unread. Each direction of each exchange has a byte credit
instead.

- **Request bodies** go to the application only as far as it has granted
  CREDIT. Until then the bytes stay in the connection's or stream's buffer, and
  the client's own window closes.
- **Response bodies** may be sent up to the HEAD's `resp_credit` and what later
  CREDIT records add. `http` grants more as bytes leave for the client. An
  application that sends past its credit has the exchange aborted, counted in
  `app_violations`.

A small request body needs no credit. If the body fits in the HEAD record and is
no longer than the application's declared `inline_body`, `http` waits for all of
it and sends it there. An application that declares `inline_body: 0` receives
every HEAD before any of its body.

The size of the records follows the application too. It declares the longest
record it accepts, the composer passes the smallest such bound to `http`, and
one below 1024 bytes is refused when the graph is built.

### Endings

An exchange ends when both directions have ended or when either side sends
ABORT. `http` aborts when the client leaves, when a body breaks its framing or
passes the route's ceiling, when the application makes no progress for 30 s, and
when the server drains. A response marked `HOLD`, for a watch or a long poll, may
be quiet for an hour.

If a response ends before its request, `http` stops reading the request.

LINK DOWN tells `http` that the application has lost whatever stands behind it.
Every exchange without a complete response is ended: 502 if the response had not
begun, and a broken connection or stream if it had. `http` does not send a
request again, since part of its body may already have been used.

Source: `modules/foundation/http/server/app.rs`.

## WebSocket routes

A fan-out route upgrades the connection and exchanges its messages as `WsFrame`
envelopes on `ws_out` and `ws_in`. `http` handles the handshake, masking,
fragmentation, ping, pong and close, the same way for HTTP/1.1, HTTP/2 and
HTTP/3. Every envelope names its connection. What to wire behind the ports
depends on what the application can read.

<p align="center">
  <img src="../diagrams/websocket-paths.svg"
       alt="Browsers connect to Wave's HTTP server over any HTTP version. Behind a WebSocket route stands one of three things: ws_stream, which gives an application one connection as bytes; ws_net, which gives it many connections as a transport; or a session worker, which reads messages itself and can be replaced while connections stay open."
       width="920">
</p>

| Behind the route | The application sees | Use it for |
|---|---|---|
| [`ws_stream`](../../modules/foundation/ws_stream/README.md) | one byte stream, from one connection at a time | a console, a display, a single device |
| [`ws_net`](../../modules/foundation/ws_net/README.md) | connections that open and close, as from a TCP listener | a module written for a network transport |
| a session worker | envelopes, by connection | many clients, or state that must outlive a worker |

The handler chooses how the route behaves:

- **Handler 5** replays the most recent burst of messages to a new
  HTTP/1.1 client, while `ws_multi_client` is 0.
- **Handler 9** replays nothing.
- **Handler 12** asks the application before it upgrades.

With `ws_multi_client` at 0 the route has one HTTP/1.1 client, and a new one
displaces it.

### Slow clients

`ws_in` serves every client. When the client an envelope is for still has a
message to send, `http` keeps the envelope for it and reads on. It keeps one for
each client. If a second arrives and other clients are open, the first has one
second to move, and is then closed with 1013.

An envelope longer than the send buffer leaves as several WebSocket fragments.

### Before a connection is known

`ws_stream` may have data to send before it has heard from a client, and so
before it knows a connection id. It marks such an envelope as unclaimed. With
`ws_multi_client` at 0, `http` gives it to the client that connected last.
Otherwise it goes to the only open fan-out client, and is dropped and counted if
there is more than one.

### Admission

With handler 12, `http` holds the upgrade and writes a request on
`ws_admit_out`. The client is answered when a decision for its connection
arrives on `ws_admit_in`, so a refusal reaches it as an HTTP status.

```text
WsAdmitRequest   [0x80: u8][conn: u32][path_len: u16][hdr_len: u16][proto_len: u16]
                 [path][headers][subprotocols]
WsAdmitDecision  [0x81: u8][conn: u32][decision: u8][status: u16][proto_len: u16]
                 [reason_len: u16][protocol][reason]
WsEvent          [0x82: u8][conn: u32][event: u8][origin: u8][code: u16]
                 [reason_len: u16][generation: u16][reason]
```

`decision` is 0 to accept and 1 to refuse. Every request must be answered within
a minute, including one whose client has left.

`ws_event_out` reports what happened afterwards. `event` is 0 when the upgrade is
on the wire and 1 when the connection has ended, and `origin` is 0 when the peer
closed it and 1 when this end did. `generation` is the number `tls` gave the
connection's session, which ties the connection to a verified peer on
`peer_identity`.

The request carries only what the client sent. `http` stands behind the module
that ended TLS, so it cannot say whether the connection was encrypted.

Admission works on HTTP/1.1. A WebSocket opened over HTTP/2 or HTTP/3 on such a
route is refused with 501.

Source: `modules/foundation/http/server/ws.rs`, `modules/common/ws_admit.rs`.

## Related documentation

- [The `http` module](../../modules/foundation/http/README.md): limits, status
  codes, parameters and counters
- [Session continuity](session-continuity.md): replacing the worker behind a
  WebSocket
- [The HTTP server](http-server.md): how connections share the server
- [Protocol surfaces](protocol-surfaces.md): content types on every port
