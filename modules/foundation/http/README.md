# `http`

An HTTP server and client in one module. The server speaks HTTP/1.1, HTTP/2 and
HTTP/3, answers from static bodies, templates, item sources and files, relays to
backends, and hands requests and WebSocket frames to other modules. The client
performs either one request fixed by its parameters or the requests other
modules send it. `mode` selects the role, and the build variant selects the
generations and roles compiled in.

| Role | HTTP/1.1 | HTTP/2 | HTTP/3 |
|---|---|---|---|
| Server: static and template routes | yes | yes | yes |
| Server: application routes | yes | yes | yes |
| Server: WebSocket echo, fan-out and session routes | yes | yes | yes |
| Server: WebSocket admission | yes | 501 | 501 |
| Server: item source (`file`) | yes | yes | by the application, else 501 |
| Server: proxy | yes | 501 | by the application, else 501 |
| Server: `stream`, `fs_file`, `fs_list` | yes | 501 | 501 |
| Server: gRPC | no | yes | 501 |
| Server: dynamic routes, `fs_root` | yes | no, 404 | no, 404 |
| Client: one request from parameters | yes | yes, with WebSocket and gRPC | yes |
| Client: exchange provider | one at a time | up to 16 at once | one at a time |

HTTP/2 is accepted by prior knowledge (h2c) or on a connection whose TLS stage
negotiated `h2`. HTTP/3 runs over Fluxor's `quic` module: an instance with `h3`
set to 1 serves HTTP/3 and nothing else.

## Variants

| Variant | Artefact | Features | Ports omitted |
|---|---|---|---|
| `full` (default) | `http.fmod` | `h1`, `h2`, `ws`, `h3`, `app`, `session`, `fs_root`, `dyn_tables` | `request_in`, `response_out` |
| `exchange` | `http-exchange.fmod` | those of `full`, and `exchange` | none |
| `h2` | `http-h2.fmod` | `h1`, `h2`, `ws`, `app`, `session`, `dyn_tables` | `request_in`, `response_out` |
| `app` | `http-app.fmod` | `h1`, `app` | `request_in`, `response_out`, `ws_in`, `ws_out`, the `ctrl` and `ws2` ports |
| `h1_exchange` | `http-h1_exchange.fmod` | `h1`, `exchange` | `request_out`, `response_in`, `peer_identity`, `ws_in`, `ws_out`, the `ctrl` and `ws2` ports |
| `web` | `http-web.fmod` | `h1`, `ws` | `request_out`, `response_in`, `request_in`, `response_out`, `peer_identity`, the `ctrl` and `ws2` ports |

| Feature | Adds |
|---|---|
| `h1`, `ws` | HTTP/1.1 and WebSocket. Compiled into every variant. |
| `h2`, `h3` | the generation, for the server and the client |
| `app` | application routes and the verified peer |
| `exchange` | the client as an exchange provider |
| `session` | the session anchor, which moves WebSocket sessions between workers |
| `fs_root` | the directory tree behind the routes |
| `dyn_tables` | the route and listener tables in the store |

The module builds for `rp2040`, `rp2350`, `bcm2712` and `linux`. Every variant
declares the capability `transport.anchor.stream`; `exchange` and `h1_exchange`
also declare `stream.ordered_ack.exchange`.

Source: `modules/foundation/http/manifest.toml`.

## Capacities

| Capacity | aarch64 | Pico 2 | Pico |
|---|---|---|---|
| Server connections | 256 | 4 | 2 |
| Configured routes | 8 | 4 | 4 |
| Dynamic routes, and backends of each | 64, 8 | 8, 4 | 8, 4 |
| Receive buffer, which bounds an HTTP/1.1 head | 8192 | 2048 | 2048 |
| Send buffer | 4100 | 4100 | 4100 |
| Route path | 200 | 32 | 32 |
| File path | 256 | 64 | 64 |
| Inline body pool | 256 KiB | 16 KiB | 4 KiB |
| HTTP/2 streams on a connection | 16 | 16 | 16 |
| HTTP/3 streams, sessions | 16, 8 | 4, 2 | 4, 2 |

Sizes are in bytes unless a unit is given. The template table holds 16 variables
of up to 16 bytes each.
[limit-register.md](../../../docs/architecture/limit-register.md) lists every
ceiling and [envelope.md](../../../docs/architecture/envelope.md) the
connections each target carries.

Some memory is taken only by an instance that uses it, and the composer charges
it to the module's heap:

| When | Heap |
|---|---|
| inline bodies exceed the pool | the excess |
| `ws_in` is wired | 2 MiB on aarch64, 16 KiB elsewhere, for WebSocket replay |
| `request_in` is wired | 2 KiB for each head of `request_queue`, and 6192 bytes |
| `h3` is 1 | 193 104 bytes on aarch64, 21 584 elsewhere |

An instance whose heap cannot hold its bodies is refused at construction, and
the log names `heap.arena_bytes`.

## Routing

A request is matched against the configured routes, then the dynamic routes,
then `fs_root`, and is otherwise 404. HTTP/2 and HTTP/3 consult the configured
routes alone. The query takes no part in the match.

- A configured route takes its own path. One whose path is longer than `/` and
  ends in `/` also takes what lies below it: `/api/` takes `/api/x` and not
  `/api`. An `fs_list` route takes what lies below it however its path is
  written, and an application route on `/` takes everything. An exact match
  wins, then the longest path.
- A dynamic route takes its path and what lies below it by whole segments:
  `/api` takes `/api` and `/api/x`, and not `/apifoo`.

A server with no route and a `body` serves that body on `/`. With no route, no
`body` and `file_data` wired, `/<n>` serves item `n` of the source.

### Handlers

| `route_N_handler` | Name | Answer |
|---|---|---|
| 0 | `static` | the route's body, or the item its `source` names |
| 1 | `template` | the same, with template variables substituted |
| 2 | `file` | `/<route>/<n>` serves item `n` (0 to 32767) of `file_data` |
| 3 | `proxy` | the backend's answer |
| 4 | `websocket` | a WebSocket that echoes |
| 5 | `websocket_fanout` | a WebSocket on `ws_out` and `ws_in`, with replay |
| 6 | `stream` | item `source` of `file_data`, streamed |
| 7 | `fs_file` | the file `fs_path` names. Selected by setting `fs_path`. |
| 8 | `fs_list` | a JSON listing of a directory, and the files in it. Selected by setting `fs_list`. |
| 9 | `websocket_session` | as 5, without replay |
| 10 | `grpc` | a fixed gRPC reply with `grpc-status: 0`, for checking a client |
| 11 | `app` | the application's, over `request_out` and `response_in` |
| 12 | `websocket_admit` | as 5, once the application admits the upgrade |

`static` and `template` default to `text/html`; `file` and `stream` to
`application/octet-stream`; file handlers take the type from the extension.
`content_type` overrides the default. `Content-Length` and keep-alive go with a
`static` answer; a template, an item or a stream of unknown length ends with the
connection on HTTP/1.1. An error answer closes the connection.

**Item sources.** `file` answers 404 for an item that does not exist and 400 for
a suffix that is not a number. `stream` answers 500 when its item cannot be
selected. An item that its producer ends with an error is a 500, or a reset once
its body is under way, and is never cached. A `static` or `template` item is
cached in the body pool, and one larger than the pool is refused. One item is
read at a time; an HTTP/2 request that finds the source busy is 503.

**Files.** `fs_file` and `fs_list` send `Accept-Ranges` and serve a single
`Range` as 206, or 416 when it cannot be satisfied. A `Range` with several parts
is answered whole, as is any range of a file whose provider cannot seek. A
missing file is 404, a provider that is absent or fails is 502, one that does
not open the file within 30 s is 503, and one that stalls for 30 s on a later
call is 504. A file of 4 GiB or more is 502.

**Listings.** `fs_list` answers its own path with `{"items":[...]}`, the names
of the files in the directory without its subdirectories. `fs_filter` keeps the
extensions in a comma-separated list, compared without case. A listing holds
2048 bytes, and names past that are left out. A `..` segment, NUL or backslash
in a file name is 400.

**`fs_root`** serves `<fs_root><path>` for a request that no route takes. A
directory, or a path ending in `/`, serves its `index.html`. A `..` segment is
400, a path that does not fit 414 and a missing file 404. Links resolve as the
file provider resolves them, so a link out of the root is followed.

### Route and listener tables

`routes_prefix` and `listeners_prefix` name keys in a `storage.namespace` store.
The server follows changes to them while it runs.

```text
<routes_prefix><name>      host=<host>;path=<prefix>;be=<host[:port]>:<weight>:<ready>,...
<listeners_prefix><port>   proto=tcp;tls=<0|1>
```

An empty `path` matches any path and an absent `host` any host. The longest path
wins. Backends are chosen by weighted round-robin among those with a non-zero
`ready`; a weight is at most 255, a backend's address at most 64 bytes, and its
port defaults to 80. A matched route with no ready backend is 502.

A row is refused whole, and counted in `routes_dropped`, when its host does not
canonicalise or exceeds 64 bytes, its path exceeds the route path, or its key
exceeds 255 bytes (64 on a Pico). A backend that does not parse, or is past the
most a route holds, is dropped and counted the same way.

Up to 8 listeners are followed. A row with `tls=0` opens its port and one with
`tls=1` is recorded without opening it. A withdrawn row closes its listener. A
port the transport refuses is not asked for again until its row is withdrawn.

Source: `modules/foundation/http/server/routes.rs`,
`modules/foundation/http/server/listeners.rs`.

## Authority

A request names its origin in an absolute-form target, in `:authority`, or in
`Host`. The server reduces the name to one spelling: lower case, one trailing
dot removed, the scheme's default port removed, an IPv6 literal in brackets. For
matching, the path has its dot segments removed and its percent-encoding
normalised, with `%2F` left encoded.

These requests are refused as malformed and counted in `requests_host_refused`:

- HTTP/1.1: a repeated `Host`, whether or not the values agree (400).
- HTTP/2 and HTTP/3: a `host` that disagrees with `:authority`, or an authority
  longer than 255 bytes. The stream is reset. On HTTP/2 so is an `:authority`
  after a `host` field. A `host` that agrees is folded into one.

Non-ASCII and percent-encoded hosts are not canonicalised. Hosts of dynamic
routes are compared against port 80, since that listener reads plaintext.

Source: `modules/common/http_route_key.rs`.

## Methods and request bodies

The server takes `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS` and
`CONNECT` on every generation. Another well-formed method is 501, as is a
`CONNECT` that names no protocol.

A request body is read once its route is known. An application route streams it
to the application, a proxy route relays it, and every other route drops it.

| Request | Answer |
|---|---|
| both `Content-Length` and `Transfer-Encoding` | 400 |
| a malformed head: whitespace before a colon, a folded line, a line without a colon, a control byte, a line not ended by CRLF, a malformed request line | 400 |
| `POST`, `PUT` or `PATCH` with no length | 411 |
| a body past the route's ceiling | 413, or the end of the connection or stream once an answer has begun |
| a target past the route path, on a route other than an application's | 414 |
| a head past the receive buffer | 431, or 400 when the request line alone does not fit |
| a body that disagrees with its `content-length` on HTTP/2 or HTTP/3 | a stream reset; an application is told with ABORT |

`route_N_max_body_kib` sets each route's ceiling, 64 KiB by default. A declared
length is judged before any of the body is read, and any other body at the byte
that crosses the ceiling. A body is never truncated.

On HTTP/1.1 `Expect: 100-continue` is answered at once by a route that reads or
drops the body, and by an application route when the application first grants
credit. An application that answers without granting any sends no 100, and the
connection closes after its answer. HTTP/2 and HTTP/3 send no 100: the request
goes to the application without waiting for its body.

## Proxy routes

A proxy route relays one request. The connection closes after the answer, and
bytes past the end of the request are dropped. The head sent to the backend is
written by this module:

- `Connection` is `close`. `Keep-Alive`, `Proxy-Connection`, `TE`, `Trailer`,
  `Upgrade` and every field `Connection` names are removed.
- `X-Forwarded-For` is the client address the transport reported, and is absent
  when it reported none. `Forwarded`, `X-Real-IP` and `X-Forwarded-Proto` are
  passed on as the client wrote them.
- A field that a CGI backend would read as `X-Forwarded-For`, `Host`,
  `Content-Length` or `Transfer-Encoding` because of an underscore is removed.
- The body keeps the client's framing and loses its trailer fields.

| Condition | Answer |
|---|---|
| a head that servers read differently: a transfer coding other than `chunked`, a `.` or `..` segment in any encoding, a request with no `Host` | 400 |
| a path that another server could read as a route matched first, such as `/admin;x` or `//admin` where `/admin` has a route | 400 |
| a rewritten head past 4100 bytes | 431 |
| the backend refuses, does not open within `connect_timeout_ms`, or closes before its answer begins | 502 |
| a configured route without `proxy_ip` or `proxy_port` | 502 |
| an upload that holds the inbound channel for about 300 ms (250 ms on a Pico) while its backend is dialled | 503 |
| a backend silent for `stall_ms` once open | a reset |

A dynamic route tries one other ready backend, with a connect timeout of its
own, unless the first was sent part of the request. With no other, it asks the
same backend once more in the time left. A configured route does not retry. The
server does not remember a backend that failed: set its `ready` to 0 to take it
out of the route.

A WebSocket upgrade is relayed. After the backend's 101 the connection is opaque
in both directions. Any other upgrade reaches the backend as a plain request.

A server with a proxy route, or with `routes_prefix` set, asks its transport for
no send credit. One client that stops reading can then hold up every other
connection of that server, so give a relay open to the public a server instance
of its own.

Source: `modules/foundation/http/server/proxy.rs`.

## Application routes

Handler 11 sends each request to the application on `request_out` and serves
what it answers on `response_in`. The server is the requester of Fluxor's
exchange contract.
[http-applications.md](../../../docs/architecture/http-applications.md) defines
the records, their ids and the credit in each direction.

| Condition | Result |
|---|---|
| `request_out` unwired | 503 |
| a target past 2048 bytes, fields past 4096, or a head past the record limit | 431 |
| the application silent for 30 s while it holds the turn | 504 and ABORT `STALLED`, counted in `app_timeouts` |
| a response marked `HOLD` | the same rule at one hour |
| the application writes LINK DOWN | 502 for every exchange it holds |
| a malformed head or field, or a body past its credit | 502, counted in `app_violations` |

Once a response has begun, each of these ends the connection or stream instead.
The client leaving, a refused body and a drain send the application an ABORT.

A response without a content type is sent as `application/octet-stream`. On
HTTP/1.1 its length is that of the whole record, else the application's
`Content-Length`, else the end of the connection. `HEAD` and 304 answers forward
the application's `Content-Length`. When a response ends before its request
does, the server stops reading the body: HTTP/1.1 closes the connection, HTTP/2
resets the stream with `NO_ERROR`, and HTTP/3 asks the peer to stop sending.

### The verified peer

With `peer_identity` wired to a mutual-TLS stage, the request head carries the
fingerprint of the peer's key in its `peer` field. The field is empty for an
anonymous connection, and always on HTTP/3. An identity counts only when the
handshake succeeded, the certificate chain validated and the peer proved
possession of its key.

An identity is matched to its connection by the connection's id and the number
of its TLS session, and is released with the connection. One whose connection
does not arrive within 30 s is dropped. A rising `peers_unbound` on a listener
that requires client certificates means requests reach the application without
the peer they should carry.

Source: `modules/foundation/http/server/app.rs`,
`modules/foundation/http/server/peers.rs`.

## WebSocket routes

A handshake without version 13 or a key is 400. HTTP/2 and HTTP/3 use extended
CONNECT (RFC 8441, RFC 9220) and answer 200. An HTTP/2 connection carries one
WebSocket at a time, and a second CONNECT is refused with `REFUSED_STREAM`.

| Close code | Cause |
|---|---|
| 1001 | the server drains, the `ws_idle_ms` limit passed, or a newer client took the single seat |
| 1002 | an unmasked or malformed frame, or an unknown opcode |
| 1009 | a frame longer than the receive buffer |
| 1011 | no worker holds the session |
| 1013 | the client held up other clients' frames for one second, or no seat is free for an HTTP/3 tunnel |

With `ws_multi_client` at 0, a fan-out route has one HTTP/1.1 client and a new
one displaces it. Handler 5 then keeps the last burst of frames and replays it
to the next client; a burst begins after 50 ms of quiet. HTTP/2 and HTTP/3
clients receive no replay. With `ws_multi_client` at 1, frames are addressed to
connections, any number of clients may be open, and nothing is replayed.

An envelope is at most 8192 bytes. One that cannot be delivered is dropped and
counted in `ws_envelopes_dropped`.

On an application route the WebSocket is the application's: the request carries
the verb `WS_CONNECT`, a 200 accepts it, and the bytes that follow are the body
of the exchange.

### Admission

Handler 12 sends the upgrade to `ws_admit_out` and answers only when a decision
for that connection arrives on `ws_admit_in`. An accept may name the
subprotocol. A refusal carries a status, 403 when it is 0, and a reason. Any
decision other than an explicit accept refuses. An upgrade undecided after 30 s
is 503.

The request carries up to 256 bytes of path, 1024 of headers and 256 of offered
subprotocols, each cut at its length. The decision carries up to 64 bytes of
subprotocol and 128 of reason.

Any number of upgrades may wait and be decided in any order. One question is
open for each connection id: an upgrade on an id whose last question is
unanswered waits for that answer, for up to 60 s, and the answer is discarded.
The application must therefore answer every request, including one whose client
has left, within a minute.

`ws_event_out` reports `opened` once the upgrade is on the wire and `closed`,
with its origin and code, once the connection has ended. Up to 8 events wait for
room; past that they are dropped and counted in `ws_events_dropped`.
[http-applications.md](../../../docs/architecture/http-applications.md) gives
the record layouts.

Source: `modules/foundation/http/server/ws.rs`, `modules/common/ws_admit.rs`.

### Session anchor

With `ctrl_out` wired, the server can move a WebSocket session from one worker
to another while the client stays connected. `ctrl_*` and `ws_*` serve the first
worker, `ctrl2_*` and `ws2_*` the second. The anchor needs `ws_multi_client` at
1, does not accept a handler 5 route, and needs `session_drain_ms` under half of
`ws_idle_ms` when that is set; otherwise construction is refused.
[session-continuity.md](../../../docs/architecture/session-continuity.md)
describes the exchange.

Source: `modules/foundation/http/server/session.rs`.

## Connection lifetime

The server closes a connection that waits on its peer for longer than the limit
of its phase. The header limit runs from the moment the wait began, so a head
that arrives slowly is bounded in total. Every other limit runs from the last
progress: a byte from the peer, a byte the transport took, or a completed
response. Limits are in milliseconds and 0 disables one.

| Waiting for | Limit | Default | Counter |
|---|---|---|---|
| a complete request head, from the accept or the first byte of the next request | `header_timeout_ms` | 10 000 | `conns_timeout_header` |
| the next request, on a kept connection or an HTTP/2 or HTTP/3 session with no stream open | `keepalive_idle_ms`; `pressure_idle_ms` if shorter, once three quarters of the slots are taken | 60 000; 2 000 | `conns_timeout_idle` |
| a request body, room for a response, a relay | `stall_ms` | 15 000 | `conns_timeout_stall` |
| a WebSocket frame, on HTTP/1.1 or HTTP/2 | `ws_idle_ms` | 0 | `conns_timeout_idle` |
| room for the CLOSE of an HTTP/1.1 WebSocket | the shorter of `stall_ms` and the keepalive limit | | `conns_timeout_stall` |

How the connection ends depends on the generation:

- An idle HTTP/2 or HTTP/3 session, and an HTTP/2 connection on which nothing
  moves, is sent GOAWAY and closed.
- One stalled HTTP/2 stream on an otherwise busy connection ends alone: 408 when
  its request is incomplete and no answer has begun, and a reset otherwise.
- An HTTP/3 stream past `header_timeout_ms` or `stall_ms` is 408, or a reset
  once its answer has begun. `header_timeout_ms` also covers the client's
  SETTINGS. An application that does not take the request within `stall_ms` is
  503.
- A silent WebSocket is pinged at half of `ws_idle_ms` and closed with 1001 at
  the whole. Over HTTP/3 only the QUIC idle timeout applies.

A wait on the application, the file provider or an admission decision is outside
these limits and has its own. A connection whose bytes may be waiting behind
another's on the inbound channel has its clock restarted.

An accept that finds no free slot takes the slot of the connection idle for
longest: one between requests, or one whose head has been arriving for over a
second. It is counted in `conns_evicted_idle`.

### The shared inbound channel

All connections of a server arrive on `net_in` in order, so one that is not read
delays the rest. [http-server.md](../../../docs/architecture/http-server.md)
describes how the server reads ahead. These are the effects a peer can see:

| Peer | Effect |
|---|---|
| sends requests and does not read the answers | its later HTTP/1.1 requests are dropped, and the connection closes after the answer in hand |
| does the same on HTTP/2 or a WebSocket, or with a request body unfinished | reset after 250 ms |
| pipelines requests behind an unfinished answer | the later requests are dropped after 250 ms and the connection closes after the answer |
| sends on before its upgrade is answered | reset after 250 ms |
| keeps other connections waiting until the channel may hold data over four seconds old | reset, after one second in which it took nothing or two seconds in all |
| fills its receive buffer for any other reason | reset at `stall_ms` |

The four-second rule protects connection ids: the transport may reuse the id of
a closed connection five seconds after the close is read. The server assumes the
channel is that old when it has not run empty in that time and has moved less
than 80 KiB (10 KiB on a Pico). An upload that its application or backend takes
at less than about 20 KB/s (2.5 KB/s on a Pico) can therefore be reset once it
exceeds what the server reads ahead: 1.5 MiB across all connections, and nothing
on a Pico. The same holds for a relayed answer read as slowly.

Leave the `buffer_bytes` of the edges between the transport and this module at
their defaults, since larger ones hold more than the rule allows for. Under
Fluxor's `linux_net`, keep `write_buf_kib` at its default of 256 or above when
clients send without pause while they read.

Source: `modules/foundation/http/server/lane.rs`,
`modules/foundation/http/server/ahead.rs`.

## Draining

On a drain the server takes no new connection or stream, finishes the work it
has accepted, and reports itself done when none is left.

| Open at the drain | Ending |
|---|---|
| an HTTP/1.1 connection between requests | closed |
| an HTTP/2 connection | GOAWAY naming the last stream taken; closed when none is open |
| an HTTP/3 session | GOAWAY naming the first request it will not take, once no stream is open, then closed |
| a WebSocket | closed with 1001 |
| a WebSocket of an application, over HTTP/2 or HTTP/3 | the stream ends, and the application receives ABORT `DRAINING` |
| a dial not yet answered | waited for, and its connection closed |

QUIC delivers what was written before the close for up to ten seconds. A client
that drains answers what it holds with 503, or ABORT once a response has begun.

## The client

A client whose `request_in` is unwired performs the request its parameters
describe, writes the response body to `body_out`, and finishes. A client with
`request_in` wired (`exchange` and `h1_exchange`) serves requests until it is
drained.

`protocol` selects HTTP/1.1 (0) or HTTP/2 by prior knowledge (1), and `h3` at 1
selects HTTP/3. An exchange provider follows the TLS stage instead when that
negotiated `h2` or `http/1.1`. A single HTTP/1.1 request fails on a connection
that negotiated `h2`.

`authority` is the one address of the client: where it connects, and what it
sends as `Host` or `:authority`. It is `host[:port]` with a DNS name, an IPv4
address or a bracketed IPv6 literal. `default_port` is dialled when the
authority names no port, and does not change what is sent: behind `tls`, set it
to 443. An HTTP/3 client needs an `authority`.

| Bound | One request from parameters | Exchange provider |
|---|---|---|
| Path | 128 bytes | 1024 bytes |
| Request headers | none | 1024 bytes |
| Request body | 256 bytes | 8192 bytes |
| Response head | 2048 bytes, 1024 over HTTP/3 | the same; one HEADERS frame of 8 KiB over HTTP/2 |

With `protocol` at 1, `websocket` opens a WebSocket by extended CONNECT and
`grpc` sends `request_body`, already length-prefixed, as a unary gRPC call. A
`grpc-status` other than 0 fails the request. The WebSocket sends what arrives
on input 1 as text frames and writes received payloads to `body_out`; with input
1 unwired it closes after the first reply. Both options apply only to the
request from parameters. For a WebSocket client over HTTP/1.1 use
[`websocket`](../websocket/README.md).

### Responses

An HTTP/1.1 body is framed by `Content-Length`, by chunks, or by the end of the
connection. `HEAD`, 204 and 304 have none. Up to 16 informational responses may
precede the final one. A truncated body, conflicting framing, an unknown
transfer coding, a malformed trailer, or bytes after the end of the response
fail the request. HTTP/2 and HTTP/3 trailers end the answer and are not carried.

An HTTP/3 server that breaks the protocol has its session closed with the
matching code. One that refuses a request unread, by `H3_REQUEST_REJECTED` or a
GOAWAY below its stream, gives the requester 503.

### The exchange provider

A request record is a `CALL` with a method from `GET` to `OPTIONS`:

- `target` is `/path[?query]`, sent as written. Empty means `/`.
- Fields are sent as header lines. `host` selects the authority. A
  `content-length` must equal the length of the body.
- The body rides in the head or follows on credit. The request is performed when
  the body is whole.
- `HOLD` marks a watch. It is answered `HOLD | MORE` and its origin ends it.

With `authority` set, every request goes to that address and a `host` naming
another is 400. With it empty, each request's `host` names where it goes, and
the client keeps the connection in use and one more.

The answer carries the origin's status and its fields, `content-length` among
them, without `connection`, `keep-alive`, `transfer-encoding`, `te`, `trailer`,
`upgrade` and `proxy-connection`. The body follows within the requester's
credit.

| Status raised by the client | Cause |
|---|---|
| 400 | another operation or method, `BROADCAST`, a malformed target or field, a missing, repeated or foreign `host`, a wrong `content-length`, or a field the client writes itself: those listed above and `expect` |
| 413 | a path, header block, body or `host` past its bound |
| 502 | an answer that does not parse, or a failed connection of a client without `authority` |
| 503 | the queue is full, the client drains, or the origin refused the request unread |
| 504 | a deadline passed, the wait in the queue included |

After the head has gone, a failure is an ABORT. Requests are never replayed.

**LINK.** A client with an `authority` reports a connection that cannot be
opened or drops early as LINK DOWN, in place of an answer. It covers every
exchange the client holds, and the requester issues them again after LINK UP.
The client probes the origin after 1 s, doubling to 30 s, and writes LINK UP
when a connection opens. Over HTTP/3 the link is the QUIC session, which the
transport redials.

**Queue.** Up to `request_queue` request heads wait in order. A waiting request
is granted no body credit. One that waits past `client_total_ms`, or
`connect_timeout_ms` when that is 0, is 504. While nothing in flight could be
waiting on a later record, a full queue leaves requests on the channel instead
of refusing them.

**HTTP/2.** One connection carries up to 16 exchanges, fewer when the origin's
`SETTINGS_MAX_CONCURRENT_STREAMS` says so. The receive window of a stream is its
requester's credit, so a requester that stops reading delays no other. A stream
the origin resets is 503 for `REFUSED_STREAM` and 502 otherwise. GOAWAY gives
503 to the streams past its last id. A connection that carries streams and is
silent for `client_stall_ms` is pinged, and is lost when the ping goes
unanswered for as long again.

**Reuse.** With `client_keep_alive` at 1, an HTTP/1.1 connection serves further
requests to the same authority until its peer closes it, it is idle for
`client_stall_ms`, or a request fails. An ABORT from the requester closes the
HTTP/1.1 connection, or resets the stream on HTTP/2 and HTTP/3.

Source: `modules/foundation/http/client/provider.rs`,
`modules/foundation/http/client/h2_streams.rs`.

## Ports

Indices are per direction. Every port except `net_in` and `net_out` is optional.
Input indices 4, 5 and 13 and output indices 4, 5 and 12 are unused.

| Port | Index | Direction | Content type | Carries |
|---|---|---|---|---|
| `net_in` | 0 | in | `NetProto` | transport events: `net_proto` for HTTP/1.1 and HTTP/2, `mux` for HTTP/3 |
| `variables` | 1 | in | `FmpMessage` | server: template variables. Client: outbound WebSocket payload. |
| `file_data` | 2 | in | `OctetStream` | items for `file`, `stream` and `source`; the producer serves `stream_select` |
| `ws_in` | 3 | in | `WsFrame` | frames to WebSocket clients |
| `response_in` | 6 | in | `ExchangeResponse` | the application's answers |
| `ws_admit_in` | 7 | in | `OctetStream` | admission decisions |
| `request_in` | 8 | in | `ExchangeRequest` | requests for the client to perform |
| `peer_identity` | 9 | in | `OctetStream` | verified peers from the TLS stage |
| `ctrl_in` | 10 | in | `OctetStream` | session control from the first worker |
| `ctrl2_in` | 11 | in | `OctetStream` | session control from the second worker |
| `ws2_in` | 12 | in | `WsFrame` | frames from the second worker |
| `net_out` | 0 | out | `NetProto` | transport commands |
| `body_out` | 1 | out | `OctetStream` | client: the response body |
| `ws_out` | 2 | out | `WsFrame` | frames from WebSocket clients |
| `ctrl_out` | 3 | out | `OctetStream` | session control to the first worker |
| `request_out` | 6 | out | `ExchangeRequest` | requests to the application |
| `ws_admit_out` | 7 | out | `OctetStream` | upgrades awaiting a decision |
| `ws_event_out` | 8 | out | `OctetStream` | WebSocket opened and closed events |
| `response_out` | 9 | out | `ExchangeResponse` | the client's answers, and LINK |
| `ctrl2_out` | 10 | out | `OctetStream` | session control to the second worker |
| `ws2_out` | 11 | out | `WsFrame` | frames to the second worker |

Exchange records and WebSocket envelopes are at most 8192 bytes. The application
on `request_out` must accept records of at least 1024. The route, listener and
session tables need no port: the module reads them from the store.
[protocol-surfaces.md](../../../docs/architecture/protocol-surfaces.md) defines
the content types.

## Parameters

Ids 4, 92 to 99, 101, 103, 120 and 121 are unassigned.

### Common

| Id | Name | Type | Default | Meaning |
|---|---|---|---|---|
| 0 | `mode` | `u8` | 0 | 0 server, 1 client |
| 100 | `h3` | `u8` | 0 | 1 speaks HTTP/3. A larger value is refused, and a variant without `h3` fails. |
| 8 | `host_tcp` | `u8` | 0 | 1 sends whole frames where the transport segments them. Used outside aarch64. |
| 133 | `connect_timeout_ms` | `u32` | 10000 | time for a dial, redials included; 0 means the default |

### Server

| Id | Name | Type | Default | Meaning |
|---|---|---|---|---|
| 1 | `port` | `u16` | 80 | listening port |
| 2 | `body` | `str` | empty | body of route 0, or of `/` when there is no route |
| 90 | `routes_prefix` | `str` | empty | store prefix of the dynamic routes, up to 64 bytes. Needs `dyn_tables`. |
| 91 | `listeners_prefix` | `str` | empty | store prefix of the listeners, up to 64 bytes. Needs `dyn_tables`. |
| 130 | `table_volume` | `str` | empty | store the tables are read from, such as `platform`; empty is the graph's default. Refused past 64 bytes. |
| 131 | `fs_root` | `str` | empty | directory served behind the routes. Ignored without the `fs_root` feature. |
| 102 | `h2_max_streams` | `u8` | 0 | HTTP/2 streams on a connection, 1 to 16; 0 is 16. A larger value is refused. |
| 104 | `header_timeout_ms` | `u32` | 10000 | limit on a request head |
| 105 | `keepalive_idle_ms` | `u32` | 60000 | limit between requests |
| 106 | `pressure_idle_ms` | `u32` | 2000 | the same, when slots run short |
| 107 | `stall_ms` | `u32` | 15000 | limit without progress |
| 108 | `ws_idle_ms` | `u32` | 0 | limit on a silent WebSocket |
| 115 | `ws_multi_client` | `u8` | 0 | 1 addresses fan-out frames to many clients |
| 135 | `app_inline_body` | `u32` | 8192 | body bytes the application takes in the head; written by the composer |
| 136 | `app_record_limit` | `u32` | 8192 | longest record the application accepts, 1024 to 8192; written by the composer |

### Routes

Route `N` is 0 to 7, of which a Pico holds the first four. Its parameters are
`route_N_<name>` with the id `10 * (N + 1)` plus the offset below.

| Offset | Name | Type | Default | Meaning |
|---|---|---|---|---|
| 0 | `path` | `str` | empty | the route's path |
| 1 | `body` | `str` | empty | inline body |
| 2 | `handler` | `u8` | 0 | see [Handlers](#handlers) |
| 3 | `proxy_ip` | `u32` | 0 | backend IPv4 address |
| 4 | `proxy_port` | `u16` | 0 | backend port |
| 5 | `source` | `u16` | 65535 | item of `file_data`; the default is none |
| 6 | `content_type` | `str` | empty | content type, up to 32 bytes |
| 7 | `fs_path` | `str` | empty | file to serve; sets handler 7 |
| 8 | `fs_list` | `str` | empty | directory to list; sets handler 8 |
| 9 | `fs_filter` | `str` | empty | extensions to list, up to 64 bytes |

`route_N_max_body_kib` (`u32`, ids 122 to 129) is the body ceiling in KiB. 0,
the default, is 64 KiB, and a value past 1 TiB is refused. Paths, content types
and filters longer than their bound are cut to it.

### Session anchor

| Id | Name | Type | Default | Meaning |
|---|---|---|---|---|
| 116 | `anchor_id` | `str` | `WAVEHTTP` | identity of the anchor, as 16 hex characters. Another form is refused. |
| 117 | `session_drain_ms` | `u32` | 500 | time a worker has to hand its sessions over |
| 118 | `handoff_after_frames` | `u32` | 0 | swap workers after this many frames; 0 never does |
| 119 | `sessions_prefix` | `str` | empty | store prefix whose row `<prefix>active`, 0 or 1, selects the worker |

### Client

| Id | Name | Type | Default | Meaning |
|---|---|---|---|---|
| 112 | `authority` | `str` | empty | `host[:port]`, up to 128 bytes. A malformed or longer one is refused. |
| 132 | `default_port` | `u16` | 80 | port dialled when the authority names none; 0 is refused |
| 5 | `protocol` | `u8` | 0 | 0 HTTP/1.1, 1 HTTP/2; see [The client](#the-client) |
| 113 | `method` | `u8` | 1 | method code of the HTTP exchange binding; 1 is `GET`. An unknown code is refused. |
| 3 | `path` | `str` | `/` | request target |
| 6 | `request_body` | `str` | empty | request body |
| 7 | `websocket` | `u8` | 0 | 1 opens a WebSocket, with `protocol` at 1 |
| 9 | `grpc` | `u8` | 0 | 1 sends a gRPC call, with `protocol` at 1 |
| 109 | `client_header_ms` | `u32` | 15000 | from the request sent to the final response head; 0 disables |
| 110 | `client_stall_ms` | `u32` | 15000 | without progress; 0 disables |
| 111 | `client_total_ms` | `u32` | 60000 | the whole request; 0 disables |
| 114 | `client_keep_alive` | `u8` | 0 | 1 reuses HTTP/1.1 connections, for the exchange provider |
| 134 | `request_queue` | `u16` | 64; 4 off aarch64 | requests that may wait, 1 to 1024. Another value is refused. |

Source: `modules/foundation/http/mod.rs`.

## Timing

`timer_class` is `wall_clock`: every deadline is read from the clock and none
counts scheduler passes.

A dial refused because the transport is busy is repeated after 100 ms, doubling
to 1.6 s, inside `connect_timeout_ms`. Any other refusal is final. A server has
at most as many dials out as it has connection slots, and a client 8 (2 off
aarch64). A connection that opens after its request gave up is closed, and a
dial never answered is written off 45 s after the last one.

The three client deadlines apply to HTTP/1.1, to HTTP/3 and to the exchange
provider on HTTP/2. After its head, a `HOLD` exchange is bounded by
`client_stall_ms` on HTTP/1.1 and by no deadline on HTTP/2 and HTTP/3. A single
HTTP/2 request from parameters has only its connect timeout.

## Observability

Metrics are emitted every 5 s. The span `http.server.request` continues a
`traceparent` header, or else the context of the connection.

| Metrics | Count |
|---|---|
| `bytes_in`, `bytes_out` | payload received and sent |
| `requests_total`, `request_latency_us` | HTTP/1.1 requests, and a 16-bucket histogram from 250 µs to 10 s |
| `backpressure_steps`, `demux_stalls`, `credit_waits` | waits on the transport, on a full connection buffer, and on send credit |
| `conns_refused_slots`, `conns_refused_arena`, `conns_evicted_idle` | connections refused for want of a slot or memory, and idle ones evicted |
| `conns_timeout_header`, `conns_timeout_idle`, `conns_timeout_stall` | limits reached, see [Connection lifetime](#connection-lifetime) |
| `requests_host_refused`, `bodies_refused` | refused authorities, and bodies past a ceiling |
| `routes_dropped`, `proxy_retries`, `proxy_5xx` | table entries refused, backends tried again, and relays failed |
| `h2_streams_refused`, `h3_handler_unavailable`, `h3_field_limit_refused` | streams past the limit, handlers not served over HTTP/3, and answers past the peer's field limit |
| `app_exchanges`, `app_aborts`, `app_timeouts`, `app_violations` | exchanges opened, ended by the server, timed out, and ended for breaking the contract |
| `app_records_stale`, `app_records_malformed`, `peers_unbound` | records for no open exchange, records that do not parse, and identities that matched no connection |
| `ws_envelopes_dropped`, `ws_envelopes_misowned`, `ws_events_dropped` | envelopes not delivered, envelopes from a worker that does not own the session, and events lost |
| `sessions_attached`, `sessions_moved`, `swaps_completed`, `swaps_refused` | the session anchor's work |

With traffic the module also logs, every 5 s, a line of byte counts and, as a
server, the state of its slots. `act` is the slots in use and `hw` the most in
use since the start:

```text
[http] tlm dt=… rx=… tx=… idle=… bp=…
[http] state ph=… conn=… pc=… rl=… so=… sl=… act=… hw=…
```

## Not implemented

- HTTP/2: server push, CONTINUATION frames and the HPACK dynamic table. A header
  block must fit one HEADERS frame; a CONTINUATION frame is a connection error.
- HTTP/3: server push and the QPACK dynamic table. A static or template answer
  must fit one 2048-byte buffer with its head, and a template 1024 bytes, or the
  stream is reset with `H3_INTERNAL_ERROR`. A route with a `source` is 501. A
  HEADERS frame past 6144 bytes (1536 off aarch64) is `H3_EXCESSIVE_LOAD`.
- `CONNECT` as a tunnel to another host, in the server and in the client.
- An item index: a `file` route requested without an item number answers with an
  empty body.
- Internationalised host names.
- Listeners with TLS: a `tls=1` row is recorded and not opened.
- A body ceiling on chunked uploads through a proxy route: only a declared
  length is held to it.
- Detection of a relayed response cut short when its backend declared no length.

Two answers differ from the RFCs. A range whose end precedes its start, such as
`bytes=500-499`, is 416 rather than ignored. An HTTP/1.1 request without `Host`
is served, except by a proxy route, where RFC 9112 asks for 400.

## Related documentation

- [What Wave is](../../../docs/architecture/model.md): what Wave owns.
- [The HTTP server](../../../docs/architecture/http-server.md): how the server
  shares its transport, and HTTP/3 over QUIC.
- [HTTP applications](../../../docs/architecture/http-applications.md):
  application, WebSocket and admission records.
- [Session continuity](../../../docs/architecture/session-continuity.md): moving
  sessions between workers.
- [Protocol surfaces](../../../docs/architecture/protocol-surfaces.md): content
  types and Wave-local records by port.
- [Connection envelope](../../../docs/architecture/envelope.md): connections per
  target.
- [Limit register](../../../docs/architecture/limit-register.md): every
  registered ceiling.
- [Running Wave](../../../docs/guides/running.md): how to run a graph.
