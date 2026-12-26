# `http` — HTTP/1.1, HTTP/2 and HTTP/3 server and client

One module carrying the server, the HTTP/1 and HTTP/2 clients, the WebSocket
upgrade path, and the gRPC-over-HTTP/2 composition.

## Roles

| Role | Generation | State |
| --- | --- | --- |
| Server | HTTP/1.1 | Implemented, on silicon, curl-verified |
| Server | HTTP/2 (h2c + ALPN) | Implemented, on silicon, load-tested |
| Server | WebSocket (RFC 6455 upgrade + fan-out) | Implemented, on silicon |
| Server | gRPC (HEADERS/DATA/trailers) | Implemented, verified against `grpcio` |
| Server | Application fan-out (`HANDLER_APP`) | Implemented on h1 + h2 |
| Client | HTTP/1 | Implemented — speaks **HTTP/1.0** (see deviations) |
| Client | HTTP/2, incl. gRPC and WS-over-h2 (RFC 8441) | Implemented |
| Server | HTTP/3 | Implemented — served end to end over `quic`, verified against aioquic |

## Variants

`[[variant]]` in `manifest.toml` selects the feature set. A target takes only the
generations it serves:

| Variant | Artefact | Features |
| --- | --- | --- |
| `full` (default) | `http.fmod` | h1, h2, ws, h3, app, fs_root |
| `exchange` | `http-exchange.fmod` | `full` plus the client as an exchange provider |
| `h1_exchange` | `http-h1_exchange.fmod` | h1 and the client as an exchange provider, nothing else |
| `h2` | `http-h2.fmod` | h1, h2, ws, app |
| `app` | `http-app.fmod` | h1, app |
| `web` | `http-web.fmod` | h1, ws |

The point is flash. `web` is less than half the size of `full`, which is what makes
the h1-only path viable on rp2350. Each artefact is held to a byte ceiling and to
the subset relation — `http-web` strictly smaller than `http-h2`, which is
strictly smaller than `http` — so a variant cannot quietly stop paying for
itself. Current sizes are not repeated here, because a number in prose is a
number that rots.

`h1` and `ws` are declared markers, always compiled. A `min` (h1-only) variant
would need the WebSocket seams gated first. Most of that code is now one file
(`server/ws.rs`), but the call sites are not: ~145 `ws` references remain
scattered across the core, `h1`, `h2` and `h3`, because a WS tunnel is reachable
from every generation. The prize is small either way — the functions of
`server/ws.rs` and `wire/ws.rs` that keep a name of their own in `http-web.elf`
are under a tenth of it, the rest being inlined into the shared request path — so
it is worth doing against a specific flash target the `web` variant misses, not on
principle.

## Ports

| Port | Idx | Direction | Content type | Meaning |
| --- | --- | --- | --- | --- |
| `net_in` / `net_out` | 0 | in / out | `NetProto` | Transport events and commands |
| `variables` | 1 | input | `FmpMessage` | Template variable updates |
| `file_data` | 2 | input | `OctetStream` | Body bytes for file-backed routes; the producer serves `stream_select` here. An item it ends with ERR is a 500, or a reset once its body is under way, and is never cached |
| `body_out` | 1 | output | `OctetStream` | Client mode: the response body |
| `ws_out` / `ws_in` | 2 / 3 | out / in | `WsFrame` | WebSocket fan-out (handler 5) |
| `request_out` / `response_in` | 6 | out / in | `ExchangeRequest` / `ExchangeResponse` | Application fan-out (handler 11): the server as exchange requester |
| `ws_admit_out` / `ws_admit_in` | 7 | out / in | `OctetStream` | WebSocket admission request and decision |
| `ws_event_out` | 8 | output | `OctetStream` | Committed WebSocket lifecycle facts |
| `request_in` | 8 | input | `ExchangeRequest` | Requests for the client as exchange provider (`exchange`, `h1_exchange`) |
| `response_out` | 9 | output | `ExchangeResponse` | Their answers, and LINK (`exchange`, `h1_exchange`) |
| `peer_identity` | 9 | input | `OctetStream` | Verified peer from a mutual-TLS handshake, for the application (variants with `app`) |

Indices are per direction, so an input and an output may share a number
without sharing an edge. Indices 4 and 5 are unused: the store tables (routes,
listeners, the session trigger) need no port, because the store signals the
module's own kernel event and the module reads what changed. Every port past the first is optional: a graph wires
what its deployment uses, and an unwired port is silent rather than an error.

## Parameters

`mode` (0 server / 1 client), `port` (server: the listen port), `body`, `path`,
`protocol`, `request_body`, `websocket`, `host_tcp`, `grpc`, then eight route blocks of
`route_N_{path,body,handler,proxy_ip,proxy_port,source,content_type,fs_path,fs_list,fs_filter}`,
and the high-tag set: `routes_prefix`, `listeners_prefix`, `table_volume`,
`fs_root`, each route's body ceiling `route_N_max_body_kib`, then the connection-lifetime
set `header_timeout_ms`, `keepalive_idle_ms`, `pressure_idle_ms`, `stall_ms`,
`ws_idle_ms`, and the client's `authority`.
Tags are wire positions: append, never renumber; tags 4, 101, 103, 120 and 121
are unassigned.

`h2_max_streams` (parameter 102) is how many HTTP/2 streams the server carries
at once on one connection: advertised as `SETTINGS_MAX_CONCURRENT_STREAMS` and
enforced as the same figure, one past it refused `REFUSED_STREAM`. 1 to 16, the
stream table's size; 0, the default, is all 16. A larger figure refuses the
module at construction rather than advertising streams the table cannot hold.
A client that sends more than that as it connects, before it can know the
figure, has the rest refused too. It may send them again (RFC 9113 §8.7), and
not every client does by itself.

`fs_root` (parameter 131) serves a directory tree: a request no route matches,
nor a dynamic route, is answered with `<fs_root><path>` through the FS
provider, the query dropped. A path ending in `/`, or naming a directory,
serves that directory's `index.html`; the content type follows the
extension (an `index.html` is `text/html`); a `..` segment is refused with
400 and a missing file is 404. Links resolve as the provider resolves them,
so a root that links to directories elsewhere serves them. It is what
`packaging/stack/wave_files.yaml` serves with. Carried by `full` and
`exchange`; inert in the other variants, as `h3` is.

`table_volume` (parameter 130) names the store every table follows — the
dynamic routes, the listeners and the session trigger: a keyed
`storage.namespace` volume, or `platform` for the platform's own store beneath
a graph-local default. It is the `storage.namespace` claim's `selector_param`,
so the composer checks the store it names; empty, the tables follow the
graph's default store. A graph whose own store is fed through `http` names
another (`platform`), or the composer refuses it. A name longer than 64 bytes
refuses the module at construction.

`authority` (parameter 112) is the client's one address: `host[:port]` — a
DNS name, a dotted quad or a bracketed IPv6 literal. It is where the client
connects (a name goes to the network provider as a name, for it to resolve),
what a `tls` node in front verifies, and what every request carries verbatim
as `Host:` / `:authority`. An authority that is not `host[:port]` refuses
construction. Left empty, the client is OPEN: each request's `host` header
names the authority it is for (below). An HTTP/3 client cannot be open and is
refused without one: every request goes down the one session its transport
holds, so a request for some other host would reach the wrong peer.

`default_port` (parameter 132, default 80) is the port dialled for an
authority — the client's own or a request's `host` — that names none. It
changes only the dial: the authority still goes on the wire as written. A
client behind `tls` sets it to 443, so a request for `https://example.com/`
writes `host: example.com`, dials 443, and sends `Host: example.com` — the
URL's authority with its default port left out, as a browser sends it and
RFC 9110 §7.2 asks. An authority naming a port (`example.com:8443`) is dialled
on that port and sent with it. 0 refuses construction.

## Connection lifetime

Nothing else on the path closes an established connection that stops
talking — not `tls`, and not `ip`, whose timers cover SYN retransmit and
unacknowledged data only. So the server keeps one wall-clock stamp per
connection, moved by every byte the peer sends, every byte the transport
takes, and every response completed, and closes a connection whose stamp is
older than the limit for its phase. The header limit is the exception: it is
measured from the moment the wait for a head began, not from the last byte,
so a head trickled one byte at a time is bounded in total. Milliseconds; 0
disables a limit.

| Waiting for | Limit | Default | Counter |
|---|---|---|---|
| a complete request head, from accept or from the first byte of the next request | `header_timeout_ms` | 10 000 | `conns_timeout_header` |
| the next request on a keepalive | `keepalive_idle_ms`, or `pressure_idle_ms` once the slot table is three quarters full | 60 000 / 2 000 | `conns_timeout_idle` |
| a body still arriving, a response still draining, a proxy relay, a cache stream to the client | `stall_ms` | 15 000 | `conns_timeout_stall` |
| the same on HTTP/2: a stream waits for the rest of its request or for window to send into, and nothing moves on the connection; GOAWAY then close | `stall_ms` | 15 000 | `conns_timeout_stall` |
| one such stream of an HTTP/2 connection that is busy otherwise; it ends alone, with 408 if its request is not whole and no answer has begun, and a reset otherwise | `stall_ms` | 15 000 | `conns_timeout_stall` |
| a WebSocket frame over HTTP/1.1 or HTTP/2 (ping at half, close 1001 at full) | `ws_idle_ms` | 0 (off) | `conns_timeout_idle` |
| room for the CLOSE that ends a WebSocket over HTTP/1.1 | the shorter of `stall_ms` and the keepalive limit | | `conns_timeout_stall` |
| the head of an HTTP/3 request; 408 | `header_timeout_ms` | 10 000 | `conns_timeout_header` |
| the rest of an HTTP/3 request's body that somebody waits for; 408, or a reset where the answer has begun | `stall_ms` | 15 000 | `conns_timeout_stall` |
| room for what an HTTP/3 stream has to send, a WebSocket's frames included; a reset | `stall_ms` | 15 000 | `conns_timeout_stall` |
| an HTTP/2 or HTTP/3 request on a session with no stream open; GOAWAY then close | the keepalive limit | | `conns_timeout_idle` |

The application fan-out keeps its own 30 s deadline (`app_timeouts`), and a
phase that is waiting on this server rather than on the peer — the file
provider, the admission decision — is not measured. Neither is a connection
whose bytes may still be behind another's on the channel they share (below): its
time starts again.

On HTTP/3 `header_timeout_ms` also covers the client's SETTINGS, which an answer
has to go by, and `stall_ms` an application that does not take the request, which
is 503. A session's keepalive clock starts when the last of its streams ends, so
an answer that took longer than the limit is not the end of it. A silent
WebSocket over HTTP/3 has no limit here: QUIC ends a session that has been idle
for as long as its own timeout.

An accept that finds no free slot closes the connection that has had nothing to
be served for longest and takes its slot: a keepalive between requests, or one
whose request head has been arriving for over a second. It is counted as
`conns_evicted_idle`. A new caller is never refused
in favour of a silent one, so opening as many sockets as there are slots does
not keep the others out. That, and the pressure limit, are
what let the table empty again when load falls. The `[http] state` heartbeat
reports `act=` (slots allocated now) and `hw=` (the peak since boot), so a
capture shows both.

### The channel all connections share

Every connection's bytes arrive on one channel, in order. One whose receive
buffer is full leaves its bytes at the head of it, and everything behind them
waits: the other connections, and also what the server itself has to hear to go
on, such as send credit or the answer to a dial. These rules keep that short:

- **What nobody can take yet is put by**, in 1.5 MiB for all connections
  together. The receive buffer of a client whose bytes have held the channel for
  50 ms grows to 72 KiB, and to 192 KiB when it waits for something on the
  channel itself or has held it for a second. What a backend sends faster than
  its client reads is put by at once, as far as half of that memory goes. All of
  it is given back when the wait is over. The Picos have no memory for this.
- **A client that sends and does not read** gets no more send credit, so
  nothing it asks for next can be answered. Once it has been read as far ahead
  as may be, its later HTTP/1.1 requests are dropped, the response in hand is
  finished if it reads again, and the connection closes after that. On HTTP/2 or
  a WebSocket, or while the body of the request in hand is still arriving, it is
  reset after 250 ms.
- **Requests behind one that is still being answered** are dropped in the same
  way after 250 ms, whoever keeps that answer waiting. So is a client that sends
  on before its upgrade is answered, with a reset.
- **What is left of a request body whose answer is complete** is dropped.
- **A connection that keeps others waiting too long is reset.** The transport
  gives the id of a closed connection to nobody else until this server has
  closed it too, or until five seconds after the report of the close was read.
  Behind `tls` it is `tls` that reads it, so those five seconds run while the
  report waits here behind another connection's bytes, and an answer sent under
  the id could reach a stranger. So the server
  sends nobody anything while the channel may hold something over four seconds
  old, which it assumes of a channel that never ran empty in that time and moved
  less than 80 KiB (10 KiB on the Picos). If there is anything to send then, or a
  connection is due to be closed for its silence, the one whose bytes are in
  front is reset: after a second in which it took nothing, or two seconds in all.
  While the channel to the transport is full nothing could be sent anyway, and
  that time does not count, for up to ten seconds.
- **Anything else that fills its receive buffer** is reset at `stall_ms`. An
  upload to a slow application or backend that is in nobody's way may take that
  long. With `stall_ms` at 0 it has no limit.

What this comes to for honest clients: an upload that its application or backend
takes at less than about 20 KB/s (2.5 KB/s on a Pico) is reset once it is longer
than what can be put by, unless nothing is to be sent meanwhile. So is a relayed
answer that its client reads as slowly.

What a graph should know:

- Leave the `buffer_bytes` of the edges between the transport and this module at
  their defaults. Larger ones hold more than the four-second rule counts on.
- A client that sends without pause while it reads, as a WebSocket client may,
  gets all its answers only if the transport lets more out at a time than waits
  in front of its credit reports. `linux_net` does at its default
  `write_buf_kib` of 256, with and without `tls` in front. At 192 such a client
  can be reset if its messages are small, and at 160 it is reset in any case.

## Timing

`timer_class = "wall_clock"` — the client connect timeout and the proxy dial and
retry deadlines all read `dev_millis`. Nothing counts scheduler passes as time.

**Every dial has an id of its own**, which its answer repeats
(`modules/common/dials.rs`). So requests dial side by side, and one whose host
says nothing keeps no other waiting. A dial cannot be taken back. A connection
that opens after its request gave up or left is closed on arrival, and never
taken for another's. The transport answers within 15 s. Until then such a dial
counts against the most that may be out: as many as the server has slots, and 8
for a client (2 on a Pico). One that is never answered is written off 45 s after
the last dial. A request that this limit keeps from dialling waits inside its
connect timeout.

## Draining

Asked to shut down, the server stops answering and reports itself finished only
once nothing it accepted is still outstanding — a request mid-parse, one waiting
on an application, and a response still flushing all hold the drain open until
they end. So does a dial with no answer yet: the connection it may still open is
this module's to close.

Connections themselves are not outstanding work, and the distinction is what
makes the drain terminate at all: a keep-alive connection between requests is
closed, an HTTP/2 connection is sent GOAWAY naming the last stream it took and
closed once none is open, an HTTP/3 session with no open stream is sent GOAWAY
naming the first request it will not process and then closed, and a WebSocket —
over any generation — is sent a `1001 going away` close. Each of those is an
ending the peer can act on, where waiting for the peer to close first would
simply never finish. A WebSocket an application accepted over HTTP/2 or HTTP/3
is a body of that application's, so there it is the stream that ends, and the
application is told with ABORT `DRAINING`.

An HTTP/3 session is closed right behind the last thing it was sent. QUIC
delivers what was written before the close first, for up to ten seconds.

Admission stops the moment the drain begins. A connection accepted afterwards is
closed rather than served, and a new HTTP/2 or HTTP/3 stream is refused; the
GOAWAY identifier tells the peer which requests it may re-issue elsewhere. So a
client that always has a request in flight, as a proxy in front does, does not
keep the drain open. Bytes for work already accepted keep flowing, because that
work still has to finish.

## Methods and request bodies

The server recognises `GET HEAD POST PUT PATCH DELETE OPTIONS CONNECT` on h1,
h2 and h3, from one table (`wire/method.rs`). A well-formed request naming
anything else is **501**, not 400 — the bytes were fine, the method is not
implemented. One table for every generation is what makes a request mean the
same thing whichever carried it.

A request body is never held whole. It is framed by `Content-Length`, by
`Transfer-Encoding: chunked`, or on h2 and h3 by the stream, and read only once
the route is matched, because the route decides what happens to it:

- an application route streams it to the application on credit (below);
- a proxy route relays it to the upstream as it was framed, and no further
  (below);
- every other route reads it and drops it, so the next request on a keep-alive
  connection begins where this one ends.

A message carrying both framing headers is refused with 400 rather than
resolved in favour of one — RFC 9112 §6.3, and the reason is request
smuggling, not tidiness. For the same reason an HTTP/1.1 head has to read the
same to everybody: a line that is no field (whitespace before the colon, a
folded line, no colon, a control byte), a line that ends in anything but CRLF,
and a request line with more or less in it than a method, a target and
`HTTP/1.x` are 400, and the connection ends with them. On h2 and h3, where the
stream frames the body, a `content-length` has to agree with it: a body that is
longer or shorter ends its stream (`PROTOCOL_ERROR`, `H3_MESSAGE_ERROR`), and an
application is told with an ABORT, never that such a body is all there. A method
that must carry a body and states no length is 411. A target with whitespace in
it is refused there too, since it would read as two words in an HTTP/1.1 request
line, and `cookie` fields sent apart reach the application or the backend as one
(RFC 9113 §8.2.3). A CONNECT that asks for no protocol, which is a request for a
tunnel to somewhere else, is 501.

Every route has a body ceiling, `route_N_max_body_kib` (tags 122-129, KiB; 64
KiB when a route declares none; at most 1 TiB, past which construction is
refused). A declared length past it is **413** before a byte of the body is
read and before `100 Continue` invites it. A body that grows past it — chunked,
or on h2 and h3 without a length — is refused at the byte that crosses it: 413 if nothing of a
response has gone out, otherwise the connection or stream ends. A body is never
truncated.

`Expect: 100-continue`, which `docker push` and `curl -T` send and then wait
on, is answered when the body is wanted: at once on a route that reads or drops
it, and on an application route when the application first grants credit. An
application that answers without granting any sends no 100; the connection
closes after its response, because the body was never read.

A head has to fit in `RECV_BUF_SIZE`, 8192 bytes on aarch64 and 2048 on an
embedded target. A longer one is **431**, or 400 when its request line alone
does not fit, and the connection closes. Nothing of it is acted on.

## Proxy routes

A proxy route relays **one request**, not a byte stream. The connection closes
after the response, and bytes the client sends past the end of its request are
dropped: they would be another request, which this server never routed.

The backend reads a head written by this server from one it has parsed whole:

- `Connection` is `close`. `Keep-Alive`, `Proxy-Connection`, `TE`, `Trailer`,
  `Upgrade` and every field that `Connection` named are left out.
- `X-Forwarded-For` is the address the transport reported for the client. What
  the client claimed is dropped, and the field is absent when the transport
  reported nobody. It is the only field of its kind written here: a `Forwarded`,
  `X-Real-IP` or `X-Forwarded-Proto` is the client's own claim, passed on.
- A field is dropped that a CGI or WSGI backend would take for one of those, or
  for `Host`, `Content-Length` or `Transfer-Encoding`, by its spelling:
  `X_Forwarded_For`, `Content_Length`. Any other name with a `_` goes on.
- The body goes on as the client framed it, without its trailer fields. They
  would reach the backend with none of the checks the head had.

A head that another server might read differently is **400** and no backend is
dialled: whitespace before a field's colon, a folded line, a bare CR, LF or
NUL, a line with no colon, a `Transfer-Encoding` other than `chunked`, or a `.`
or `..` segment in the path however it is written (`%2e%2e`, `..;x`, `\..\`). So
is a path that some server reads as one another route takes first. Where
`/admin` has a route of its own, `/admin;x`, `/admin%2Fusers` and `//admin` are
not relayed by the route for `/`. A head longer than `SEND_BUF_SIZE` (4100 bytes)
once it is rewritten is **431**.

A request for a WebSocket is relayed as one. Until the backend answers, nothing
after the head is passed on. A `101` makes the connection opaque both ways, and
any other answer ends it as above, an interim one (`103`) aside. An upgrade to
anything else, `h2c` among them, reaches the backend as the plain request it also
is.

A backend that refuses, does not open within `connect_timeout_ms`, or closes
before its answer began is **502**. On a dynamic route another ready backend is
tried once first, with a timeout of its own, unless this one has been sent some
of the request. Where there is no other, the same one is asked once more, if any
of its timeout is left. One that opens and then stays silent is given up at
`stall_ms`, and the client is reset.

Every request dials for itself, so a backend that says nothing keeps nobody
waiting but its own requests. The server does not remember it, though: every
request that picks it waits the whole of `connect_timeout_ms` before it goes on
to another or is refused. A backend known to be down belongs out of its route,
with `ready` 0 in the route's row.

An upload has to be read while its backend is dialled, since the answer to the
dial comes behind it on the same channel. The server reads as far ahead as its
memory for that goes. An upload that is longer still is **503** once it has kept
that channel waiting for the answer for about 300 ms. A Pico reads nothing ahead:
there it is 250 ms, for any upload that does not fit in `RECV_BUF_SIZE` with its
head.

Two things a relay does not do. A chunked upload is not held to the route's body
ceiling, since its length is known only at its end; a declared length is. And a
backend that breaks off a response it gave no length for looks to the client
like one that finished it.

A server with a proxy route, or with `routes_prefix` set, asks its transport for
no send credit: the reports would come behind the backend's bytes. **There, one
client that stops reading stops every other connection for as long as it stays.**
`linux_net` does not go on to the next command while it cannot carry out the one
in hand, and the close that would end that client waits behind it like all the
rest. So keep a relay that anybody can reach apart from what must not stop, in a
server of its own. On a server that relays nothing such a client holds up nobody
but itself.

A dynamic route takes its path and what lies below it, whole segments deep:
`/api` takes `/api` and `/api/x`, not `/apifoo`. A static one takes its path alone,
unless that is more than `/` and ends in one: `/api/` takes what lies below it,
and not `/api`.

## Authority and the route key

A request names its origin in up to three places — an absolute-form target,
`:authority` on h2 and h3, `Host` — and `modules/common/http_route_key.rs`
decides what it names. That core is shared with a load balancer
through `wave-common`, so the authority this server derives is the one the
balancer placed the request by: lowercased, one trailing dot stripped, the
scheme's default port removed, an IPv6 literal kept in its brackets and
validated as one; the path with dot segments removed and percent-encoding
normalised (unreserved characters decoded, hex uppercased, `%2F` left a
`%2F`); the query set aside. `Example.COM:443` and `example.com` under https
are one origin and never a reason to refuse.

What IS refused — answered as malformed, counted as
`http.requests.host_refused`, never routed on whichever spelling this server
happened to read, because an intermediary in front of it may have read the
other:

- on h2, a `host` field that disagrees with `:authority` (`RST_STREAM
  PROTOCOL_ERROR`), and `:authority` arriving after a `host` field, which is
  a pseudo-header after a regular one (RFC 9113 §8.3). A `host` that agrees
  is folded into the one `host` line the application sees;
- on h3, the same disagreement as a message error on the stream, and an
  `:authority` longer than `H3_MAX_AUTHORITY`, which is refused rather than
  clipped;
- on h1, a `Host` line that appears twice (`400`; RFC 9112 §3.2), whether or
  not the two agree: a repeat that looks harmless here may be two values an
  intermediary in front of this server joined into one line;
- on any generation, an authority longer than `MAX_ROUTE_HOST` (255 bytes)
  where the server holds it as a key.

Non-ASCII and percent-encoded hosts are not canonicalised: IDNA is out of
this server's scope, and a guess at it would be a second key for the same
name. A dynamic route (`host=`) is stored in the same canonical spelling, so
`host=Edge.Local.` matches `Host: edge.local:80`. A `host=` that does not
canonicalise or whose canonical form does not fit `MAX_DYN_HOST` (64 bytes)
refuses the whole route and counts it in `http.routes.dropped`, never stores
it clipped. So does a `path=` longer than `MAX_PATH`, and a store key longer than
the table holds: any the store itself does (255 bytes), or 64 bytes on an embedded
target. Dynamic-route hosts are canonicalised against port 80: this
listener speaks plaintext HTTP/1.1, and a TLS terminator in front of it hands
over the same bytes.

## Application fan-out

`HANDLER_APP` (route key `app: true`) hands a matched request to a downstream
graph node on `request_out` and serves what it answers on `response_in`. The
module keeps HTTP; the application keeps what the request means — the split
`docs/specification.md` draws.

The module is the REQUESTER of fluxor's exchange contract
(`abi::contracts::exchange`) and the application its provider. One exchange is
one request and its response, and both are streamed as records: a HEAD, then
BODY records while a body continues, each record naming its exchange by a
14-byte id the module packs (`[origin][0][conn u32][stream u64]`, where
`stream` is a number no other exchange is given) and the application echoes.
The HEAD speaks the HTTP binding (`exchange_http`): the method is its verb (a
CONNECT an OPEN, every other method a CALL), the request's header fields its
meta, keyed by their lower-case names; the application answers with an outcome
and the HTTP status as its detail (an answer with no detail is written with the
outcome's canonical status), and its meta fields become the response's header
lines. A request body already received whole that fits what the application
takes inline rides in the HEAD, which then ends the request; a client waiting
for `100 Continue`, or a body longer than that, has its body follow on the
application's credit. How much is inline, and how large a record may be, the
application declares and the composer writes into this module
(`app_inline_body`, parameter 135, from the application's `inline_body` fact;
`app_record_limit`, parameter 136, from its `accepts_record`): the smallest of
every application `request_out` feeds. A body is split into BODY records at the
record bound, and a request whose head — target, header fields and peer —
cannot fit it is answered 431 without reaching the application. The composer
refuses an application that accepts records below 1024 bytes (`record_floor`).
Every connection on every generation shares the one channel pair, so each
direction runs on credit rather than on channel backpressure:

- the module forwards request-body bytes only as the application grants them
  (CREDIT records), and stops reading the connection when the application
  holds a body back — the transport's window closes on the client, and every
  other exchange keeps moving;
- the application sends response-body bytes only up to the credit in the
  request HEAD plus the CREDIT records the module sends as bytes leave for the
  peer.

Either side ends an exchange early with an ABORT carrying a reason: the module
when the peer goes, a body is refused, or the server drains; the application
when it cannot finish. An application whose own backend goes writes LINK DOWN,
and every exchange it holds without a complete response is answered for it —
502, or a cut-off response once one began. A response that ends before the request does ends the
exchange: the module stops reading the body (h1 closes after the response, h2
resets the stream with `NO_ERROR`, h3 asks the peer to stop sending).

An application that goes silent for 30 seconds while it holds the turn —
measured from its last record or credit, so a long upload it keeps crediting is
never cut off — is answered 504 for it (or the stream ends, mid-response), and
told so with an ABORT. A response flagged `HOLD`, a watch, runs under an hour
instead.

On h1 a response's length is the record's when it is whole, the application's
own `Content-Length` when it streams one, and otherwise the connection's end.
A HEAD response, or a 304, forwards the application's `Content-Length`, which
is the length the GET would carry. On h2 and h3 END_STREAM ends the body and the
application's header fields are sent lowercased, without the
connection-specific ones those generations forbid. On every generation a field
whose name is not a token, or whose value holds a control byte (CR, LF and NUL
among them), is not sent and the exchange is answered 502. That goes for
`content-type` too, which an application may have from whoever stored an object.

Record layouts, correlation, backpressure and streaming are documented in
[`docs/architecture/http_multiconn.md`](../../../docs/architecture/http_multiconn.md).
The two edges are framed, so the build gives each a mailbox of its own; a graph
wires `http.request_out -> app.request_in` and `app.response_out ->
http.response_in` and nothing else.

Behind the `app` feature, so the `web` variant does not carry it — an rp2350
serving h1 from config should not pay for a handler that forwards to a module it
does not run.

### Who is calling

A TLS handshake establishes who the peer is. The request that follows is where
an application decides what that peer may do, and the two facts arrive on
different channels: the identity on `peer_identity`, the request on the
transport. Joining them is this module's job.

When `peer_identity` is wired and a handshake verified the peer, the request
HEAD carries the peer's key fingerprint in its `peer` field; it is empty for an
anonymous connection.

A field of the record rather than a synthetic header such as
`X-Forwarded-Client-Cert`: a header is forgeable by the client unless the
server strips every copy of it first, and one missed strip promotes an
anonymous caller to whoever it claims to be. The record sits in a structure the
client cannot reach.

An identity binds only for a handshake that succeeded, whose certificate chain
validated, and whose peer proved possession of the key. A certificate that was
merely presented is a different fact from a peer that was authenticated.

The identity is held against the connection's session, by the connection's id
and the number `tls` gave the session on it. It arrives once per handshake, on a
channel of its own, so it may be read before the accept it belongs to or after
the connection has ended, and by then the id may be another client's. The number
tells the two apart. An identity is released when its connection ends, and one
whose connection has not come within 30 s is dropped.

Wire nothing and every request is anonymous. The `peers_unbound` counter is the
signal that something in between is wrong: non-zero on a listener configured
for mutual TLS means callers are reaching the application anonymous, which
nothing at request level shows — the request succeeds, and the application
simply never learns who made it.

## The client as an exchange provider

The `exchange` and `h1_exchange` variants make the client a PROVIDER of the
exchange contract: a requester writes request records on `request_in`, the
client performs each as an HTTP request, and answers on `response_out` under
the requester's own exchange id. `client/provider.rs` states the conventions in
full; in short:

- **The request.** `method` is `METHOD_GET` … `METHOD_OPTIONS`; `CONNECT`,
  `PUBLISH` and anything else are answered 400, as are the `BROADCAST`,
  `WEBSOCKET` and `WEBTRANSPORT` flags. `HOLD` asks for a HELD exchange — a
  watch, an event stream — which its origin ends: its answer is marked
  `HOLD | MORE`, and once its head has come no whole-exchange deadline
  (`client_total_ms`) cuts it short (over HTTP/2 and HTTP/3 not
  `client_stall_ms` either: PING, and the QUIC transport's own idle limit, tell
  a quiet origin from one that is gone). `target` is the request target,
  `/path[?query]`, sent verbatim (empty means `/`). `headers` are `name:
  value\r\n` lines sent as given — `content-type` among them — and must be
  well-formed field lines naming no field this client frames the request with
  (`connection`, `keep-alive`, `transfer-encoding`, `te`, `trailer`, `upgrade`,
  `proxy-connection`, `expect`), or the request is answered 400 before any
  connection opens. A `content-length` must equal the body's length; the
  client writes its own. The body rides inline in the HEAD or follows in BODY
  records under the credit the client grants at once for the rest of its
  bound, and the request is performed once it is whole.
- **Where it goes.** With `authority` set the client is PINNED: every request
  is dialled there and sent with it as `Host` / `:authority`, and a request
  whose `host` header names anything else (compared case-insensitively) is
  answered 400. With `authority` empty the client is OPEN: each request's
  `host` header names the `host[:port]` dialled and sent; a request without one
  is 400, one past 128 bytes 413. An authority naming no port is dialled on
  `default_port` and sent as written, so a requester puts the URL's authority
  in `host` verbatim.
- **The answer.** A response HEAD with the origin's status verbatim, its
  `content-type` in the content-type field, and its header block without the
  fields that framed it on the wire (`connection`, `keep-alive`,
  `transfer-encoding`, `te`, `trailer`, `upgrade`, `proxy-connection`;
  `content-length` stays). The body follows inline and in BODY records, never
  past the requester's `resp_credit` plus its CREDIT grants; a response whole
  in one read is answered in one HEAD.
- **Refusals the client raises itself.** 400 for a request it will not perform,
  413 past its bounds (path 1024, headers 1024, body 8192 bytes), 502 for an
  origin that answers with something that does not parse or an open client's
  failed connection, 503 while its request queue is full or it drains, 504
  for a deadline, the wait for its turn included. After the HEAD has gone a failure is an ABORT.
- **LINK.** A pinned client's origin is its backend link. A connection that
  cannot be opened, or drops before a response completes, is reported LINK
  DOWN instead of an answer: everything the client holds is unknowable, and
  the requester issues it again after LINK UP. Every time the client drops an
  exchange that way it says DOWN — also when the link was already down: a
  request taken after the last DOWN, whose own dial then fails, was not
  covered by it. A dial a session stage in front refuses — a failed handshake
  (`REFUSED`), an identity not yet certified (`RETRY`) — is the link's
  like any other. The client probes the origin itself — 1 s, doubling with
  each failure to 30 s — and reports LINK UP once a connection opens, always
  after any DOWN still owed. Over HTTP/3 the link is the QUIC session the
  transport announces, and the transport dials the next one (`redial_ms` on
  `quic`); a session its server is retiring (GOAWAY) is closed after the answer
  in hand and is not reported DOWN.
- **Concurrency.** Over HTTP/1.1 one request is performed at a time. Over
  HTTP/2 up to 16 exchanges share one connection, one stream each, fewer when
  the origin's `SETTINGS_MAX_CONCURRENT_STREAMS` says so (below). Behind them
  up to `request_queue` (tag 134; 64 on aarch64, 4 on the MCUs) request HEADs
  wait their turn in the order they came, in 2 KiB of heap each (and room for
  one whole-record HEAD besides) taken when `request_in` is wired. A waiting request holds its head alone: the credit
  for its body is granted only when it is next, so its body is sent only
  then, straight into the fields it is performed from. A HEAD past the queue
  is answered 503 (or, while nothing in flight could be waiting on a record
  behind it, left on the channel); one that waits past its `client_total_ms`
  (`connect_timeout_ms` when that is 0) is answered 504 unperformed. A
  requester ABORT ends its exchange — over HTTP/1.1 by closing
  the connection under it, over HTTP/2 and HTTP/3 by resetting its stream — and nothing
  more is written for it. Drain answers what is held 503 (or ABORTs a
  response under way) and reports done once nothing is owed. Requests are
  never replayed automatically.
- **Which generation.** A connection speaks the protocol the session stage in
  front negotiated for it (TLS ALPN, reported on `MSG_CONNECTED`): `h2` opens
  HTTP/2 on it, `http/1.1` sends HTTP/1.1, whatever `protocol` says — the
  origin agreed to that protocol on that connection. With nothing negotiated
  (plain TCP), `protocol` decides: 1 is HTTP/2 by prior knowledge (h2c). The
  choice is `client::generation_for`, and the protocol last negotiated is the
  one the next connection is expected to speak.

The fluxor debug stack's OTLP export (`../fluxor/stacks/debug.toml`) is this provider
behind `exchange_poster`, pinned to the collector's authority.

## HTTP/2 client streams

`client/h2_streams.rs` carries the exchange provider's HTTP/2. One connection
to the origin holds a stream per exchange, ids odd and increasing; a
connection whose ids run out, that the origin sends GOAWAY on, or that an
open client needs for another authority opens no more streams, and closes
once its last one has ended.

- **Flow control.** A stream's receive window is its requester's credit: the
  client advertises `SETTINGS_INITIAL_WINDOW_SIZE = 0` and opens each stream's
  window by WINDOW_UPDATE as far as its requester has granted. The origin
  never sends a stream more than its requester takes, so every DATA byte is
  forwarded as it arrives — a frame of any length streams through — and a
  requester that stops reading holds back its own stream and no other. The
  connection's window is opened to 1 MiB and refilled as it is spent. Request
  bodies go out under the origin's stream and connection windows and its
  `SETTINGS_MAX_FRAME_SIZE`.
- **Per-stream ends.** RST_STREAM answers its exchange alone: 503 for
  `REFUSED_STREAM` (never processed, safe to repeat), 502 otherwise, ABORT
  `PEER_GONE` once its head has gone. GOAWAY answers the streams past its last
  id 503 and lets the earlier ones finish.
- **Waiting.** Up to the stream limit, requests open streams as they arrive,
  and up to `request_queue` more wait behind them; past that a request is
  answered 503, as over HTTP/1.1. While no stream is open — the connection
  still being dialled — and the queue is full, requests wait in the channel
  instead of being refused, so the burst a requester opens with reaches the
  connection whole.
- **Deadlines.** `client_header_ms` bounds the wait for a stream's head,
  `client_total_ms` its whole exchange, `client_stall_ms` a response whose
  window is open and whose origin sends nothing; each answers that stream 504
  (an ABORT `STALLED` after its head) and resets it. A held exchange is
  bounded only until its head. A connection carrying streams that has been
  silent for `client_stall_ms` is sent a PING, and is lost if that goes
  unanswered as long again.
- **A lost connection.** On a pinned client it is LINK DOWN for every stream
  on it and every request held; an open client answers each stream 502, or
  ABORT once its head has gone.
- **Scope.** HPACK static table and literals, no dynamic table
  (`SETTINGS_HEADER_TABLE_SIZE = 0`); no CONTINUATION, so a response header
  block is one HEADERS frame of at most the 8 KiB receive buffer; no push.
  Trailers end the answer and are not carried. Requests are `https` when a
  session stage negotiated the protocol, `http` otherwise.

The one-shot param client (`protocol: 1` without `request_in`) keeps its
single stream in `client/h2.rs`, with the WebSocket and gRPC bootstraps.

## HTTP/1 client response framing

Response heads are bounded to 2048 bytes. The client accepts up to 16
informational responses before a final response, streams Content-Length and
chunked bodies, and completes an unframed body only at EOF. Truncated bodies,
malformed or conflicting framing, unsupported transfer codings and malformed
trailers fail the exchange. HEAD, 204 and 304 complete at their bodyless framing
boundary. A full output channel retains both decoded and unread transport bytes.

The client uses separate wall-clock deadlines: `client_header_ms` (15000) is
absolute from request transmission to a final response head, `client_stall_ms`
(15000) bounds lack of byte progress, and `client_total_ms` (60000) bounds the
whole request including connect and blocked output. Zero disables an individual
limit. A trickled header does not restart its head deadline.

## HTTP/1 client connections

The client speaks HTTP/1.1. `Host:` is the authority of the connection in
hand, verbatim. `method` (parameter 113) takes the HTTP binding's method codes
(`exchange_http::method`), and defaults to GET.

An open client keeps one connection and parks one more for the authority it
was opened for, so alternating between two origins does not redial each time;
a request for a third authority sets the one in hand aside and dials anew.

`client_keep_alive` (parameter 114, default 0) lets one connection to an origin
serve exchanges in sequence. Only a complete, reusable response returns its
connection to that bounded pool; a peer close, an idle expiry
(`client_stall_ms`), a failure and a drain each retire it. A request is never
replayed automatically, so a connection that dies mid-exchange fails that
exchange rather than repeating a side effect. With keep-alive off, the client
closes at completion.

## HTTP/3 client requests

An HTTP/3 request is composed from the same `path`, `body`, `authority` and
`method` parameters — or from a requester's request, its header lines sent as
fields with lowercased names — and the head/stall/total deadlines apply
unchanged. A configured field too large for its buffer fails the request rather
than being truncated.

HEADERS and DATA are split to the mux provider's send bound and retained across
a refusal, with FIN following the complete body. Response DATA streams through
bounded staging independently of frame length, while a response header block
stays capped at 1024 encoded bytes. Status, Content-Length, informational
responses, trailers, stream identity, FIN, reset and session closure are all
validated before an exchange completes. CONNECT is rejected: a tunnel needs an
interface of its own, and answering it on the request path would give a caller
a tunnel that silently is not one.

One request is performed at a time, each on a stream of its own. The transport
moves its receive windows only for bytes the client says it has taken, and
carries three streams of the client's at once, so the client credits every byte
it reads — of the server's control and QPACK streams too — and ends both halves
of a stream it leaves before the server has: a request given up on, an answer
that is over before the whole request was sent, an open that is answered late.
A server that breaks the protocol has its session closed with the matching
code; one that refuses a request unread (`H3_REQUEST_REJECTED`, or a GOAWAY
below its stream) leaves the requester a 503, which is safe to send again.

## Declared deviations

- **`bytes=500-499` returns 416** where RFC 7233 §3.1 says an unsatisfiable-looking
  range whose first-byte-pos exceeds last-byte-pos should be ignored (→ 200).
  Preserved from the origin rather than corrected.
- **An HTTP/1.1 request without a `Host` is served**, by the routes that ask
  for none, where RFC 9112 §3.2 asks for a 400. It names no other server than
  this one, so there is nothing two readers could take it for. A proxy route
  does refuse it.

## HTTP/3 — what exists and what does not

**What exists:**

- the frame layer — varint type/length framing, truncation, grease types, and
  request-stream frame legality (RFC 9114 §7.1);
- QPACK — the static table, the prefixed-integer codec, block prefix, and field
  lines including **Huffman-coded names and values** (RFC 9204 §4.1.2 reuses the
  RFC 7541 table, shared with HPACK as `modules/common/huffman_core.rs`);
- the **request header section decoder** — pseudo-header extraction with the
  RFC 9114 §4.3 message rules enforced (mandatory pseudo-headers, no repeats, no
  pseudo after a regular field, lowercase field names), a bounded path, and
  `content-length`;
- RFC 9220 extended CONNECT recognition (`:protocol: websocket`);
- the **response encoder** — QPACK field section plus HEADERS/DATA framing, all
  or nothing;
- per-frame request-stream ingest returning headers, a DATA payload range, or an
  RFC 9114 §8.1 error code. A HEADERS frame has to fit `H3_RECV_BUF` (6 KiB,
  1.5 KiB on the MCUs), or its stream ends with `H3_EXCESSIVE_LOAD`; one field
  too long to decode is 431 where an application would have been given it;
- **dispatch** — a decoded request matched against the module's real route table
  and a `HANDLER_STATIC` route rendered from the same body pool h1 and h2 serve
  from, with the route's own content type, and a self-rendered 404 on a miss.

- the **stream-multiplexed pump** — `pump_stream_in` / `pump_next_out` over
  `[stream_id u64][flags][len u16][payload]` records, the same envelope
  `ws_stream` uses to multiplex WebSocket frames. Sixteen request slots on
  aarch64 and four elsewhere, shared by all sessions, each with its own
  accumulator and response buffer. They take turns to send, and a stream past
  the last slot is refused with `H3_REQUEST_REJECTED`, which is safe to send
  again.

**How it is wired:** Fluxor's `quic` surfaces h3 request streams over the `mux`
contract — an `h3` ALPN is all it takes, since the transport has no responder of
its own to displace; `http` with `h3 = 1` consumes them on its
ordinary `net_in`/`net_out` (mux opcodes are disjoint from net_proto's, so one
channel pair carries both). The full path interoperates with **aioquic**.

The HTTP/3 state — the server's stream and session tables, or the client's
exchange state — is taken from the heap at construction, and only when `h3` is
1 (anything past 1 is refused). The composer charges it to exactly those
instances through the manifest's `heap_per_param` term on tag 100
(`H3_HEAP_BYTES`: 193 104 B on aarch64, 21 584 B on the MCUs); an instance that
never speaks HTTP/3 carries none of it, in its state or its heap.

**Handlers served over h3:** `HANDLER_STATIC` and `HANDLER_TEMPLATE`, with the
content type of the route, or HTML where it names none, as on every version. A
route whose page comes from a `source:` is 501 over h3. Templates
go through the *same* renderer h1 and h2 use — `render_template_route_into`,
which is `render_template_into` with its two connection-scoped dependencies
(which route, how far through the body) lifted into parameters. HTTP/1 and
HTTP/2 pass their per-connection slot; HTTP/3 passes its per-STREAM slot,
because it multiplexes and a connection-scoped cursor would interleave two
responses into each other. A template that does not fit the scratch is refused,
never truncated — a truncated page renders, looks complete, and is missing
whatever came after the cut.

**WebSocket over HTTP/3 (RFC 9220)** is served too. An extended CONNECT
(`:method CONNECT`, `:protocol websocket`) on a `HANDLER_WEBSOCKET` route is
answered with a bare 200 — no `Sec-WebSocket-Accept`, which is an HTTP/1
handshake header with no meaning here (RFC 8441 §5.1) — and the stream becomes a
tunnel carrying RFC 6455 frames inside h3 DATA frames. The frame layer is
`wire::ws`, unchanged: it is transport-agnostic, which is why WebSocket did not
have to be written a third time.

What *was* new is the lifecycle, and it is the reason this took a separate
piece of work: a request slot is released the moment its response drains, and a
tunnel must outlive the 200 that opened it. Client frames must be masked
(RFC 6455 §5.3), PING draws a PONG, and CLOSE ends the tunnel. A frame may be as
long as over HTTP/1.1, header and all (`RECV_BUF_SIZE`), and a longer one is
closed with 1009. Frames that have nowhere to go yet are held and not given back
as credit, which is what holds the client back.

A fan-out or session route's tunnel takes a seat in the connection table, under an
id of its own, so workers see it as they see any other client. The ids count up,
so what a worker still has to say to a client that has gone does not reach the
next one. With no seat free the tunnel is closed with 1013. An application route's tunnel is the application's: the request
goes to it with the verb `WS_CONNECT`, its 200 accepts, and what follows either way
is the body of that exchange.

**File and proxy routes over h3** are handed to the application, their HEAD
carrying the HTTP binding's `:route` field (`file` or `proxy`), when one is
wired to `request_out`: those handlers
thread more than a cursor through `server::cur_slot_mut` — file handles, relay
connection state — and a graph that wants them over h3 serves them downstream.
With no application wired, dispatch answers **501** and names the handler: not
a 404 (the route exists), not a 500 (nothing failed), not a stream reset
(nothing is wrong with the connection). `http.h3.handler_unavailable` counts
it, so the mismatch is visible to whoever configured the route and not only to
the client that hit it. An admission route is served over HTTP/1.1 alone, and
answers 501 here too.

**Application routes over h3** are exchanges like h1's and h2's. Request DATA
is held per stream and acknowledged to the transport only as it is forwarded,
so the peer's QUIC flow control is the backpressure; bytes on any other route
are acknowledged as they are read and dropped.

There is no second implementation to reconcile with: Fluxor's `quic` carries
no QPACK and no HTTP/3 responder of its own, so QPACK exists once in the
stack, here. See `docs/architecture/http3-ownership.md`.

## WebSocket admission

A route using the admission handler does not grant its own upgrade. The
request is reported on `ws_admit_out` — connection id, path, headers and
requested subprotocols — and the 101 is composed only when a decision naming
that connection arrives on `ws_admit_in`. An accept may name the subprotocol to
echo; a refusal carries an HTTP status and a bounded reason.

The distinction that matters is when. A gate downstream of a completed upgrade
can refuse to act on frames, but the socket is already open and the peer already
believes it is talking to the application. Here nothing downstream ever sees a
frame from a connection it did not admit.

`ws_event_out` carries what happened rather than what was asked for: `opened`
once the upgrade is on the wire, and `closed` once the connection has actually
ended, with its origin and close code. A connection that never opened owes no
closure.

Any number of upgrades may wait at once, and they may be decided in any order. An
upgrade that has waited 30 s is refused with a 503, whether the application did
not decide it or never took the request. Any decision byte that is not an
explicit accept refuses.

A decision names its connection by the id alone, and the transport may give the
id of a client that has gone to the next one. So one question is out for each id
at a time: an upgrade on an id whose last question has no answer yet waits for
that answer, which is then dropped, or for a minute, whichever comes first. An
application therefore answers every request it takes, also one whose client has
gone, and answers it within a minute.
