# The HTTP server

One `http` instance serves every connection of a listener from a single
module, a little at a time for each. All of its connections share one channel in
from the transport and one channel out. This document describes how the server
divides its memory and its steps between connections, and how it keeps one slow
connection from holding up the rest.

The first sections apply to HTTP/1.1 and HTTP/2. [HTTP/3](#http3) uses the same
routes over QUIC and is described at the end. The settings, limits and status
codes are in the [module's README](../../modules/foundation/http/README.md).

<p align="center">
  <img src="../diagrams/connections.svg"
       alt="Frames for all connections arrive in one order on one channel. The demultiplexer, its only reader, puts each into the slot of its connection. Every slot has a receive buffer, a phase and a send buffer, and all slots write to one outbound channel. The read-ahead budget, body cache and file channel are shared by all slots."
       width="920">
</p>

## Slots

Each connection has a slot in a fixed table. The slot holds the connection's id,
its phase, the route it matched and its position in the response, and owns a
receive buffer and a send buffer. The buffers are taken from the module's heap
when the connection is accepted and returned when it closes, as is the stream
table of a connection that speaks HTTP/2. An unused slot costs only its table
entry.

| Target | Slots | With buffers at once | Receive buffer | Send buffer |
|---|---|---|---|---|
| aarch64 (bcm2712, linux) | 256 | 256 | 8192 | 4100 |
| rp2350 | 4 | 4 | 2048 | 4100 |
| rp2040 | 2 | 2 | 2048 | 4100 |

A connection that finds the table full takes the slot of the connection that has
been idle longest. If none is idle, or the heap has no room, the new connection
is closed at once. The two cases have separate counters because they call for
different changes.

The server's port is opened from slot 0, which is an ordinary slot afterwards. A
port the transport refuses ends the module with an error, since it has nothing
else to do.

Source: `modules/foundation/http/server/mod.rs`.

## A step

Fluxor calls the module repeatedly, and each call is one step:

1. Read `net_in` and hand each frame to its connection.
2. Write closes that could not be written before.
3. Read what applications, session workers and the route tables have to say.
4. Run each busy slot once.

A bitmap marks the busy slots, so a step costs what the open connections cost
and not what the table could hold. The starting slot moves on by one each step,
so no connection is always served first.

## Reading

The demultiplexer is the only reader of `net_in`, whatever any slot is doing. It
takes at most 16 frames a step, or more, up to 256, where the graph declares a
higher rate for the edge.

| Frame | Effect |
|---|---|
| bound | the port, or a dynamic listener, is open |
| accepted | the connection gets a slot |
| peer address | kept for a relayed request's `X-Forwarded-For` |
| trace context | kept for requests that carry no trace of their own |
| data | appended to the connection's receive buffer |
| send credit | raises how much the connection may send |
| connected, or an error | answers a dial to a backend |
| closed | marks the peer as finished sending, or as gone |

A frame for a connection the server does not know is dropped without an answer,
because a graph may give several modules the same channel.

## The shared channel

`net_in` has one order for all connections. When a connection's receive buffer
is full, the rest of its data waits at the front of the channel and everything
behind it waits too. Most connections make room within a step or two, by being
served. The server has three answers for the others.

### Reading ahead

Except on boards, 1.5 MiB is set aside for buffers to grow into. A buffer that
has held the channel for 50 ms may grow, first by enough to hold a default-sized
upload whole. Half of the budget goes to whoever asks first. The other half is kept for
a connection that needs something from behind its own data, such as send credit
or the answer to its dial, and for one that has held the channel for a second.

The same budget holds a backend's response while its client reads slowly.

Source: `modules/foundation/http/server/ahead.rs`.

### Dropping what will not be read

Data that no one will read is discarded, or its connection reset, once it can no
longer be read ahead or has held the channel for 250 ms. This covers a client
that sends requests without reading the answers, requests pipelined behind an
unfinished one, and data sent before an upgrade is answered. A proxied request
that holds the channel while its backend is dialled is answered 503 after about
the same time. Anything else, such as an upload to a slow application, is reset
when it has made no progress for `stall_ms`.

The README lists
[what each peer sees](../../modules/foundation/http/README.md#the-shared-inbound-channel).

### Bounding the channel's age

A transport may give a closed connection's id to a new client five seconds after
the news of the close was read. If `tls` stands in front, it may have read that
news while it still waits in this server's channel. Anything the server then
sent under the old id could reach the wrong client.

The server therefore tracks how old the front of the channel can be, from the
bytes it has read and from when it last saw the channel empty. Past four seconds
it sends nothing and closes nothing until the channel has been read. If other
work is waiting, the connection holding the channel is ended: after one second
in which the channel has not moved, or two seconds in which it has stayed old.
When the delay was caused by a full `net_out`, the holder is given up to ten
seconds, and a turn of its own once there is room.

A connection whose data may be waiting behind another's is not judged silent.
Its timeouts start again, so a busy neighbour cannot cause one.

Source: `modules/foundation/http/server/lane.rs`.

## Writing

A slot composes its output in its send buffer and offers it to `net_out` as one
frame. The channel takes the whole frame or none of it, and the slot offers it
again on a later step.

Where the transport grants send credit, a connection writes no more than its
peer has room for, so a peer that stops reading fills its own slot and not the
shared channel. A server that relays to backends does not ask for credit, and
one slow client can hold up its neighbours. Give such a relay an instance of
its own if it is open to the public.

An HTTP/2 connection reads its client's frames first and then gives each of its
streams a turn of one send buffer. A stream with no window or nothing to send is
passed over, so a paused download delays neither its siblings nor an upload.

A close is never lost. One that `net_out` cannot take, or that must wait for an
old channel to be read, is kept and written later.

## Backends

A proxied request dials its backend as soon as it is parsed. Each dial carries
an id and its answer names that id, so requests dial independently and none takes
another's connection. A connection that opens after its request has given up is
closed at once.

A dial cannot be withdrawn, and occupies a connection at the transport until it
is answered. The server keeps no more dials open than it has slots, including
abandoned ones, and a request that finds them all in use waits within its connect
timeout.

Source: `modules/common/dials.rs`.

## Bodies from a source

Routes can take their body from another module over `file_data`. That channel
serves one item at a time, so a slot claims it before selecting an item and
releases it when the item has been read. Other slots wait their turn. Routes that
name a file through the `fs` contract have a file handle each and do not share
the channel.

Static and template items are kept in a cache. An entry counts the responses
being rendered from it and is never evicted while the count is above zero. An
entry still being filled is not served.

If a source fails, only the requests for that item fail:

- **Before the response has begun**, the answer is 500. The server holds back
  the 200 until the source has produced a byte or ended.
- **While the cache is filling**, the partial item is discarded and the next
  request reads it again.
- **After the response has begun**, HTTP/1.1 resets the connection and HTTP/2
  the stream, so that a truncated body cannot pass for a complete one.

Source: `modules/foundation/http/server/cache.rs`,
`modules/foundation/http/server/body.rs`.

## HTTP/3

HTTP/3 is served by the same module over a different transport. An instance with
`h3: 1` takes streams from Fluxor's `quic` in place of connections, and serves
HTTP/3 and nothing else. A graph that also serves HTTP/1.1 or HTTP/2 has a second
`http` instance for them. [What Wave is](model.md#composition) shows the wiring.

<p align="center">
  <img src="../diagrams/http3-streams.svg"
       alt="A browser's QUIC connection reaches Fluxor's QUIC module, which exchanges streams with Wave's HTTP/3: a control stream carrying SETTINGS and GOAWAY, QPACK encoder and decoder streams, one stream for each request and one for each WebSocket tunnel. HTTP/3 acknowledges the bytes it reads, and QUIC reports credit for every stream and session."
       width="920">
</p>

`quic` owns packets, keys, loss recovery, congestion control and the life of each
stream. `http` owns frames, header compression, requests and responses. Between
them is Fluxor's `mux` contract, in which every record names a session and a
stream. `quic` does not interpret the streams, and `http` sees no packets.

### Sessions and streams

Each session has three streams in each direction beside its requests: control,
which carries SETTINGS and GOAWAY, and the QPACK encoder and decoder. `http`
opens its three as soon as the session starts. A peer that opens a second
of one kind, or ends one, has the session closed with the code RFC 9114 names.

Each request has a stream of its own, and each stream a slot in a table shared
by all sessions. A WebSocket tunnel keeps its slot for as long as it is open.

| | aarch64 | elsewhere |
|---|---|---|
| Sessions | 8 | 2 |
| Request streams, all sessions | 16 | 4 |
| Response buffer for each stream | 2048 | 2048 |

A session or a stream past the table is refused with `H3_REQUEST_REJECTED`,
which tells the client that nothing was done and it may try again.

A response is encoded within the limits its peer has announced, so `http` accepts
a request at once but holds the answer until the peer's SETTINGS have arrived. A
peer that names no limit on header size has none. One that names zero accepts no
headers at all, and its requests cannot be answered.

QPACK's dynamic table is never used, in either direction.
[Session continuity](session-continuity.md#header-compression) gives the reason.

### Credit

All sessions share one channel to `quic`. A write that a peer had no room for
would wait at its front with every other session behind it. `quic` therefore
reports how far each stream and session may send, and `http` writes no further.
A stream without room waits alone and is reset after `stall_ms`.

In the other direction, `http` acknowledges bytes as it uses them, which lets the
peer send more. It acknowledges the bytes of an abandoned stream as well, because
they count against the window the whole session shares.

### Routes over HTTP/3

| Route | Over HTTP/3 |
|---|---|
| static, template | served; the response must fit the 2048-byte buffer |
| application | served, with the same [records](http-applications.md) |
| WebSocket echo, fan-out and session | served as tunnels (RFC 9220) |
| file, proxy | given to the wired application, marked with a `:route` field; 501 without one |
| any body from a `source`, WebSocket admission, `stream`, `fs_file`, `fs_list`, gRPC | 501 |

File and proxy routes each depend on something a connection holds alone, such as
the one file channel, and an HTTP/3 session would make every stream wait on it.
The 501 answers say so in their body and are counted in `h3_handler_unavailable`.

A response that does not fit its buffer is refused whole, by resetting the
stream. An application's response is streamed and has no such limit.

A client opens a WebSocket tunnel with an extended CONNECT and is answered 200.
The stream then carries ordinary WebSocket frames inside DATA frames, handled by
the same code as on HTTP/1.1. A fan-out tunnel takes a slot in the connection
table, which gives it the connection id its messages carry.

### Closing a session

A session that drains is sent GOAWAY, naming the first request the server will
not take, once its open requests have finished. The close follows immediately,
and `quic` delivers what was written before it for up to ten seconds. A session
closed for an error ends at once.

Source: `modules/foundation/http/server/h3.rs`,
`modules/foundation/http/h3_transport.rs`,
`modules/foundation/http/wire/qpack.rs`.

## Related documentation

- [The `http` module](../../modules/foundation/http/README.md): routes,
  parameters, timeouts and counters
- [HTTP applications](http-applications.md): requests and WebSockets handled by
  another module
- [Connection envelope](envelope.md): how many connections each target carries
