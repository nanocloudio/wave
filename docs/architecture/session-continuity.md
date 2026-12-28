# Session continuity

A server-side WebSocket often has an application behind it that remembers
something about the connection. This document describes how `http` lets that
application's module be replaced while its connections stay open: the client sees
a short pause and nothing else.

The mechanism is Fluxor's session control contract. `http` is the anchor, which
holds the connection, and the application is a session worker, which holds the
state. Two workers are wired, one active and one standing by.

<p align="center">
  <img src="../diagrams/session-swap.svg"
       alt="Frames pass from the client through http to the active worker. http sends it DRAIN and holds the client's frames. The worker answers DRAINED and exports its state, which http relays to the standby. The standby confirms the import, http sends RESUME at the next epoch, and the standby answers RESUMED. http detaches the old worker and forwards the held frames to the standby."
       width="920">
</p>

## Wiring

| Ports | Content type | Carries |
|---|---|---|
| `ws_out`, `ws_in` | `WsFrame` | the first worker's frames |
| `ctrl_out`, `ctrl_in` | `OctetStream` | session control for the first worker |
| `ws2_out`, `ws2_in` | `WsFrame` | the second worker's frames |
| `ctrl2_out`, `ctrl2_in` | `OctetStream` | session control for the second worker |

The anchor is active when `ctrl_out` is wired. The variants `full`, `h2` and
`exchange` contain it. Each `WsFrame` edge needs a `buffer_group`, so that one
write is one envelope.

The parameters are in the
[module's README](../../modules/foundation/http/README.md#session-anchor). A
graph is refused at start when its settings cannot work together:

- `ws_multi_client` is 0, because displacing a client is not a session.
- A route replays its last messages, which would give one client's data to
  another.
- `session_drain_ms` is half of `ws_idle_ms` or more, so that a swap could
  outlast a client's patience.
- `anchor_id` is not sixteen hexadecimal characters.

## A session

A connection becomes a session when it is upgraded on a fan-out route. `http`
gives it an id and attaches it to the active worker, and holds its frames until
the worker accepts. If the worker refuses, the WebSocket closes with 1011.

```text
[anchor_id: 8][conn_id: 4, big-endian][generation: 4, big-endian]
```

The generation counts sessions across the whole server, so an id is never
reused although a connection id is.

## A swap

A swap starts when the row `<sessions_prefix>active` in the store changes to the
other worker, or after `handoff_after_frames` frames. New sessions go to the
standby from that moment. For each existing session:

1. `http` stops forwarding and sends the active worker DRAIN with a deadline of
   `session_drain_ms`.
2. The worker finishes the message it is reading, answers DRAINED and exports
   its state.
3. `http` relays the export to the standby without interpreting it.
4. The standby confirms the import. `http` sends it RESUME, with the session's
   epoch raised by one.
5. The standby answers RESUMED. `http` detaches the old worker and forwards the
   frames it held.

Only the application's state moves. `http` keeps the connection, its close state
and its ping timing.

### Nothing lost or repeated

The export begins with two counts: the bytes the worker has consumed and the
bytes it has emitted, measured in whole envelopes. `http` keeps the same counts
from its side. They must match, or the state being moved does not describe what
the client has seen, and the handoff of that session is refused.

Before it reads the worker's control channel, `http` empties the worker's data
channel. Everything the old worker wrote has therefore been queued for the
client before the new one may write.

### Refusals

A session returns to its old worker if the counts disagree, the standby rejects
the import, a worker reports an error, or the deadline passes. `http` detaches
the standby and sends the old worker RESUME at the epoch it already had. If the
old worker does not answer that either, the session closes with 1011, at three
times the deadline after the swap began.

A mismatch in the counts or a rejected import affects one session. A missed
deadline ends the swap for every session that has not resumed.

### What a pause costs

During the pause the client's frames stay in its receive buffer, and its
transport window closes behind them. On HTTP/1.1 a full buffer also holds up
[the channel all connections share](http-server.md#the-shared-channel), so keep
`session_drain_ms` short and the exported state small.

On HTTP/2 and HTTP/3 only the tunnel's own stream waits. A frame too long for
the tunnel's buffer closes it with 1009, as it would at any time.

The pause is not counted against `ws_idle_ms`.

## HTTP/2 and HTTP/3

A tunnel over HTTP/2 or HTTP/3 is a session like any other, and ending it
detaches the session while the connection carries on. An HTTP/3 tunnel takes a
slot in the server's connection table for its id. Those ids count upward, so a
worker's late frame for a client that has gone does not reach the next.

## Writing a worker

`modules/common/ws_session_worker.rs` implements the worker's side: attaching
and detaching, matching connection ids to sessions, both counts, draining,
export and import. The module that includes it moves the bytes and supplies its
own state as one block of at most a size it chooses. It should do two things
itself:

- Export only between messages. The core waits while a fragmented message is
  incomplete.
- Restore its timers relative to the new worker's clock.

A worker needs control ports and must keep connection ids, so a module behind
`ws_stream` cannot be one.

## Header compression

HPACK and QPACK can use a dynamic table, a record of earlier headers that both
ends keep in step. It cannot be rebuilt elsewhere without replaying the
connection, so a connection that uses one cannot move to another host. Wave's
codecs do without: they advertise a table size of zero and never add to one,
and the rest of a connection's state is a small set of numbers.

HTTP/2 has one exception, in a connection's first round trip. Until a client has
the server's SETTINGS it may use the 4096-byte table that every connection
starts with, and clients that send several requests at once do. The server keeps
that table until the client acknowledges its SETTINGS and then frees it. A
request that names a table entry afterwards ends the connection with
`COMPRESSION_ERROR`.

A board has no memory for that table. It refuses requests it cannot read with
`REFUSED_STREAM`, and the client may send them again.

Source: `modules/foundation/http/server/session.rs`,
`modules/common/ws_session_worker.rs`,
`modules/foundation/http/wire/hpack.rs`,
`modules/foundation/http/wire/qpack.rs`.

## Related documentation

- [HTTP applications](http-applications.md#websocket-routes): WebSocket routes
  and what can stand behind them
- [The `http` module](../../modules/foundation/http/README.md): parameters and
  counters
- [Protocol surfaces](protocol-surfaces.md): content types on every port
