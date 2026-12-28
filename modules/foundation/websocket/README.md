# `websocket`

A WebSocket client over HTTP/1.1 (RFC 6455). It dials one endpoint, performs and
verifies the upgrade, and exchanges whole messages, on one link opened at
startup or on up to four links that another module opens. It builds for bcm2712
and linux.

The server side of WebSocket belongs to `http`, with
[`ws_stream`](../ws_stream/README.md) and [`ws_net`](../ws_net/README.md).

## Ports

| Port | Idx | Direction | Content type | Carries |
| --- | --- | --- | --- | --- |
| `net_in` | 0 | input | `NetProto` | Transport events |
| `request_in` | 1 | input | `OctetStream` | Bytes to send on link 0 |
| `ws_in` | 2 | input | `WsFrame` | Messages to send, by link |
| `open_in` | 3 | input | `OctetStream` | Links to open |
| `net_out` | 0 | output | `NetProto` | Transport commands, records up to 1600 bytes |
| `message_out` | 1 | output | `OctetStream` | Payloads of messages received |
| `ws_out` | 2 | output | `WsFrame` | Messages received, by link |
| `event_out` | 3 | output | `OctetStream` | Link events |

`open_in` carries one record per write, so its edge needs a `buffer_group`.
Without one, two records written before the first is read arrive as one path.
The build gives `WsFrame` edges a mailbox without being asked.

## Parameters

| Id | Name | Default | Meaning |
| --- | --- | --- | --- |
| 3 | `path` | `/` | Request path of the startup link, cut at 128 bytes |
| 4 | `message` | `hello` | Text sent once the startup link opens, cut at 128 bytes |
| 5 | `request_opcode` | 1 | Opcode for `request_in`: 1 text, 2 binary |
| 6 | `authority` | required | Endpoint as `host[:port]`, port 80, at most 128 bytes; also sent as `Host` |

Ids 1 and 2 are reserved. An `authority` that is absent or does not parse, or
another `request_opcode`, refuses construction. A name is sent as a name for the
network provider to resolve.

## Links

With `open_in` unwired, link 0 is dialled at startup to `path` and sends
`message` once it is open. When that link closes the module finishes; it does
not dial again.

With `open_in` wired, nothing is dialled at startup and `message` is not sent.
Each record opens one link to the same `authority`:

```text
open_in    [link u8][path]
event_out  [link u8][event u8][code u16 LE]
```

Links are numbered 0 to 3, and a record naming any other is ignored. Messages
cross on `ws_in` and `ws_out`, whose `conn` is the link.

| Event | Name | Code |
| --- | --- | --- |
| 1 | Open | 0 |
| 2 | Closed | The code of the peer's CLOSE, 1005 if it had none, the code this end closed with, or 1006 if the connection was lost |
| 3 | Failed | 0; also the answer to opening a link already in use |

A link that has closed or failed can be opened again. A CLOSE frame on `ws_in`
closes its link with 1000. An event that `event_out` has no room for is lost.

## The upgrade

The client sends a random `Sec-WebSocket-Key` and opens the link only on a 101
with matching `Upgrade` and `Connection` headers and the `Sec-WebSocket-Accept`
that key requires. A reply that selects an extension or a subprotocol is
refused.

The key and every frame mask come from Fluxor's CSPRNG. If it fails, the session
fails.

Source: `modules/common/ws_core.rs`.

## Messages

`request_in` is read in chunks of at most 504 bytes, and each chunk is sent as
one message with `request_opcode`. The chunk boundaries carry no meaning, so an
application that needs records must frame them inside the bytes. Text must be
valid UTF-8 within each chunk; use binary for anything else.

A `ws_in` payload is at most 504 bytes, and a larger one is dropped. Its `fin`
is not read: each envelope is sent as one complete message.

Received messages are reassembled across continuation frames and delivered
whole. Empty messages are not delivered. PING is answered with PONG and the same
payload.

| Close code sent | Cause |
| --- | --- |
| 1002 | A masked server frame, a malformed control frame or a continuation out of order |
| 1007 | A text message that is not valid UTF-8 |
| 1009 | A message over 2048 bytes, or over 2040 with `ws_out` wired |

A full output holds received bytes and stops reading the transport. The links
share one transport channel, so a link whose output is full delays the others,
and a `ws_in` envelope waiting for its link delays those behind it.

## Timing

| Deadline | Covers |
| --- | --- |
| 10 s | Connecting |
| 15 s | The reply to the upgrade |
| 5 s | The peer's CLOSE when draining, after staged bytes are sent |

A dial that timed out stays outstanding until the transport answers it, and a
connection it opens late is closed unused. The link may dial again at once. At
most 11 dials are outstanding: one per link and seven more.

Source: `modules/foundation/websocket/mod.rs`.

## Observability

The module declares no metrics.

## Not implemented

- Compression (permessage-deflate) and subprotocol negotiation.
- Reconnection.
- TLS. Compose Fluxor's `tls` module in client mode for `wss://`.

## Related documentation

- [HTTP applications](../../../docs/architecture/http-applications.md):
  WebSocket on the server side.
- [Protocol surfaces](../../../docs/architecture/protocol-surfaces.md): content
  types and Wave-local records by port.
- [Limit register](../../../docs/architecture/limit-register.md): every
  registered ceiling.
