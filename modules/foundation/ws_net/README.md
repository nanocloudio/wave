# `ws_net`

An adapter that presents a WebSocket route on `http` as a `net_proto` transport.
A consumer above it sees connections open, carry data and close, as it would
over TCP or `tls`. It builds for rp2350, bcm2712, linux and wasm.

Use it for a consumer that binds state or a peer identity to a connection, such
as Fluxor's `remote_channel`. A consumer that needs only bytes takes
[`ws_stream`](../ws_stream/README.md).
[HTTP applications](../../../docs/architecture/http-applications.md) shows
both beside `http`.

## Ports

| Port | Idx | Direction | Content type | Carries |
| --- | --- | --- | --- | --- |
| `net_in` | 0 | input | `NetProto` | Commands from the consumer, records up to 8192 bytes |
| `rx_in` | 1 | input | `WsFrame` | Frames from `http.ws_out` |
| `event_in` | 2 | input | `OctetStream` | Connection events from `http.ws_event_out` |
| `net_out` | 0 | output | `NetProto` | Events to the consumer, records up to 1483 bytes |
| `tx_out` | 1 | output | `WsFrame` | Frames to `http.ws_in` |
| `telemetry` | 2 | output | `Telemetry` | Metrics; optional |

The module has no parameters.

## Connections

`http` reports a connection on `event_in` when it commits the upgrade, and the
consumer is told then, before the browser has sent anything. A consumer that
greets its peer first can therefore do so.

Connection ids are those `http` uses, which are the transport's own. An id here
matches the one `tls` reports on `peer_identity`, so a consumer can join the
two. When the stage below numbers its sessions, `MSG_ACCEPTED` carries that
session generation as well; otherwise the generation is 0.

Up to 8 connections are tracked at once. A frame is sent only to the connection
it names, and one for a connection that has gone is dropped.

## Translation

| From the consumer | Effect |
| --- | --- |
| `CMD_BIND` | Answered `MSG_BOUND`; the port is echoed on every accept |
| `CMD_SEND` | One binary WebSocket message to that connection |
| `CMD_CLOSE` | A close frame; the connection is forgotten and no `MSG_CLOSED` follows |
| `CMD_CONNECT_TO` | `MSG_ERROR` with `UNKNOWN_OP`, since a served route cannot dial |

A malformed `CMD_BIND`, or one asking for unknown sidebands, is answered
`MSG_ERROR` with `INVALID`. No sideband is granted.

| From `http` | Effect |
| --- | --- |
| `opened` event | `MSG_ACCEPTED` |
| `closed` event, or a close frame | `MSG_CLOSED` with kind gone |
| Text, binary or continuation frame | `MSG_DATA`, split at 1478 bytes |
| Data for a connection not yet reported | `MSG_ACCEPTED` with generation 0, then the data |
| Ping or pong | Ignored; `http` answers them |

WebSocket message boundaries are not kept across the split.

Source: `modules/foundation/ws_net/mod.rs`.

## Backpressure

Each direction holds one frame. A frame that its output cannot take is offered
again on the next step, and no more is read in that direction until it has gone.
The other direction continues.

## Observability

With `telemetry` collected, the module reports about every 5 s while bytes move:

| Metric | Counts |
| --- | --- |
| `bytes_in` | Payload delivered to the consumer as `MSG_DATA` |
| `bytes_out` | Payload sent from `CMD_SEND` |

## Not implemented

- Outbound connections. [`websocket`](../websocket/README.md) is the client.
- Text messages to the browser. Every message sent is binary.

## Related documentation

- [HTTP applications](../../../docs/architecture/http-applications.md):
  WebSocket fan-out and the choice between adapters.
- [Protocol surfaces](../../../docs/architecture/protocol-surfaces.md): the
  event record and other Wave-local records.
