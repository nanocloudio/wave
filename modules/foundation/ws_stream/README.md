# `ws_stream`

An adapter between the WebSocket ports of `http` and a plain byte stream, for
one connection at a time. It lets an application exchange bytes with a browser
without handling frames. It builds for rp2040, rp2350, bcm2712, linux and wasm.

A byte stream does not show where a connection begins or ends. A consumer that
needs that takes [`ws_net`](../ws_net/README.md).
[HTTP applications](../../../docs/architecture/http-applications.md) shows
both beside `http`.

## Ports

| Port | Idx | Direction | Content type | Carries |
| --- | --- | --- | --- | --- |
| `tx_in` | 0 | input | `OctetStream` | Bytes from the application |
| `rx_in` | 1 | input | `WsFrame` | Frames from `http.ws_out` |
| `tx_out` | 0 | output | `WsFrame` | Frames to `http.ws_in` |
| `rx_out` | 1 | output | `OctetStream` | Bytes to the application |
| `telemetry` | 2 | output | `Telemetry` | Metrics; optional |

The module has no parameters.

## Framing

`WsFrame` is a Fluxor content type:

```text
[conn_id u32 LE][opcode u8][fin u8][payload_len u16 LE][payload]
```

Bytes from `tx_in` are sent as complete binary messages of at most 4096 bytes.
The payloads of text, binary and continuation frames go to `rx_out`, without
their boundaries. Close, ping and pong frames are dropped.

## The active connection

The connection of the most recent inbound frame is the active one, and outbound
frames go to it. When a frame arrives from another connection, that one becomes
active, and bytes still held for the old one, including unread bytes on `tx_in`,
are discarded.

Before any frame has arrived, outbound frames name no connection. `http`
delivers those when exactly one application WebSocket is open, and otherwise
drops them.

Source: `modules/foundation/ws_stream/mod.rs`.

## Observability

With `telemetry` collected, the module reports every 5 s:

| Metric | Counts |
| --- | --- |
| `bytes_in` | Payload delivered to `rx_out` |
| `bytes_out` | `WsFrame` bytes written to `tx_out`, headers included |

## Not implemented

- Several connections at once.
- Text messages to the browser. Every message sent is binary.

## Related documentation

- [HTTP applications](../../../docs/architecture/http-applications.md):
  WebSocket fan-out and the choice between adapters.
- [Protocol surfaces](../../../docs/architecture/protocol-surfaces.md): content
  types and Wave-local records by port.
