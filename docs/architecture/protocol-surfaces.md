# Protocol surfaces

Every port in a Fluxor graph has a content type, and two ports can be wired only
when their types agree. This document lists the content types Wave's modules
use, and the records carried on ports whose type says no more than "bytes".

Fluxor defines the content types. Wave uses them as they are and adds none.

## Content types

| Type | Carries | Ports |
|---|---|---|
| `NetProto` | connections, datagrams, or `mux` streams, as framed events and commands | `net_in` and `net_out` of `http`, `rtp`, `srtp`, `websocket`, `ws_net` and `s3`; `srtp`'s `media_*`, `session_*` and `dtls_out` |
| `WsFrame` | WebSocket messages, each naming its connection | `http`'s `ws_*` and `ws2_*`; `ws_stream` and `ws_net` toward `http`; `websocket`'s `ws_*` |
| `ExchangeRequest`, `ExchangeResponse` | a request and its answer, with bodies under credit | `http` as requester (`request_out`, `response_in`) and as provider (`request_in`, `response_out`); `s3`, `s3_serve` and `smtp` as providers |
| `AudioEncoded`, `VideoEncoded` | encoded media, one access unit at a time | `rtp`'s `audio_in` and `video_in`; `jitter`'s `audio_out` and `video_out` |
| `FmpMessage` | control messages | `http`'s `variables`; `sip`'s `call` |
| `Telemetry` | counters | `ws_stream` and `ws_net` |
| `TextPlain` | status lines | `s3`'s `status_out` |
| `OctetStream` | bytes, or one of the records below | every module but `s3` and `s3_serve` |

The network ports of `sip`, `rtcp`, `stun` and `smtp` are declared as
`OctetStream` and carry the same `net_proto` or datagram frames.

An address in a datagram record is big-endian, and its port is little-endian.
Reading both the same way gives a port that looks valid and is wrong.

A connection or endpoint id identifies a transport resource. It is not proof of
who is at the other end.

## Records on byte ports

Where Fluxor has no type for what a port carries, Wave defines a record. The
layout has one definition in `modules/common/`, which both ends compile.

| Ports | Record | Defined in | Described in |
|---|---|---|---|
| `http` `ws_admit_out`, `ws_admit_in`, `ws_event_out` | an upgrade, the decision on it, and what followed | `ws_admit.rs` | [HTTP applications](http-applications.md#admission) |
| `rtp` `packets` to `jitter` `rx_in` | one received packet | `rtp_wire.rs` | [`rtp`](../../modules/foundation/rtp/README.md#records) |
| `rtp` `rtcp_stats` to `rtcp` `rtp_stats` | reception and transmission counts | `rtp_wire.rs` | [`rtcp`](../../modules/foundation/rtcp/README.md#statistics-from-rtp) |
| `rtcp` `reports_out` | what the peer reported | `rtcp_core.rs` | [`rtcp`](../../modules/foundation/rtcp/README.md#reports-received) |
| `sip` `rtp_ctrl` to `rtp` `endpoint` and `jitter` `media_ctrl` | set the peer, start, stop | `sip_wire.rs` | [`rtp`](../../modules/foundation/rtp/README.md#starting-and-stopping) |
| `sip` `command_in`, `event_out` | commands to a call, and what happened to it | `sip_wire.rs` | [`sip`](../../modules/foundation/sip/README.md#commands) |
| `sip` `srtp_ctrl` to `srtp` `peer`; `srtp` `identity` to `sip` `identity_in` | the peer of a call, and each end's certificate | `srtp_wire.rs` | [`srtp`](../../modules/foundation/srtp/README.md#records) |
| `mail` `message_in`, `facts_out`, `body_out` | a message in parts, its facts, its body | `mail_wire.rs` | [`mail`](../../modules/foundation/mail/README.md) |
| `stun` `result_out` | the address a server saw | `stun`'s `mod.rs` | [`stun`](../../modules/foundation/stun/README.md#client) |

The body of `smtp`'s answer is a record as well, `SmtpResult`, defined in
`smtp_wire.rs` and described in the
[module's README](../../modules/foundation/smtp/README.md).

Two of `http`'s byte ports carry contracts of Fluxor's. `ctrl_out`, `ctrl_in`
and their `ctrl2` pair carry [session control](session-continuity.md), and
`peer_identity` takes the verified peers that `tls` publishes.

## The store

Three tables reach `http` without a port. It watches rows in a storage namespace
for its [dynamic routes and listeners](../../modules/foundation/http/README.md#route-and-listener-tables)
and for the [session worker in use](session-continuity.md#a-swap).

## Related documentation

- [What Wave is](model.md): the boundary with Fluxor
- [Realtime media](realtime.md): how the media ports are wired
- [Limit register](limit-register.md): the largest record on each surface
