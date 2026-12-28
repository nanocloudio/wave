# `rtp`

An RTP transmitter and receiver (RFC 3550) for one negotiated stream over a UDP
endpoint. It packetises encoded media from a codec and sends it to one peer, and
it validates the packets that peer sends and passes them on as receive records.
It builds for rp2350, bcm2712 and linux.

Reordering and depacketising belong to [`jitter`](../jitter/README.md), reports
to [`rtcp`](../rtcp/README.md), encryption to [`srtp`](../srtp/README.md) and
call control to [`sip`](../sip/README.md).
[realtime.md](../../../docs/architecture/realtime.md) shows how they are wired
together.

## Ports

| Port | Idx | Direction | Content type | Carries |
| --- | --- | --- | --- | --- |
| `net_in` | 0 | input | `NetProto` | Datagram events for the bound endpoint, frames up to 1483 bytes |
| `net_out` | 0 | output | `NetProto` | Bind, send and close commands, records up to 1603 bytes |
| `audio_in` | 1 | input | `AudioEncoded` | PCMU, PCMA or Opus access units to send |
| `video_in` | 2 | input | `VideoEncoded` | H.264 or VP8 access units to send |
| `packets` | 1 | output | `OctetStream` | One receive record per accepted packet, for `jitter.rx_in` |
| `rtcp_stats` | 2 | output | `OctetStream` | Reception and transmission statistics, for `rtcp.rtp_stats` |
| `endpoint` | n/a | ctrl_input | `OctetStream` | Peer address, start and stop, from `sip.rtp_ctrl` |

An instance is one RTP stream, with one SSRC and one payload type, so a graph
wires `audio_in` or `video_in`. With both wired the module refuses to start.

## Parameters

| Id | Name | Type | Default | Meaning |
| --- | --- | --- | --- | --- |
| 3 | `local_port` | u16 | 5004 | UDP port to bind |
| 4 | `ssrc` | u32 | `0x46585254` | SSRC of the packets sent |
| 6 | `payload_type` | u8 | 0 | RTP payload type sent, and the only one accepted |
| 7 | `rx_ssrc` | u32 | 0 | The only SSRC accepted; 0 accepts any |
| 19 | `route` | 38 bytes | (none) | One receive route, repeatable up to 16 times (see [Receive filters](#receive-filters)) |
| 21 | `turn_channel` | u16 | 0 | Bound TURN channel number; 0 uses Send indications |
| 23 | `turn_relay` | str | (none) | TURN relay as `host[:port]`, a v4 literal, port 3478 |
| 24 | `turn_peer` | str | (none) | The media peer behind the relay as `host[:port]`, a v4 literal, port 5004 |
| 25 | `codec` | str | `pcmu` | Payload format: `pcmu`, `pcma`, `opus`, `h264` or `vp8` |
| 26 | `authority` | str | (none) | Media peer as `host[:port]`, a name or a v4 literal, port 5004, at most 64 bytes |

Ids 1, 2, 5, 8 to 18, 20 and 22 are reserved.

Construction is refused, with a log line, for an unknown `codec`, an `authority`
that does not parse, a relay address that is not a v4 literal, or no `authority`
when `endpoint` is unwired.

## Starting and stopping

With `endpoint` unwired the module binds at once and sends to `authority`. With
it wired the module stays idle, without a socket, until it is told to start.
Control records are 8 bytes:

```text
[op: u8][0: u8][port: u16 LE][ip: u32 LE]
```

| Op | Name | Effect |
| --- | --- | --- |
| `0x01` | `SET_ENDPOINT` | Sets the media peer, replacing `authority`. Accepted while idle or running |
| `0x02` | `START` | Binds and runs. Without a peer it is logged and ignored |
| `0x03` | `STOP` | Closes the endpoint, clears the receive state and returns to idle |

`ip` is the address as a number, so `127.0.0.1` is `0x7f000001`. `port` and `ip`
are read only for `SET_ENDPOINT`. After `STOP` the next start begins again at
sequence number 0.

A refused bind is final: the module logs it and stops with an error.

An `authority` that is a name is sent as a name for the network provider to
resolve. Packets sent before it resolves are lost.

## Sending

The media input carries Fluxor's encoded-media records. Its `STREAM` record must
name the configured `codec` at that format's RTP clock, because a unit's `pts`
becomes the RTP timestamp unchanged. A stream that does not match is refused,
and its units are skipped until the next `STREAM`.

| Codec | RTP clock | Accepted packing | Payload format |
| --- | --- | --- | --- |
| `pcmu`, `pcma` | 8000 Hz | raw | RFC 3551 |
| `opus` | 48000 Hz | raw | RFC 7587 |
| `h264` | 90000 Hz | Annex B or length-prefixed | RFC 6184, single NAL units and FU-A |
| `vp8` | 90000 Hz | raw | RFC 7741 |

- A packet carries at most 1200 bytes of payload. Video units are fragmented to
  fit; an audio unit is one packet, and one that does not fit is dropped.
- A length-prefixed H.264 stream has its parameter sets sent ahead of each
  keyframe, from a configuration of at most 256 bytes.
- An access unit may arrive as several fragments of at most 4096 bytes each, and
  is packetised as it arrives.
- A `STREAM` configuration over 512 bytes, a fragment over 4096 bytes, or a
  record out of order is a fault. Every record after it is skipped until the
  next `STREAM`.

The module does not pace: a unit's packets leave as the unit arrives. A packet
that `net_out` has no room for is lost, and its sequence number is spent.

### Through a TURN relay

With both `turn_relay` and `turn_peer` set, packets go to the relay, as
ChannelData when `turn_channel` is set and as Send indications otherwise. What
arrives from the relay's address is unwrapped. The allocation, permission and
channel binding must already exist: this module does not create them.

`turn_relay` cannot be combined with `srtp`, which accepts only RTP here and
drops packets already wrapped for a relay.

## Receive filters

A packet is accepted if its header is valid RTP, its payload type is
`payload_type`, and its SSRC is `rx_ssrc` where one is set. The sender's address
is not checked. At most 4 SSRCs are tracked for each start; packets from a fifth
are dropped. Payloads up to 1460 bytes are accepted, which is one Ethernet MTU
of UDP payload less the RTP header, and a larger packet is dropped whole.

With one or more `route` values set, a packet must also match a route. A route
whose payload type is not `payload_type` never matches:

```text
[mid_len: u8][mid: 32][payload_type: u8][ssrc: u32 LE]
```

A `mid_len` or `ssrc` of 0 matches any MID (RFC 8285) or any SSRC.

## Records

`packets` carries one framed record per accepted packet. `codec` is the
configured payload format as a Fluxor encoded-media codec byte:

```text
[type: u8][len: u16 LE]
[seq: u16 LE][timestamp: u32 LE][ssrc: u32 LE][payload_type: u8][marker: u8][codec: u8]
[payload]
```

Type `0x02` is as shown. Type `0x03`, used when the packet carries a MID, has
`[mid_len: u8][mid: 32]` after `codec`. A record that the channel refuses is
held and offered again, and no further datagram is read until it goes.

`rtcp_stats` carries a reception record for each accepted packet and a
transmission record after each packet sent; their layouts are in
[`rtcp`'s README](../rtcp/README.md#statistics-from-rtp). A record the channel
refuses is dropped, so that a slow consumer never delays media. Reception
records are produced only while `packets` is wired, and include packets that a
`route` then refuses.

Source: `modules/common/rtp_wire.rs`.

## Timing

`timer_class = "agnostic"`: the module reads no clock. It sends when media
arrives and receives when packets do.

## Observability

One state line every 1024 steps, with the phase as a digit and the endpoint id
and local port in hexadecimal:

```text
[rtp] ph=3 ep=02 p=138c
```

The phase is 0 for initialising, 1 for binding, 3 for running, 4 for failed and
5 for idle. Refused streams, media faults, oversized packets and failed sends
are logged as they occur. The module publishes no metrics.

## Security

Media is sent and received in the clear, and anyone who can reach the port can
send audio into it. Use the module directly on a trusted network only. Elsewhere
wire `net_in` and `net_out` to `srtp`, which encrypts and authenticates the same
media with no change to this module.

## Not implemented

- Pacing, congestion control and synchronisation between streams.
- H.265 and other payload formats.
- Sending header extensions, CSRC lists or padding. They are parsed on receipt.
- Retransmission and forward error correction.
- IPv6.

Source: `modules/foundation/rtp/mod.rs`, `modules/common/rtp_core.rs`,
`modules/common/rtp_payload.rs`, `modules/common/rtp_route.rs`.

## Related documentation

- [realtime.md](../../../docs/architecture/realtime.md): the realtime modules
  composed, and the port they share.
- [protocol-surfaces.md](../../../docs/architecture/protocol-surfaces.md): the
  content types and records on each port.
- [`jitter`](../jitter/README.md): reordering and depacketising.
- [`srtp`](../srtp/README.md): encryption.
