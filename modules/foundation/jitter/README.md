# `jitter`

Reorders and depacketises received RTP. The module takes the receive records of
[`rtp`](../rtp/README.md), releases them in sequence order, waits a bounded time
for missing packets, and emits Fluxor's encoded-media record stream for a
decoder. It builds for rp2350, bcm2712 and linux.

[realtime.md](../../../docs/architecture/realtime.md) shows where it sits in a
media graph.

## Ports

| Port | Idx | Direction | Content type | Carries |
| --- | --- | --- | --- | --- |
| `rx_in` | 0 | input | `OctetStream` | Receive records from `rtp.packets` |
| `media_ctrl` | 1 | input | `OctetStream` | Start and stop, from `sip.rtp_ctrl` |
| `audio_out` | 0 | output | `AudioEncoded` | The received stream, for PCMU, PCMA or Opus |
| `video_out` | 1 | output | `VideoEncoded` | The received stream, for H.264 or VP8 |

`media_ctrl` takes the same 8-byte records as `rtp`'s
[`endpoint` port](../rtp/README.md#starting-and-stopping). `START` clears the
window and begins release. `STOP` closes the stream with an `END` record and
clears the window. `SET_ENDPOINT` is ignored. Until a `START` arrives, received
records are consumed and dropped, so the port must be wired.

## Output stream

The codec comes from the receive records, and the stream opens with a `STREAM`
record that names it. If the codec changes, the stream is closed and a new one
opened. A stream whose output port is unwired is dropped.

| Codec | Packing | Channels | Clock |
| --- | --- | --- | --- |
| PCMU, PCMA | raw | 1 | 8000 Hz |
| Opus | raw | 2 | 48000 Hz |
| H.264 | Annex B | n/a | 90000 Hz |
| VP8 | raw | n/a | 90000 Hz |

A unit's `pts` counts RTP clock ticks from the first packet of the stream, which
is 0. An audio packet is one unit. A video unit is the packets that share a
timestamp, up to the RTP marker, and is emitted in fragments, one for each
packet. H.264 single NAL units, STAP-A and FU-A are accepted.

Source: `modules/common/rtp_payload.rs`.

## Parameters

| Id | Name | Type | Default | Range | Meaning |
| --- | --- | --- | --- | --- | --- |
| 3 | `max_hold_ms` | u16 | 60 | | How long a missing packet is waited for before it is skipped |
| 4 | `max_packets` | u16 | 16 | 1 to 32768 | The window in packets: the wanted depth divided by the packet interval |
| 5 | `pool_bytes` | u32 | 2624 | 1464 to 16777216 | Payload storage. Each held payload costs its length plus 4 bytes |

Ids 1 and 2 are reserved.

The window's index, at 20 bytes a packet, and its payload pool are one heap
block taken at construction, and the manifest charges the graph for exactly that
plus 64 bytes. The defaults hold 16 packets of 20 ms PCMU, or 320 ms, in 3008
bytes. For video, size the window to span a keyframe: 128 packets of 1200 bytes
take `max_packets: 128` and `pool_bytes: 154112`.

A value out of range, or a heap that cannot supply the block, is refused at
construction with a `[jit]` line that names the cause.

## Loss

- **A missing packet** holds release until it arrives or `max_hold_ms` passes.
  It is then skipped, and the next unit carries `DISCONTINUITY`.
- **A late packet**, a duplicate, or one behind the first packet of the stream
  is dropped.
- **A packet beyond the window** is dropped while the window holds packets. When
  the window is empty, the packet restarts it at its own sequence number and
  carries the discontinuity.
- **A full pool** drops the incoming packet, which is then skipped like any
  loss. The first such drop after each start is logged as
  `[jit] pool full, dropping`.
- **A video unit that loses a packet** is closed with a `TRUNCATED` fragment and
  the rest of its packets are dropped.

Source: `modules/common/jitter_core.rs`.

## Timing

`timer_class = "wall_clock"`: `max_hold_ms` is real time. Packets are released
as soon as they are in order; presenting them on time is the task of the sink
that owns the clock.

## Not implemented

- Loss concealment, which is the decoder's.
- Adaptive depth, playout pacing, clock recovery and mixing.
- H.264 packetisation mode 2.
- Metrics.

Source: `modules/foundation/jitter/mod.rs`.

## Related documentation

- [realtime.md](../../../docs/architecture/realtime.md): the realtime modules
  composed.
- [`rtp`](../rtp/README.md#records): the receive records.
- [`sip`](../sip/README.md): the source of start and stop.
