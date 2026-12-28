# `rtcp`

The RTP control protocol (RFC 3550) for a two-party media session. The module
sends the peer periodic reports on the media received and sent, and passes on
what the peer reports about this end's stream: loss, jitter and round-trip time.
It builds for rp2350, bcm2712 and linux.

It is separate from [`rtp`](../rtp/README.md) because reporting needs a clock,
which `rtp` does not read, and its own UDP endpoint. It measures and reports
only: rate adaptation, quality policy and ending a call belong to whatever reads
its output.

## Ports

| Port | Idx | Direction | Content type | Carries |
| --- | --- | --- | --- | --- |
| `net_in` | 0 | input | `OctetStream` | Datagram events for the RTCP endpoint |
| `net_out` | 0 | output | `OctetStream` | Bind and send commands |
| `rtp_stats` | 1 | input | `OctetStream` | Statistics records from `rtp.rtcp_stats` |
| `reports_out` | 1 | output | `OctetStream` | What the peer reported about this end's stream |

## Parameters

| Id | Name | Type | Default | Meaning |
| --- | --- | --- | --- | --- |
| 1 | `port` | u16 | 5005 | Local RTCP port, by convention RTP's port plus one |
| 4 | `ssrc` | u32 | `0x46585254` | This participant's SSRC; set it to `rtp`'s `ssrc` |
| 5 | `cname` | str | `wave@rt` | Canonical name sent in every report, cut to 64 bytes |
| 6 | `bandwidth_bps` | u32 | 64000 | Session bandwidth from which the reporting interval is derived |
| 7 | `ntp_epoch_offset_s` | u32 | 0 | Seconds from the local clock's zero to the NTP epoch (see [NTP timestamps](#ntp-timestamps)) |
| 8 | `clock_rate_hz` | u32 | 8000 | RTP clock rate of the stream `rtp` receives |
| 13 | `authority` | str | (none) | The peer's RTCP address as `host[:port]`, a name or a v4 literal, port 5005, at most 64 bytes |

Ids 2, 3 and 9 to 12 are reserved. An `authority` that does not parse is refused
at construction. Without one, nothing is sent and every report received is
dropped.

## Statistics from `rtp`

| Tag | Record | Emitted by `rtp` |
| --- | --- | --- |
| 1 | `[seq: u16 LE][rtp_ts: u32 LE]` | Never; accepted as a reception record without an SSRC |
| 2 | `[packets: u32 LE][octets: u32 LE][rtp_ts: u32 LE]` | After each packet sent |
| 3 | `[seq: u16 LE][rtp_ts: u32 LE][ssrc: u32 LE]` | Once per accepted packet |

Each record follows its one-byte tag. The records carry no arrival time: this
module stamps them as it reads them, up to 16 a step. The jitter estimate uses
only differences between arrivals, so a constant delay between the two modules
does not affect it.

The first SSRC heard, in a statistics record or in a report, is the one reported
on. Records of any other SSRC are ignored.

Source: `modules/common/rtp_wire.rs`.

## Reports sent

Each interval sends one compound packet: a report followed by an SDES packet
with the CNAME.

- Once `rtp` has sent media the report is a Sender Report, with the NTP and RTP
  timestamps and the packet and octet counts.
- Before that it is a Receiver Report.
- Either carries one reception block once media has been received, and none
  before.

The interval follows RFC 3550 for a session of two: at least 5 seconds,
multiplied by a random factor from 0.5 to 1.5 and divided by e − 1.5, which
gives about 2 to 6 seconds. `bandwidth_bps` lengthens it only below 6400. The
first report waits out one interval, and one that the channel refuses is not
retried.

### NTP timestamps

With `ntp_epoch_offset_s` at 0 the NTP timestamp is a local timebase. A receiver
cannot use it to synchronise this stream with one from another participant; that
needs an offset that lifts the clock to the NTP epoch.

The round-trip time in `reports_out` is computed on the local timebase, so it is
valid only while the offset is 0.

## Reports received

Only datagrams from `authority`'s address and port are read. When `authority` is
a name, the first valid sender on that port is taken as the peer and later
datagrams must come from the same address. A compound of more than 8 packets, or
a malformed one, is dropped.

Each report block about this end's `ssrc` becomes one 24-byte record on
`reports_out`:

```text
[ssrc: u32 LE][fraction_lost: u8][0: 3]
[cumulative_lost: i32 LE][jitter: u32 LE][rtt_ms: u32 LE][have_rtt: u8][0: 3]
```

`jitter` is in RTP clock units. `rtt_ms` is valid only when `have_rtt` is 1. One
record is held for a full channel, and a newer one replaces it.

Source: `modules/common/rtcp_core.rs`.

## With `srtp`

Reports are sent and read in the clear. To encrypt them, wire `net_in` and
`net_out` to [`srtp`](../srtp/README.md) in place of the network. One port then
carries media and reports, so `authority` must be the peer's media address.

## Timing

`timer_class = "wall_clock"`: the reporting interval and the arrival times are
real time.

## Not implemented

- Sessions of more than two participants, and RFC 3550's membership and
  reconsideration rules.
- SDES items other than CNAME, and APP packets, which are skipped.
- Sending BYE. A BYE received is not reported.
- Feedback (RFC 4585): NACK and PLI messages are recognised but not acted on or
  reported, and none are sent.
- Metrics and periodic log lines.
- IPv6.

Source: `modules/foundation/rtcp/mod.rs`.

## Related documentation

- [realtime.md](../../../docs/architecture/realtime.md): the realtime modules
  composed, and the port they share.
- [`rtp`](../rtp/README.md): the media stream these reports describe.
- [`srtp`](../srtp/README.md): encryption, and the shared port.
