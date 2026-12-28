# `sip`

A SIP user agent (RFC 3261 subset) that sets up two-party PCMU voice calls over
UDP. The module carries signalling only: it places, answers and ends calls, and
tells the media modules when to run and where to send. It builds for rp2350,
bcm2712 and linux.

Media is sent and received by [`rtp`](../rtp/README.md) and
[`jitter`](../jitter/README.md), and encrypted by [`srtp`](../srtp/README.md)
when calls are [secured](#secured-calls). Call policy, such as who may call and
what a busy answer means, belongs to the application, for example Conclave, and
the G.711 codec to Spectra. The diagram in
[realtime.md](../../../docs/architecture/realtime.md) shows the wiring.

## Ports

| Port | Idx | Direction | Content type | Carries |
| --- | --- | --- | --- | --- |
| `sip_net_in` | 0 | input | `OctetStream` | Datagram events for the signalling endpoint |
| `sip_net_out` | 0 | output | `OctetStream` | Bind and send commands |
| `command_in` | 1 | input | `OctetStream` | `SipCommand` records from the application |
| `rtp_ctrl` | 1 | output | `OctetStream` | Media control, for `rtp.endpoint` and `jitter.media_ctrl` |
| `identity_in` | 2 | input | `OctetStream` | `SrtpIdentity` records from `srtp.identity` |
| `event_out` | 2 | output | `OctetStream` | `SipEvent` records to the application |
| `srtp_ctrl` | 3 | output | `OctetStream` | `SrtpPeer` records for `srtp.peer` |
| `call` | n/a | ctrl_input | `FmpMessage` | Any byte places a call to `authority` when idle, and hangs up an established one |

`rtp_ctrl` emits `SET_ENDPOINT` with the negotiated media address and then
`START` when media begins, and `STOP` when it ends. The record is defined in
[`rtp`'s README](../rtp/README.md#starting-and-stopping). `SrtpIdentity` and
`SrtpPeer` are defined in [`srtp`'s](../srtp/README.md#records).

## Parameters

| Id | Name | Type | Default | Meaning |
| --- | --- | --- | --- | --- |
| 1 | `local_ip` | u32 | 0 | This end's IPv4 address as a number (`127.0.0.1` is `0x7f000001`), written into headers and SDP |
| 2 | `local_sip_port` | u16 | 5060 | Local signalling port |
| 5 | `rtp_port` | u16 | 5004 | Local media port advertised in the SDP |
| 6 | `auto_answer` | u8 | 0 | 1 answers incoming calls without asking. Ignored while `command_in` is wired |
| 9 | `authority` | str | (none) | The peer's signalling address as `host[:port]`, a v4 literal, port 5060 |

Ids 3, 4, 7 and 8 are reserved. `local_ip` and `authority` are both required:
without either the module starts but does nothing. An `authority` that is not a
v4 literal is refused at construction.

## Commands

A `SipCommand` is 19 bytes. Integers are little-endian and addresses are in
network order:

```text
[op: u8][cid: u32][code: u16][peer_ip: 4][peer_port: u16][media_ip: 4][media_port: u16]
```

| Op | Command | Applies | Effect |
| --- | --- | --- | --- |
| `0x90` | Dial | Idle | Calls `peer_ip:peer_port`, or the current peer when `peer_port` is 0 |
| `0x91` | Accept | A call is offered | Answers it with `200 OK` |
| `0x92` | Reject | A call is offered | Refuses it with status `code`, or 603 when `code` is 0 |
| `0x93` | Hang up | Established | Sends `BYE` |
| `0x94` | Cancel | Dialling | Abandons the call locally; no `CANCEL` is sent |

For dial and accept, a non-zero `media_port` replaces `rtp_port` for this and
later calls. `media_ip` is not used. The module has one call at a time, and
applies a command to that call without comparing `cid`. A command that does not
apply in the current state is answered with a `FAILED` event carrying the
command's `cid`.

## Events

A `SipEvent` is a 17-byte header, in the same byte order, and `detail_len` bytes
of detail. This module always sends an empty detail:

```text
[0x9F: u8][cid: u32][event: u8][code: u16][media_ip: 4][media_port: u16]
[payload_type: u8][detail_len: u16][detail]
```

| Event | Name | Ends the call | Meaning |
| --- | --- | --- | --- |
| 0 | `OFFERED` | no | A call has arrived and awaits accept or reject |
| 1 | `PROVISIONAL` | no | A 1xx response, with its status in `code` |
| 2 | `ESTABLISHED` | no | The call is up, with the remote media endpoint |
| 3 | `REJECTED` | yes | The peer refused, with its status in `code` |
| 4 | `TIMEOUT` | yes | A request or an answer went unanswered |
| 5 | `FAILED` | yes | The peer's answer was unusable, or a command did not apply |
| 6 | `REMOTE_HANGUP` | yes | The peer sent `BYE` |
| 7 | `LOCAL_CLOSED` | yes | This end hung up or cancelled |
| 8 | `DECLINED` | yes | This end rejected an offered call |

`cid` is the dial command's, or one the module assigns to an offered call.
`payload_type` is 0 (PCMU) once a media endpoint is known, and `0xFF` before.

If the `BYE` that follows `LOCAL_CLOSED` or `FAILED` goes unanswered, a
`TIMEOUT` event follows as well. One event is held for a full channel, and one
that occurs meanwhile is lost, so the application must keep `event_out` drained.
Calls placed or ended through `call`, and calls taken by `auto_answer`, have no
`cid` of their own, and a hang-up through `call` emits no event: use
`command_in` where events matter.

Source: `modules/common/sip_wire.rs`.

## Incoming calls

- **With `command_in` wired**, a call is reported as `OFFERED` and the caller
  gets no response until an accept or a reject.
- **With `auto_answer` at 1**, and `command_in` unwired, a call is answered at
  once.
- **With neither**, an `INVITE` gets no response. This end can still place
  calls.

An `INVITE` is taken only from `authority`'s address. Every other message is
taken only from the address of the peer in the current call. Source ports are
not compared. A new `INVITE` during a call is ignored, as is one whose SDP names
no audio port.

The source address is the only identification of a peer and is not
authentication, because it can be forged. Use the module on a trusted network,
or behind a proxy that authenticates callers and is the `authority`.

Media starts when the `200 OK` is sent. If no `ACK` arrives, the answer is
repeated and then abandoned as described under [Timing](#timing), and media
stops.

An offer that is not for plain `RTP/AVP` or `RTP/AVPF` is refused with 488
unless calls are secured. The formats it lists are not checked.

## Secured calls

With `identity_in` and `srtp_ctrl` wired to `srtp`, every call uses DTLS-SRTP
(RFC 5763, RFC 5764) and none is made without it. The module refuses to start
with only one of the two wired.

- **An offer** must have exactly one media stream, which is audio with PCMU
  among its formats, under `UDP/TLS/RTP/SAVP` or `UDP/TLS/RTP/SAVPF`, with a
  SHA-256 `a=fingerprint`, an `a=setup` and `a=rtcp-mux`. Any other is refused
  with 488. The answer keeps the offer's profile and names this end's
  certificate, and starts the handshake unless the offer is `a=setup:active`.
- **An answer** to this end's offer must meet the same conditions. One that does
  not is acknowledged, reported as `FAILED`, and ended with `BYE`.
- **Until `srtp` reports this end's certificate**, commands wait in their
  channel and offers get no response.

`rtp_port` must equal `srtp`'s `local_port`. The fingerprints travel in the
signalling, which is plain UDP: anyone who can alter it can place themselves in
the middle of a secured call. The settings of the rest of the graph are in
[`srtp`'s README](../srtp/README.md#settings-of-the-other-modules).

Source: `modules/common/webrtc_sdp.rs`, `modules/common/srtp_wire.rs`.

## Timing

`timer_class = "wall_clock"`. An unanswered `INVITE`, `200 OK` or `BYE` is
resent every 500 ms, seven times, and given up 4 s after it was first sent. The
interval does not grow. A provisional response restarts the count.

## Observability

One state line a second while telemetry is collected, with every value but `b`
and `id` in hexadecimal:

```text
[sip] s=0003 rx=0005 sip=0005 b=3 ep=0001 id=1
```

| Field | Meaning |
| --- | --- |
| `s` | 0 idle, 1 dialling, 2 awaiting `ACK`, 3 established, 4 awaiting the reply to `BYE` |
| `rx`, `sip` | Datagrams received on the signalling endpoint, and those that start like a SIP message |
| `b`, `ep` | Bind phase and endpoint id |
| `id` | 0 while a secured graph has no certificate yet, otherwise 1 |

The module publishes no metrics.

## Not implemented

- TLS and SIPS, digest authentication and REGISTER.
- Re-INVITE, transfer, hold, forking, `CANCEL` on the wire and multi-party
  mixing.
- ICE, keys in the SDP (SDES), and codecs other than PCMU.
- Full RFC 3261 response matching. Responses are built from the module's own
  dialog state and do not copy the request's `Via` branch, `From` tag or `CSeq`.
  A `Call-ID` is kept to 16 bytes and a tag to 4 hexadecimal digits. A peer that
  matches responses strictly rejects them.
- Compact and differently cased header names: `Call-ID: `, `From:` and `To:` are
  matched as written.
- Messages over 1472 bytes, which are cut. A browser's own offer can be longer,
  so a gateway must shorten it.
- IPv6.

Source: `modules/foundation/sip/mod.rs`, `modules/common/sip_core.rs`,
`modules/common/sip_dialog.rs`.

## Related documentation

- [realtime.md](../../../docs/architecture/realtime.md): the realtime modules
  composed, and the port they share.
- [protocol-surfaces.md](../../../docs/architecture/protocol-surfaces.md): the
  content types and records on each port.
- [`srtp`](../srtp/README.md): encryption for secured calls.
- [`rtp`](../rtp/README.md) and [`jitter`](../jitter/README.md): the media path.
