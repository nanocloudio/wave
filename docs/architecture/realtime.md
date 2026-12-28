# Realtime media

A voice call is made of several modules, each with one job: `sip` sets the call
up, `rtp` carries the media, `rtcp` reports on it, `srtp` encrypts both, and
`jitter` puts received packets in order. This document shows how they are wired,
with and without encryption, and what each guarantees the others. Their
READMEs define the records, parameters and limits.

<p align="center">
  <img src="../diagrams/realtime.svg"
       alt="SIP signalling passes between the network and Wave's SIP module, through which an application decides each call. All media, SRTP, SRTCP and DTLS, shares one UDP port owned by SRTP, which passes clear media to RTP, clear reports to RTCP and DTLS to Fluxor. RTP passes packets to the jitter buffer, which feeds the codecs, and statistics to RTCP. SIP starts and stops RTP and the jitter buffer. SRTP and DTLS keep their keys in the key vault."
       width="920">
</p>

## The modules

| Module | Does | Leaves to others |
|---|---|---|
| [`sip`](../../modules/foundation/sip/README.md) | places, answers and ends one two-party call | which calls to take |
| [`rtp`](../../modules/foundation/rtp/README.md) | turns encoded media into packets and checks packets received | encoding, order, encryption |
| [`rtcp`](../../modules/foundation/rtcp/README.md) | tells the peer what arrived, and passes on what the peer says | acting on the reports |
| [`srtp`](../../modules/foundation/srtp/README.md) | encrypts and authenticates media and reports for one peer | the handshake and the keys |
| [`jitter`](../../modules/foundation/jitter/README.md) | orders packets, waits a bounded time for missing ones, rebuilds frames | concealing loss, playing on time |

They are separate so that a graph takes only what it uses. A sender of video
needs `rtp` alone, and a receiver adds `jitter`. Codecs are modules outside
Wave.

## Media in the clear

Without `srtp`, `rtp` and `rtcp` are wired to the network, each with its own UDP
port. By convention `rtcp` uses the port after `rtp`'s.

```yaml
- { from: linux_net.net_out, to: rtp.net_in }
- { from: rtp.net_out,       to: linux_net.net_in }
- { from: linux_net.net_out, to: rtcp.net_in }
- { from: rtcp.net_out,      to: linux_net.net_in }
- { from: rtp.rtcp_stats,    to: rtcp.rtp_stats }
- { from: rtp.packets,       to: jitter.rx_in }
- { from: sip.rtp_ctrl,      to: rtp.endpoint }
- { from: sip.rtp_ctrl,      to: jitter.media_ctrl }
```

Anyone on the path can read such media, and anyone who can reach the port can
send into it. Use it only on a network you trust.

## Protected media

`srtp` stands between the network and the other modules, which are unchanged. It
owns the one UDP port that media, reports and the DTLS handshake share, and
sorts each datagram by its first bytes.

```yaml
- { from: linux_net.net_out, to: srtp.net_in }
- { from: srtp.net_out,      to: linux_net.net_in }

- { from: srtp.media_out,    to: rtp.net_in }
- { from: rtp.net_out,       to: srtp.media_in }
- { from: srtp.rtcp_out,     to: rtcp.net_in }
- { from: rtcp.net_out,      to: srtp.rtcp_in }

- { from: srtp.dtls_out,     to: tls.cipher_in }
- { from: tls.cipher_out,    to: srtp.dtls_in }
- { from: tls.clear_out,     to: srtp.session_in }
- { from: srtp.session_out,  to: tls.clear_in }

- { from: srtp.identity,     to: sip.identity_in }
- { from: sip.srtp_ctrl,     to: srtp.peer }
```

A call is keyed in this order:

1. `srtp` reports the fingerprint of this end's certificate to `sip`, which puts
   it in the call's offer or answer.
2. `sip` gives `srtp` the peer's address and the fingerprint the peer signalled.
3. `tls` runs the DTLS handshake through `srtp` and checks that the peer's
   certificate has that fingerprint.
4. `tls` places the agreed secret in `key_vault`, and `srtp` has the vault
   derive the session keys. `srtp` refers to keys by handle and never holds one.
5. Media flows. Until then `srtp` drops it in both directions.

With `srtp` wired, `sip` offers and accepts secured calls only. A call without
the means to be secured is refused.

The protection is as good as the signalling. The fingerprints travel in SIP over
plain UDP, so anyone who can alter those messages can put themselves in the
middle of a call. The
[`srtp` README](../../modules/foundation/srtp/README.md#settings-of-the-other-modules)
lists the settings `tls`, `key_vault` and `rtcp` need.

## Control of a call

`sip` drives the media modules over `rtp_ctrl`. It sets the peer's address and
starts them when the call is up, and stops them when it ends. Both `rtp` and
`jitter` read the same records.

An application decides calls through `command_in` and hears of them on
`event_out`. Without one, `sip` answers calls only if `auto_answer` is set. It
takes a call only from its configured peer, which it knows by address. An
address can be forged and is not proof of identity.

## Media formats

Media enters `rtp` and leaves `jitter` as Fluxor's encoded-media records, on
`AudioEncoded` or `VideoEncoded` ports. Each stream names its codec, and each
frame its time.

| Codec | RTP format |
|---|---|
| PCMU, PCMA | RFC 3551 |
| Opus | RFC 7587 |
| H.264 | RFC 6184 |
| VP8 | RFC 7741 |

`sip` negotiates PCMU only. Other codecs are for graphs that set `rtp` up
themselves.

## Time

`rtp` reads no clock: it sends as media arrives and passes packets on as they
come. `rtcp` measures arrival times as it reads `rtp`'s statistics, and `jitter`
waits for a missing packet in real time. Playing media at the right moment is
the task of the module that owns the output.

Source: `modules/foundation/sip/mod.rs`, `modules/foundation/rtp/mod.rs`,
`modules/foundation/rtcp/mod.rs`, `modules/foundation/srtp/mod.rs`,
`modules/foundation/jitter/mod.rs`.

## Related documentation

- [Protocol surfaces](protocol-surfaces.md): content types and records on every
  port
- [What Wave is](model.md): the boundary with Fluxor and the codecs
- [`stun`](../../modules/foundation/stun/README.md): learning a public address
