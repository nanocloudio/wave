# `srtp`

SRTP and SRTCP (RFC 3711, RFC 7714) for one peer, keyed by DTLS (RFC 5764). The
module binds the one UDP port that RTP, RTCP and DTLS share, encrypts and
authenticates what [`rtp`](../rtp/README.md) and [`rtcp`](../rtcp/README.md)
send, and opens what the peer sends. It builds for rp2350, bcm2712 and linux.

Toward `rtp`, `rtcp` and `tls` it stands in for the network: they bind and send
as they would there. The diagram in
[realtime.md](../../../docs/architecture/realtime.md) shows the wiring.

## Division of work

| Module | Does |
| --- | --- |
| Fluxor's `tls` | Runs the DTLS handshake, agrees the profile, and checks the peer's certificate against the fingerprint this module names |
| Fluxor's `key_vault` | Holds the exported secret and the four session keys, and seals and opens packets |
| `srtp` | Decides what of each packet is encrypted or authenticated, its nonce and index, the replay windows and which keys are in use |
| `sip` | Tells the peer this end's fingerprint, and this module the peer's |

This module names keys by handle and never holds key bytes.

## Guarantees

- **No media in the clear.** Without keys, media is dropped in both directions.
- **One peer.** Datagrams from any other address are dropped before they reach
  `tls`, `rtp` or `rtcp`. Everything sent goes to the peer's address, whatever
  address the sending module names.
- **A verified peer.** No keys are made until `tls` has matched the peer's
  certificate to the signalled fingerprint. The module asks for the secret
  20 ms before it confirms the peer; a `tls` that answers in that time is not
  waiting for the confirmation, and the session is ended.
- **No replay.** A packet is accepted once, and only after its tag verifies. The
  replay window is 64 packets for each source.
- **No nonce reuse.** An index is never used twice under one key. If a sender
  restarts its sequence numbers within a session, its packets are refused until
  their indices are unused again or a new session is keyed.

The fingerprint is only as trustworthy as the signalling that carried it. Over
SIP in the clear, anyone who can change the signalling can replace it.

## Ports

| Port | Idx | Direction | Content type | Wire to |
| --- | --- | --- | --- | --- |
| `net_in` | 0 | input | `NetProto` | The network |
| `net_out` | 0 | output | `NetProto` | The network |
| `media_in` | 1 | input | `NetProto` | `rtp.net_out` |
| `media_out` | 1 | output | `NetProto` | `rtp.net_in` |
| `rtcp_in` | 2 | input | `OctetStream` | `rtcp.net_out` |
| `rtcp_out` | 2 | output | `OctetStream` | `rtcp.net_in` |
| `dtls_in` | 3 | input | `OctetStream` | `tls.cipher_out` |
| `dtls_out` | 3 | output | `NetProto` | `tls.cipher_in` |
| `session_in` | 4 | input | `NetProto` | `tls.clear_out` |
| `session_out` | 4 | output | `NetProto` | `tls.clear_in` |
| `identity` | 5 | output | `OctetStream` | `sip.identity_in` |
| `peer` | n/a | ctrl_input | `OctetStream` | `sip.srtp_ctrl` |

The four `tls` ports are required. Several `rtp` instances may share the media
pair; each selects its own packets by payload type or route. The module also
requires the `key_vault` contract.

## Records

`peer` takes 40-byte `SrtpPeer` records, and `identity` emits a 33-byte
`SrtpIdentity` record each time `tls` reports this end's certificate:

```text
SrtpPeer      [op: u8][setup: u8][port: u16 LE][ip: 4][sha256: 32]
SrtpIdentity  [0x10: u8][sha256: 32]
```

`op` `0x01` sets the peer and `0x02` ends the call, with the other fields 0.
`setup` is 1 when this end starts the handshake and 0 when it waits. Repeating
the current peer changes nothing; a different peer, or the end of the call,
destroys the keys.

Source: `modules/common/srtp_wire.rs`.

## Parameters

| Id | Name | Type | Default | Meaning |
| --- | --- | --- | --- | --- |
| 1 | `local_port` | u16 | 5004 | The shared UDP port. With `sip`, set it to `sip`'s `rtp_port` |
| 2 | `authority` | str | (none) | The peer's media address as `host[:port]`, a v4 literal, port 5004, for a graph without signalling |
| 3 | `fingerprint` | str | (none) | The peer's certificate as `sha-256 AA:BB:…`, as in an `a=fingerprint:` line |
| 4 | `setup` | str | `passive` | `active` starts the handshake, `passive` waits for it. Applies to `authority` |

`authority` and `fingerprint` are set together, and are required when `peer` is
unwired. Any other combination, or an unknown `setup`, is refused at
construction with a log line.

## Settings of the other modules

| Module | Setting | Reason |
| --- | --- | --- |
| `tls` | `transport: 1`, `mode: 1`, `verify_peer: 1`, and a certificate | One DTLS instance both starts and awaits handshakes |
| `tls` | `peer_auth: signalled` | Holds each session until the peer is confirmed |
| `tls` | `srtp_profiles` | At least one of `aes128_cm_sha1_80`, `aead_aes_128_gcm` and `aead_aes_256_gcm` |
| `tls` | `dtls_idle_ms: 0` | The DTLS session is quiet while media flows |
| `key_vault` | `packet_keys: 4` | Keeps the session keys expanded between packets |
| `key_vault` | `slots: 16` | Leaves room for a new session's keys beside the current ones |
| `rtcp` | `authority` | The peer's media address. Reports reach the peer without it, but the peer's reports are dropped by `rtcp` |
| `rtp` | no `turn_relay` | Packets already wrapped for a relay are not RTP and are dropped |

On a 32-bit target the module makes one vault call a step, so it seals or opens
one packet a step. If the log says `raise step_deadline_us`, raise it.

## Sessions

A peer that starts a new handshake is keyed beside the session in use, whose
keys serve until the new ones are ready.

When this end starts the handshake it dials again after a failure or the end of
a session, after 250 ms at first and doubling to 8 s. A session that has not
named its peer and profile within 1 s is ended.

Datagrams are sorted by their first bytes into DTLS, RTP and RTCP (RFC 7983,
RFC 5761). Each direction holds 8 sources for media, and the receiving side 8
more for reports. Packets of a further source are refused.

## Timing

`timer_class = "wall_clock"`: redials and the session deadlines above are real
time. Sealing and opening depend on no clock.

## Observability

At most one line every 5 s, while there is traffic or telemetry is collected:

```text
[srtp] keyed=1 sealed=201 opened=202 early=4 forged=0 spent=0 stray=0 long=0 full=0
```

| Field | Counts |
| --- | --- |
| `keyed` | 1 while there are session keys |
| `sealed`, `opened` | Packets encrypted and sent, and packets decrypted |
| `early` | Packets dropped because there was no peer or no keys |
| `forged` | Packets whose tag did not verify, or that the vault refused |
| `spent` | Packets whose index was already used, or whose source had no place |
| `stray` | Datagrams from another sender, or of no known protocol |
| `long` | Packets too long once sealed, or that the vault had no time for |
| `full` | Packets dropped because the receiving module's channel was full |

A session that is refused or ended is logged with the reason.

## Not implemented

- DTLS 1.2. Fluxor's `tls` speaks DTLS 1.3 only, so a peer limited to 1.2 cannot
  connect.
- Keys in the SDP (SDES, RFC 4568), other protection profiles, and MKI.
- ICE. STUN packets on the port are dropped, so a browser needs an ICE agent
  between it and this module.
- IPv6.
- More than one peer.

Source: `modules/foundation/srtp/mod.rs`, `modules/common/srtp_core.rs`.

## Related documentation

- [realtime.md](../../../docs/architecture/realtime.md): the wiring, and the
  shared port.
- [`sip`](../sip/README.md#secured-calls): how a secured call is negotiated.
- [`rtp`](../rtp/README.md) and [`rtcp`](../rtcp/README.md): the media and the
  reports protected here.
