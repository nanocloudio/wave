# `srtp` — SRTP and SRTCP for one peer, keyed by DTLS

Encrypts and authenticates the media `rtp` and `rtcp` send, and opens what the
peer sends (RFC 3711, RFC 7714), under keys a DTLS handshake agreed (RFC 5764).
RTP, RTCP and DTLS share one UDP port, which this module binds:

```text
                ┌── media_in/out ─── rtp
  net ── srtp ──┼── rtcp_in/out ──── rtcp
                ├── dtls_in/out ──── tls   its datagrams
                └── session_in/out ─ tls   its sessions

  srtp.identity ──► sip.identity_in    the certificate this end shows
  sip.srtp_ctrl ──► srtp.peer          who the peer is, and the one it shows
```

Toward `rtp`, `rtcp` and `tls` it is the network: they bind and send as they
would there, and need no setting to stand on it.

## Who does what

| | |
| --- | --- |
| Fluxor's `tls` | The handshake, the profile, and the peer's certificate held to the fingerprint this module names |
| Fluxor's `key_vault` | Holds the exported secret and the four session keys made of it; seals and opens packets |
| `srtp` | The packet format: what is encrypted and what only authenticated, the nonce and index of each packet, the replay windows, which keys are in use |
| `sip` | Tells the peer our fingerprint and this module the peer's |

No key passes through this module. It names keys by handle.

## What holds, however the graph is wired

- **Nothing in the clear.** Without keys, media is dropped and counted, in both
  directions.
- **Only the peer is heard.** Datagrams from another address reach nobody, `tls`
  included. Media goes to the peer's address whatever address a send names.
- **No keys with a stranger.** The peer's certificate must match its fingerprint
  before a secret is taken. Only a `tls` with `peer_auth: signalled` compares the
  two, and with another setting `tls` does not say that it did not. So this
  module asks for the secret 20 ms before it confirms the peer. An answer in that
  time shows that nothing is being held back, and the session is ended.
- **No packet twice.** Each is taken once, and only after its tag verified; what
  did not verify changes nothing. On the way out no index is used twice under
  one key: a sender that starts its sequence numbers over has its packets
  refused until there is a new session.

A fingerprint is worth what brought it. Over SIP in the clear, whoever can change
the signalling can change the fingerprint.

## Ports

| Port | Idx | Direction | Wire to |
| --- | --- | --- | --- |
| `net_in`, `net_out` | 0 | input, output | The network |
| `media_in`, `media_out` | 1 | input, output | `rtp.net_out`, `rtp.net_in`; several `rtp` may share them |
| `rtcp_in`, `rtcp_out` | 2 | input, output | `rtcp.net_out`, `rtcp.net_in` |
| `dtls_in`, `dtls_out` | 3 | input, output | `tls.cipher_out`, `tls.cipher_in` |
| `session_in`, `session_out` | 4 | input, output | `tls.clear_out`, `tls.clear_in` |
| `identity` | 5 | output | `sip.identity_in`: `SrtpIdentity` records |
| `peer` | — | ctrl_input | `sip.srtp_ctrl`: `SrtpPeer` records |

The records are in `modules/common/srtp_wire.rs`. A graph without `tls` on its
four ports does not start.

## Parameters

| Id | Name | Default | Meaning |
| --- | --- | --- | --- |
| 1 | `local_port` | 5004 | The UDP port. The one the SDP names: `sip.rtp_port` |
| 2 | `authority` | (none) | The peer's media address as `host[:port]`, a v4 literal, for a graph without signalling |
| 3 | `fingerprint` | (none) | Its certificate: `sha-256 AA:BB:…`, as an `a=fingerprint:` line has it. Needed with `authority` |
| 4 | `setup` | `passive` | `active` starts the handshake, `passive` waits for it. For `authority` |

Without `peer` wired, `authority` and `fingerprint` are required.

## The modules around it

`examples/linux/wave_sip_srtp.yaml` is a whole graph.

- **`tls`**: `transport: 1`, `mode: 1`, `verify_peer: 1`, `peer_auth: signalled`,
  `srtp_profiles` with at least one of `aes128_cm_sha1_80`, `aead_aes_128_gcm`
  and `aead_aes_256_gcm`, `dtls_idle_ms: 0`, a certificate, and no `authority`.
  One instance both starts and awaits handshakes. The end that waits chooses the
  profile.
- **`key_vault`**: `packet_keys: 4` keeps the session keys expanded between
  packets. `slots: 16` leaves room for a new session's keys beside the old one's.
- **`rtcp`**: it sends to the peer whatever its `authority` says, but hears only
  the address `authority` names. With one port for everything that is the peer's
  *media* address. Where that is not known beforehand, reports go out and the
  peer's are not read.
- **`rtp`**: no `turn_relay`. It would wrap packets for the relay before they get
  here, and what gets here is then no RTP and is dropped.
- **On rp2350** a packet may take half the step's deadline in the vault, so one
  goes per step. If the log says `raise step_deadline_us`, do.

## Sessions

A peer that starts over is keyed beside the session in use, whose keys serve
until the new ones are there. The end that starts the handshake starts it again
when it fails or its session ends: after 250 ms, doubling to 8 s. The end of the
call, or another peer, takes the keys along.

## Observability

One line at most every 5 s, while there is traffic or telemetry is collected:

```text
[srtp] keyed=1 sealed=201 opened=202 early=4 forged=0 spent=0 stray=0 long=0 full=0
```

| | |
| --- | --- |
| `early` | There was no peer, or no keys yet |
| `forged` | The tag did not verify, or the vault refused |
| `spent` | Its index was used, or there was no place for its source (8 a direction) |
| `stray` | Another sender, or no packet of these protocols |
| `long` | Too long once sealed, or the vault had no time |
| `full` | The module it was for had no room |

## Not implemented

DTLS 1.2: `tls` speaks 1.3 only. Browsers do too; many PBXs and desk phones do
not. Keys in the SDP (SDES, RFC 4568), other profiles, MKI, IPv6 and ICE. A
browser therefore needs an ICE agent between the network and this module, or in
front of it.

## Evidence

- `tests/harness/tests/srtp_core.rs`: packets and keys byte for byte as RFC 3711,
  RFC 7714 and libsrtp have them.
- `tests/harness/tests/srtp.rs`: this module against the network, `tls` and the
  vault, and against itself at the other end.
- `tools/e2e/srtp.sh`: calls from Chromium and Firefox through SIP, under every
  profile and in both DTLS roles, with sound and reports both ways; and one whose
  certificate is not the one its SDP named, which gets no keys.

It has not run on silicon.
