# Shared cores

Protocol logic shared by Wave's modules, or kept apart from a module's I/O.
These files are not modules and produce no artefact: each module that needs one
compiles it into its own image with `include!` or `#[path]`.

A core performs no I/O, allocates nothing and carries no inner attributes, so it
can be mounted anywhere in a crate. The mounting module supplies the names a
core expects in scope and owns its timers, buffers and ports.

SHA-1, SHA-256, Base64 and Ed25519 come from the Fluxor SDK
(`fluxor_sdk::crypto`) and are not repeated here.

## Web

| File | Owns | Mounted by |
| --- | --- | --- |
| `http_route_key.rs` | The key that identifies an `http` route | `http` |
| `huffman_core.rs` | The Huffman code shared by HPACK and QPACK | `http` |
| `h3_datagram.rs` | HTTP datagram framing for HTTP/3 | `http` |
| `ws_frame_core.rs` | WebSocket frame headers and masking | `http`, `websocket` |
| `ws_core.rs` | The client upgrade, its verification and the client's connection states | `websocket` |
| `utf8_core.rs` | Incremental UTF-8 validation | `websocket` |
| `ws_admit.rs` | WebSocket connection events and admission records | `http`, `ws_net` |
| `ws_session_worker.rs` | The worker side of a WebSocket session handed over by `http` | Modules that take over a session from `http` |

## Object storage

| File | Owns | Mounted by |
| --- | --- | --- |
| `sigv4_core.rs` | AWS Signature Version 4, signing and verification | `s3`, `s3_serve` |
| `s3_core.rs` | The client's signed request head, chunked upload framing and response parsing | `s3` |
| `s3_serve_core.rs` | The server's operations, object names, errors, XML, ranges, credentials and part lists | `s3_serve` |

## Mail

| File | Owns | Mounted by |
| --- | --- | --- |
| `smtp_core.rs` | The submission conversation, reply parsing and dot-stuffing | `smtp` |
| `smtp_wire.rs` | The `SmtpResult` record | `smtp` |
| `rfc5322.rs` | Message header parsing, addresses and identifiers | `mail` |
| `mime.rs` | MIME types, multipart delimiters and transfer decoders | `mail` |
| `mail_wire.rs` | The records on the ports of `mail` | `mail` |

## Realtime

| File | Owns | Mounted by |
| --- | --- | --- |
| `sip_core.rs` | SIP message parsing and construction | `sip` |
| `sip_dialog.rs` | Dialog and transaction state | `sip` |
| `sip_wire.rs` | The records on the control ports of `sip` | `sip` |
| `webrtc_sdp.rs` | SDP offers and answers for WebRTC media | `sip` |
| `rtp_core.rs` | RTP header decoding | `rtp` |
| `rtp_payload.rs` | Payload formats for PCMU, PCMA, Opus, H.264 and VP8 | `jitter`, `rtp` |
| `rtp_wire.rs` | The receive records and the RTCP statistics records that `rtp` emits | `jitter`, `rtcp`, `rtp` |
| `rtp_route.rs` | The receive route table, by MID, payload type and SSRC | `rtp` |
| `rtp_pacer.rs` | Send pacing and clock drift | `rtp` |
| `rtp_congestion.rs` | The target bitrate, from loss and round-trip time | `rtp` |
| `rtp_sync.rs` | The map from RTP timestamps to wall-clock time | `rtp` |
| `hex_core.rs` | Hexadecimal encoding and decoding | `rtp` |
| `jitter_core.rs` | The reordering buffer and its playout decisions | `jitter` |
| `rtcp_core.rs` | RTCP packets, reception statistics and the report interval | `rtcp` |
| `srtp_core.rs` | SRTP and SRTCP protection, key derivation and replay windows | `srtp` |
| `srtp_wire.rs` | The control records between `sip` and `srtp` | `sip`, `srtp` |
| `sframe_core.rs` | SFrame headers, nonces and the replay window (RFC 9605) | None |

## Traversal

| File | Owns | Mounted by |
| --- | --- | --- |
| `stun_core.rs` | STUN messages, integrity and fingerprint (RFC 8489) | `rtp`, `stun` |
| `stun_txn.rs` | Client retransmission, response matching and the result record | `stun` |
| `turn_core.rs` | TURN messages and ChannelData framing | `rtp` |
| `turn_media.rs` | RTP carried through a TURN relay | `rtp` |

## Connections

| File | Owns | Mounted by |
| --- | --- | --- |
| `dials.rs` | The account of outstanding dials, and of connections that open late | `http`, `s3`, `smtp`, `srtp`, `websocket` |
| `dg_authority.rs` | The `host[:port]` authority of a datagram peer | `rtcp`, `rtp`, `sip`, `srtp`, `stun` |

## Mount order

Some cores use names from others, which must be in scope first:

| Core | Needs |
| --- | --- |
| `ws_core.rs` | `ws_frame_core.rs`, and the SDK's SHA-1 and Base64 as `sha1` and `b64` |
| `sigv4_core.rs` | The SDK's `sha256` |
| `s3_core.rs`, `s3_serve_core.rs` | `sigv4_core.rs` |
| `turn_core.rs` | `stun_core.rs` |
| `turn_media.rs` | `stun_core.rs` and `turn_core.rs` |
| `ws_session_worker.rs` | The SDK's `session_handoff`, and its `session_ctrl` as `sc` |

## Related documentation

- [Architecture model](../../docs/architecture/model.md): the modules and what
  Wave owns.
- [Protocol surfaces](../../docs/architecture/protocol-surfaces.md): content
  types and Wave-local records by port.
