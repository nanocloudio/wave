# `modules/common` — shared protocol cores

Pure, `no_std`, I/O-free cores mounted by Wave's `.fmod` modules. They are
domain-neutral by construction: no I/O, no allocation, and no knowledge of the
module that mounts them. Most are framing only. A core that keeps state keeps
it in the caller's storage and touches nothing else — `ws_session_worker` holds
one array of sessions and moves bytes between them, which is why it can be the
worker half of a handoff without owning a channel.

Each file carries no inner attributes and no test module, so the PIC module
build can `include!` it verbatim — every consumer compiles the same bytes. A
core with no module mount is a level-1 capability, tested through its own
direct fixture in `tests/harness` and never presented as a deployable role.

| Core | Owns | Mounted by |
| --- | --- | --- |
| `ws_frame_core` | RFC 6455 frame-header decode + validation | `websocket`, `http` (`wire::ws`) |
| `ws_core` | RFC 6455 upgrade request/verify and the masked frame codec | `websocket` |
| `ws_admit` | The server-side WS admission records (upgrade report, decision, events) | `http` (`ws_admit`, at its root), `ws_net` (the application side of the same ports) |
| `ws_session_worker` | The worker's half of session continuity for a `WsFrame` consumer: SessionCtrlV1 attach/drain/export/import/resume, the connection-to-session map, the delivery cursors, export gated on a message boundary | `ws_echo_worker` (fixture); a product worker outside Wave mounts it the same way |
| `huffman_core` | RFC 7541 Appendix B Huffman code + decoder, as a canonical code: the number of codes of each length, and the symbols in order. RFC 9204 §4.1.2 specifies the SAME code for QPACK, so h2 and h3 share one transcription | `http` (`huffman`, at its root; `wire::hpack`, `wire::qpack`) |
| `h3_datagram` | The RFC 9297 HTTP/3 DATAGRAM context-id prefix, and a bounded capsule envelope (session, context id, payload) | `http` (`h3_datagram`, at its root; the envelope is exercised by its direct fixture) |
| `sip_core` | RFC 3261 PCMU-dialog message formatters + response/SDP parsers | `sip` |
| `sip_dialog` | Bounded UAC/UAS dialog transaction machine — protocol-fact transitions | `sip` |
| `sip_wire` | The `command_in` / `event_out` record layouts for driving a call | `sip` |
| `jitter_core` | Bounded RTP reorder window + loss-concealing playout | `jitter` |
| `rtp_core` | RFC 3550 header decode — fixed header, CSRC list, §5.3.1 extension, §5.1 padding — and therefore which bytes of a packet are payload | `rtp`, `sip` |
| `smtp_core` | RFC 5321 reply-line parsing, dot-stuffed command builders, lockstep submission phase machine | `smtp` |
| `smtp_wire` | The `SmtpResult` layout an answer's body carries, and the outcome classification | `smtp` |
| `rfc5322` | RFC 5322 header-block parsing: addresses, identifiers, date, subject | `mail` |
| `mime` | MIME structure walking: multipart boundaries, part headers, encodings | `mail` |
| `mail_wire` | The inbound-message span and facts/body record layouts | `mail` |
| `hex_core` | ASCII hex, for byte-valued module parameters and bounded evidence lines | `websocket`, `smtp`, `rtp` |
| `sigv4_core` | AWS SigV4 signing and verification | `s3`, `s3_serve` |
| `s3_serve_core` | S3 server mechanics: operation classification, the bucket/key → `storage.object` naming contract, error codes and documents, ranges, `aws-chunked` decoding, the credentials file, listing tokens, `CompleteMultipartUpload` part lists | `s3_serve` |
| `s3_core` | S3 client mechanics over HTTP/1.1 on top of `sigv4_core`: the signed request head, `aws-chunked` body framing, response head and body framing (`Content-Length`, chunked, close) | `s3` |
| `stun_core` | RFC 5389 message mechanics: header, attribute walk, MESSAGE-INTEGRITY, FINGERPRINT, long-term credential key. RFC 5769-pinned | `stun` |
| `turn_core` | TURN's relay extension to STUN: allocate/refresh/permission/channel methods, relay attributes, ChannelData framing | — (direct fixture only; no module presents relay mechanics it does not have) |
| `sframe_core` | RFC 9605 SFrame framing: clear header, sealed payload boundary, what a cipher must authenticate. All 289 published header vectors. Framing, not encryption | — (direct fixture only) |
| `webrtc_sdp` | The SDP attributes that make a description a WebRTC one: ICE credentials, candidates, DTLS fingerprint. Facts, not a WebRTC stack | `sip` (secured offers and answers) |
| `srtp_core` | SRTP and SRTCP packet mechanics: the clear part of a packet, its index and nonce, the replay windows, the derivation parts of the session keys, and telling DTLS, RTP and RTCP apart on one port. Names keys, holds none. RFC 3711 and RFC 7714 pinned | `srtp` |
| `srtp_wire` | The records between a call's signalling and the module that protects its media, and certificate fingerprints as text | `srtp`, `sip` |
| `dials` | A module's dials: the id of each, which answer is whose, how many have none yet and when a lost one is written off, and the connections that opened too late and are still to be closed | `http` (`dials`, at its root: the proxy and the client), `smtp`, `s3`, `websocket`, `ws_net`, `srtp` |
| `http_route_key` | The canonical `(host, port, path)` an HTTP request names — host lowercased, trailing dot and default port removed, IPv6 literal validated, path dot-segment- and percent-encoding-normalised — and the refusals: two authorities that disagree, an oversize host or path, a non-ASCII host. Plus the domain-separated digest input a load balancer hashes. Parsing, not placement | `http` (`route_key`, at its root: the h1 `Host` walk, the h2/h3 `:authority`/`host` agreement, the dynamic-route host spelling); the key and digest are consumed by a load balancer (direct fixture here) |

SHA-1 (`Sec-WebSocket-Accept`) and Base64 (the key nonce and accept proof) are
**Fluxor SDK-owned**, imported from the linked `fluxor_sdk` crate
(`fluxor_sdk::crypto::{sha1, b64}`). Wave does not carry its own copy.

Mount order matters where cores call each other: `ws_core` needs `sha1` and
`b64_encode` in scope, so the SDK crypto is imported before it is `include!`d.
`ws_session_worker` needs the SDK's `fluxor_sdk::cores::session_handoff`
(the chunk walk and the cursors) in scope before it, and the `session_ctrl` contract reachable as `sc`.
`sigv4_core` needs the SDK's `sha256` and `Sha256` in scope, and `s3_core` needs
`sigv4_core`, so `s3` imports the SDK's SHA-256, then mounts `sigv4_core`, then `s3_core`;
`s3_serve` imports the SDK's SHA-256, then mounts `sigv4_core`, then `s3_serve_core`.
