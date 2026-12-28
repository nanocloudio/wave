# What Wave is

Wave is a set of Fluxor modules that speak application protocols: HTTP and
WebSocket, S3, SMTP and mail, SIP and RTP, and STUN. This document says what
belongs in Wave and what does not, how its modules sit between an application
and Fluxor's transports, and what every module has to guarantee.

<p align="center">
  <img src="../diagrams/model.svg"
       alt="One Fluxor graph in three layers. Applications decide what a request, message or call means. Wave speaks the protocols: HTTP, gRPC and WebSocket for the web, S3 for object storage, SMTP and MIME for mail, SIP, RTP, RTCP and SRTP for realtime, and STUN for traversal. Fluxor provides TCP and UDP, TLS and DTLS, QUIC, key custody and storage. Browsers, phones, mail servers and object stores reach the graph over the network."
       width="920">
</p>

## Mechanism, not meaning

Wave owns the mechanics of a protocol: parsing and writing its messages,
framing, header compression, connection and transaction state, and the
protocol's own acknowledgements, retries, closes and errors. An application
module owns what a message means. `http` can say that a request is well formed
and which route it matched; it does not know whether the caller may make it.

That division lets different systems share one implementation of a protocol.
Nanocloud serves the Kubernetes API with the same `http` module that Zedex uses
to reach a browser over WebSocket, and neither depends on the other.

Where a protocol makes the line hard to see, it runs as follows:

| Protocol | Wave's part | Left to others |
|---|---|---|
| S3 | names, signatures, listings and multipart uploads | whether a key may touch a bucket, which the storage provider decides |
| Mail | the addresses, identifiers and MIME parts a message states | which conversation the message belongs to |
| SIP | the messages and the transaction of one call | which calls to place, take or refuse |
| SRTP | what of a packet is encrypted, its index and nonce, replay windows | the handshake, the keys and the cipher, which are Fluxor's |
| STUN | encoding a Binding request, retransmitting it, matching the answer | whether to ask, whom, and what the address is used for |

## Modules

Each module is built, signed and loaded on its own, so a graph carries only
what it names. The modules fall into five families.

| Family | Module | Role |
|---|---|---|
| Web | [`http`](../../modules/foundation/http/README.md) | HTTP/1.1, HTTP/2 and HTTP/3 server and client, and the WebSocket upgrade |
| Web | [`websocket`](../../modules/foundation/websocket/README.md) | WebSocket client over HTTP/1.1 |
| Web | [`ws_stream`](../../modules/foundation/ws_stream/README.md) | adapter: one WebSocket as a byte stream |
| Web | [`ws_net`](../../modules/foundation/ws_net/README.md) | adapter: WebSockets as transport connections |
| Object storage | [`s3`](../../modules/foundation/s3/README.md) | S3 client |
| Object storage | [`s3_serve`](../../modules/foundation/s3_serve/README.md) | S3 server over a storage provider |
| Mail | [`smtp`](../../modules/foundation/smtp/README.md) | mail submission client |
| Mail | [`mail`](../../modules/foundation/mail/README.md) | parser for inbound messages |
| Realtime | [`sip`](../../modules/foundation/sip/README.md) | signalling for two-party voice calls |
| Realtime | [`rtp`](../../modules/foundation/rtp/README.md) | one media stream, sent and received |
| Realtime | [`rtcp`](../../modules/foundation/rtcp/README.md) | reports on that stream |
| Realtime | [`srtp`](../../modules/foundation/srtp/README.md) | encryption for media and reports |
| Realtime | [`jitter`](../../modules/foundation/jitter/README.md) | adapter: received packets into ordered media |
| Traversal | [`stun`](../../modules/foundation/stun/README.md) | STUN Binding server and client |

A role in one direction does not imply the other: there is an SMTP client and
no SMTP server. Each module's README states the RFCs it follows and what it
leaves out.

Under the modules is a set of cores in
[`modules/common/`](../../modules/common/README.md): plain functions over bytes,
with no input or output of their own, compiled into every module that uses them.
Some have no module. `turn_core` encodes TURN messages and `sframe_core` frames
SFrame media; neither makes Wave a TURN server or an SFrame implementation.

## Composition

Some capabilities are a way of wiring modules together and have no module of
their own.

**TLS** is Fluxor's `tls` module, wired between the network and a Wave module.
Both of its sides speak `net_proto`, so the Wave module is the same with or
without it. **HTTP/3** has the same shape with Fluxor's `quic` module, which
hands `http` streams under the `mux` contract in place of connections. The `http`
instance is set to `h3: 1`, and `quic` must offer an HTTP/3 ALPN.
[The HTTP server](http-server.md#http3) describes what changes.

<p align="center">
  <img src="../diagrams/transports.svg"
       alt="Three rows. For http, Fluxor's TCP and Wave's HTTP exchange plaintext directly. For https, Fluxor's TLS stands between them. For HTTP/3, Fluxor's QUIC stands between them, with UDP datagrams on one side and streams on the other."
       width="920">
</p>

```yaml
# https://
- { from: linux_net.net_out, to: tls.cipher_in }
- { from: tls.cipher_out,    to: linux_net.net_in }
- { from: tls.clear_out,     to: http.net_in }
- { from: http.net_out,      to: tls.clear_in }
```

```yaml
# HTTP/3
- { from: linux_net.net_out, to: quic.net_in }
- { from: quic.net_out,      to: linux_net.net_in }
- { from: quic.app_out,      to: http.net_in }
- { from: http.net_out,      to: quic.app_in }
```

**gRPC** is the HTTP/2 client with `grpc: 1`, which sets the content type and
`te: trailers` and reports the `grpc-status` trailer. Services, methods and
message schemas stay with the application.

**An application** is any module that answers `http`'s exchange records.
[HTTP applications](http-applications.md) describes that contract.

## Who owns what

| Project | Owns |
|---|---|
| Fluxor | the module ABI, scheduling, channels and content types; TCP, UDP and DNS; TLS, DTLS and QUIC; cryptography and key custody |
| Wave | application protocols on the wire, and the bounded state they need |
| Quantum | MQTT, AMQP and Kafka: topics, queues, sessions and delivery |
| Lattice | database and key-value protocols, and their consistency |
| Conclave | conversations, participants, and what a call or message is for |
| Grove | media topology, clocks, mixing and adaptation |
| Spectra | audio, image and video codecs |

Wave adds no contract of its own beside Fluxor's. Its modules exchange Fluxor's
content types, and where one needs a record layout Fluxor does not define, the
record travels on Fluxor's byte-stream type and is listed in
[Protocol surfaces](protocol-surfaces.md).

## What may be added

A protocol belongs in Wave when all of these hold:

1. It runs above a Fluxor transport.
2. Its mechanics are separable from application policy and from durable state.
3. It has parsing, framing or transaction behaviour worth reusing, beyond one
   application's request handling.
4. More than one application or composition needs it.
5. No sibling project already owns state that its wire behaviour depends on.
6. It can be checked against published vectors, and against an independent
   implementation where there is one.
7. Its memory, connections, work per step, timers and failures can be bounded
   and stated for each target.
8. It needs no transport, scheduler, security provider or content type of its
   own.

Being described by an RFC, or travelling over HTTP, is not enough. REST and
GraphQL interfaces, webhooks, registries and identity providers are
applications of `http`.

## What every module guarantees

- **Bounds.** Connections, streams, header sizes, bodies and work per step each
  have a ceiling. Bodies are streamed under credit rather than held whole. The
  [limit register](limit-register.md) lists the ceilings and what happens past
  each one.
- **Bounded failure.** Malformed input ends in a protocol error. It never
  panics, crosses into another connection, or silently drops application data.
  On a board there is nothing above the module to catch a panic.
- **Backpressure.** A module that cannot pass data on stops reading, and the
  transport slows the sender.
- **No implied trust.** A connection is not an identity. Where `tls` verifies a
  peer, the identity arrives on a port of its own, and the decision it supports
  is the application's.
- **Declared timing.** Each manifest states whether the module depends on real
  time.

## Targets

A module runs on the targets its manifest names. rp2040 and rp2350 are
microcontrollers, bcm2712 is the Raspberry Pi 5 with no operating system, and
`linux` is a hosted process that loads the bcm2712 build, since both are
aarch64.

| Module | rp2040 | rp2350 | bcm2712 | linux | wasm |
|---|---|---|---|---|---|
| `http` | yes | yes | yes | yes | |
| `ws_stream` | yes | yes | yes | yes | yes |
| `ws_net` | | yes | yes | yes | yes |
| `sip`, `rtp`, `rtcp`, `srtp`, `jitter` | | yes | yes | yes | |
| `stun` | | yes | yes | | |
| `websocket`, `smtp`, `s3`, `s3_serve` | | | yes | yes | |
| `mail` | | | yes | | |

`http` is built in several variants, so that a small target pays for the
protocol versions it serves and no others. Its
[README](../../modules/foundation/http/README.md) lists them.

A module is loaded as one flat image at an address chosen at load time, and
nothing in the image is relocated. No address may therefore be stored in a
module's data; the build refuses one that does.

## Related documentation

- [Protocol surfaces](protocol-surfaces.md): the content types and records on
  each port
- [The HTTP server](http-server.md): how one instance serves many connections
- [Realtime media](realtime.md): the modules that make up a call
- [Running Wave](../guides/running.md): a first graph on Linux
