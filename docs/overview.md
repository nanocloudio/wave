# Wave documentation

Wave is a set of Fluxor modules that speak application protocols: HTTP and
WebSocket, S3, SMTP and mail, SIP and RTP, and STUN. The [README](../README.md)
introduces it and gives a quick start.

## Start here

- [guides/running.md](guides/running.md): build the modules and serve HTTP from
  a Linux machine
- [architecture/model.md](architecture/model.md): what Wave is, its modules, and
  how they sit between an application and a transport

## Architecture

How Wave works.

- [architecture/model.md](architecture/model.md): mechanism and meaning, the
  module families, composition with TLS and QUIC, what may be added, and what
  every module guarantees
- [architecture/http-server.md](architecture/http-server.md): how one `http`
  instance serves many connections over a shared channel, and what differs over
  HTTP/3
- [architecture/http-applications.md](architecture/http-applications.md): the
  records by which another module answers requests and WebSockets
- [architecture/session-continuity.md](architecture/session-continuity.md):
  replacing the module behind a WebSocket while the connection stays open
- [architecture/realtime.md](architecture/realtime.md): how `sip`, `rtp`,
  `rtcp`, `srtp` and `jitter` make a call, in the clear and protected

Reference tables:

- [architecture/protocol-surfaces.md](architecture/protocol-surfaces.md): the
  content type of every port, and the records on byte ports
- [architecture/envelope.md](architecture/envelope.md): how many connections
  each layer carries on each target, and the time limits
- [architecture/limit-register.md](architecture/limit-register.md): every
  ceiling Wave sets, its reason, and what happens past it

## Guides

- [guides/running.md](guides/running.md): a first graph on Linux, from build to
  smoke check

## Modules

Each module's README defines its ports, parameters, records, timing and limits.

- **Web:** [`http`](../modules/foundation/http/README.md),
  [`websocket`](../modules/foundation/websocket/README.md),
  [`ws_stream`](../modules/foundation/ws_stream/README.md),
  [`ws_net`](../modules/foundation/ws_net/README.md)
- **Object storage:** [`s3`](../modules/foundation/s3/README.md),
  [`s3_serve`](../modules/foundation/s3_serve/README.md)
- **Mail:** [`smtp`](../modules/foundation/smtp/README.md),
  [`mail`](../modules/foundation/mail/README.md)
- **Realtime:** [`sip`](../modules/foundation/sip/README.md),
  [`rtp`](../modules/foundation/rtp/README.md),
  [`rtcp`](../modules/foundation/rtcp/README.md),
  [`srtp`](../modules/foundation/srtp/README.md),
  [`jitter`](../modules/foundation/jitter/README.md)
- **Traversal:** [`stun`](../modules/foundation/stun/README.md)
- **Shared cores:** [`modules/common`](../modules/common/README.md)
