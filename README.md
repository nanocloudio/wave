# Wave

Wave is a set of modules that speak application protocols for Fluxor, the module
runtime and bare-metal kernel they run on. It covers HTTP/1.1, HTTP/2, HTTP/3 and
WebSocket, S3 as client and server, SMTP and mail parsing, SIP and RTP for calls,
and STUN. The same modules run in a Linux process, on a Raspberry Pi 5 with no
operating system, and, where they fit, on a microcontroller.

<p align="center">
  <img src="docs/diagrams/model.svg"
       alt="One Fluxor graph in three layers. Applications decide what a request, message or call means. Wave speaks the protocols: HTTP, gRPC and WebSocket for the web, S3 for object storage, SMTP and MIME for mail, SIP, RTP, RTCP and SRTP for realtime, and STUN for traversal. Fluxor provides TCP and UDP, TLS and DTLS, QUIC, key custody and storage. Browsers, phones, mail servers and object stores reach the graph over the network."
       width="920">
</p>

## The idea

A Fluxor system is a graph of modules joined by typed channels. Wave's modules
sit in the middle of such a graph, between the network and the application.

- **Mechanism, not meaning.** Wave parses, frames, retries and closes. What a
  request asks for, or whether a call should be taken, is decided by another
  module in the graph.
- **One implementation for every system.** Nanocloud, Zedex and others use the
  same `http` module without sharing anything else.
- **Security by composition.** Wave never ends TLS or holds a key. Fluxor's
  `tls`, `quic` and `key_vault` do, and are wired in where a graph needs them.
- **Bounds everywhere.** Every table, buffer and wait has a stated ceiling, and
  bodies are streamed under credit. A module that runs out of room refuses work
  and stays up.

[What Wave is](docs/architecture/model.md) explains each of these.

## The modules

| Module | What it does |
|---|---|
| [`http`](modules/foundation/http/README.md) | HTTP/1.1, HTTP/2 and HTTP/3 server and client; WebSocket server; gRPC calls over HTTP/2 |
| [`websocket`](modules/foundation/websocket/README.md) | WebSocket client over HTTP/1.1 |
| [`ws_stream`](modules/foundation/ws_stream/README.md), [`ws_net`](modules/foundation/ws_net/README.md) | a server's WebSockets as a byte stream, or as transport connections |
| [`s3`](modules/foundation/s3/README.md), [`s3_serve`](modules/foundation/s3_serve/README.md) | S3 client, and S3 server over a storage provider |
| [`smtp`](modules/foundation/smtp/README.md), [`mail`](modules/foundation/mail/README.md) | mail submission, and parsing of inbound messages |
| [`sip`](modules/foundation/sip/README.md) | signalling for two-party voice calls |
| [`rtp`](modules/foundation/rtp/README.md), [`rtcp`](modules/foundation/rtcp/README.md), [`jitter`](modules/foundation/jitter/README.md) | media, reports on it, and received packets put in order |
| [`srtp`](modules/foundation/srtp/README.md) | encryption for media and reports, keyed by DTLS |
| [`stun`](modules/foundation/stun/README.md) | STUN Binding, as server and client |

A graph loads only the modules it names, and `http` comes in variants so that a
small target carries only the protocol versions it serves.
[Targets](docs/architecture/model.md#targets) lists where each module runs.

## Quick start

Wave needs a Fluxor checkout beside it. Install the `fluxor` command and publish
Fluxor's modules to the local store once:

```bash
make -C ../fluxor install
make -C ../fluxor publish
```

Then build Wave's modules:

```bash
fluxor modules build --all
```

[Running Wave](docs/guides/running.md) continues from here and serves HTTP on a
Linux machine from a graph typed at the shell.

To take up a later Fluxor, publish it again, run `fluxor update` here and commit
`fluxor.lock`.

## Repository layout

| Path | Contents |
|---|---|
| `modules/foundation/` | the protocol modules, one directory each, with a manifest and a README |
| `modules/common/` | the [shared cores](modules/common/README.md): protocol logic over bytes, compiled into the modules that use it |
| `packaging/` | published compositions: `wave-s3`, an S3 server run as a service, and ready-made stacks |
| `tools/` | [repository scripts](tools/README.md) |
| `docs/` | the documentation |
| `fluxor.toml` | the project's name, dependencies and targets |

## Documentation

[`docs/overview.md`](docs/overview.md) indexes the documentation.

- [Running Wave](docs/guides/running.md): a first graph on Linux
- [What Wave is](docs/architecture/model.md): the modules, their boundary and
  their guarantees
- [The HTTP server](docs/architecture/http-server.md) and
  [HTTP applications](docs/architecture/http-applications.md)
- [Realtime media](docs/architecture/realtime.md): calls, in the clear and
  protected

## Licence

Apache-2.0
