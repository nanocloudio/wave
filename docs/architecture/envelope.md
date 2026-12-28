# Connection envelope

This document gives the number of connections each target can carry, layer by
layer, and the time limits that close a connection which stops talking. The
tables are generated from the constants the modules are compiled with, by
`tools/ci/envelope_table.sh --write`. Change a constant and run it again
rather than editing this file.

A connection passes through every layer on its path, so the smallest ceiling
applies. For HTTPS that is usually `tls`. An instance has room for
8 sessions on aarch64 and 1 on rp2350 unless its graph sets `sessions`, up to
the ceiling in the table. Each session takes module heap: about 94 KiB on
aarch64 and 41 KiB on rp2350. An rp2350 listener therefore serves
4 connections without TLS, and with it 1, or 2 with `sessions: 2`.

## Connections by target

| Layer | Constant | aarch64 (bcm2712, linux) | rp2350 | Set by | Past the ceiling |
|---|---|---|---|---|---|
| TCP connections | `ip::MAX_TCP_CONNS` | 65536 | 8 | Fluxor profile | the SYN goes unanswered |
| TLS sessions | `tls::MAX_SESSIONS` | 512 | 2 | Fluxor profile | the connection is closed, and `tls` logs `no session slot` |
| HTTP slots | `http::MAX_CONCURRENT_CONNS` | 256 | 4 | Wave, from the Fluxor profile; rp2040 has 2 | the longest idle connection is closed, or else the new one (`conns_refused_slots`) |
| HTTP connections with buffers | `http::ARENA_WORKING_SET_CONNS` | 256 | 4 | Wave, from the Fluxor profile; as many as the slots on a board | the new connection is closed (`conns_refused_arena`) |
| HTTP receive buffer, in bytes | `http::RECV_BUF_SIZE` | 8192 | 2048 | Fluxor profile | the rest waits in the channel (`demux_stalls`) |
| HTTP/2 streams on a connection | `h2::MAX_STREAMS` | 16 | 16 | Wave | `REFUSED_STREAM` (`h2_streams_refused`) |
| QUIC connections | `quic::MAX_CONNS` | 64 | 2 | Fluxor profile | `CONNECTION_REFUSED`, without state |
| HTTP/3 sessions | `MAX_H3_SESSIONS` | 8 | 2 | Wave | the session is closed with `H3_REQUEST_REJECTED` |
| HTTP/3 request streams, all sessions | `MAX_H3_STREAMS` | 16 | 4 | Wave | the stream is refused with `H3_REQUEST_REJECTED` |
| HTTP/3 unidirectional streams from the peer, each session | `MAX_PEER_UNI` | 4 | 4 | Wave | `H3_STREAM_CREATION_ERROR` |

## Time limits

These are parameters of `http`, in milliseconds. A value of 0 turns a limit off.

| Waiting for | Parameter | Default |
|---|---|---|
| a complete request head | `header_timeout_ms` | 10000 |
| the next request on an open connection | `keepalive_idle_ms` | 60000 |
| the same, once three quarters of the slots are taken | `pressure_idle_ms` | 2000 |
| progress on a request or response | `stall_ms` | 15000 |
| a WebSocket frame | `ws_idle_ms` | 0 |

The [module's README](../../modules/foundation/http/README.md#connection-lifetime)
describes how each one ends a connection, and its counter.

## Related documentation

- [Limit register](limit-register.md): the ceilings Wave sets, and the reason for each
- [The HTTP server](http-server.md): how connections share one instance
