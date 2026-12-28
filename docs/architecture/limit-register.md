# Limit register

This document lists the ceilings Wave sets: the value of each, why it is that
value, and what happens past it. A ceiling set by a protocol's own field widths
is not listed, nor is one that Fluxor sets, which the
[connection envelope](envelope.md) covers.

The register is complete for the source files named in the
[block at the end](#the-checked-list). Fluxor's build check compares that block
with the source, and fails on a value that differs or a ceiling that is missing.
Naming a new file there means listing every ceiling in it.

## HTTP/2

| Ceiling | Value | Past it |
|---|---|---|
| `MAX_STREAMS` | 16 | the stream is refused with `REFUSED_STREAM`; a larger `h2_max_streams` is refused at construction |
| `STREAM_RECV_WINDOW` | `RECV_BUF_SIZE` less a frame header | the client may not send more until the window is refilled |

Sixteen streams let a client hold several watches open on one connection and
still make calls. The streams of every connection are part of the memory the
module reserves, so `h2_max_streams` can lower the figure and cannot raise it. A
client past the limit is told to retry and is not queued.

No DATA frame is longer than the window, so none outgrows the receive buffer.

## HTTP/3

| Ceiling | aarch64 | elsewhere | Past it |
|---|---|---|---|
| `MAX_H3_SESSIONS` | 8 | 2 | the session is closed with `H3_REQUEST_REJECTED` |
| `MAX_H3_STREAMS` | 16 | 4 | the stream is refused with `H3_REQUEST_REJECTED` |
| `MAX_PEER_UNI` | 4 | 4 | `H3_STREAM_CREATION_ERROR` |

The stream table is shared by all sessions. HTTP/3 defines three unidirectional
streams for each peer, and the fourth place leaves room for a reserved type,
which must be tolerated.

| Ceiling | Value | Past it |
|---|---|---|
| `H3_WS_FRAME_MAX` | `RECV_BUF_SIZE` | the tunnel closes with 1009 |
| `TUNNEL_FRAME_MAX` | `H3_SEND_BUF` less 24 bytes of headers | the frame is split |

A WebSocket frame from a client may be as long over HTTP/3 as over HTTP/1.1. A
frame to a client leaves in one send buffer with its headers.

## Application records

| Ceiling | Value | Past it |
|---|---|---|
| `MAX_FWD_HEADERS` | 4096 | 431; the application does not see the request |
| `MAX_TARGET` in `app.rs` | 2048 | 431 |
| `MAX_H3_FIELDS` | `MAX_FWD_HEADERS`, or 0 without application routes | 431 |
| `MAX_EXCHANGES` in `app.rs` | one for each connection, HTTP/2 stream and HTTP/3 stream | 503 |
| `RESP_WINDOW` | four records on aarch64, one elsewhere | the application waits for credit |
| `QUEUE_LIMIT` | `RESP_WINDOW` and two records | the exchange is aborted and counted in `app_violations` |

A record is at most 8192 bytes, which Fluxor's exchange contract sets, and a
request head must fit in one. `MAX_EXCHANGES` is the number of requests that can
be open at the transport, so an exchange is refused only when its stream could
not exist either. An application that keeps to its credit never reaches
`QUEUE_LIMIT`.

## Request names

| Ceiling | Value | Past it |
|---|---|---|
| `MAX_ROUTE_HOST` | 255 | the request is refused as malformed and counted in `requests_host_refused` |
| `MAX_ROUTE_PATH` | 2048 | the same |

These bound the host and path a request is matched by. The first is the longest
DNS name and the second the longest target an application receives. A longer name
has no key at all, since a shortened one would be the key of another request.

## Request bodies

| Ceiling | Value | Past it |
|---|---|---|
| `DEFAULT_MAX_BODY` | 64 KiB | 413, for a route that sets no ceiling of its own |
| `MAX_BODY_KIB_CEILING` | `1 << 30` KiB | construction is refused |
| `H3_RX_HOLD` | 256 KiB | the client is given no more credit |

Bodies are streamed, so a route's ceiling limits what it accepts and not what
the module holds. `route_N_max_body_kib` sets it, up to 1 TiB. `H3_RX_HOLD` is
the most of one HTTP/3 request body that waits for its application.

## Request signatures

| Ceiling | Value | Past it |
|---|---|---|
| `SV4_SKEW_MAX` | 900 s | `RequestTimeTooSkewed` |
| `SV4_EXPIRES_MAX` | 7 days | `AuthorizationQueryParametersError` |
| `SV4_QUERY_PARAMS_MAX` | 64 | `InvalidArgument` from the server, 400 from the client |
| `SV4_SIGNED_HEADERS_MAX` | 32 | `InvalidArgument` |

The first two are S3's own limits. The counts bound the memory in which a
request is put into canonical form, and are above what S3 clients send.

## S3 server

| Ceiling | Value | Past it |
|---|---|---|
| `OBJECT_CEILING_MIB` | 5 TiB | a larger `max_object_mib` is refused at construction |
| `PART_SIZE_MAX` | 5 GiB | `EntityTooLarge` |
| `S3_PART_NUMBER_MAX` | 10000 | `InvalidArgument` |
| `S3_BUCKET_MAX` | 63 | `InvalidBucketName` |
| `NAME_MAX` | `STORAGE_KEY_MAX` | `KeyTooLongError` |
| `CT_MAX` in `s3_serve` | 128 | `InvalidArgument` |
| `READ_RANGE_MAX` | 64 | the range is ignored and the whole object is sent |
| `READ_COND_MAX` | 200 | `InvalidArgument` |
| `S3_CHUNK_LINE_MAX` | `16 + 17 + 64 + 2` | `IncompleteBody` |
| `MAX_EXCHANGES` in `s3_serve` | 32 | 503 `SlowDown`; also the most `work_areas` may be |
| `MAX_UPLOADS` | 64 | 503 `SlowDown` |
| `UPLOAD_TTL_S` | 24 h | the upload is deleted |
| `BODY_WINDOW` | 64 KiB | the client waits for credit |
| `STASH_CAP` | `BODY_WINDOW` | no credit is given while the storage provider refuses data |
| `LIST_RENDER_CAP` | `(LIST_PAGE_BUF - LIST_DOC_RESERVE) / LIST_EXPANSION` | the listing continues on another page |
| `HEAD_META_MAX` | 1024 | the response head is not written |
| `ETAG_MAX` | 32 | `InternalError`; for a listed part, `InvalidPart` |
| `OBJECT_VOLUME_MAX` | 64 | construction is refused |
| `MAX_CREDENTIALS` | 16 | the server answers every request 503 |
| `CREDS_FILE_MAX` | 16 KiB | the same |
| `S3_ACCESS_KEY_MAX` | 128 | the same |
| `S3_SECRET_MAX` | 128 | the same |
| `S3_PEER_MAX` | 128 | the same |

The sizes of objects and parts are S3's. A key is limited by the
[storage name](../../modules/foundation/s3_serve/README.md#object-names) it
becomes.

A client past the exchange or upload table is told to slow down. A listing or a
completed upload also needs one of the `work_areas`, 4 by default, and waits for
one. The heap is sized from these numbers, so the tables fill before memory runs
out.

`LIST_RENDER_CAP` is the most entries a page can hold if every one needs
escaping. An entity tag longer than `ETAG_MAX` is an error, since a shortened one
would identify nothing.

A credentials file that cannot be loaded whole is not loaded at all, because
part of it would be a different set of permissions from the one written.

## S3 client

| Ceiling | Value | Past it |
|---|---|---|
| `MAX_TARGET` in `s3` | 2048 | 400 |
| `MAX_CALLER_HEADERS` | 2048 | 400 |
| `RESP_HEAD_MAX` | 4096 | 502, and the connection is closed |
| `CT_MAX` in `s3` | 255 | the content type is passed on among the other headers |
| `SEND_MAX` | `net_proto::data_capacity(NET_OUT_MAX_RECORD)` | the request is sent in several frames |

The first two bound what is signed. `RESP_HEAD_MAX` bounds what is parsed of an
endpoint's answer, and keeps its headers within one record.

## The checked list

Each line of the first block names a ceiling, its file and its value. The second
names constants in those files that look like ceilings and are not, with the
reason: `ROUTE_KEY_CANON_BYTES`, `PORT_SUFFIX_MAX`, `ROUTE_META_MAX`, `META_MAX`,
`HEADER_LINES_MAX` and `DELETE_ARG_MAX` are widths derived from other values, and
`H3_VARINT_MAX`, `CONTROL_MAX` and `NO_CAPACITY` are fixed by a protocol.

```limit-register
MAX_STREAMS | modules/foundation/http/server/h2.rs | 16
STREAM_RECV_WINDOW | modules/foundation/http/server/h2.rs | (RECV_BUF_SIZE - h2w::FRAME_HEADER_LEN) as i32
MAX_H3_SESSIONS | modules/foundation/http/server/h3.rs | 8
MAX_H3_SESSIONS | modules/foundation/http/server/h3.rs | 2
MAX_H3_STREAMS | modules/foundation/http/server/h3.rs | 16
MAX_H3_STREAMS | modules/foundation/http/server/h3.rs | 4
MAX_PEER_UNI | modules/foundation/http/server/h3.rs | 4
H3_WS_FRAME_MAX | modules/foundation/http/server/h3.rs | super::RECV_BUF_SIZE
TUNNEL_FRAME_MAX | modules/foundation/http/server/h3.rs | H3_SEND_BUF - TUNNEL_FRAME_HDR
MAX_FWD_HEADERS | modules/foundation/http/server/app.rs | 4096
MAX_TARGET | modules/foundation/http/server/app.rs | 2048
MAX_EXCHANGES | modules/foundation/http/server/app.rs | MAX_CONCURRENT_CONNS + H2_EXCHANGES + H3_EXCHANGES
RESP_WINDOW | modules/foundation/http/server/app.rs | 4 * BODY_MAX as u32
RESP_WINDOW | modules/foundation/http/server/app.rs | BODY_MAX as u32
QUEUE_LIMIT | modules/foundation/http/server/app.rs | RESP_WINDOW + 2 * (RECORD_MAX as u32 + 4)
MAX_H3_FIELDS | modules/foundation/http/server/h3.rs | super::app::MAX_FWD_HEADERS
MAX_H3_FIELDS | modules/foundation/http/server/h3.rs | 0
H3_RX_HOLD | modules/foundation/http/server/h3.rs | 256 * 1024
DEFAULT_MAX_BODY | modules/foundation/http/server/reqbody.rs | 64 * 1024
MAX_BODY_KIB_CEILING | modules/foundation/http/server/reqbody.rs | 1 << 30
MAX_ROUTE_HOST | modules/common/http_route_key.rs | 255
MAX_ROUTE_PATH | modules/common/http_route_key.rs | 2048
SV4_EXPIRES_MAX | modules/common/sigv4_core.rs | 7 * 24 * 3600
SV4_SKEW_MAX | modules/common/sigv4_core.rs | 15 * 60
SV4_QUERY_PARAMS_MAX | modules/common/sigv4_core.rs | 64
SV4_SIGNED_HEADERS_MAX | modules/common/sigv4_core.rs | 32
S3_BUCKET_MAX | modules/common/s3_serve_core.rs | 63
S3_PART_NUMBER_MAX | modules/common/s3_serve_core.rs | 10_000
S3_CHUNK_LINE_MAX | modules/common/s3_serve_core.rs | 16 + 17 + 64 + 2
S3_ACCESS_KEY_MAX | modules/common/s3_serve_core.rs | 128
S3_SECRET_MAX | modules/common/s3_serve_core.rs | 128
S3_PEER_MAX | modules/common/s3_serve_core.rs | 128
OBJECT_CEILING_MIB | modules/foundation/s3_serve/mod.rs | 5 * 1024 * 1024
PART_SIZE_MAX | modules/foundation/s3_serve/mod.rs | 5 << 30
NAME_MAX | modules/foundation/s3_serve/mod.rs | STORAGE_KEY_MAX
CT_MAX | modules/foundation/s3_serve/mod.rs | 128
READ_RANGE_MAX | modules/foundation/s3_serve/mod.rs | 64
READ_COND_MAX | modules/foundation/s3_serve/mod.rs | 200
MAX_EXCHANGES | modules/foundation/s3_serve/mod.rs | 32
MAX_UPLOADS | modules/foundation/s3_serve/mod.rs | 64
ETAG_MAX | modules/foundation/s3_serve/mod.rs | 32
UPLOAD_TTL_S | modules/foundation/s3_serve/mod.rs | 24 * 3600
LIST_RENDER_CAP | modules/foundation/s3_serve/mod.rs | (LIST_PAGE_BUF - LIST_DOC_RESERVE) / LIST_EXPANSION
BODY_WINDOW | modules/foundation/s3_serve/mod.rs | 64 * 1024
STASH_CAP | modules/foundation/s3_serve/mod.rs | BODY_WINDOW as usize
MAX_CREDENTIALS | modules/foundation/s3_serve/mod.rs | 16
CREDS_FILE_MAX | modules/foundation/s3_serve/mod.rs | 16 * 1024
OBJECT_VOLUME_MAX | modules/foundation/s3_serve/mod.rs | 64
HEAD_META_MAX | modules/foundation/s3_serve/mod.rs | 1024
MAX_TARGET | modules/foundation/s3/mod.rs | 2048
MAX_CALLER_HEADERS | modules/foundation/s3/mod.rs | 2048
RESP_HEAD_MAX | modules/foundation/s3/mod.rs | 4096
CT_MAX | modules/foundation/s3/mod.rs | 255
SEND_MAX | modules/foundation/s3/mod.rs | net_proto::data_capacity(NET_OUT_MAX_RECORD)
```

```limit-register-exempt
ROUTE_KEY_CANON_BYTES | modules/common/http_route_key.rs | the digest input at its widest, derived from MAX_ROUTE_HOST and MAX_ROUTE_PATH rather than chosen
PORT_SUFFIX_MAX | modules/common/http_route_key.rs | the width of a `:65535` suffix, a wire fact rather than a choice
H3_VARINT_MAX | modules/foundation/http/server/h3.rs | the width RFC 9000 gives a QUIC varint, not a choice this project makes
CONTROL_MAX | modules/foundation/http/server/h2.rs | the longest payload RFC 6455 gives a control frame, not a choice this project makes
NO_CAPACITY | modules/foundation/http/server/h3.rs | the QPACK instruction that sets the table's capacity to 0, a wire fact
ROUTE_META_MAX | modules/foundation/http/server/app.rs | the `:route` meta field at its widest, derived from the exchange meta layout rather than chosen
META_MAX | modules/foundation/s3/mod.rs | the content type's meta field plus RESP_HEAD_MAX of header fields, derived from the exchange meta layout and registered ceilings
HEADER_LINES_MAX | modules/foundation/s3_serve/mod.rs | a record's meta rendered as header lines, derived from RECORD_MAX and the meta field's fixed bytes
DELETE_ARG_MAX | modules/foundation/s3_serve/mod.rs | the storage.object DELETE argument at NAME_MAX, derived from the contract's layout
```

## Related documentation

- [Connection envelope](envelope.md): ceilings of the transport, TLS and HTTP
  layers on each target
- [The `http` module](../../modules/foundation/http/README.md#capacities):
  capacities by target
- [`s3_serve`](../../modules/foundation/s3_serve/README.md): the S3 server's
  parameters
