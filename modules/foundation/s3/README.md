# `s3`

An S3 client, for any S3-compatible endpoint. It takes requests as exchange
records, signs each with AWS Signature Version 4, performs it on a connection of
its own, and streams bodies in both directions under credit. It builds for
bcm2712 and linux.

Which bucket holds what, and what a key means, belong to the caller.

## Modes

| Mode | When | What it does |
| --- | --- | --- |
| Driven | `request_in` is wired | Performs `GET`, `PUT`, `HEAD`, `DELETE` and `POST` requests, one at a time |
| Probe | `request_in` is unwired | Sends one `GET /` at startup, signed when `access_key` is set, and writes the HTTP status to `status_out` |

The probe writes `s3: <code>`, or `s3: (no status)` when the response has none.
It writes nothing when the connection fails or closes without a response.

## Ports

| Port | Idx | Direction | Content type | Carries |
| --- | --- | --- | --- | --- |
| `net_in` | 0 | input | `NetProto` | Transport events, frames up to 2048 bytes |
| `net_out` | 0 | output | `NetProto` | Transport commands, records up to 1600 bytes |
| `status_out` | 1 | output | `TextPlain` | The status line of the probe |
| `request_in` | 1 | input | `ExchangeRequest` | Requests, records up to 8192 bytes |
| `response_out` | 2 | output | `ExchangeResponse` | Responses, records up to 8192 bytes |

## Parameters

| Id | Name | Default | Meaning |
| --- | --- | --- | --- |
| 3 | `access_key` | (none) | Access key id |
| 4 | `secret` | (none) | Secret access key |
| 5 | `region` | `us-east-1` | Region in the credential scope |
| 6 | `authority` | required | Endpoint as `host[:port]`, port 80; also sent and signed as `Host` |

Ids 1 and 2 are reserved. Each value is at most 128 bytes. A longer value, or an
`authority` that is absent or does not parse, refuses construction. A name is
sent as a name for the network provider to resolve.

## Requests

| Record | Contents |
| --- | --- |
| HEAD | Exchange id, method, `target` as `/bucket/key[?query]` already percent-encoded, extra headers as `name: value` lines, response credit and the first body bytes |
| BODY | Request body bytes within the credit granted, MORE on all but the last |
| CREDIT | More response credit |
| ABORT | Ends the exchange; the connection closes and nothing more is sent for it |

A body carried whole in the HEAD needs no `content-length`. With MORE set, the
HEAD must declare a `content-length` for the whole body, inline bytes included.

The module writes these headers itself, and refuses a request that names one:
`host`, `authorization`, `connection`, `transfer-encoding`, `content-encoding`,
`expect`, `x-amz-date`, `x-amz-content-sha256` and
`x-amz-decoded-content-length`. Other headers, including other `x-amz-*` names,
are sent but not signed.

## Responses

| Record | Contents |
| --- | --- |
| HEAD | The endpoint's status, `Content-Type`, the other response headers and the first body bytes, with MORE while a body follows |
| BODY | Response body bytes within the caller's credit, MORE on all but the last |
| CREDIT | Request-body credit |
| ABORT | The exchange failed after its response began, or the caller broke the contract |

`Connection`, `Keep-Alive` and `Transfer-Encoding` are removed, and
`Content-Length` is kept. A `Content-Type` over 255 bytes stays among the other
headers. Interim 1xx responses are skipped. Bodies framed by `Content-Length`,
by chunks or by the close of the connection are decoded.

Every request taken ends in exactly one terminal record: a HEAD or BODY without
MORE, or an ABORT. A failure before the response begins is a HEAD with the
module's own status:

| Status | Cause |
| --- | --- |
| `400` | An unsupported method |
| `400` | A target that is not an absolute path, has a broken `%` escape or a byte outside visible ASCII, or has over 64 query parameters |
| `400` | Extra headers that are malformed or that name a header listed above |
| `400` | A `content-length` that is not a number, is repeated, disagrees with an inline body, or is missing when a body follows |
| `413` | A target over 2048 bytes, or extra headers over 2048 |
| `500` | The signed request could not be built |
| `502` | The dial or transport failed, the connection closed before the response head, or the head is malformed or over 4096 bytes |
| `503` | The module is draining |
| `504` | A deadline passed |

ABORT carries one of these reasons, and closes the connection:

| Reason | Cause |
| --- | --- |
| `PEER_GONE` | The transport closed or failed during the response body |
| `MALFORMED` | The response's chunk framing is broken, or the request body does not match its `content-length` |
| `CREDIT_OVERRUN` | The caller sent body bytes past its credit |
| `STALLED` | The endpoint went silent during the body, or the caller neither sent nor read for 30 s |

Source: `modules/foundation/s3/mod.rs`.

## Signing and bodies

A body of at most 8192 bytes is collected whole and its SHA-256 is signed. A
larger one is sent `aws-chunked` with a payload form of
`STREAMING-AWS4-HMAC-SHA256-PAYLOAD`: each 8192-byte chunk is signed in a chain
that starts from the head's signature. One chunk is held at a time, and credit
for the next is granted once the current one has left for the transport.

The signed headers are `host`, `x-amz-content-sha256`, `x-amz-date` and, for a
chunked body, `x-amz-decoded-content-length`. The request is signed after the
connection opens, so the signed time is current.

The module holds at most one transport segment of a response and reads no more
until the caller has taken it. A caller that withholds credit therefore slows
the endpoint through TCP.

Source: `modules/common/s3_core.rs`, `modules/common/sigv4_core.rs`.

## One exchange at a time

Each request uses a new connection with `Connection: close`. One further HEAD is
read and held while an exchange is in progress. The caller may send it credit or
abort it, and it starts once the exchange ahead has ended and its terminal
record has been taken.

When draining, the module finishes the exchange in progress, answers a held HEAD
with `503`, and leaves unread requests on the channel. It reports itself done
when every exchange it took is answered and the transport has answered every
dial.

## Timing

| Deadline | Covers |
| --- | --- |
| 10 s | Connecting, including the wait to dial |
| 15 s | Silence from the endpoint |
| 30 s | A caller that neither sends its body nor reads the response |

A dial that timed out stays outstanding until the transport answers it, and a
connection it opens late is closed unused. At most 8 dials are outstanding, or 2
on a 32-bit target.

## Observability

The module declares no metrics.

## Not implemented

- Connection reuse and concurrent exchanges. Backend link state is not
  reported.
- Presigned URLs and session tokens.
- Retry.
- TLS. Compose Fluxor's `tls` module in client mode for an `https` endpoint.

## Related documentation

- [Protocol surfaces](../../../docs/architecture/protocol-surfaces.md): content
  types and Wave-local records by port.
- [Limit register](../../../docs/architecture/limit-register.md): every
  registered ceiling.
- [`s3_serve`](../s3_serve/README.md): the S3 server.
