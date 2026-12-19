# `s3_serve` — an S3 server over `storage.object`

`s3_serve` answers S3 requests that `http` hands it on an application route,
and stores objects through whichever `storage.object` provider the graph binds.
It never names a provider and never holds a body whole: request bodies move to
the provider's streamed put record by record, and objects move to the peer
through ranged reads, each side paced by credit.

Source: `mod.rs` (exchanges and provider calls), `../../common/s3_serve_core.rs`
(operations, naming, errors, XML, ranges, `aws-chunked`, credentials,
listings, part lists), `../../common/sigv4_core.rs` (signatures).

## Wiring

| Port | Direction | Content type | Edge |
|---|---|---|---|
| `request_in` | input | `ExchangeRequest` | from `http.request_out` |
| `response_out` | output | `ExchangeResponse` | to `http.response_in` |

The module is a PROVIDER of the exchange contract (`abi::contracts::exchange`)
and `http` its requester. `http` routes the S3 namespace to the application
with an `app: true` route whose ceiling covers the largest object
(`route_N_max_body_kib`). A body `http` already holds whole rides inline in the
request HEAD and is taken as the first body record, owing no credit; a longer
one follows in BODY records under the credit this module grants. Every
answer is an S3 response: its status and error documents are S3's, and the
exchange id `http` chose is echoed on every record.

Resources: `storage.object` (write), `fs` (read, for the credentials file).

The module's heap holds a response record and a put's stash for each of its
32 exchanges, and its `work_areas` work areas, taken as one block when it is
built. A listing or a multipart completion runs in a work area: its cursors,
its part-list reader, and its buffer (the listing document, or the part
numbers and entity tags). One that finds every area taken waits, in arrival
order, until one is free; it is not refused. A queued exchange is granted no
request-body credit and holds nothing a running one needs, so the queue
always drains. A request the heap cannot serve is answered `503 SlowDown`.

The manifest's `[capacities] heap_per_param` charges exactly that: `base`
(the arena `module_facts!` declares, 2949120 bytes) plus `WORK_AREA_BYTES`
(371440 on aarch64) per work area.

## Parameters

| Tag | Name | Default | Meaning |
|---|---|---|---|
| 1 | `credentials` | required | Path of the credentials file, read through `fs`; at most 256 bytes |
| 2 | `region` | `us-east-1` | The region signatures must be scoped to; at most 32 bytes |
| 3 | `mesh_roots` | required | One or two 64-hex Ed25519 mesh root keys, comma-separated |
| 4 | `max_object_mib` | 5120 | Largest object, MiB; at most 5 TiB |
| 5 | `part_min_kib` | 5120 | Smallest multipart part but the last, KiB |
| 6 | `object_volume` | (none) | The `storage.object` provider to reach: a keyed volume, or `platform` for the target's own; empty, the graph's default. At most 64 bytes |
| 7 | `work_areas` | 4 | Listings and multipart completions in progress at once, 1 to 32; one past it waits for an area |

A missing credentials path or roots, a path past 256 bytes, roots that do not
parse, a region past 32 bytes, an `object_volume` past 64 bytes and an object
ceiling of 0 or past 5 TiB refuse construction, as do `work_areas` of 0 or past
32 and a heap that cannot hold the work areas.

`object_volume` chooses where objects live when a graph holds more than one
`storage.object` provider, each under its own `volume:`. Each access key's
grant is minted by that provider, and the grant's handle names it, so every
operation for that key reaches the same one.

## Credentials

One credential per line; `#` starts a comment:

```text
<access-key> <secret> <scope> <fxcap1 chain> [peer=<fingerprint hex>]
```

The scope is `bucket/`, granting a bucket's objects and its uploads, or
`bucket/o/<prefix>/`, granting only the keys under a prefix. The chain is a
mesh capability whose leaf names the scope's object (`fluxor modules cap mint
--scope <scope>`). At most 16 credentials; access keys and secrets at most
128 bytes.

When the file is loaded, every chain is verified against `mesh_roots` and the
trusted clock, and must name its scope's object. Any line that does not parse
and any chain that does not verify leaves the module serving nothing: every
request is answered `503`. Loading waits for a trusted clock.

Each chain is then presented to the provider (`PRESENT`) once, and every
operation made with that access key runs under the grant the provider answered.
Whether a key reaches a bucket is the provider's decision on each operation;
the module keeps no list of what a key may touch. A provider that keeps no
authority (`PRESENT` answers `UNKNOWN_OP`) is refused for the same reason: the
scope would be enforced by nothing.

`peer=` binds a key to the mutual-TLS identity `http` reports for the
connection. A bound key is refused (`AccessDenied`) on a connection that
verified no peer or a different one; an unbound key is accepted whatever the
channel. The binding is opt-in per key because the signature already proves the
caller holds the secret; binding adds that it must also hold the client key,
which a deployment chooses where secrets travel further than certificates.

## Authentication

Every request must carry a SigV4 signature, in the `Authorization` header or
as presigned query parameters. Unsigned requests are refused `403
AccessDenied`. The credential scope must name this server's region and the
`s3` service; the request time must be within 15 minutes of the trusted clock,
counting the clock's uncertainty against the request; a presigned URL is
refused once its lifetime (at most seven days) has passed, by the same
conservative reading. Without a trusted clock requests are answered `503`.

Payload forms:

| `x-amz-content-sha256` | Checked |
|---|---|
| hex SHA-256 | as the body streams; a mismatch aborts the write (`XAmzContentSHA256Mismatch`) |
| `UNSIGNED-PAYLOAD` | not hashed |
| `STREAMING-AWS4-HMAC-SHA256-PAYLOAD` | each `aws-chunked` chunk's signature, chained from the request's |

A header this server would ignore is refused `501 NotImplemented` rather than
accepted and dropped:

| Header | Refused on |
|---|---|
| `x-amz-*` but `x-amz-date`, `x-amz-content-sha256`, `x-amz-decoded-content-length` and `x-amz-user-agent`: among them `x-amz-meta-*`, `x-amz-acl`, `x-amz-storage-class`, `x-amz-tagging`, `x-amz-security-token`, `x-amz-checksum-*`, `x-amz-trailer`, `x-amz-copy-source` | every operation |
| `Content-MD5`, `If-Modified-Since`, `If-Unmodified-Since`, `If-Range` | every operation |
| `Content-Encoding`, but `aws-chunked` on a request in that payload form | every operation |
| `If-Match`, `If-None-Match` | all but PutObject, GetObject and HeadObject |
| `Cache-Control`, `Content-Disposition`, `Content-Language`, `Expires` | PutObject, CreateMultipartUpload |
| `Content-Type` | CreateMultipartUpload: the completed object is written without one |

This server keeps nothing beside an object's bytes and content type. A request
naming retention, a legal hold or encryption would be accepted only by dropping
what it asked, so a write the caller asked to be immutable or sealed would be
neither, and the caller told it succeeded. Any header whose
name contains `retain`, `retention`, `legal-hold`, `object-lock`, `key-ref`
(each of these also spelled with `_`), `immutab` or `encryption`, compared
without regard to case, is refused `501 NotImplemented` without a call to the
store: `x-amz-object-lock-*`, `x-amz-bypass-governance-retention`,
`x-amz-bucket-object-lock-enabled`, `x-amz-server-side-encryption*`.

A query parameter is served only if the operation reads it. Beside the
presigned form's own `X-Amz-Algorithm`, `X-Amz-Credential`, `X-Amz-Date`,
`X-Amz-Expires`, `X-Amz-SignedHeaders` and `X-Amz-Signature`, an operation takes
only the parameters its row under [Operations](#operations) names. Anything else
is refused `501 NotImplemented` without a call to the store, so nothing a
presigned URL hoists is dropped: `x-amz-object-lock-*`, `x-amz-checksum-*`,
`x-amz-copy-source`, `x-amz-meta-*`, `x-amz-acl`, `X-Amz-Security-Token`,
`X-Amz-Content-Sha256`, the `response-*` overrides, and the subresources. Names
are compared as received, so an escaped spelling such as
`x-amz-object%2dlock-mode` or `max%2Dkeys` is refused too. So are a repeated
name, an `encoding-type` other than `url`, a `list-type` other than `1` or `2`,
and `fetch-owner` other than `false`, since a listing names no owner.

A presigned request's body is not hashed: an `x-amz-content-sha256` header other
than `UNSIGNED-PAYLOAD` on one is refused `501 NotImplemented`. A request signed
in its `Authorization` header that also carries the presigned form's parameters
is refused `400 InvalidArgument`, since `X-Amz-Expires` would go unread.

## Operations

| Request | Operation |
|---|---|
| `GET /` | ListBuckets — the bucket of the key's scope |
| `HEAD`/`PUT /b` | HeadBucket / CreateBucket — 200 when the grant reaches the bucket |
| `GET /b?location` | GetBucketLocation |
| `GET /b`, `GET /b?list-type=2` | ListObjects, ListObjectsV2 — `prefix`, `delimiter`, `max-keys` (1-1000), `continuation-token`, `start-after`/`marker`, `encoding-type=url` |
| `PUT /b/k` | PutObject, streamed; `If-None-Match: *` and `If-Match` are conditions on the commit |
| `GET`/`HEAD /b/k` | GetObject / HeadObject — `Range`, `If-Match`, `If-None-Match` |
| `DELETE /b/k` | DeleteObject — 204, also for a missing key |
| `POST /b/k?uploads` | CreateMultipartUpload |
| `PUT /b/k?partNumber&uploadId` | UploadPart, streamed |
| `POST /b/k?uploadId` | CompleteMultipartUpload |
| `DELETE /b/k?uploadId` | AbortMultipartUpload |

Anything else is `501 NotImplemented`; a method S3 does not define for the
resource is `405 MethodNotAllowed`.

Every write is acknowledged only once the provider has decided it — a pending
answer is asked again with the same request — and the fence it reported is
returned as `x-fluxor-fence`: `volatile`, `local-durable`,
`replicated-durable`, `content-hashed`, `revision-monotone` or
`view-consistent`.

## Errors

S3 errors are XML `<Error>` documents (`Code`, `Message`, `Resource`,
`RequestId`). A provider answer maps to one:

| Provider | S3 | Status |
|---|---|---|
| `NO_UNIT`, `NOT_FOUND` | `NoSuchKey` (`NoSuchUpload` for an upload) | 404 |
| `DENIED` | `AccessDenied` | 403 |
| `RETAINED`: a retention or hold, set through another front to the same store, refuses the overwrite or delete | `AccessDenied` | 403 |
| `EXISTS`, `RETRY` on a write | `PreconditionFailed` | 412 |
| `INVALID` | `InvalidArgument` | 400 |
| `OVERFLOW` | `KeyTooLongError` | 400 |
| `NO_SPACE` | `InsufficientStorage` | 507 |
| `NO_MEMORY`, `BUSY` | `SlowDown` | 503 |
| `UNKNOWN_OP` | `NotImplemented` | 501 |
| anything else | `InternalError` | 500 |

`IN_PROGRESS` on a write and `RETRY` on a read are not errors: the request is
asked again. An error after the response has begun ends it with an abort, which
`http` turns into a reset or a closed connection; a failed completion, whose
`200` goes out early, carries its `<Error>` in the body as S3 does.

## Naming

Bucket `B` and key `K` name the object `B/o/K`; multipart uploads are staged
under `B/u/`. The full contract is
[docs/reference/storage-object-naming.md](../../../docs/reference/storage-object-naming.md).

## Multipart uploads

An upload is recorded at `B/u/<id>` and each part staged at
`B/u/<id>/<NNNNN>` through the streamed put. Completion checks the listed
parts (ascending, each staged under the ETag listed for it, each but the last
at least `part_min_kib`),
answers `200` at once, copies the parts into the final object through one
streamed put while sending whitespace every few seconds, commits, and removes
the staging. An abort removes the staging.

Uploads do not survive a restart: everything under each bucket's `u/` is
removed when the module starts. An upload untouched for 24 hours is reclaimed
the same way.

## Limits

Each refuses rather than clamps:

| Limit | Value | Refusal |
|---|---|---|
| Object size | `max_object_mib` | `EntityTooLarge` |
| Part size | 5 GiB | `EntityTooLarge` |
| Part number | 1-10000 | `InvalidArgument` |
| Key | object name within `STORAGE_KEY_MAX` | `KeyTooLongError` |
| `max-keys` | 1000 | `InvalidArgument` |
| `Content-Type` stored | 128 bytes | `InvalidArgument` |
| `If-Match`, `If-None-Match` | 200 bytes | `InvalidArgument` |
| Exchanges in flight | 32 | `503 SlowDown` |
| Uploads open | 64 | `503 SlowDown` |
| Listings and completions in progress | `work_areas` | waits for a work area |
| Provider entity tag | 32 bytes | `500 InternalError` |
| Credentials | 16 | refuses to serve |
| Credentials file | 16 KiB | refuses to serve |
