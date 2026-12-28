# `s3_serve`

An S3 server over a `storage.object` provider. It answers the S3 requests that
`http` hands it on an application route, authenticates each with AWS Signature
Version 4, and streams objects to and from whichever provider the graph binds.
It builds for bcm2712 and linux.

Bodies are never held whole. Uploads pass to the provider's streamed put record
by record, and downloads are ranged reads, both paced by credit.

## Ports

| Port | Idx | Direction | Content type | Carries |
| --- | --- | --- | --- | --- |
| `request_in` | 0 | input | `ExchangeRequest` | Requests from `http.request_out`, records up to 8192 bytes |
| `response_out` | 0 | output | `ExchangeResponse` | Responses to `http.response_in`, records up to 8192 bytes |

Route the S3 namespace to the module with an `app: true` route on `http`, whose
`route_N_max_body_kib` covers the largest object. The module also needs
`storage.object` (write) and `fs` (read, for the credentials file).

## Parameters

| Id | Name | Default | Meaning |
| --- | --- | --- | --- |
| 1 | `credentials` | required | Path of the credentials file, at most 256 bytes |
| 2 | `region` | `us-east-1` | Region that signatures must be scoped to, at most 32 bytes |
| 3 | `mesh_roots` | required | One or two Ed25519 mesh root keys as 64 hex digits, comma-separated |
| 4 | `max_object_mib` | 5120 | Largest object in MiB, 1 to 5242880 |
| 5 | `part_min_kib` | 5120 | Smallest multipart part other than the last, in KiB |
| 6 | `object_volume` | (none) | The `storage.object` provider: a keyed volume, `platform`, or the graph's default when empty; at most 64 bytes |
| 7 | `work_areas` | 4 | Listings and multipart completions in progress at once, 1 to 32 |

A value outside these bounds refuses construction, as does a heap that cannot
hold the work areas. The heap is 2949120 bytes plus 371440 for each work area.

## Credentials

The file holds one credential per line, and `#` starts a comment:

```text
<access-key> <secret> <scope> <fxcap1 chain> [peer=<fingerprint hex>]
```

| Field | Meaning |
| --- | --- |
| Access key, secret | At most 128 bytes each; an access key appears once |
| Scope | The part of the store the key may reach, as an [object name](#object-names) prefix |
| Chain | A mesh capability whose leaf names the scope's object, minted with `fluxor modules cap mint --scope <scope>` |
| `peer=` | Optional: the mutual-TLS identity the connection must have |

At startup the module waits for a trusted clock, verifies every chain against
`mesh_roots`, and presents each chain to the provider. Every operation made with
an access key then runs under the grant the provider returned, so the provider
decides what each key may reach.

The module serves nothing if any line does not parse, any chain does not verify,
or the provider does not support grants or streamed puts. Until it is serving,
every request is answered `503 ServiceUnavailable` with `retry-after: 1`.

A key with `peer=` is refused with `AccessDenied` on a connection that verified
no peer or a different one. A key without it is accepted on any connection.

## Authentication

Every request must carry a SigV4 signature, in `Authorization` or as presigned
query parameters. An unsigned request is refused `403 AccessDenied`.

- The credential scope names the configured region and the `s3` service.
- The request time is within 15 minutes of the trusted clock.
- A presigned URL is refused after its lifetime, which is at most seven days.
- The clock's uncertainty counts against the request.

| `x-amz-content-sha256` | Checked |
| --- | --- |
| Hex SHA-256 | As the body streams; a mismatch abandons the write with `XAmzContentSHA256Mismatch` |
| `UNSIGNED-PAYLOAD` | Not hashed |
| `STREAMING-AWS4-HMAC-SHA256-PAYLOAD` | The signature of each `aws-chunked` chunk |

Any other form is `501 NotImplemented`. A presigned request's body is not
hashed, and one that declares a hash is `501`. A request with both an
`Authorization` header and presigned parameters is `400 InvalidArgument`.

Source: `modules/common/sigv4_core.rs`, `modules/foundation/s3_serve/mod.rs`.

## Operations

| Request | Operation |
| --- | --- |
| `GET /` | ListBuckets: the bucket of the key's scope |
| `HEAD /b`, `PUT /b` | HeadBucket, CreateBucket: 200 when the grant reaches the bucket |
| `GET /b?location` | GetBucketLocation |
| `GET /b`, `GET /b?list-type=2` | ListObjects, ListObjectsV2 with `prefix`, `delimiter`, `max-keys`, `continuation-token`, `start-after`, `marker` and `encoding-type=url` |
| `PUT /b/k` | PutObject, with `If-None-Match: *` or `If-Match` as a condition on the commit |
| `GET /b/k`, `HEAD /b/k` | GetObject, HeadObject with `Range`, `If-Match` and `If-None-Match` |
| `DELETE /b/k` | DeleteObject: 204, also for a missing key |
| `POST /b/k?uploads` | CreateMultipartUpload |
| `PUT /b/k?partNumber&uploadId` | UploadPart |
| `POST /b/k?uploadId` | CompleteMultipartUpload |
| `DELETE /b/k?uploadId` | AbortMultipartUpload |

Any other operation is `501 NotImplemented`. A method S3 does not define for the
resource is `405 MethodNotAllowed`.

- PutObject and UploadPart need a length, and are refused `411` without one.
- A `Range` is one `bytes=` range. A request for several ranges or another unit
  is served whole, and an unsatisfiable range is `416 InvalidRange`.
- GetObject and HeadObject answer `application/octet-stream` for every object.
- A write is acknowledged once the provider has decided it. PutObject,
  UploadPart and DeleteObject return the fence it reported as `x-fluxor-fence`:
  `volatile`, `local-durable`, `replicated-durable`, `content-hashed`,
  `revision-monotone` or `view-consistent`.

## Refused headers and parameters

A header that the server would otherwise ignore is refused
`501 NotImplemented`:

| Header | Refused on |
| --- | --- |
| `x-amz-*` other than `x-amz-date`, `x-amz-content-sha256`, `x-amz-decoded-content-length` and `x-amz-user-agent` | Every operation |
| `Content-MD5`, `If-Modified-Since`, `If-Unmodified-Since`, `If-Range` | Every operation |
| `Content-Encoding`, except `aws-chunked` on a request in that payload form | Every operation |
| Any name containing `retain`, `retention`, `legal-hold`, `object-lock`, `key-ref`, `immutab` or `encryption`, with `_` accepted for `-` | Every operation |
| `If-Match`, `If-None-Match` | All but PutObject, GetObject and HeadObject |
| `Cache-Control`, `Content-Disposition`, `Content-Language`, `Expires` | PutObject, CreateMultipartUpload |
| `Content-Type` | CreateMultipartUpload |

A query parameter is accepted only when the operation above lists it or it
belongs to the presigned form: `X-Amz-Algorithm`, `X-Amz-Credential`,
`X-Amz-Date`, `X-Amz-Expires`, `X-Amz-SignedHeaders` and `X-Amz-Signature`.
Everything else is `501 NotImplemented`, including `response-*` overrides,
`X-Amz-Security-Token`, an escaped spelling of a name, a repeated name, an
`encoding-type` other than `url`, a `list-type` other than `1` or `2`, and a
`fetch-owner` other than `false`.

Source: `modules/common/s3_serve_core.rs`.

## Multipart uploads

An upload and its parts are staged beside the bucket's objects, under the
[names](#object-names) below.

Completion checks that the listed parts ascend, that each was staged under the
entity tag listed for it, and that each but the last is at least `part_min_kib`.
It then answers `200`, copies the parts into the final object while sending
whitespace every 5 s, commits it and removes the staging. A failure after the
`200` is reported as an `<Error>` document in the body, and leaves the upload
open.

An upload untouched for 24 hours is removed. Uploads do not survive a restart:
staging is cleared at startup for each credential whose scope is a whole bucket.

## Object names

Each S3 object has one name on `storage.object`. The mapping is a contract with
the storage provider and with whoever issues capabilities over it.

| Name | Holds |
| --- | --- |
| `B/o/K` | The object with key `K` in bucket `B` |
| `B/u/U` | A multipart upload, `U` being its id: 32 lower-case hexadecimal digits |
| `B/u/U/NNNNN` | One part of it, from `00001` to `10000` |

- **The bucket** is 3 to 63 bytes of lower-case letters, digits, `.` and `-`. It
  starts and ends with a letter or digit, has no `..`, and is not in the form of
  an IPv4 address. Any other is `400 InvalidBucketName`.
- **The key** is percent-decoded once from the request target. An empty key, or
  one that is not UTF-8, is `400 InvalidArgument`.
- **The whole name** is at most 255 bytes, the storage contract's limit. A longer
  one is `400 KeyTooLongError` and is never shortened.

A listing of bucket `B` with prefix `P` lists `B/o/P` and removes `B/o/` from the
names it returns, so it never shows an unfinished upload.

A capability names a scope, which is a prefix of these names that ends in `/`:

| Scope | Grants |
| --- | --- |
| `B/` | Every object in bucket `B`, and multipart uploads to it |
| `B/o/P/` | The objects whose keys start with `P/`, without multipart uploads |

Source: `modules/common/s3_serve_core.rs`.

## Errors

Errors are S3 `<Error>` documents. A provider answer maps to one:

| Provider | S3 | Status |
| --- | --- | --- |
| `NOT_FOUND` | `NoSuchKey` | 404 |
| `DENIED`, `RETAINED` | `AccessDenied` | 403 |
| `EXISTS`, `RETRY` on a write | `PreconditionFailed` | 412 |
| `INVALID` | `InvalidArgument` | 400 |
| `OVERFLOW` | `KeyTooLongError` | 400 |
| `NO_SPACE` | `InsufficientStorage` | 507 |
| `NO_MEMORY`, `BUSY` | `SlowDown` | 503 |
| `UNKNOWN_OP` | `NotImplemented` | 501 |
| Anything else | `InternalError` | 500 |

`IN_PROGRESS` on a write, `RETRY` on a read, and `BUSY` on a commit or delete
are asked again. An unknown `uploadId` is `404 NoSuchUpload`. An error after the
response has begun ends it with an abort, which `http` turns into a reset or a
closed connection.

## Limits

| Limit | Value | Past it |
| --- | --- | --- |
| Object size | `max_object_mib` | `EntityTooLarge` |
| Part size | 5 GiB | `EntityTooLarge` |
| Part number | 1 to 10000 | `InvalidArgument` |
| Object name, bucket and prefix included | 255 bytes | `KeyTooLongError` |
| `max-keys` | 0 to 1000 | `InvalidArgument` |
| `delimiter` | 8 bytes | `InvalidArgument` |
| `Content-Type` on PutObject | 128 bytes | `InvalidArgument` |
| `If-Match`, `If-None-Match` | 200 bytes | `InvalidArgument` |
| Provider entity tag | 32 bytes | `InternalError` |
| Exchanges in progress | 32 | `503 SlowDown` |
| Open uploads | 64 | `503 SlowDown` |
| Listings and completions in progress | `work_areas` | Waits, in arrival order |
| Credentials | 16 | Serves nothing |
| Credentials file | 16 KiB | Serves nothing |

Each upload is granted at most 64 KiB of body credit at a time.

## Observability

With `telemetry` collected, the module reports every 5 s:

| Id | Metric |
| --- | --- |
| 0 | `bytes_in` |
| 1 | `bytes_out` |
| 2 | `requests` |
| 3 | `errors` |
| 4 | `aborts` |
| 5 | `refused` |

## Not implemented

- Returning an object's stored content type.
- User metadata, ACLs, tagging, storage classes, versioning, checksums,
  server-side encryption, object lock and CopyObject.
- DeleteBucket. CreateBucket checks reach and creates nothing.
- ListParts, ListMultipartUploads and multi-object delete.

## Related documentation

- [HTTP applications](../../../docs/architecture/http-applications.md): how
  `http` hands requests to a module.
- [Limit register](../../../docs/architecture/limit-register.md): every
  registered ceiling.
- [`s3`](../s3/README.md): the S3 client.
