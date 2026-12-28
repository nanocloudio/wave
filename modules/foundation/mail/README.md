# `mail`

An inbound message parser (RFC 5322, with MIME multipart). It takes a message in
spans and emits its header facts as bounded records and its body as a stream. It
builds for bcm2712.

What an address means, which conversation a message belongs to and whether an
attachment is kept belong to the caller. Another module obtains the message,
for example `http` behind a webhook.

## Ports

| Port | Idx | Direction | Content type | Carries |
| --- | --- | --- | --- | --- |
| `message_in` | 0 | input | `OctetStream` | `MailChunk` records: spans of an inbound message |
| `facts_out` | 0 | output | `OctetStream` | `MailFacts` records: one per message, and one per part |
| `body_out` | 1 | output | `OctetStream` | `MailBody` or `MailPart` records: the body |

A message begins with a `MESSAGE` record carrying a correlation id chosen by the
caller, and continues in `MORE` records under that id. Every record emitted
carries the same id. One message is parsed at a time, so ids may not interleave.

The module has no parameters. It reads no clock, and advances only as records
arrive and its outputs drain.

## Records

Multi-byte fields are little-endian:

```text
MailChunk  [op u8][cid u32][flags u8][chunk_len u32][chunk]
MailBody   [op u8][cid u32][flags u8][chunk_len u32][chunk]
MailPart   [op u8][cid u32][part u16][flags u8][chunk_len u32][chunk]
MailFacts  [op u8][cid u32][status u8][field_count u16][fields_len u32][fields]
field      [kind u8][len u16][bytes]
```

| Op | Record | Port |
| --- | --- | --- |
| `0x70` | `MailChunk`, first span of a message | `message_in` |
| `0x71` | `MailChunk`, later span | `message_in` |
| `0x7C` | `MailPart`, body bytes of one part | `body_out` |
| `0x7D` | `MailFacts` for one part | `facts_out` |
| `0x7E` | `MailFacts` for the message | `facts_out` |
| `0x7F` | `MailBody`, body bytes of a message that is not multipart | `body_out` |

Flag `0x01` is MORE, set on every record of a body but the last. An empty body
still gets one final record.

A `MailChunk` carries at most 4096 bytes.

Source: `modules/common/mail_wire.rs`.

## Header facts

| Kind | Field | Kind | Field |
| --- | --- | --- | --- |
| 1 | `From` address | 10 | `Content-Type` |
| 2 | `From` display name | 11 | `Reply-To` address |
| 3 | `To` address, one per recipient | 12 | `Sender` address |
| 4 | `Cc` address, one per recipient | 13 | Part index |
| 5 | `Subject` | 14 | Part type |
| 6 | `Date` | 15 | Part transfer encoding |
| 7 | `Message-ID` | 16 | Part disposition |
| 8 | `In-Reply-To` | 17 | Part filename |
| 9 | One `References` identifier | 18 | Part `Content-ID` |

Values are unfolded and otherwise reported as written. Identifiers lose their
angle brackets, the date is not converted to a timestamp, and a filename is not
sanitised. Only the first field of each name is read.

The part index and transfer encoding are decimal text. The encoding is 0 `7bit`,
1 `8bit`, 2 `binary`, 3 `quoted-printable`, 4 `base64` or 255 for one the module
does not know.

## Refusals

Each `MailFacts` record has a status:

| Status | Meaning |
| --- | --- |
| 0 | Parsed |
| 1 | The header block is malformed, or an identifier field does not parse |
| 2 | The header block is over 16384 bytes |
| 3 | An address field does not parse |
| 4 | The facts are over 4096 bytes, or one value is over 2048 |

A message refused with any of these carries no fields, so a repaired address or
a partial recipient list is never reported. Its body is still forwarded, as
`MailBody`.

A header block is malformed when it holds a bare CR or LF, begins with folding
whitespace, has a field name with a forbidden byte, has a line over 998 bytes,
or is not ended by an empty line. A message with no empty line yields the facts
record and no body. Group address syntax (`friends: a@x, b@y;`) is refused.

## Multipart

A `multipart/*` message with a boundary of at most 70 bytes is walked. Each part
gets a `MailFacts` record with its index, type, encoding, disposition, filename
and `Content-ID`, and its body arrives in `MailPart` records under the same
index. The preamble and the epilogue are discarded.

- A part whose `Content-Type` is not `type/subtype` has status 1 and keeps its
  other fields.
- A part's header block is at most 4096 bytes.
- A part type over 128 bytes, or a filename over 256, is left out.
- Both the `filename` of `Content-Disposition` and the `name` of `Content-Type`
  are reported as filenames.
- Without a usable boundary, the body is forwarded whole as `MailBody`.

Source: `modules/foundation/mail/mod.rs`, `modules/common/rfc5322.rs`,
`modules/common/mime.rs`.

## Observability

The module declares no metrics.

## Not implemented

- Decoding `base64` or `quoted-printable`. Part bytes are forwarded as sent,
  with the encoding reported.
- Walking nested multipart. A part that is itself `multipart/*` is forwarded as
  raw bytes with its type reported.
- Recovering a multipart message that has no closing delimiter. The module
  waits for the delimiter and takes no later message.
- Character-set conversion, and decoding of encoded words (`=?utf-8?B?...?=`) in
  subjects and display names.
- Checking that a part's bytes match its declared type.

## Related documentation

- [Protocol surfaces](../../../docs/architecture/protocol-surfaces.md): content
  types and Wave-local records by port.
- [Limit register](../../../docs/architecture/limit-register.md): every
  registered ceiling.
- [`smtp`](../smtp/README.md): the outbound submission client.
