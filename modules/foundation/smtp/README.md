# `smtp`

An outbound mail submission client (RFC 5321). It takes submissions as exchange
requests, performs each one on a connection of its own, and answers with the
relay's reply code and a classified outcome. It builds for bcm2712 and linux.

Who sends, what a message says and what a refusal means to the application
belong to the caller, as do queuing and retry.

## The conversation

<p align="center">
  <img src="../../../docs/diagrams/mail-submission.svg"
       alt="The relay greets with 220 and smtp sends EHLO, then AUTH PLAIN if a username is configured. It then sends MAIL FROM, RCPT TO, DATA and the dot-stuffed message, each after the reply to the last. The 250 that answers the end of the message decides the outcome, and QUIT follows."
       width="920">
</p>

The relay speaks first, and each command waits for the complete reply to the
one before it.

| Step | Expected reply |
| --- | --- |
| Connection opens | 220 |
| `EHLO <helo>` | 250 |
| `AUTH PLAIN <credentials>`, when a username is configured | 235 |
| `MAIL FROM:<sender>` | 250 |
| `RCPT TO:<recipient>` | 250 or 251 |
| `DATA` | 354 |
| Dot-stuffed message, then a line holding only `.` | 250 |
| `QUIT` | 221 |

Any other reply before the message is accepted ends the submission, and the
connection is closed without a `QUIT`.

The 250 that answers the end of the message is the acceptance. The answer is
produced then, and a `QUIT` that fails or times out does not change it.

Dot-stuffing treats a bare CR or LF as a line boundary as well as CRLF. Line
endings are not rewritten, and a CRLF is added before the final `.` when the
message does not end with one.

Source: `modules/common/smtp_core.rs`.

## Ports

| Port | Idx | Direction | Content type | Carries |
| --- | --- | --- | --- | --- |
| `net_in` | 0 | input | `OctetStream` | Transport events |
| `net_out` | 0 | output | `OctetStream` | Dial, send and close commands |
| `status_out` | 1 | output | `OctetStream` | One status line per submission performed |
| `request_in` | 1 | input | `ExchangeRequest` | Submissions, records up to 2048 bytes |
| `response_out` | 2 | output | `ExchangeResponse` | One answer per submission, its body an `SmtpResult` |

## Submissions

A submission is an exchange request:

| Record | Contents |
| --- | --- |
| HEAD | Method `POST`; `target` is the one recipient mailbox; headers `mail-from` and, optionally, `mail-account`; MORE when a message follows |
| BODY | The message, header block and body, within the credit granted |
| CREDIT | Response credit for the answer's body |
| ABORT | Gives up the submission and closes the connection |

Recipient and sender are at most 256 bytes each. A message for several
recipients is several submissions, so each result concerns one recipient.

No message bytes ride in the HEAD: `request_in` declares `inline_body = 0`. The
module grants 2032 bytes of credit at once when MORE is set, then returns credit
as bytes leave for the relay, so no message is held whole.

One submission is performed at a time. Another that arrives before the current
one has finished, its `QUIT` included, is answered `503` and may be repeated.

### Refusals

These are answered with no body, before a connection opens:

| Status | Cause |
| --- | --- |
| `400` | The method is not `POST`; the recipient or `mail-from` is missing, or holds a control character, `<` or `>`; `mail-account` is not an item name; or there is neither an account nor an `authority` |
| `413` | The recipient or the sender is over 256 bytes |
| `503` | Another submission is in progress, or the module is draining |

A HEAD that carries body bytes, and a BODY past its credit or past the end of
the message, are answered with ABORT `CREDIT_OVERRUN`.

## Results

Every other submission is answered once with an `SmtpResult`, under a status
that says who decided:

| Status | Meaning |
| --- | --- |
| `200` | The relay gave a verdict, or the credentials or account could not be used |
| `502` | The relay could not be reached, or closed the connection before deciding |
| `504` | A deadline passed |

The result rides in the HEAD when the requester's credit covers it. Otherwise
the HEAD goes first with MORE, and the result follows once credit arrives. An
answer is retained until the channel takes it.

Multi-byte fields are little-endian:

| Offset | Width | Field |
| --- | --- | --- |
| 0 | 1 | `op`, always `0x6F` |
| 1 | 1 | `outcome` |
| 2 | 1 | `phase` reached |
| 3 | 2 | `code`, the final reply code |
| 5 | 1 | Enhanced status class, 0 when the reply carried none |
| 6 | 2 | Enhanced status subject |
| 8 | 2 | Enhanced status detail |
| 10 | 4 | `peer_ip`, the relay's v4 address, zero when it was dialled by name |
| 14 | 2 | `peer_port` |
| 16 | 2 | `text_len` |
| 18 | `text_len` | The last line of the reply, at most 256 bytes |

| Outcome | Meaning | Status |
| --- | --- | --- |
| 0 | Accepted | `200` |
| 1 | Refused permanently (5xx) | `200` |
| 2 | Refused for now (4xx) | `200` |
| 3 | Protocol error | `200` |
| 4 | The connection could not be opened | `502` |
| 5 | A deadline passed | `504` |
| 6 | The connection closed before a final reply | `502` |
| 9 | Credentials are configured but could not be sent | `200` |
| 10 | No such account, or it lacks `host`, `username` or `password` | `200` |
| 11 | This application may not read the account | `200` |
| 12 | The account could not be read | `200` |
| 13 | The account's host, port or credentials are unusable | `200` |

An outcome of 0 says the relay accepted the message, not that it was delivered.

| Phase | Reached | Phase | Reached |
| --- | --- | --- | --- |
| 0 | Not connected | 6 | `DATA` |
| 1 | Connecting | 7 | Message body |
| 2 | Greeting | 8 | `QUIT` |
| 3 | `EHLO` | 9 | Done |
| 4 | `MAIL FROM` | 10 | Failed |
| 5 | `RCPT TO` | 11 | `AUTH` |

Source: `modules/common/smtp_wire.rs`.

## Parameters

| Id | Name | Default | Meaning |
| --- | --- | --- | --- |
| 2 | `helo` | `localhost` | Domain sent with `EHLO`, cut at 256 bytes |
| 3 | `mail_from` | (none) | Sender of the configured submission, cut at 256 bytes |
| 4 | `rcpt_to` | (none) | Recipient of the configured submission, cut at 256 bytes |
| 5 | `body` | (none) | Message of the configured submission, any length, held in the heap until it ends |
| 6 | `auth_user` | (none) | `AUTH PLAIN` username, cut at 120 bytes; setting it turns authentication on |
| 7 | `auth_pass` | (none) | `AUTH PLAIN` password, cut at 120 bytes |
| 8 | `channel_confidential` | 0 | Non-zero declares that a `tls` module sits in front |
| 9 | `authority` | (none) | Relay as `host[:port]`, port 25, with a host name of at most 253 bytes |

Id 1 is reserved.

With `mail_from` and `rcpt_to` both set, that submission is performed once at
startup and its only outcome is the line on `status_out`. Without them the
module waits for `request_in`.

An `authority` that does not parse refuses construction, as does a `body` the
heap cannot hold. `authority` may be left out only when no submission is
configured, and then every submission must name an account. A name is sent as a
name for the network provider to resolve.

## Authentication

Authentication is `AUTH PLAIN` (RFC 4616) with an empty authorisation identity
and an initial response, in one round trip. A password without a username is
ignored.

`AUTH PLAIN` sends the password in the clear, and the module cannot see whether
the channel below it is encrypted. It sends credentials only when
`channel_confidential` is set and the relay's `EHLO` reply offers `PLAIN`.
Otherwise the submission ends with outcome 9. It never falls back to an
unauthenticated submission. The staged command is cleared once it has been sent.

## Accounts

A submission with a `mail-account` header is sent from an item of the graph's
`secret` provider. The item name is at most 96 bytes: segments of lower-case
letters, digits, `_` and `-`, separated by single slashes.

| Field | Meaning |
| --- | --- |
| `host` | Submission server, a name or an address with no port |
| `port` | Its port; 465 when absent |
| `username`, `password` | `AUTH PLAIN` credentials, at most 120 bytes each, with no NUL |

The connection goes to the item's `host`, whatever `authority` says, and logs in
with the item's credentials. A requester therefore handles an account name and
never a password, and cannot direct a password to another server. The provider
decides which items the application may read.

The item is read once per submission, so a changed password applies to the next
one. The credentials are cleared when the submission ends.

Accounts need `channel_confidential`, which is checked before the item is read.
Compose `tls` with `peer_auth: ca_dns` and no `verify_hostname`, so that each
server's certificate is checked against the account's host.

## Timing

| Deadline | Covers |
| --- | --- |
| 10 s | From the transport taking the dial to its answer |
| 15 s | From the connection opening to the greeting |
| 15 s | Each command, from staging it to its reply, `QUIT` included |
| 15 s | Each span of the message, from staging it to the next span or the final reply |
| 15 s | Reading an account, and waiting to dial, both from the submission's arrival |

A requester that stalls its message runs out the same 15 s, and the submission
ends as a deadline. An account that is not read in time is outcome 12.

A dial that timed out stays outstanding until the transport answers it, and a
connection it opens late is closed unused. At most 8 dials are outstanding, or 2
on a 32-bit target.

Source: `modules/foundation/smtp/mod.rs`, `modules/common/dials.rs`.

## Observability

The module declares no metrics. `status_out` carries one line per submission:

| Line | Outcome |
| --- | --- |
| `smtp: delivered` | 0 |
| `smtp: rejected` | 1, 2, 3 |
| `smtp: network error` | 4, or 6 when the transport failed after connecting |
| `smtp: timeout` | 5 |
| `smtp: connection closed` | 6, when the relay closed |
| `smtp: auth unavailable` | 9 |
| `smtp: no such account` | 10 |
| `smtp: account not allowed` | 11 |
| `smtp: account unavailable` | 12 |
| `smtp: account unusable` | 13 |
| `smtp: cancelled` | The requester aborted |

## Not implemented

- STARTTLS. Compose Fluxor's `tls` module in client mode for implicit TLS, the
  port 465 form, and set `channel_confidential`. Without it the envelope and
  message cross the network in the clear.
- Pipelining, several recipients in one submission, and connection reuse.
- `AUTH LOGIN` and `AUTH CRAM-MD5`.
- MX resolution, queuing, retry and delivery-status parsing.
- `8BITMIME` and `SMTPUTF8` negotiation.

## Related documentation

- [Protocol surfaces](../../../docs/architecture/protocol-surfaces.md): content
  types and Wave-local records by port.
- [Limit register](../../../docs/architecture/limit-register.md): every
  registered ceiling.
- [`mail`](../mail/README.md): the inbound message parser.
