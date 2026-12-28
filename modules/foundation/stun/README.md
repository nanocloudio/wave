# `stun`

STUN Binding (RFC 5389) over one UDP endpoint, in both roles. As a server the
module tells a peer the address its packets arrived from. As a client it asks
one server the same question once and reports the answer, which is how a host
behind a NAT learns its public address. It builds for rp2350 and bcm2712.

The server is always active. Setting `authority` adds the client.

## Ports

| Port | Idx | Direction | Content type | Carries |
| --- | --- | --- | --- | --- |
| `net_in` | 0 | input | `OctetStream` | Datagram events for the bound endpoint |
| `net_out` | 0 | output | `OctetStream` | Bind and send commands |
| `result_out` | 1 | output | `OctetStream` | The client's result; silent without `authority` |

## Parameters

| Id | Name | Type | Default | Meaning |
| --- | --- | --- | --- | --- |
| 1 | `port` | u16 | 3478 | UDP port to bind |
| 4 | `txn_seed` | u32 | 0 | Varies the transaction id between instances |
| 5 | `authority` | str | (none) | Server to ask as `host[:port]`, a name or a v4 literal, port 3478, at most 64 bytes. Setting it enables the client |

Ids 2 and 3 are reserved. An `authority` that does not parse is refused at
construction.

## Server

A Binding request is answered with a success response that carries
`XOR-MAPPED-ADDRESS` and `FINGERPRINT`. Everything else is refused or dropped:

| Received | Outcome |
| --- | --- |
| A datagram that is not STUN, or is malformed | Dropped |
| An indication, or a response that is not the client's | Dropped |
| A request for a method other than Binding | Error 400 |
| A `FINGERPRINT` that is present and wrong | Dropped |
| An unknown comprehension-required attribute | Error 420 |

`USERNAME`, `MESSAGE-INTEGRITY`, `PRIORITY` and `USE-CANDIDATE` are recognised,
so they do not cause error 420, but they are not acted on and no credentials are
checked. Error 420 does not list the attributes it refers to.

One reply is held at a time and is offered to `net_out` until it is taken.

## Client

The client starts one transaction when the endpoint is bound, and never starts
another. The request is sent up to seven times, first 0.5 s apart and then at
intervals that double to 16 s. After a last wait of 8 s, 39.5 s in all, the
client gives up. A send that the channel refuses does not count.

A response is accepted only if its source address and port are the server's and
its transaction id matches. A `FINGERPRINT` that is present and wrong is
refused. When `authority` is a name, the first response on the server's port
that matches the transaction id fixes the server's address.

The address is taken from `XOR-MAPPED-ADDRESS`, or from `MAPPED-ADDRESS` for
older servers. The outcome is one 9-byte record on `result_out`, held until the
channel takes it:

```text
[status: u8][ip: 4, big-endian][port: u16 LE][code: u16 LE]
```

| Status | Meaning |
| --- | --- |
| 0 | `ip` and `port` are the address the server saw |
| 1 | No response arrived in time |
| 2 | The server answered with an error, whose STUN code is `code` |
| 3 | The server's success response carried no IPv4 address |

`ip` and `port` are 0 unless the status is 0, and `code` is 0 unless it is 2.

## Timing

`timer_class = "wall_clock"`: the client's retransmissions are real time. The
server reads no clock.

## Not implemented

- ICE: gathering candidates, connectivity checks and nomination.
- TURN relaying.
- Credentials, short-term or long-term, and `ALTERNATE-SERVER`.
- Repeating the query, as a keepalive would.
- IPv6.
- Metrics.

Source: `modules/foundation/stun/mod.rs`, `modules/common/stun_core.rs`,
`modules/common/stun_txn.rs`.

## Related documentation

- [model.md](../../../docs/architecture/model.md): what Wave is, and its module
  catalogue.
- [protocol-surfaces.md](../../../docs/architecture/protocol-surfaces.md): the
  content types and records on each port.
