//! HTTP module — unified client + server.
//!
//! A single PIC module that operates in one of two modes:
//!
//! - **Server** (mode 0, default): routing, templating, file serving, and a
//!   reverse-proxy relay with backend selection, failover and 5xx accounting.
//! - **Client** (mode 1): fetches a URL, streams the response body to
//!   the data output channel.
//!
//! # Layout
//!
//! Three tiers, and the role split is a directory boundary:
//!
//! ```text
//! wire/     h1 h2 h3 ws hpack qpack huffman     I/O-free codecs, role-neutral
//! server/   mod                                 core: slots, phases, state, tick
//!           h1 h2 h3                            per-generation front ends
//!           routes listeners params             config and dispatch
//!           cache response body ws proxy        what a request is served from
//! client/   mod  h1 h2 h3                       same shape, fewer of each
//! connection.rs                                 IP-module framing constants
//! ```
//!
//! **A file is named for what it is; its directory for whose it is.**
//! `wire::h1` is the HTTP/1.1 codec, `server::h1` the HTTP/1.1 server,
//! `client::h1` the HTTP/1.1 client — one name, read in three contexts. Flat
//! names could not express that: `wire_h2.rs` and `h2.rs` were fighting over
//! `h2`, which is why the old code had to write `use super::wire_h2 as h2w`.
//!
//! **Within a role, `mod.rs` is the core and everything else is either a
//! generation or a subsystem.** A generation (`h1`, `h2`, `h3`) drives a
//! connection and is exclusive — a connection is served by exactly one. A
//! subsystem (`routes`, `cache`, `body`, …) is shared by all of them, which is
//! why a template renders identically on all three. Dependencies run one way:
//! generation → subsystem → core.
//!
//! `server/h1.rs` also carries the bind and accept phases. That lifecycle is
//! HTTP/1.1's — one connection, served to completion, then reused or closed —
//! and it is what `ConnSlot` implements; h2 and h3 reach their own front ends
//! through it.
//!
//! **A missing file is information.** There is no `client::ws` because the
//! WebSocket client is its own module (`modules/foundation/websocket`) — RFC
//! 6455's client role needs no HTTP server around it. The client has no
//! `routes`, `cache` or `proxy` either: it issues one request rather than
//! dispatching many. Those absences are decisions, and they are visible from
//! `ls` rather than only from prose.
//!
//! `client::h3` exists and `server::h3` does too, which is the boundary working
//! as intended: all HTTP logic is this module's, QUIC is Fluxor's, and the
//! codecs under `wire/` serve both directions rather than being written twice.
//! The client lived inside `server/h3.rs` for a while — h3 was server-only when
//! that file was written — which put the one capability three documents denied
//! having under the wrong role as well.
//!
//! Everything under `wire/` is pure: no syscalls, no channels, no clock. That is
//! the tier the RFC vectors pin, and the boundary is enforced by where the file
//! sits rather than by convention.
//!
//! # Server mode
//!
//! Each route maps a URL path prefix to a handler:
//!
//! | id | Handler | Description |
//! |----|---------|-------------|
//! | 0  | static | Serve an inline body as-is |
//! | 1  | template | Serve an inline body with `{{ var }}` substitution |
//! | 2  | file | Stream a file from storage, source index parsed from the URL |
//! | 3  | proxy | Relay to an upstream server — dial, forward, stream back |
//! | 4  | websocket | Accept the upgrade and echo frames internally |
//! | 5  | websocket_fanout | Upgrade, then route frames to the `ws_out` port |
//! | 6  | stream | Like `file` with a config-fixed source, straight through `send_buf` |
//! | 7  | fs_file | Serve an absolute `fs_path` through the FS_CONTRACT provider |
//! | 8  | fs_list | List a directory as one-shot JSON, built at request time |
//! | 9  | websocket_session | Fan-out with per-session isolation — no replay across sessions |
//! | 10 | grpc | gRPC unary: length-prefixed message echo + `grpc-status: 0` trailer |
//! | 11 | app | Hand the request to a downstream module via `request_out`/`response_in` |
//!
//! WebSocket and HTTP routes share the same TCP/TLS listen socket: the
//! connection arrives, the request is parsed as HTTP/1, and routes
//! marked `handler=4` switch the connection into RFC 6455 frame mode
//! when the client sends an `Upgrade: websocket` request.
//!
//! # Client mode
//!
//! Fetches data from an HTTP URL and outputs the body to a channel.
//! From the consumer's perspective, this looks identical to the SD
//! module — just bytes flowing through a channel.
//!
//! # Parameters
//!
//! | Tag   | Name        | Type | Default | Description                                         |
//! |-------|-------------|------|---------|-----------------------------------------------------|
//! | 0     | mode        | u8   | 0       | 0=server, 1=client                                  |
//! | 1     | port        | u16  | 80      | TCP listen port (server)                            |
//! | 2     | body        | str  | (none)  | Inline body for the default route (server)          |
//! | 3     | path        | str  | "/"     | URL path (client mode)                              |
//! | 4     | —           | —    | —       | retired                                             |
//! | 5     | protocol    | u8   | 0       | Client: 0 = HTTP/1.1, 1 = HTTP/2                    |
//! | 6     | request_body | str | (none)  | Client request body                                 |
//! | 7     | websocket   | u8   | 0       | Client: upgrade to WebSocket                        |
//! | 8     | host_tcp    | u8   | 0       | 1 = downstream is kernel TCP: whole frames per send on rp too (aarch64 always sends whole frames) |
//! | 9     | grpc        | u8   | 0       | Client: frame the request as gRPC                   |
//! | 10-89 | route_N_*   | —    | —       | Route params, eight blocks of ten (server mode)     |
//! | 90    | routes_prefix | str | (none) | Store prefix for dynamic routes (`dyn_tables`: full, h2, exchange; refused elsewhere) |
//! | 91    | listeners_prefix | str | (none) | Store prefix for dynamic listeners (`dyn_tables`; refused elsewhere) |
//! | 100   | h3          | u8   | 0       | Serve HTTP/3 over the `mux` contract                |
//! | 101   | —           | —    | —       | retired                                             |
//! | 102   | h2_max_streams | u8 | 16    | Server: concurrent HTTP/2 streams per connection, advertised and enforced (1..=16; 0 = 16) |
//! | 103   | —           | —    | —       | unassigned                                          |
//! | 104   | header_timeout_ms | u32 | 10000 | Close a connection with no complete head (0 = off) |
//! | 105   | keepalive_idle_ms | u32 | 60000 | Close a keepalive with no next request (0 = off)   |
//! | 106   | pressure_idle_ms | u32 | 2000  | Keepalive limit once the table is ¾ full (0 = off)  |
//! | 107   | stall_ms    | u32  | 15000   | Close a connection whose bytes stopped moving (0 = off) |
//! | 108   | ws_idle_ms  | u32  | 0       | WebSocket: ping at half, close at full (0 = off)    |
//! | 109   | client_header_ms | u32 | 15000 | Client: request sent to final response head (0 = off) |
//! | 110   | client_stall_ms | u32 | 15000 | Client: no byte progress (0 = off)                  |
//! | 111   | client_total_ms | u32 | 60000 | Client: whole request, connect included (0 = off)   |
//! | 112   | authority   | str  | (none)  | Client: `host[:port]` — dialled (`default_port` when it names none), verified, sent verbatim as Host / `:authority`; empty = open |
//! | 113   | method      | u8   | 1 (GET) | Client: request verb                                |
//! | 114   | client_keep_alive | u8 | 0   | Client: reuse one connection across exchanges       |
//! | 115   | ws_multi_client | u8 | 0     | WebSocket fan-out: addressed clients, no displacement |
//! | 116   | anchor_id   | str  | WAVEHTTP | Session anchor: 16 hex chars naming this anchor   |
//! | 117   | session_drain_ms | u32 | 500 | Session anchor: the swap window and DRAIN deadline |
//! | 118   | handoff_after_frames | u32 | 0 | Session anchor: swap workers every N envelopes (0 = never) |
//! | 119   | sessions_prefix | str | (none) | Session anchor: store prefix whose `active` row picks the worker |
//! | 130   | table_volume | str | (none) | The store the tables follow: a keyed volume or `platform`; empty, the default |
//! | 131   | fs_root     | str  | (none)  | Server: serve `<fs_root><path>` for a request no route matches; a directory serves its `index.html` (`full`, `exchange`) |
//! | 132   | default_port | u16 | 80      | Client: the port dialled for an authority naming none; `Host` stays as written (443 behind `tls`) |
//! | 133   | connect_timeout_ms | u32 | 10000 | Client and proxy: first dial to connection, redials of a busy transport included (0 = 10000) |
//! | 134   | request_queue | u16 | 64 (aarch64), 4 | Exchange client: request heads held waiting their turn, 2 KiB of heap each (plus 6 KiB once) when `request_in` is wired (1..=1024; `exchange`, `h1_exchange`) |
//! | 135   | app_inline_body | u32 | 8192 | Server: request-body bytes a `request_out` HEAD carries inline; the composer writes the smallest `inline_body` its applications take (0..=8192) |
//! | 136   | app_record_limit | u32 | 8192 | Server: largest `request_out` record; the composer writes the smallest its applications accept (1024..=8192). A head that cannot fit is 431 |
//! | 120-121 | —         | —    | —       | retired                                             |
//! | 122-129 | route_N_max_body_kib | u32 | 0 | Route N's request-body ceiling in KiB (0 = 64 KiB); at most 1 TiB |

#![cfg_attr(not(feature = "host-test"), no_std)]
// PIC library code must not panic; surface errors through the ABI.
#![deny(clippy::unwrap_used)]
#![allow(
    unused_imports,
    reason = "one source serves every `[[variant]]`: the \
              `h1`/`h2`/`h3`/`ws`/`app`/`exchange`/`session`/`fs_root` \
              features each compile a different subset of this module's \
              submodules, so a `use` one variant reaches is unreferenced in \
              another"
)]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

// The exchange contract: the records every request and its answer travel in.
// This module speaks it in both roles — as the REQUESTER toward the application
// behind a `HANDLER_APP` route (`server/app.rs`), and as the PROVIDER a graph
// asks through the client (`client/provider.rs`). Mounted once by the SDK and
// named here so the server, the client and the wire layer read one definition.
pub(crate) use abi::contracts::exchange;
pub(crate) use abi::contracts::exchange_http;

// `pub` under host-test only, matching how `server` is exposed: the suites are
// separate crates and need real `pub` to reach in, while the firmware links one
// crate and keeps its symbol surface unchanged.
#[cfg(not(feature = "host-test"))]
mod client;
#[cfg(feature = "host-test")]
pub mod client;
mod connection;
#[cfg(not(feature = "host-test"))]
mod server;
// Exposed under host-test so the harness can unit-test the DynRoute
// arena matching/selection directly. The
// firmware symbol surface is unchanged (private otherwise).
#[cfg(feature = "host-test")]
pub mod server;

// Feature gates: HTTP/2 (h2 + hpack + wire_h2 +
// client_h2) and HTTP/3 (h3 + qpack + wire_h3) compile only when their
// feature is enabled. `[[variant]]` in manifest.toml drives which
// prebuilt fmod carries them — `http.fmod` (default = full) has both;
// `http-web.fmod` is h1+ws only, dropping ~4.65k LOC of flash the
// embedded single-connection targets never exercise. h1 and ws are
// always compiled (ws gating is deferred — its seams are ~10x wider;
// see the README's variants section).
// Wire codecs live in `wire/`, one file per generation, all I/O-free. See
// `wire/mod.rs`; the per-generation feature gating is there rather than here.
#[cfg(not(feature = "host-test"))]
mod wire;
#[cfg(feature = "host-test")]
pub mod wire;

// The HTTP route-key core: what a request's canonical `(host, port, path)`
// is, and which requests name two authorities at once. Shared with a load
// balancer through `wave-common`, so a `host` this server refuses as
// ambiguous is one the balancer refuses too. Not feature-gated: every
// generation has an authority to check. Mounted public at the root, as every
// shared core is: the key derivation and digest are the balancer's half, kept
// live for the lint and left out of the image by the link.
pub mod route_key {
    include!("../../common/http_route_key.rs");
}

// Which dial an answer is for, and how many are out, for the proxy and the
// client alike. Mounted public at the root, as every shared core is.
pub mod dials {
    include!("../../common/dials.rs");
}

// RFC 7541 Appendix B Huffman code + decoder, the shared core HPACK and QPACK
// both decode with. Gated on h2 OR h3, NOT h2 alone: RFC 9204 §4.1.2 has QPACK
// reuse this exact code, so an h3-without-h2 variant still needs it. Living
// inside `hpack` made h3 depend on h2, which defeats the point of the variant
// split. Mounted public at the root, as every shared core is.
#[cfg(any(feature = "h2", feature = "h3"))]
pub mod huffman {
    include!("../../common/huffman_core.rs");
}

// The HTTP/3 DATAGRAM payload core: the RFC 9297 context-id prefix this
// server reads and writes, and the bounded capsule envelope. Mounted public at
// the root, as every shared core is: the envelope is a level-1 capability with
// its own harness fixture, kept live for the lint and left out of the image by
// the link.
#[cfg(feature = "h3")]
#[path = "../../common/h3_datagram.rs"]
pub mod h3_datagram;

// What HTTP/3 owes its transport beside stream data, for the server and the
// client alike.
#[cfg(all(feature = "h3", not(feature = "host-test")))]
mod h3_transport;
#[cfg(all(feature = "h3", feature = "host-test"))]
pub mod h3_transport;

// The WebSocket admission record layouts, shared with `ws_net`, which is the
// application side of the same ports. Mounted public at the root, as every
// shared core is: the halves the server does not speak (the request parse, the
// decision write, the event parse) are the application's, kept live for the
// lint and left out of the image by the link.
pub mod ws_admit {
    include!("../../common/ws_admit.rs");
}

use client::ClientState;
use connection::NET_BUF_SIZE;
use server::ServerState;

// ── Mode constants ─────────────────────────────────────────────────────────

const MODE_SERVER: u8 = 0;
const MODE_CLIENT: u8 = 1;

// ── Top-level module state ─────────────────────────────────────────────────

/// The connect timeout in force: the `connect_timeout_ms` param, or the
/// default when it is 0.
pub(crate) fn connect_timeout_ms(s: &HttpState) -> u32 {
    if s.connect_timeout_ms == 0 {
        connection::CONNECT_TIMEOUT_DEFAULT_MS
    } else {
        s.connect_timeout_ms
    }
}

#[repr(C)]
struct HttpState {
    syscalls: *const SyscallTable,
    mode: u8,
    /// 1 — downstream is a kernel TCP stack, so off aarch64 each
    /// `CMD_SEND` carries a whole frame rather than one MSS. aarch64 sends
    /// whole frames either way (`server::per_send_cap`): fluxor's `ip`
    /// segments an 8 KiB record itself, as kernel TCP does.
    host_tcp: u8,
    _mode_pad: [u8; 2],
    /// From a dial's first attempt to its connection, redials included
    /// (`connect_timeout_ms`, tag 133); 0 reads as the default. Read through
    /// [`connect_timeout_ms`].
    connect_timeout_ms: u32,

    // Network channels are shared by both modes (in[0] = net_in,
    // out[0] = net_out). The IP module sees one client per http
    // instance regardless of role.
    net_in_chan: i32,
    net_out_chan: i32,
    net_buf: [u8; NET_BUF_SIZE],

    /// Server mode: serve HTTP/3 over the `mux` contract on the same
    /// `net_in`/`net_out` pair, instead of HTTP/1+2 over net_proto. Set by the
    /// `h3` parameter; the transport in front is Fluxor's `quic` with an `h3`
    /// ALPN (see docs/architecture/http3-ownership.md).
    h3_mode: u8,

    /// The earliest clock deadline (`dev_millis`) a step tested and found
    /// not yet due ([`wake_by`]); `u64::MAX` when none. The step's wake is
    /// armed for it ([`arm_wake`]).
    wake_ms: u64,
    /// 1 when a step stopped with work of its own left for the next pass
    /// ([`wake_next_pass`]).
    wake_next: u8,
    /// Hot-path counters emitted as `[http] tlm dt=… rx=… tx=… idle=… bp=…`
    /// every `HTTP_TLM_PERIOD_MS`. `rx` counts MSG_DATA payload
    /// bytes drained off `net_in_chan`; `tx` counts response bytes
    /// pushed onto `net_out_chan` from the send-file / send-response
    /// paths. `bp` increments when `step_send_file` short-writes.
    tlm: TlmCounters,
    tlm_scratch: [u8; TLM_LINE_BUF_SIZE],

    server: ServerState,
    client: ClientState,

    /// Server-mode HTTP/3 state — the request-stream slot table, the
    /// session table and their emission cursors — on the module heap. Taken
    /// at construction only by a server whose `h3` param selects HTTP/3
    /// (`alloc_h3`), and null everywhere else: an instance that never speaks
    /// HTTP/3 carries neither the state nor the heap for it. Reached only
    /// through `server::h3::state`, which answers `None` while it is null.
    /// Feature-gated, so a variant without `h3` has not even the pointer.
    #[cfg(feature = "h3")]
    h3: *mut server::h3::H3State,

    /// Client-mode HTTP/3 exchange state, on the same terms as `h3`: taken at
    /// construction by a client whose `h3` param is set, null otherwise, and
    /// reached only through `client::h3::state`.
    #[cfg(feature = "h3")]
    h3_client: *mut client::h3::H3Client,
}

/// Least time between two `[http] tlm` lines, on the clock. The telemetry
/// metrics and the `[http] state` line ride the same beat.
const HTTP_TLM_PERIOD_MS: u32 = 5000;

/// Longest wait armed at once; a later deadline is re-armed on waking.
const HTTP_WAIT_MAX_MS: u64 = 60_000;

/// Note a clock deadline (`dev_millis`, ms) the step tested and found not
/// yet due: the step's wake is armed for the earliest one noted.
#[inline(always)]
pub(crate) fn wake_by(s: &mut HttpState, at_ms: u64) {
    if at_ms < s.wake_ms {
        s.wake_ms = at_ms;
    }
}

/// [`wake_by`] for a budget of `budget_ms` running from `start_ms`; a budget
/// of 0 is off and notes nothing.
#[inline(always)]
pub(crate) fn wake_after(s: &mut HttpState, start_ms: u64, budget_ms: u64) {
    if budget_ms != 0 {
        wake_by(s, start_ms.saturating_add(budget_ms));
    }
}

/// The step stopped with work of its own left that no input, drained output
/// or provider answer will wake it for: it is stepped again next pass.
#[inline(always)]
pub(crate) fn wake_next_pass(s: &mut HttpState) {
    s.wake_next = 1;
}

// ── Parameter schema ───────────────────────────────────────────────────────
//
// Tags must be stable: external configs reference these by ID. Adding
// a new param appends a new tag; the macro emits PARAM_SCHEMA bytes
// embedded in the .fmod, which the host config tool reads to validate
// YAML against the runtime schema.

mod params_def {
    use super::client;
    use super::client::MAX_PATH_LEN;
    use super::server;
    use super::wire;
    use super::HttpState;

    use super::{p_u16, p_u32, p_u8};

    fluxor_rt::define_params! {
        HttpState;

        0, mode, u8, 0
            => |s, d, len| { s.mode = p_u8(d, len, 0, 0); };

        // A bind is not an authority: the server listens here, and the
        // client's port lives inside `authority`.
        1, port, u16, 80
            => |s, d, len| { s.server.port = p_u16(d, len, 0, 80); };

        2, body, str_chunked, 0
            => |s, d, len| { server::params::parse_route_body(s, 0, d, len); };

        3, path, str, 0
            => |s, d, len| {
                if len > MAX_PATH_LEN { s.client.request_invalid = 1; }
                let n = if len > MAX_PATH_LEN { MAX_PATH_LEN } else { len };
                s.client.path_len = n as u16;
                let mut i = 0;
                while i < n {
                    s.client.path[i] = *d.add(i);
                    i += 1;
                }
            };

        // 4: host_ip — retired. `authority` is the client's one address.

        5, protocol, u8, 0
            => |s, d, len| { s.client.protocol = p_u8(d, len, 0, 0); };

        6, request_body, str, 0
            => |s, d, len| { client::parse_request_body(s, d, len); };

        7, websocket, u8, 0
            => |s, d, len| { s.client.websocket = p_u8(d, len, 0, 0); };

        // 1 = downstream is a kernel TCP stack: off aarch64, send whole
        // frames rather than one MSS a CMD_SEND. Nothing is dropped either
        // way (the transport leaves what its send buffer cannot take on the
        // lane); see `server::per_send_cap`.
        8, host_tcp, u8, 0
            => |s, d, len| { s.host_tcp = p_u8(d, len, 0, 0); };

        // Serve HTTP/3 over the `mux` contract on net_in/net_out instead of
    // HTTP/1+2 over net_proto. The transport in front is fluxor's `quic` with
    // an `h3` ALPN — see docs/architecture/http3-ownership.md.
    //
    // Tag 100, deliberately clear of the route block: route `n` occupies
    // `10*(n+1) + field` up to 89, 90/91 are the routes/listeners prefixes, and
    // 92/93 must stay UNDEFINED — `bounds_saturation.rs` configures a 9th route
    // at 92/93 to prove the TLV walk skips unknown tags instead of writing past
    // the table, and a definition there would turn that probe into a live
    // parameter.
    100, h3, u8, 0
        => |s, d, len| { s.h3_mode = p_u8(d, len, 0, 0); };

    // 101 is unassigned. The body ceiling is each route's own
    // (`route_N_max_body_kib`, 122-129).

    // 102 and 103 are unassigned. A graph-driven request carries its own
    // `content-type` among its headers, and its answer carries the origin's
    // status as it is.

    // ── Connection lifetime (server) ──
    //
    // Milliseconds; 0 disables the deadline. Nothing else on the path closes
    // an established connection that stops talking (see
    // `server::ServerState::header_timeout_ms`), so these are the only thing
    // between a silent peer and a slot held forever. Defaults chosen so an
    // interactive client never meets them and a stalled one meets them
    // before the table fills.
    //
    // Tags 104-108 follow 100-103 in the post-route block; 92/93 stay
    // undefined for `bounds_saturation.rs`.
    104, header_timeout_ms, u32, 10_000
        => |s, d, len| { s.server.header_timeout_ms = p_u32(d, len, 0, 10_000); };
    105, keepalive_idle_ms, u32, 60_000
        => |s, d, len| { s.server.keepalive_idle_ms = p_u32(d, len, 0, 60_000); };
    106, pressure_idle_ms, u32, 2_000
        => |s, d, len| { s.server.pressure_idle_ms = p_u32(d, len, 0, 2_000); };
    107, stall_ms, u32, 15_000
        => |s, d, len| { s.server.stall_ms = p_u32(d, len, 0, 15_000); };
    // Off by default: a server is not obliged to ping (RFC 6455 §5.5.2) and
    // a quiet socket is the ordinary state of most WebSockets.
    108, ws_idle_ms, u32, 0
        => |s, d, len| { s.server.ws_idle_ms = p_u32(d, len, 0, 0); };

    115, ws_multi_client, u8, 0
        => |s, d, len| { s.server.ws_multi_client = u8::from(p_u8(d, len, 0, 0) != 0); };

    // Concurrent HTTP/2 streams a connection carries, as SETTINGS advertise
    // them and the stream table enforces them. At most the table's size:
    // a larger figure is refused at construction rather than advertised
    // and then broken.
    102, h2_max_streams, u8, 0
        => |s, d, len| { s.server.h2_max_streams = p_u8(d, len, 0, 0); };

    109, client_header_ms, u32, 15_000
        => |s, d, len| { s.client.client_header_ms = p_u32(d, len, 0, 15_000); };
    110, client_stall_ms, u32, 15_000
        => |s, d, len| { s.client.client_stall_ms = p_u32(d, len, 0, 15_000); };
    111, client_total_ms, u32, 60_000
        => |s, d, len| { s.client.client_total_ms = p_u32(d, len, 0, 60_000); };

    // `host[:port]`: where the client connects, what the transport in front
    // verifies, and what goes on the wire as `Host:` / `:authority`, all one
    // value. `default_port` (132) when it names none. Empty leaves the client OPEN to the
    // authority each request's `host` header names.
    112, authority, str, 0 => |s, d, len| {
        // Held whole or not at all. An over-long one is marked and refused at
        // construction rather than trimmed to fit: the trim would name a
        // different host, and one that still parses.
        if len > client::AUTHORITY_MAX {
            s.client.authority_oversize = 1;
            return;
        }
        core::ptr::copy_nonoverlapping(d, s.client.authority.as_mut_ptr(), len);
        s.client.authority_len = len as u16;
    };
    113, method, u8, 1 => |s, d, len| {
        let code = p_u8(d, len, 0, wire::method::GET);
        if wire::method::method_name(code).is_empty() { s.client.request_invalid = 1; }
        s.client.method = code;
    };
    114, client_keep_alive, u8, 0 => |s, d, len| { s.client.keep_alive = p_u8(d, len, 0, 0); };

    // Session anchor (server/session.rs). All inert unless the anchor
    // control ports are wired.
    116, anchor_id, str, 0
        => |s, d, len| { server::session::set_anchor_id(s, d, len); };
    117, session_drain_ms, u32, 500
        => |s, d, len| { server::session::set_drain_ms(s, p_u32(d, len, 0, 500)); };
    118, handoff_after_frames, u32, 0
        => |s, d, len| { server::session::set_handoff_after_frames(s, p_u32(d, len, 0, 0)); };
    119, sessions_prefix, str, 0
        => |s, d, len| { server::session::set_sessions_prefix(s, d, len); };

    // 120 and 121 are unassigned. A request body reaches the application
    // as a stream of records.

    // Each route's request-body ceiling, in KiB; 0 is the 64 KiB default.
    // Beside the route block rather than in it: route `n`'s ten tags are all
    // taken. A body past the ceiling is refused with 413, never truncated.
    122, route_0_max_body_kib, u32, 0
        => |s, d, len| { server::params::set_route_max_body(s, 0, d, len); };
    123, route_1_max_body_kib, u32, 0
        => |s, d, len| { server::params::set_route_max_body(s, 1, d, len); };
    124, route_2_max_body_kib, u32, 0
        => |s, d, len| { server::params::set_route_max_body(s, 2, d, len); };
    125, route_3_max_body_kib, u32, 0
        => |s, d, len| { server::params::set_route_max_body(s, 3, d, len); };
    126, route_4_max_body_kib, u32, 0
        => |s, d, len| { server::params::set_route_max_body(s, 4, d, len); };
    127, route_5_max_body_kib, u32, 0
        => |s, d, len| { server::params::set_route_max_body(s, 5, d, len); };
    128, route_6_max_body_kib, u32, 0
        => |s, d, len| { server::params::set_route_max_body(s, 6, d, len); };
    129, route_7_max_body_kib, u32, 0
        => |s, d, len| { server::params::set_route_max_body(s, 7, d, len); };

    // The store every table — dynamic routes, listeners, the session
    // trigger — subscribes to and reads: a keyed `storage.namespace` volume,
    // or `platform` for the platform's own beneath a graph-local default.
    // Empty (the default): the graph's default store. The claim's
    // `selector_param`, so the composer checks the store named. Longer than
    // `TABLE_VOLUME_MAX`: refused at construction.
    130, table_volume, str, 0
        => |s, d, len| { server::params::set_table_volume(s, d, len); };

    // The directory a request no route matches is served from: `<fs_root>
    // <path>` through the FS provider, a directory's `index.html` for a path
    // naming one (server/h1.rs `begin_fs_root`). Empty, the default: such a
    // request is a 404. Carried by the `fs_root` feature (the `full` and
    // `exchange` variants); inert in a variant without it, as `h3` is.
    131, fs_root, str, 0
        => |s, d, len| {
            #[cfg(feature = "fs_root")]
            server::params::set_fs_root(s, d, len);
            #[cfg(not(feature = "fs_root"))]
            let _ = (s, d, len);
        };

    // The port the client dials for an authority — its own `authority`, or
    // an open client's request `host` — that names none. Only the dial: the
    // authority still goes on the wire as written, so a client on a TLS leg
    // set to 443 sends `Host: example.com` for `example.com`, as a browser
    // does, rather than making the requester write `example.com:443`. 0 is
    // refused at construction.
    132, default_port, u16, 80
        => |s, d, len| { s.client.default_port = p_u16(d, len, 0, 80); };
    // From a dial's first attempt to its connection: a dial the transport
    // refuses as busy (`RETRY`, `NO_MEMORY`, …) is tried again at 100 ms,
    // doubling, inside this. Client and proxy dials alike. 0 = 10000.
    133, connect_timeout_ms, u32, 10_000
        => |s, d, len| { s.connect_timeout_ms = p_u32(d, len, 0, 10_000); };
    // Request heads the graph-driven client holds waiting behind the
    // exchanges it is performing (`client/provider.rs`): a heap block of
    // `QUEUE_HEAD_BYTES` each, taken when `request_in` is wired and charged
    // by the manifest's `heap_when_wired` rule on that port. 64 on aarch64,
    // 4 on the MCUs; 1 to 1024, anything else refused at construction.
    // Inert without the `exchange` feature.
    134, request_queue, u16, client::REQUEST_QUEUE_DEFAULT
        => |s, d, len| { client::set_request_queue(s, p_u16(d, len, 0, client::REQUEST_QUEUE_DEFAULT)); };
    // What `request_out` may write, as the composer negotiates it from the
    // applications the port feeds (`inline_body_param` and
    // `record_limit_param` in the manifest): request-body bytes a HEAD
    // carries inline, the rest following as BODY under credit, and the
    // largest record. A graph may set either; the composer holds it to the
    // applications' figures. Past PAYLOAD_MAX, or a record limit outside
    // `APP_RECORD_FLOOR..=RECORD_MAX`, refuses construction.
    135, app_inline_body, u32, 8192
        => |s, d, len| { s.server.app_inline_body = p_u32(d, len, 0, 8192); };
    136, app_record_limit, u32, 8192
        => |s, d, len| { s.server.app_record_limit = p_u32(d, len, 0, 8192); };

    9, grpc, u8, 0
            => |s, d, len| { s.client.grpc = p_u8(d, len, 0, 0); };

        10, route_0_path, str, 0
            => |s, d, len| { server::params::parse_route_path(s, 0, d, len); };
        11, route_0_body, str_chunked, 0
            => |s, d, len| { server::params::parse_route_body(s, 0, d, len); };
        12, route_0_handler, u8, 0
            => |s, d, len| { server::params::set_route_handler(s, 0, d, len); };
        13, route_0_proxy_ip, u32, 0
            => |s, d, len| { server::params::set_route_proxy_ip(s, 0, d, len); };
        14, route_0_proxy_port, u16, 0
            => |s, d, len| { server::params::set_route_proxy_port(s, 0, d, len); };
        15, route_0_source, u16, 0xFFFF
            => |s, d, len| { server::params::set_route_source(s, 0, d, len); };
        16, route_0_content_type, str, 0
            => |s, d, len| { server::params::parse_route_content_type(s, 0, d, len); };
        17, route_0_fs_path, str, 0
            => |s, d, len| { server::params::set_route_fs_path(s, 0, d, len); };
        18, route_0_fs_list, str, 0
            => |s, d, len| { server::params::set_route_fs_list(s, 0, d, len); };
        19, route_0_fs_filter, str, 0
            => |s, d, len| { server::params::set_route_fs_filter(s, 0, d, len); };

        20, route_1_path, str, 0
            => |s, d, len| { server::params::parse_route_path(s, 1, d, len); };
        21, route_1_body, str_chunked, 0
            => |s, d, len| { server::params::parse_route_body(s, 1, d, len); };
        22, route_1_handler, u8, 0
            => |s, d, len| { server::params::set_route_handler(s, 1, d, len); };
        23, route_1_proxy_ip, u32, 0
            => |s, d, len| { server::params::set_route_proxy_ip(s, 1, d, len); };
        24, route_1_proxy_port, u16, 0
            => |s, d, len| { server::params::set_route_proxy_port(s, 1, d, len); };
        25, route_1_source, u16, 0xFFFF
            => |s, d, len| { server::params::set_route_source(s, 1, d, len); };
        26, route_1_content_type, str, 0
            => |s, d, len| { server::params::parse_route_content_type(s, 1, d, len); };
        27, route_1_fs_path, str, 0
            => |s, d, len| { server::params::set_route_fs_path(s, 1, d, len); };
        28, route_1_fs_list, str, 0
            => |s, d, len| { server::params::set_route_fs_list(s, 1, d, len); };
        29, route_1_fs_filter, str, 0
            => |s, d, len| { server::params::set_route_fs_filter(s, 1, d, len); };

        30, route_2_path, str, 0
            => |s, d, len| { server::params::parse_route_path(s, 2, d, len); };
        31, route_2_body, str_chunked, 0
            => |s, d, len| { server::params::parse_route_body(s, 2, d, len); };
        32, route_2_handler, u8, 0
            => |s, d, len| { server::params::set_route_handler(s, 2, d, len); };
        33, route_2_proxy_ip, u32, 0
            => |s, d, len| { server::params::set_route_proxy_ip(s, 2, d, len); };
        34, route_2_proxy_port, u16, 0
            => |s, d, len| { server::params::set_route_proxy_port(s, 2, d, len); };
        35, route_2_source, u16, 0xFFFF
            => |s, d, len| { server::params::set_route_source(s, 2, d, len); };
        36, route_2_content_type, str, 0
            => |s, d, len| { server::params::parse_route_content_type(s, 2, d, len); };
        37, route_2_fs_path, str, 0
            => |s, d, len| { server::params::set_route_fs_path(s, 2, d, len); };
        38, route_2_fs_list, str, 0
            => |s, d, len| { server::params::set_route_fs_list(s, 2, d, len); };
        39, route_2_fs_filter, str, 0
            => |s, d, len| { server::params::set_route_fs_filter(s, 2, d, len); };

        40, route_3_path, str, 0
            => |s, d, len| { server::params::parse_route_path(s, 3, d, len); };
        41, route_3_body, str_chunked, 0
            => |s, d, len| { server::params::parse_route_body(s, 3, d, len); };
        42, route_3_handler, u8, 0
            => |s, d, len| { server::params::set_route_handler(s, 3, d, len); };
        43, route_3_proxy_ip, u32, 0
            => |s, d, len| { server::params::set_route_proxy_ip(s, 3, d, len); };
        44, route_3_proxy_port, u16, 0
            => |s, d, len| { server::params::set_route_proxy_port(s, 3, d, len); };
        45, route_3_source, u16, 0xFFFF
            => |s, d, len| { server::params::set_route_source(s, 3, d, len); };
        46, route_3_content_type, str, 0
            => |s, d, len| { server::params::parse_route_content_type(s, 3, d, len); };
        47, route_3_fs_path, str, 0
            => |s, d, len| { server::params::set_route_fs_path(s, 3, d, len); };
        48, route_3_fs_list, str, 0
            => |s, d, len| { server::params::set_route_fs_list(s, 3, d, len); };
        49, route_3_fs_filter, str, 0
            => |s, d, len| { server::params::set_route_fs_filter(s, 3, d, len); };

        50, route_4_path, str, 0
            => |s, d, len| { server::params::parse_route_path(s, 4, d, len); };
        51, route_4_body, str_chunked, 0
            => |s, d, len| { server::params::parse_route_body(s, 4, d, len); };
        52, route_4_handler, u8, 0
            => |s, d, len| { server::params::set_route_handler(s, 4, d, len); };
        53, route_4_proxy_ip, u32, 0
            => |s, d, len| { server::params::set_route_proxy_ip(s, 4, d, len); };
        54, route_4_proxy_port, u16, 0
            => |s, d, len| { server::params::set_route_proxy_port(s, 4, d, len); };
        55, route_4_source, u16, 0xFFFF
            => |s, d, len| { server::params::set_route_source(s, 4, d, len); };
        56, route_4_content_type, str, 0
            => |s, d, len| { server::params::parse_route_content_type(s, 4, d, len); };
        57, route_4_fs_path, str, 0
            => |s, d, len| { server::params::set_route_fs_path(s, 4, d, len); };
        58, route_4_fs_list, str, 0
            => |s, d, len| { server::params::set_route_fs_list(s, 4, d, len); };
        59, route_4_fs_filter, str, 0
            => |s, d, len| { server::params::set_route_fs_filter(s, 4, d, len); };

        60, route_5_path, str, 0
            => |s, d, len| { server::params::parse_route_path(s, 5, d, len); };
        61, route_5_body, str_chunked, 0
            => |s, d, len| { server::params::parse_route_body(s, 5, d, len); };
        62, route_5_handler, u8, 0
            => |s, d, len| { server::params::set_route_handler(s, 5, d, len); };
        63, route_5_proxy_ip, u32, 0
            => |s, d, len| { server::params::set_route_proxy_ip(s, 5, d, len); };
        64, route_5_proxy_port, u16, 0
            => |s, d, len| { server::params::set_route_proxy_port(s, 5, d, len); };
        65, route_5_source, u16, 0xFFFF
            => |s, d, len| { server::params::set_route_source(s, 5, d, len); };
        66, route_5_content_type, str, 0
            => |s, d, len| { server::params::parse_route_content_type(s, 5, d, len); };
        67, route_5_fs_path, str, 0
            => |s, d, len| { server::params::set_route_fs_path(s, 5, d, len); };
        68, route_5_fs_list, str, 0
            => |s, d, len| { server::params::set_route_fs_list(s, 5, d, len); };
        69, route_5_fs_filter, str, 0
            => |s, d, len| { server::params::set_route_fs_filter(s, 5, d, len); };

        70, route_6_path, str, 0
            => |s, d, len| { server::params::parse_route_path(s, 6, d, len); };
        71, route_6_body, str_chunked, 0
            => |s, d, len| { server::params::parse_route_body(s, 6, d, len); };
        72, route_6_handler, u8, 0
            => |s, d, len| { server::params::set_route_handler(s, 6, d, len); };
        73, route_6_proxy_ip, u32, 0
            => |s, d, len| { server::params::set_route_proxy_ip(s, 6, d, len); };
        74, route_6_proxy_port, u16, 0
            => |s, d, len| { server::params::set_route_proxy_port(s, 6, d, len); };
        75, route_6_source, u16, 0xFFFF
            => |s, d, len| { server::params::set_route_source(s, 6, d, len); };
        76, route_6_content_type, str, 0
            => |s, d, len| { server::params::parse_route_content_type(s, 6, d, len); };
        77, route_6_fs_path, str, 0
            => |s, d, len| { server::params::set_route_fs_path(s, 6, d, len); };
        78, route_6_fs_list, str, 0
            => |s, d, len| { server::params::set_route_fs_list(s, 6, d, len); };
        79, route_6_fs_filter, str, 0
            => |s, d, len| { server::params::set_route_fs_filter(s, 6, d, len); };

        80, route_7_path, str, 0
            => |s, d, len| { server::params::parse_route_path(s, 7, d, len); };
        81, route_7_body, str_chunked, 0
            => |s, d, len| { server::params::parse_route_body(s, 7, d, len); };
        82, route_7_handler, u8, 0
            => |s, d, len| { server::params::set_route_handler(s, 7, d, len); };
        83, route_7_proxy_ip, u32, 0
            => |s, d, len| { server::params::set_route_proxy_ip(s, 7, d, len); };
        84, route_7_proxy_port, u16, 0
            => |s, d, len| { server::params::set_route_proxy_port(s, 7, d, len); };
        85, route_7_source, u16, 0xFFFF
            => |s, d, len| { server::params::set_route_source(s, 7, d, len); };
        86, route_7_content_type, str, 0
            => |s, d, len| { server::params::parse_route_content_type(s, 7, d, len); };
        87, route_7_fs_path, str, 0
            => |s, d, len| { server::params::set_route_fs_path(s, 7, d, len); };
        88, route_7_fs_list, str, 0
            => |s, d, len| { server::params::set_route_fs_list(s, 7, d, len); };
        89, route_7_fs_filter, str, 0
            => |s, d, len| { server::params::set_route_fs_filter(s, 7, d, len); };

        // Dynamic-route prefix. Not a
        // `route_N_*` slot — it configures the store prefix the
        // table_consumer subscribes to (e.g. `/dataplane/edge/`). Empty
        // (default) leaves the whole dyn-route subsystem off, so an
        // unconfigured server is byte-identical.
        90, routes_prefix, str, 0
            => |s, d, len| { server::params::set_routes_prefix(s, d, len); };

        // Dynamic-listener prefix. Configures
        // the store prefix a SECOND table_consumer subscribes to (e.g.
        // `/dataplane/edge-listeners/`) for mid-life bind of pooled ports.
        // Empty (default) leaves the mid-life-bind subsystem off, so an
        // unconfigured server is byte-identical.
        91, listeners_prefix, str, 0
            => |s, d, len| { server::listeners::set_listeners_prefix(s, d, len); };
    }
}

// ── Exported PIC interface ────────────────────────────────────────────────

/// Room for what application exchanges hold while their connections cannot
/// take it: each exchange's record queue (`server::app::QUEUE_LIMIT`), and the
/// request bytes an h2 or h3 stream has received inside its flow-control
/// window and not yet forwarded. Bodies are streamed, never held whole, so
/// this bounds a working set rather than a body size. Past it, the exchange
/// that cannot be given room is refused rather than any other slowed. What an
/// `app` build reserves; [`arena_size`] counts it only when `app` is on.
#[cfg(all(feature = "app", target_arch = "aarch64"))]
const APP_BUFFER_BUDGET: u32 = 16 << 20;
#[cfg(all(feature = "app", not(target_arch = "aarch64")))]
const APP_BUFFER_BUDGET: u32 = server::app::QUEUE_LIMIT;
#[cfg(not(feature = "app"))]
const APP_BUFFER_BUDGET: u32 = 0;

/// What an `h2` build allocates for one connection on the h2c preface: its h2
/// state, and the header table it starts with where one is kept, with that
/// allocation's own overhead. [`arena_size`] counts it only when `h2` is on.
#[cfg(feature = "h2")]
const H2_CONN_BYTES: u32 = {
    let table = wire::hpack::FIRST_TABLE_BYTES as u32;
    let overhead = if table > 0 { ALLOC_OVERHEAD } else { 0 };
    core::mem::size_of::<server::h2::H2State>() as u32 + table + overhead
};
#[cfg(not(feature = "h2"))]
const H2_CONN_BYTES: u32 = 0;

/// The arena's own cost of an allocation: its 8-byte header and the padding to
/// a 16-byte boundary.
const ALLOC_OVERHEAD: u32 = 16;

/// The compiled features that move the heap arena: `h2` (per-connection h2
/// state) and `app` (the application buffer budget). The variant's feature
/// set, as [`arena_size`] takes it.
#[derive(Clone, Copy)]
pub struct ArenaFeatures {
    pub h2: bool,
    pub app: bool,
    pub ws: bool,
}

/// This build's [`ArenaFeatures`].
pub const COMPILED_FEATURES: ArenaFeatures = ArenaFeatures {
    h2: cfg!(feature = "h2"),
    app: cfg!(feature = "app"),
    ws: cfg!(feature = "ws"),
};

/// Heap arena size — sized for the **working set**, not the slot
/// table ceiling. The slot table (`MAX_CONCURRENT_CONNS`) is the
/// architectural cap on simultaneous in-flight connections; the
/// arena (`ARENA_WORKING_SET_CONNS`) is the realistic peak number
/// of *active* connections the system serves at once. When the
/// arena fills, `alloc_free_slot` returns `None` and the demux
/// closes the new conn cleanly — graceful overload behaviour, no
/// silent drops.
///
/// Decoupling these means a 1024-slot table on aarch64 doesn't
/// require 16+ MiB of pre-reserved arena that's idle 99% of the
/// time. The arena holds:
///   - the server's body pool: [`BODY_BUDGET_DEFAULT`], which holds the
///     inline `body:` routes plus the file-cache region
///     (`server::params::admit_body_pool` sizes the pool from the routes a
///     config declares and refuses one that does not fit),
///   - per-active-conn `recv_buf` + `send_buf` allocated on accept,
///   - per-active-conn `H2State` (6 KB on aarch64, 3 KB on a board) allocated
///     lazily on the h2c preface, and on aarch64 the 4 KiB header table the
///     connection holds until its client has our SETTINGS,
///   - what connections may read ahead with (`server::RX_AHEAD_BUDGET`),
///   - allocator overhead.
///
/// The WebSocket retention buffer is NOT in it: an instance pays for that
/// only when its graph wires `ws_in`, through the manifest's
/// `[capacities] heap_when_wired` rule, which the composer adds to that
/// instance's cap ([`ws_wired_reserve`]).
///
/// The type's default cap for a build of feature set `f` on this profile.
/// The module declares it for the build it is (`COMPILED_FEATURES`), and the
/// manifest's `[capacities] heap_from_params.base` must equal it for every
/// variant and ABI: `pack` refuses a mismatch, and the host contract test
/// evaluates it for each variant's features. A graph that inlines more than
/// it leaves room for gets a larger cap from the composer, or sets
/// `heap.arena_bytes`; the refusal names the figure.
pub const fn arena_size(f: ArenaFeatures) -> u32 {
    BODY_BUDGET_DEFAULT.saturating_add(arena_non_body_reserve_for(f))
}

// The state and, as the arena, [`arena_size`] for this build: `pack` records
// both in the signed manifest, and `MODULE_ARENA_BYTES` is the same figure for
// code that needs it at run time. Both net ports move one frame of the
// `NET_BUF_SIZE` scratch, header included: every inbound frame is read into it
// whole (a transport's record, or a mux frame from `quic`), and every command
// is assembled in it.
fluxor_rt::module_facts! {
    state: HttpState,
    arena: arena_size(COMPILED_FEATURES),
    records: [in 0 NET_IN_ACCEPTS_RECORD = NET_BUF_SIZE, out 0 NET_OUT_MAX_RECORD = NET_BUF_SIZE],
}

/// The body-pool share of the default heap cap: the file-cache region plus
/// as much again of inline `body:` routes.
pub(crate) const BODY_BUDGET_DEFAULT: u32 = (server::DEFAULT_BODY_POOL_SIZE as u32) * 2;

/// Everything the heap cap holds besides the body pool: what construction
/// allocates ([`arena_construction_reserve_for`]) and what serving allocates
/// ([`arena_runtime_reserve`]). Whatever an instance's cap leaves after this
/// is its body budget.
pub(crate) const fn arena_non_body_reserve() -> u32 {
    arena_non_body_reserve_for(COMPILED_FEATURES)
}

const fn arena_non_body_reserve_for(f: ArenaFeatures) -> u32 {
    arena_construction_reserve_for(f).saturating_add(arena_runtime_reserve(f))
}

/// What `module_new` allocates besides the body pool and the wired
/// retention buffer: slack for headers and the pool's own block.
///
/// The retention buffer is a wired-port cost, not a type cost: no graph that
/// leaves `ws_in` unwired pays its 16 KiB (2 MiB on aarch64), which on a
/// committed-heap MCU is RAM the instance would otherwise hold for nothing.
/// See [`ws_wired_reserve`].
pub(crate) const fn arena_construction_reserve_for(_f: ArenaFeatures) -> u32 {
    2048
}

/// The bytes the composer adds to an instance's cap when its graph wires
/// `ws_in` (the manifest's `heap_when_wired` rule, held equal to
/// `RETAINED_BUF_CAP` by `manifest_contract`): the retention buffer. 0 in a
/// build without `ws`, which omits the port.
pub const fn ws_wired_reserve() -> u32 {
    if cfg!(feature = "ws") {
        server::RETAINED_BUF_CAP as u32
    } else {
        0
    }
}

/// What serving allocates: the connection working set, h2 state, the
/// application buffer budget and allocator overhead.
const fn arena_runtime_reserve(f: ArenaFeatures) -> u32 {
    let per_slot_buffers = (server::RECV_BUF_SIZE + server::SEND_BUF_SIZE) as u32;
    let working_set = server::ARENA_WORKING_SET_CONNS as u32;
    let conns_buffers = per_slot_buffers.saturating_mul(working_set);
    // h2's per-connection share joins the arena budget only when the
    // feature is compiled in: the web variant does not pay for it.
    let h2_conn = if f.h2 { H2_CONN_BYTES } else { 0 };
    let h2_buffers = h2_conn.saturating_mul(working_set);
    // Up to 3 allocs per active conn (recv_buf, send_buf, h2), besides the
    // header table counted above.
    let alloc_overhead = (ALLOC_OVERHEAD * 3).saturating_mul(working_set);
    let app_budget = if f.app { APP_BUFFER_BUDGET } else { 0 };
    app_budget
        .saturating_add(conns_buffers)
        .saturating_add(h2_buffers)
        .saturating_add(server::RX_AHEAD_BUDGET)
        .saturating_add(alloc_overhead)
}

/// The heap an instance with `h3 = 1` takes for its HTTP/3 state, and the
/// manifest's `heap_per_param` term on params tag 100 (`h3`) charges per unit:
/// the larger of the server's [`server::h3::H3State`] and the client's
/// [`client::h3::H3Client`] (an instance holds the one its mode needs), plus
/// the heap's 4-byte canary, rounded to its 16-byte granularity, plus a
/// 16-byte block header (8 used, as the arena's other per-allocation
/// overhead counts it). `manifest_contract` holds the manifest's aarch64
/// figure to this, and its board figures to [`H3_HEAP_BYTES_BOARD`]; `pack`
/// cannot, since nothing it reads states it.
#[cfg(feature = "h3")]
pub const H3_HEAP_BYTES: u32 = {
    let server = core::mem::size_of::<server::h3::H3State>();
    let client = core::mem::size_of::<client::h3::H3Client>();
    let larger = if server > client { server } else { client };
    (((larger + 4 + 15) & !15) + 16) as u32
};
/// 0 in a build without `h3`: it never takes the state, and its variants'
/// manifest terms charge nothing for `h3`.
#[cfg(not(feature = "h3"))]
pub const H3_HEAP_BYTES: u32 = 0;
/// [`H3_HEAP_BYTES`] of the board builds. The harness is a host build and never
/// sees theirs, so a board build that takes another size does not compile.
pub const H3_HEAP_BYTES_BOARD: u32 = 21_584;
#[cfg(all(feature = "h3", target_arch = "arm"))]
const _: () = assert!(
    H3_HEAP_BYTES == H3_HEAP_BYTES_BOARD,
    "the HTTP/3 state has another size: H3_HEAP_BYTES_BOARD, and the manifest's thumb figures on tag 100"
);

/// What the exchange client's request queue costs the heap, for the
/// manifest's `heap_when_wired` rule on `request_in`: `bytes` (room for one
/// whole-record HEAD beyond the per-head share, and the block's own overhead)
/// once, plus `bytes_each` per `request_queue` head. `manifest_contract`
/// holds the rule to these.
#[cfg(feature = "exchange")]
pub const REQUEST_QUEUE_HEAP: (u32, u32) = (
    client::provider::QUEUE_FIXED_BYTES + client::provider::QUEUE_BLOCK_OVERHEAD,
    client::provider::QUEUE_HEAD_BYTES,
);
/// `request_queue`'s default on this build's profile.
pub const REQUEST_QUEUE_DEFAULT: u16 = client::REQUEST_QUEUE_DEFAULT;

/// Take this instance's HTTP/3 state from the heap: the server's slot and
/// session tables in server mode, the client's exchange state in client mode.
/// Called once, at construction, only when `h3` is set; the block is held for
/// the instance's life and never freed. The composer added it to the
/// instance's cap (`heap_per_param` on tag 100), so a heap that cannot give it
/// is a cap set below what the type derives, and construction is refused
/// (-12) saying so rather than leaving an HTTP/3 instance that cannot serve.
#[cfg(feature = "h3")]
unsafe fn alloc_h3(s: &mut HttpState) -> i32 {
    // SAFETY: `syscalls` was checked non-null by `module_new`. Each block is
    // `size_of` its type from a 16-byte-aligned heap, initialised whole by
    // `ptr::write` before anything reads it.
    unsafe {
        let sys = &*s.syscalls;
        if s.mode == MODE_CLIENT {
            let size = core::mem::size_of::<client::h3::H3Client>() as u32;
            let raw = heap_alloc(sys, size) as *mut client::h3::H3Client;
            if raw.is_null() {
                let m = b"[http] h3 client state does not fit the heap cap";
                dev_log(sys, 2, m.as_ptr(), m.len());
                return -12;
            }
            core::ptr::write(raw, client::h3::H3Client::new());
            s.h3_client = raw;
        } else {
            let size = core::mem::size_of::<server::h3::H3State>() as u32;
            let raw = heap_alloc(sys, size) as *mut server::h3::H3State;
            if raw.is_null() {
                let m = b"[http] h3 server state does not fit the heap cap";
                dev_log(sys, 2, m.as_ptr(), m.len());
                return -12;
            }
            core::ptr::write(raw, server::h3::H3State::new());
            s.h3 = raw;
        }
    }
    0
}

/// Whether this instance holds HTTP/3 state (`h3 = 1` in an `h3` build), for
/// tests that hold an instance without it to carrying none.
#[cfg(feature = "host-test")]
pub unsafe fn test_h3_allocated(state: *const u8) -> (bool, bool) {
    // SAFETY: the caller passes a state buffer `module_new` initialised.
    #[cfg(feature = "h3")]
    unsafe {
        let s = &*(state as *const HttpState);
        (!s.h3.is_null(), !s.h3_client.is_null())
    }
    #[cfg(not(feature = "h3"))]
    {
        let _ = state;
        (false, false)
    }
}

#[cfg(feature = "host-test")]
/// [`arena_construction_reserve_for`] this build, for tests that hold
/// construction to it.
pub fn test_arena_construction_reserve() -> u32 {
    arena_construction_reserve_for(COMPILED_FEATURES)
}

/// PIC module ABI entry: construct module state in `state`.
///
/// # Safety
/// `state` / `params` / `syscalls` are kernel-owned buffers; the loader
/// passes `state_size` ≥ `MODULE_STATE_BYTES` and `params_len` ≥ the
/// declared TLV size, both zero-init.
#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    in_chan: i32,
    out_chan: i32,
    _ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    // SAFETY: kernel-owned buffers; null-checked + size-checked before use,
    // and the kernel guarantees `state` is zero-initialised at `state_size`.
    unsafe {
        if syscalls.is_null() {
            return -2;
        }
        if state.is_null() {
            return -5;
        }
        if state_size < core::mem::size_of::<HttpState>() {
            return -6;
        }

        let s = &mut *(state as *mut HttpState);
        s.syscalls = syscalls as *const SyscallTable;
        s.mode = MODE_SERVER;
        s.net_in_chan = in_chan;
        s.net_out_chan = out_chan;

        s.h3_mode = 0;
        // The HTTP/3 state is taken below, once the params have said whether
        // this instance speaks HTTP/3 and in which role.
        #[cfg(feature = "h3")]
        {
            s.h3 = core::ptr::null_mut();
            s.h3_client = core::ptr::null_mut();
        }

        let is_tlv =
            !params.is_null() && params_len >= 4 && *params == 0xFE && *params.add(1) == 0x01;

        // The body pool is sized from the inline `body:` routes the params
        // declare, before any is staged, and a config whose routes the
        // instance's heap cannot hold is refused here — loudly, never
        // truncated.
        let declared = if is_tlv {
            server::params::scan_declared_bodies(params, params_len)
        } else {
            server::params::DeclaredBodies::NONE
        };
        let pool_bytes = match server::params::admit_body_pool(s, &declared) {
            Ok(n) => n,
            Err(rc) => return rc,
        };

        // Pre-init both modes so the body pool is ready before TLV
        // params (which may call parse_route_body) are dispatched.
        server::init(s, pool_bytes);
        client::init(s);
        if declared.total > 0 && s.server.body_pool.is_null() {
            server::params::refuse_unallocated_pool(s, pool_bytes);
            return -12;
        }

        if is_tlv {
            params_def::parse_tlv(s, params, params_len);
        } else {
            params_def::set_defaults(s);
        }

        // `h3` is a switch, and the composer charges the heap for it by its
        // value (`heap_per_param`, one block per unit): anything past 1 would
        // be charged for state no instance holds.
        if s.h3_mode > 1 {
            let m = b"[http] h3 is 0 or 1";
            dev_log(&*s.syscalls, 2, m.as_ptr(), m.len());
            return -22;
        }
        #[cfg(feature = "h3")]
        if s.h3_mode != 0 {
            let rc = alloc_h3(s);
            if rc != 0 {
                return rc;
            }
        }

        if s.mode == MODE_CLIENT {
            let rc = client::post_params(s);
            if rc != 0 {
                return rc;
            }
        } else {
            server::post_params(s);
            if s.server.inline_body_refused != 0 {
                // `parse_route_body` could not stage a body; it logged which.
                return -12;
            }
            if s.server.dyn_tables_refused != 0 {
                let m = b"[http] routes_prefix/listeners_prefix need the dyn_tables feature (full, h2, exchange)";
                dev_log(&*s.syscalls, 2, m.as_ptr(), m.len());
                return -22;
            }
            if s.server.table_volume_refused != 0 {
                let m = b"[http] table_volume is longer than the 64 bytes held for it";
                dev_log(&*s.syscalls, 2, m.as_ptr(), m.len());
                return -22;
            }
            #[cfg(feature = "h2")]
            if usize::from(s.server.h2_max_streams) > server::h2::MAX_STREAMS {
                let m = b"[http] h2_max_streams is past the 16 streams a connection holds";
                dev_log(&*s.syscalls, 2, m.as_ptr(), m.len());
                return -22;
            }
            #[cfg(feature = "app")]
            if s.server.app_inline_body as usize > exchange::PAYLOAD_MAX
                || !(server::app::APP_RECORD_FLOOR..=exchange::RECORD_MAX)
                    .contains(&(s.server.app_record_limit as usize))
            {
                let m =
                    b"[http] app_inline_body is past 8192, or app_record_limit outside 1024..=8192";
                dev_log(&*s.syscalls, 2, m.as_ptr(), m.len());
                return -22;
            }
            if s.server.route_body_refused != 0 {
                let m = b"[http] a route_N_max_body_kib is past the 1 TiB ceiling";
                dev_log(&*s.syscalls, 2, m.as_ptr(), m.len());
                return -22;
            }
            // An anchored instance that cannot move its sessions must not
            // load: the refusal is a construction error, not a runtime one.
            let rc = server::session::validate(s);
            if rc != 0 {
                return rc;
            }
        }

        0
    }
}

/// Whether the client is driven by the graph's exchange records.
#[cfg(feature = "h2")]
#[inline(always)]
fn client_armed(s: &HttpState) -> bool {
    #[cfg(feature = "exchange")]
    let armed = client::provider::armed(s);
    #[cfg(not(feature = "exchange"))]
    let armed = {
        let _ = s;
        false
    };
    armed
}

/// PIC module ABI entry: per-tick cooperative step.
///
/// # Safety
/// `state` must point to an initialised `HttpState`; the scheduler
/// guarantees no concurrent step invocation.
#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[link_section = ".text.module_step"]
pub unsafe extern "C" fn module_step(state: *mut u8) -> StepReturn {
    // SAFETY: `state` was initialised by `module_new`; the scheduler
    // serialises module_step calls so the `&mut *` re-borrow is unique.
    unsafe {
        if state.is_null() {
            return StepReturn::error(-1);
        }
        let s = &mut *(state as *mut HttpState);
        if s.syscalls.is_null() {
            return StepReturn::error(-1);
        }
        s.wake_ms = u64::MAX;
        s.wake_next = 0;
        let mark = progress_mark(s);
        let rc = step_body(s);
        arm_wake(s, mark);
        // A record `response_out` can never carry: holding it would wait for
        // a drain that cannot help.
        #[cfg(feature = "exchange")]
        if s.mode == MODE_CLIENT && client::provider::refused(s) != 0 {
            return StepReturn::error(client::provider::refused(s));
        }
        rc
    }
}

/// One step of the progress-mark fold: FNV-style multiply, then mix `v` in.
#[inline(always)]
pub(crate) fn fold(h: u64, v: u64) -> u64 {
    h.wrapping_mul(0x100_0000_01B3) ^ v
}

/// A fold of what a step moves: bytes either way, the client's exchange,
/// every live connection's phase, buffers and session stage, and the
/// server-wide queues. Unchanged across a step, the step made no progress.
unsafe fn progress_mark(s: &HttpState) -> u64 {
    let mut h = u64::from(s.tlm.bytes_in) | u64::from(s.tlm.bytes_out) << 32;
    if s.mode == MODE_CLIENT {
        let c = &s.client;
        h = fold(
            h,
            c.phase as u64
                | u64::from(c.h2_phase) << 8
                | u64::from(c.conn_present) << 16
                | u64::from(c.parked_present) << 24
                | u64::from(c.dial_retries) << 32
                | u64::from(c.headers_done) << 40
                | u64::from(c.ws_done) << 48
                | u64::from(c.window_update_pending) << 56,
        );
        h = fold(
            h,
            u64::from(c.recv_len)
                | u64::from(c.pending_offset) << 16
                | u64::from(c.h1_input_len) << 32
                | u64::from(c.h1_input_offset) << 48,
        );
        h = fold(
            h,
            u64::from(c.request_sent)
                | u64::from(c.request_body_sent) << 16
                | u64::from(c.bytes_received) << 32,
        );
        h = fold(h, client::progress_mark(s));
    } else {
        h = fold(h, server::progress_mark(s));
    }
    h
}

/// Arm the wake a step leaves. Progress, or work the step left for the next
/// pass ([`wake_next_pass`]), runs the next pass: a phase entered, bytes
/// moved or a buffer filled is work the next step may take further.
/// Otherwise the earliest clock the step tested ([`wake_by`]) and the
/// `[http] tlm` beat while traffic is unreported. Frames in, an output that
/// drains after a refused write and a provider's completion of a "not yet"
/// wake the module through the kernel.
unsafe fn arm_wake(s: &mut HttpState, mark: u64) {
    let sys = &*s.syscalls;
    if s.wake_next != 0 || progress_mark(s) != mark {
        dev_wake_self(sys);
        return;
    }
    let now = dev_millis(sys);
    if s.tlm.bytes_in != 0 || s.tlm.bytes_out != 0 || s.tlm.bp_steps != 0 {
        let due = tlm_due_in_ms(&s.tlm, now as u32, HTTP_TLM_PERIOD_MS);
        wake_by(s, now.saturating_add(u64::from(due)));
    }
    if s.wake_ms == u64::MAX {
        return;
    }
    let wait_ms = s.wake_ms.saturating_sub(now).min(HTTP_WAIT_MAX_MS);
    dev_wake_in(sys, (wait_ms as u32).saturating_mul(1000).max(1));
}

/// One step's work, in either mode.
unsafe fn step_body(s: &mut HttpState) -> StepReturn {
    let rx_pre = s.tlm.bytes_in;
    let tx_pre = s.tlm.bytes_out;
    let bp_pre = s.tlm.bp_steps;

    // A CLOSE the transport refused leaves `conn_present` set; retry it
    // here so every terminal path in the protocol steps gets the retry for
    // free rather than each having to carry one.
    if s.mode == MODE_CLIENT
        && s.client.conn_present != 0
        && (s.client.phase == client::Phase::Error
            || (s.client.phase == client::Phase::Done
                && (s.client.keep_alive == 0 || !s.client.response.reusable)))
    {
        let _ = client::send_close_frame(s);
    }

    let rc: StepReturn = if s.mode == MODE_CLIENT {
        // Graph-driven client: read `request_in` and place what is owed on
        // `response_out` every step, then start the next request when the
        // phase machine is free, so an idle client picks work up promptly
        // and a busy one still hears its requester's credit and aborts.
        #[cfg(feature = "exchange")]
        if client::provider::armed(s) {
            client::provider::service(s);
            if s.client.draining != 0 {
                client::provider::drain(s);
                #[cfg(feature = "h2")]
                client::h2_streams::drain(s);
                #[cfg(feature = "h3")]
                let closed = if s.h3_mode != 0 {
                    client::h3::close_session(s)
                } else {
                    client::net_quiet(s)
                };
                #[cfg(not(feature = "h3"))]
                let closed = client::net_quiet(s);
                #[cfg(feature = "h2")]
                let closed = closed && client::h2_streams::quiet(s);
                return if closed && client::provider::quiet(s) {
                    StepReturn::Done
                } else {
                    StepReturn::Continue
                };
            }
            // HTTP/2 carries many exchanges on one connection, and runs
            // the connection itself: dial, preface, streams, answers.
            #[cfg(feature = "h2")]
            if client::h2_streams::holds_requests(s) {
                client::h2_streams::step(s);
                tlm_idle_if_unchanged(&mut s.tlm, rx_pre, tx_pre, bp_pre);
                return StepReturn::Continue;
            }
            if !client::provider::busy(s) && !client::provider::probing(s) {
                #[cfg(feature = "h3")]
                let free = s.h3_mode == 0 || client::h3::idle(s);
                #[cfg(not(feature = "h3"))]
                let free = true;
                if s.h3_mode == 0 {
                    if client::preferred_generation(s) == client::GEN_H1 {
                        client::h1::idle(s);
                    } else {
                        // h2 has no idle step of its own, and an armed client
                        // with nothing in flight returns below without ever
                        // reaching one. Its share of a fanned lane still has
                        // to be drained, so do the part that is true whatever
                        // the protocol.
                        client::drain_unowned(s);
                    }
                }
                // A connection kept for reuse must be idle before another
                // request goes on it.
                let held = s.client.conn_present != 0
                    && (s.client.keep_alive == 0
                        || s.client.phase != client::Phase::Done
                        || !s.client.response.reusable);
                if !free || held || !client::provider::start(s) {
                    tlm_idle_if_unchanged(&mut s.tlm, rx_pre, tx_pre, bp_pre);
                    return StepReturn::Continue;
                }
            }
            // A probe of a lost link is a TCP connection and nothing more,
            // whichever generation the requests then ride.
            if client::provider::probing(s) {
                let _ = client::h1::step(s);
                tlm_idle_if_unchanged(&mut s.tlm, rx_pre, tx_pre, bp_pre);
                return StepReturn::Continue;
            }
        }

        // HTTP/3 client: the request rides the `mux` contract, exactly as
        // the server path does, so the transport stays protocol-free.
        #[cfg(feature = "h3")]
        if s.h3_mode != 0 {
            let r = client::h3::step_mux_client(s);
            #[cfg(feature = "exchange")]
            let r = if client::provider::armed(s) {
                client::provider::flush_partial(s);
                StepReturn::Continue
            } else {
                r
            };
            tlm_idle_if_unchanged(&mut s.tlm, rx_pre, tx_pre, bp_pre);
            return r;
        }
        // A graph-driven client reaches here only for HTTP/1.1: its
        // HTTP/2 runs through the streams above. The one-shot param
        // client takes the generation it is configured for.
        #[cfg(feature = "h2")]
        let r = if s.client.protocol == 1 && !client_armed(s) {
            client::h2::step(s)
        } else {
            client::h1::step(s)
        };
        // Without h2, `protocol: 1` (h2c client) cannot be served;
        // config validation should have rejected it, but fail
        // closed rather than silently speaking h1 on an h2 wire.
        #[cfg(not(feature = "h2"))]
        let r = if s.client.protocol == 1 {
            StepReturn::error(-1)
        } else {
            client::h1::step(s)
        };
        // Whatever the generation came to, the requester is answered: the
        // response ends, or the failure is reported, and a record still
        // composing goes out rather than waiting for a fuller one.
        #[cfg(feature = "exchange")]
        let r = if client::provider::armed(s) {
            if r.is_error() || s.client.phase == client::Phase::Error {
                s.client.phase = client::Phase::Error;
                client::provider::fail(s, s.client.fail_cause);
            } else if s.client.phase == client::Phase::Done {
                let _ = client::provider::end(s);
            }
            client::provider::flush_partial(s);
            StepReturn::Continue
        } else {
            r
        };

        // Drain completion. The step above ran first, so an exchange that
        // was one frame from finishing has already finished.
        //
        // Anything still in flight is then FAILED rather than waited on. A
        // one-shot client mid-exchange is waiting on a peer, and drain is
        // the graph being reconfigured underneath both of them — so waiting
        // means waiting on a clock, and a client whose deadline has not yet
        // fired would hold the reconfiguration open until the scheduler's
        // forced-drain timeout. Failing explicitly gives the caller the one
        // terminal outcome it is owed, at once.
        if s.client.draining != 0 {
            if !matches!(
                s.client.phase,
                client::Phase::Init | client::Phase::Done | client::Phase::Error
            ) {
                s.client.phase = client::Phase::Error;
            }
            // Quiescence is also the CLOSE having been taken: a refused one
            // retries next step rather than abandoning the connection. And it is
            // every dial having been answered, which the transport does within a
            // set time: what one still brings is nobody else's to close.
            if client::net_quiet(s) {
                StepReturn::Done
            } else {
                StepReturn::Continue
            }
        } else {
            r
        }
    } else {
        // Server mode. With `h3 = 1` the module speaks HTTP/3 over the
        // `mux` contract instead of HTTP/1+2 over net_proto — same ports,
        // disjoint opcode ranges (../fluxor/crates/fluxor-abi/src/contracts/net/mux.rs).
        //
        // One clock read per pass, ahead of either path: every lifetime
        // deadline and progress stamp in this step compares against it.
        // A platform whose timer answers 0 leaves every deadline at zero
        // elapsed — the failure mode of a missing clock is a connection
        // kept, never one cut.
        s.server.now_ms = dev_millis(&*s.syscalls);
        #[cfg(feature = "h3")]
        let r = if s.h3_mode != 0 {
            // HTTP/3 presents no peer to the application. The records are read
            // all the same, so that whoever writes them is not held up.
            server::peers::drain(s);
            server::h3::step_mux(s)
        } else {
            server::step(s)
        };
        #[cfg(not(feature = "h3"))]
        // Without the h3 feature there is no HTTP/3 to serve; fail closed
        // rather than silently serving h1 on a graph that asked for h3.
        let r = if s.h3_mode != 0 {
            StepReturn::error(-1)
        } else {
            server::step(s)
        };
        r
    };

    tlm_idle_if_unchanged(&mut s.tlm, rx_pre, tx_pre, bp_pre);
    let sys = &*s.syscalls;
    // The `[http] tlm` beat, read before the line resets its clock: the
    // telemetry metrics and the state line below go out on it too.
    let beat = tlm_due_in_ms(&s.tlm, dev_millis(sys) as u32, HTTP_TLM_PERIOD_MS) == 0;
    let scratch_ptr = s.tlm_scratch.as_mut_ptr();
    let scratch_len = s.tlm_scratch.len();
    dev_tlm_maybe_emit(
        sys,
        b"[http]",
        &mut s.tlm,
        HTTP_TLM_PERIOD_MS,
        scratch_ptr,
        scratch_len,
    );

    // Module-scope telemetry: emit cumulative counters to the kernel
    // telemetry ring on the tlm beat (no-op when no consumer is
    // subscribed). ids follow `[observability].metrics`: 0=bytes_in, 1=bytes_out.
    if dev_telemetry_enabled(&*s.syscalls) && beat {
        let me = dev_self_index(sys);
        if me >= 0 {
            let midx = me as u16;
            let t = dev_micros(sys);
            let counter = abi::contracts::telemetry::METRIC_COUNTER;
            dev_telemetry_metric(sys, -1, midx, t, counter, 0, s.tlm.bytes_in as u64);
            dev_telemetry_metric(sys, -1, midx, t, counter, 1, s.tlm.bytes_out as u64);
            // id 2 = http.routes.dropped — rows of the dynamic tables,
            // or backends of a route, that were refused or had no room.
            // Degradation is surfaced through telemetry rather than
            // through a store key, so a reader sees it without
            // consulting the store. Cumulative; 0 when the tables are
            // off.
            dev_telemetry_metric(
                sys,
                -1,
                midx,
                t,
                counter,
                2,
                server::table_rows_dropped(s) as u64,
            );
            // id 3 = http.proxy.retries, id 4 = http.proxy.5xx —
            // proxy-relay failover and terminal 5xx, surfaced through
            // telemetry rather than a store key. Cumulative; 0 when no
            // relay is configured.
            dev_telemetry_metric(sys, -1, midx, t, counter, 3, s.server.proxy_retries as u64);
            dev_telemetry_metric(sys, -1, midx, t, counter, 4, s.server.proxy_5xx as u64);
            // id 5 = http.backpressure.steps. Counted at every send seam
            // and, until now, read only by the idle heuristic — so a
            // module quietly refusing work looked BUSY to the scheduler
            // and looked fine to the operator. It is the single most
            // informative load signal a bounded module has: the
            // difference between "fast" and "shedding".
            dev_telemetry_metric(sys, -1, midx, t, counter, 5, s.tlm.bp_steps as u64);
            // ids 6/7 = http.conns.refused.slots / .arena. Two different
            // ceilings with two different fixes; reported as one number
            // they are unactionable (see `alloc_free_slot`).
            dev_telemetry_metric(
                sys,
                -1,
                midx,
                t,
                counter,
                6,
                s.server.conns_refused_slots as u64,
            );
            dev_telemetry_metric(
                sys,
                -1,
                midx,
                t,
                counter,
                7,
                s.server.conns_refused_arena as u64,
            );
            // id 8 = http.demux.stalls — head-of-line blocking, which does
            // not show in throughput until it is already severe.
            dev_telemetry_metric(sys, -1, midx, t, counter, 8, s.server.demux_stalls as u64);
            // ids 9..11 = the application fan-out: exchanges the
            // application let lapse, its records for exchanges no longer
            // open, and records that do not parse.
            dev_telemetry_metric(sys, -1, midx, t, counter, 9, s.server.app_timeouts as u64);
            dev_telemetry_metric(
                sys,
                -1,
                midx,
                t,
                counter,
                10,
                s.server.app_records_stale as u64,
            );
            dev_telemetry_metric(
                sys,
                -1,
                midx,
                t,
                counter,
                11,
                s.server.app_records_malformed as u64,
            );
            // id 12 = http.ws.envelopes.dropped, id 13 =
            // http.h2.streams.refused.
            dev_telemetry_metric(
                sys,
                -1,
                midx,
                t,
                counter,
                12,
                s.server.ws_envelopes_dropped as u64,
            );
            dev_telemetry_metric(
                sys,
                -1,
                midx,
                t,
                counter,
                13,
                s.server.h2_streams_refused as u64,
            );
            dev_telemetry_metric(
                sys,
                -1,
                midx,
                t,
                counter,
                14,
                s.server.h3_handler_unavailable as u64,
            );
            dev_telemetry_metric(
                sys,
                -1,
                midx,
                t,
                counter,
                15,
                s.server.h3_field_limit_refused as u64,
            );
            dev_telemetry_metric(
                sys,
                -1,
                midx,
                t,
                counter,
                16,
                s.server.ws_events_dropped as u64,
            );
            dev_telemetry_metric(sys, -1, midx, t, counter, 17, s.server.peers.unbound as u64);
            // id 18 = requests_total: every completed request, sampled
            // or not.
            dev_telemetry_metric(sys, -1, midx, t, counter, 18, s.server.requests_total);
            // id 19 = request_latency_us: 16 cumulative bucket counts
            // against `server::body::LAT_BOUNDS_US`. The id-table ships
            // the bounds; the record carries counts alone.
            dev_telemetry_histogram16(
                sys,
                -1,
                midx,
                t,
                19,
                abi::contracts::telemetry::DIM_NONE,
                &s.server.lat_hist,
            );
            // ids 20-23: connections closed by a lifetime deadline
            // (header / idle / stall) and idle ones evicted to
            // admit a new caller. Each names a different remedy — a
            // rising header count is a slow or hostile client, a rising
            // eviction count is a table sized below the working set.
            dev_telemetry_metric(
                sys,
                -1,
                midx,
                t,
                counter,
                20,
                s.server.conns_timeout_header as u64,
            );
            dev_telemetry_metric(
                sys,
                -1,
                midx,
                t,
                counter,
                21,
                s.server.conns_timeout_idle as u64,
            );
            dev_telemetry_metric(
                sys,
                -1,
                midx,
                t,
                counter,
                22,
                s.server.conns_timeout_stall as u64,
            );
            dev_telemetry_metric(
                sys,
                -1,
                midx,
                t,
                counter,
                23,
                s.server.conns_evicted_idle as u64,
            );
            // ids 24-28: the session anchor. `sessions_moved` is the
            // count continuity delivered; `swaps_refused` the count it
            // declined to risk. All zero on a variant without `session`.
            let sm = server::session::metrics(s);
            for (k, v) in sm.iter().enumerate() {
                dev_telemetry_metric(sys, -1, midx, t, counter, 24 + k as u16, *v as u64);
            }
            // ids 29-32: the application exchange surface — rule
            // violations, aborts sent, exchanges opened — and bodies
            // refused at a route's ceiling.
            let ex = [
                s.server.app_violations,
                s.server.app_aborts,
                s.server.app_exchanges,
                s.server.bodies_refused,
            ];
            for (k, v) in ex.iter().enumerate() {
                dev_telemetry_metric(sys, -1, midx, t, counter, 29 + k as u16, *v as u64);
            }
            // id 33 = requests_host_refused (http.requests.host_refused): two authorities named, or
            // one past the route-key ceiling.
            dev_telemetry_metric(
                sys,
                -1,
                midx,
                t,
                counter,
                33,
                s.server.requests_host_refused as u64,
            );
            // id 34 = credit_waits (http.send.credit_waits): sends a
            // connection's spent send credit held back.
            dev_telemetry_metric(sys, -1, midx, t, counter, 34, s.server.credit_waits as u64);
        }
    }

    // Phase-machine snapshot — fires on the tlm beat so when the
    // server appears unresponsive we can see exactly which Phase
    // it sat in (e.g. ph=19 = WsActive, pca>0 = stale WS holding
    // queued accepts). The structured tlm line shows bytes/idle
    // but doesn't surface the FSM state, and the wedge surface
    // recurs often enough that having this on by default is the
    // only cheap way to characterise the next regression without
    // round-tripping a redeploy.
    if s.mode == MODE_SERVER && beat {
        let mut buf = [0u8; 128];
        let p = buf.as_mut_ptr();
        let prefix = b"[http] state ph=";
        let mut q = 0usize;
        while q < prefix.len() {
            *p.add(q) = prefix[q];
            q += 1;
        }
        q += fmt_u32_raw(p.add(q), server::cur_phase(s) as u32);
        let mc = b" conn=";
        let mut t = 0usize;
        while t < mc.len() {
            *p.add(q) = mc[t];
            q += 1;
            t += 1;
        }
        q += fmt_u32_raw(p.add(q), server::cur_conn_id(s) as u32);
        let mpc = b" pc=";
        let mut t = 0usize;
        while t < mpc.len() {
            *p.add(q) = mpc[t];
            q += 1;
            t += 1;
        }
        let peer_closed = server::cur_slot(s).map(|c| c.peer_closed).unwrap_or(0);
        q += fmt_u32_raw(p.add(q), peer_closed as u32);
        let mrl = b" rl=";
        let mut t = 0usize;
        while t < mrl.len() {
            *p.add(q) = mrl[t];
            q += 1;
            t += 1;
        }
        q += fmt_u32_raw(p.add(q), server::cur_recv_len(s));
        let mso = b" so=";
        let mut t = 0usize;
        while t < mso.len() {
            *p.add(q) = mso[t];
            q += 1;
            t += 1;
        }
        q += fmt_u32_raw(p.add(q), server::cur_send_offset(s) as u32);
        let msl = b" sl=";
        let mut t = 0usize;
        while t < msl.len() {
            *p.add(q) = msl[t];
            q += 1;
            t += 1;
        }
        q += fmt_u32_raw(p.add(q), server::cur_send_len(s) as u32);
        let mac = b" act=";
        let mut t = 0usize;
        while t < mac.len() {
            *p.add(q) = mac[t];
            q += 1;
            t += 1;
        }
        q += fmt_u32_raw(p.add(q), u32::from(s.server.slots_held));
        // Peak occupancy since boot beside the live count: a scale-down
        // capture reads `act=0 hw=N` and knows the table filled AND
        // emptied, which neither number says alone.
        let mhw = b" hw=";
        let mut t = 0usize;
        while t < mhw.len() {
            *p.add(q) = mhw[t];
            q += 1;
            t += 1;
        }
        q += fmt_u32_raw(p.add(q), s.server.slots_high_water as u32);
        dev_log(sys, 3, p, q);
    }
    rc
}

/// Drain marks the server or client for graceful shutdown: it takes on no new
/// work, and reports done once what it had taken on is finished.
///
/// # Safety
/// `state` must point to an initialised `HttpState`.
#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[link_section = ".text.module_drain"]
pub unsafe extern "C" fn module_drain(state: *mut u8) -> i32 {
    if state.is_null() {
        return -1;
    }
    // SAFETY: state non-null per the check above; module_new initialised
    // it as `HttpState` so the cast is sound.
    unsafe {
        let s = &mut *(state as *mut HttpState);
        if s.mode == MODE_SERVER {
            // `server::step` checks the drain flag at the top of
            // every tick and returns 1 once no in-flight conns
            // remain, so no specific slot needs to be poked.
            s.server.draining = 1;
        } else {
            // Client mode participates too: draining means "finish the
            // exchange already admitted, deliver its reply, then go". A client
            // that abandoned it would leave a caller waiting on a response
            // that was still coming, and one that ignored drain would be torn
            // down by the scheduler's forced-drain timeout even while idle.
            // No further request is admitted once this is set, so a
            // keep-alive connection drains after the exchange in flight
            // rather than serving another.
            s.client.draining = 1;
        }
        // The drain's first step is the next pass's.
        if !s.syscalls.is_null() {
            dev_wake_self(&*s.syscalls);
        }
    }
    0
}

// Wasm entry-point wrappers — no-op on non-wasm targets. See
// `../fluxor/crates/fluxor-rt/src/wasm_entry.rs` for the wasm32 module_init_wasm /
// module_step_wasm definitions.
fluxor_rt::wasm_entry!();
