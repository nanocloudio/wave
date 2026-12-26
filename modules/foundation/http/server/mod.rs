//! HTTP server — accepts connections, routes requests, serves static content,
//! templates, files and proxy responses.
//!
//! This file is the CORE, and it holds exactly what every generation and every
//! subsystem shares: `ConnSlot` and `ServerState`, the `Phase` enum, the
//! `cur_*` slot accessors, `init`/`post_params`, and the tick entry (`step`,
//! `demux_inbound`). Nothing here knows how to serve a request.
//!
//! # Layout
//!
//! Two kinds of child, and the difference matters when deciding where a change
//! belongs.
//!
//! **Per-generation front ends** — `h1`, `h2`, `h3` — each drive a connection
//! through its generation's state machine. They are alternatives: a connection
//! is served by exactly one. `h1` also carries the bind and accept phases,
//! because that lifecycle is HTTP/1.1's and the other two reach their own front
//! ends through it.
//!
//! **Subsystems** — `routes`, `listeners`, `params`, `cache`, `response`,
//! `body`, `ws`, `proxy`, `lane`, `peers` — each own one concern and are driven
//! BY the front ends, so all three generations share them. A template renders
//! identically on h1, h2 and h3 because `body` is the only thing that knows how.
//!
//! The dependency runs one way: a front end calls into a subsystem, a subsystem
//! calls back only into the slot helpers here. The short `use` block below is
//! the whole of what the core needs from its children — if it grows, something
//! has been put in the wrong file.
//!
//! Pure-byte parse and build helpers come from `super::wire`, which is
//! role-neutral: `wire::h1` serves this server's request parser and the client's
//! response parser. Framing constants come from `super::connection`.

/// Declare a child module of the server core.
///
/// Every child is `pub` only under `host-test`: the firmware links one crate,
/// so `pub(crate)` there keeps the symbol surface exactly as it was, while the
/// suites — which are separate crates, because `modules/**` bans inline tests —
/// need real `pub` to reach in. Written once rather than four lines per module.
macro_rules! server_mod {
    ($( $(#[$gate:meta])* $name:ident ),* $(,)?) => { $(
        $(#[$gate])* #[cfg(not(feature = "host-test"))] pub(crate) mod $name;
        $(#[$gate])* #[cfg(feature = "host-test")] pub mod $name;
    )* };
}

// Subsystems of the core: each owns one concern and is driven by the
// per-generation front ends below.
server_mod!(
    ahead,
    // Application fan-out is feature-gated: the `web` variant exists for
    // rp2350 flash, and a handler that forwards to a module the device does
    // not run is pure cost there. Every other variant carries it.
    #[cfg(feature = "app")]
    app,
    body,
    cache,
    lane,
    listeners,
    params,
    #[cfg(feature = "app")]
    peers,
    proxy,
    reqbody,
    response,
    routes,
    // The session anchor is server-class: the embedded variants omit it
    // (`manifest.toml` `[[variant]]`), and a stub below keeps every call site
    // in the fan-out path identical either way.
    #[cfg(feature = "session")]
    session,
    ws,
);

/// The anchor's surface with the feature off: a fan-out connection is never
/// a session, worker 0's data pair is the only one, and every hook is a
/// no-op. Same names, same shapes, so the fan-out path calls them
/// unconditionally — `ws.rs` and `h1.rs`, and `h2.rs` and `h3.rs` where those
/// are built.
#[cfg(not(feature = "session"))]
pub(crate) mod session {
    use super::{ConnSlot, HttpState};

    pub(crate) const SC_WORKERS: usize = 1;
    pub(crate) const NO_WORKER: u8 = 0xFF;
    pub const SP_NONE: u8 = 0;
    pub(crate) const WS_CLOSE_SESSION_FAILED: u16 = 1011;

    #[repr(C)]
    pub(crate) struct SessionAnchor {
        pub(crate) data_in: [i32; SC_WORKERS],
    }
    impl SessionAnchor {
        pub(crate) fn init(&mut self) {
            self.data_in = [-1; SC_WORKERS];
        }
    }

    pub(crate) unsafe fn resolve_ports(s: &mut HttpState) {
        s.server.sc.data_in[0] = s.server.ws_in_chan;
    }
    pub(crate) unsafe fn validate(_s: &mut HttpState) -> i32 {
        0
    }
    pub(crate) unsafe fn set_anchor_id(_s: &mut HttpState, _d: *const u8, _len: usize) {}
    pub(crate) unsafe fn set_sessions_prefix(_s: &mut HttpState, _d: *const u8, _len: usize) {}
    pub(crate) fn set_drain_ms(_s: &mut HttpState, _v: u32) {}
    pub(crate) fn set_handoff_after_frames(_s: &mut HttpState, _v: u32) {}
    /// `[attached, moved, swaps_completed, swaps_refused, misowned]`.
    pub(crate) fn metrics(_s: &HttpState) -> [u32; 5] {
        [0; 5]
    }
    pub(crate) fn progress_mark(_s: &HttpState) -> u64 {
        0
    }
    #[inline]
    pub(crate) unsafe fn cur_may_forward(_s: &HttpState) -> bool {
        true
    }
    #[inline]
    pub(crate) unsafe fn cur_data_out(s: &HttpState) -> i32 {
        s.server.ws_out_chan
    }
    #[inline]
    pub(crate) unsafe fn cur_note_forwarded(_s: &mut HttpState, _total: usize) {}
    #[inline]
    pub(crate) unsafe fn envelope_admitted(_s: &mut HttpState, _idx: usize, w: usize) -> bool {
        w == 0
    }
    #[inline]
    pub(crate) unsafe fn note_relayed(_s: &mut HttpState, _idx: usize, _total: usize) {}
    #[inline]
    pub(crate) unsafe fn cur_is_held(_s: &HttpState) -> bool {
        false
    }
    #[inline]
    pub(crate) unsafe fn cur_failed(_s: &HttpState) -> bool {
        false
    }
    pub(crate) unsafe fn on_ws_open(_s: &mut HttpState) {}
    pub(crate) unsafe fn on_slot_close(_s: &mut HttpState, _idx: usize) {}
    #[cfg(feature = "h2")]
    pub(crate) unsafe fn on_ws_end(_s: &mut HttpState) {}
    pub(crate) unsafe fn pump(_s: &mut HttpState) {}
    pub(crate) fn slot_init(slot: &mut ConnSlot) {
        slot.sc_phase = SP_NONE;
        slot.sc_worker = NO_WORKER;
    }
}

/// The identity table's surface without an application: nobody asks who a
/// client is, the port is not in the variant's manifest, and nothing is kept.
#[cfg(not(feature = "app"))]
pub(crate) mod peers {
    use super::HttpState;

    pub(crate) struct Peers {
        pub(crate) unbound: u32,
    }
    impl Peers {
        pub(crate) fn init(&mut self) {
            self.unbound = 0;
        }
    }
    pub(crate) unsafe fn resolve_port(_s: &mut HttpState) {}
    pub(crate) unsafe fn drain(_s: &mut HttpState) {}
    pub(crate) unsafe fn forget(_s: &mut HttpState, _conn_id: i32, _generation: Option<u16>) {}
    pub(crate) unsafe fn seat(_s: &mut HttpState, _conn: u16, _generation: u16) {}
}

// What the core itself needs back from them. Short by design: everything else
// flows the other way, from a subsystem reaching into the slot helpers below.
pub(crate) use ahead::RX_AHEAD_BUDGET;
use ahead::{hold_or_shed, relay_ahead_end, relay_room, rx_ahead, rx_ahead_end, rx_room, Ahead};
use cache::{cache_release_for_slot, CacheEntry, VarEntry};
use fluxor_rt::StepReturn;
use h1::step_active_slot;
use lane::{
    backend_ended, close_net_conn, close_net_conn_how, flush_closes, keep_lane, lane_wanted,
    retire_id, write_close, LaneAge, OwedCloses,
};
#[cfg(feature = "dyn_tables")]
use listeners::DynListeners;
use listeners::{is_listen_port, pump_listeners};
use proxy::{find_slot_by_backend_conn, is_proxy_relay_phase};
#[cfg(feature = "h2")]
use routes::match_route;
#[cfg(feature = "dyn_tables")]
use routes::DynRoutes;
use routes::{match_route_path, Route, HANDLER_STATIC, HANDLER_TEMPLATE, HANDLER_WEBSOCKET};
pub(crate) use ws::RETAINED_BUF_CAP;

// Per-generation front ends onto this core, one file each.
server_mod!(
    h1,
    #[cfg(feature = "h2")]
    h2,
    #[cfg(feature = "h3")]
    h3,
);

use super::connection::{
    net_proto, stream_credit, stream_trace, NET_BUF_SIZE, NET_CMD_CLOSE, NET_CMD_SEND,
    NET_MSG_ACCEPTED, NET_MSG_BOUND, NET_MSG_CLOSED, NET_MSG_CONNECTED, NET_MSG_DATA,
    NET_MSG_ERROR, NET_MSG_PEER, NET_MSG_TRACE_CTX,
};
use super::dials::Dials;
use super::wire;
use super::HttpState;
use super::{
    dev_bind_port, dev_channel_flush, dev_channel_port, dev_channel_writable, dev_csprng_fill,
    dev_input_flow_budget, dev_log, dev_micros, dev_millis, dev_requester_tag, dev_self_index,
    dev_telemetry_enabled, dev_telemetry_span, fmt_u32_raw, heap_alloc, heap_free, msg_read,
    net_read_frame, net_write_frame, p_u16, p_u32, p_u8, MSG_HDR_SIZE, NET_FRAME_HDR, POLL_ERR,
    POLL_HUP, POLL_IN,
};
use net_proto::ErrorOf;

// ── Sizes / capacities ─────────────────────────────────────────────────────
//
// The capacities below are the SDK's, not this module's: they are per-board
// profiles, so a value here is one board's. See
// `../fluxor/crates/fluxor-abi/src/config.rs` for the full envelope.

pub(crate) use super::abi::config::http::{
    DEFAULT_BODY_POOL_SIZE, MAX_CACHE, MAX_CONTENT_TYPE, MAX_DYN_ROUTES, MAX_FS_PATH, MAX_PATH,
    MAX_ROUTES, MAX_ROUTE_BACKENDS, MAX_VARS, MAX_VAR_VALUE, RECV_BUF_SIZE, SEND_BUF_SIZE,
};

// ── Connection slots ──────────────────────────────────────────────────────
//
// The slot table and the arena's working set are this module's to size. The
// SDK profile figure stands, with one floor: wherever the TCP table has room
// for two connections beside the listener's own slot and one other (the
// node's broker session, an outbound dial), the server holds at least two,
// so a device that also talks MQTT can still serve a second browser socket.
// That lifts rp2040 from one slot to two (its four-connection table:
// listener, broker, two HTTP), paid for by the WebSocket retention buffer no
// longer committed there. Everywhere else the profile figure is already the
// larger; raising it further costs a whole slot's buffers each, which is
// the profile's call.
const TCP_CONNS: usize = super::abi::config::ip::MAX_TCP_CONNS;
const SDK_SLOTS: usize = super::abi::config::http::MAX_CONCURRENT_CONNS;
const SDK_WORKING_SET: usize = super::abi::config::http::ARENA_WORKING_SET_CONNS;
/// The floor: two, where TCP has room for them beside the listener and one
/// other connection.
const SLOT_FLOOR: usize = if TCP_CONNS >= 4 { 2 } else { 1 };

/// Concurrent connections the slot table holds.
pub(crate) const MAX_CONCURRENT_CONNS: usize = if SDK_SLOTS < SLOT_FLOOR {
    SLOT_FLOOR
} else {
    SDK_SLOTS
};

/// Connections the arena holds buffers for at once: the working set. Raised
/// with the slot count where the profile had them equal (an MCU), since a
/// slot whose buffers the arena cannot give is refused without the eviction
/// a full table gets.
pub(crate) const ARENA_WORKING_SET_CONNS: usize = if SDK_WORKING_SET == SDK_SLOTS {
    MAX_CONCURRENT_CONNS
} else {
    SDK_WORKING_SET
};

const _: () = assert!(
    MAX_CONCURRENT_CONNS <= TCP_CONNS,
    "http slots cannot exceed the TCP table they serve"
);

const _: () = assert!(
    ARENA_WORKING_SET_CONNS <= MAX_CONCURRENT_CONNS,
    "the arena working set cannot exceed the slot table"
);

// ── Table consumers ───────────────────────────────────────────────────────
//
// Three runtime tables are programmed from the store rather than from params:
// the dynamic route arena (`routes`), the dynamic listener set (`listeners`)
// and the session swap trigger (`session`). All three ride the reusable
// `fluxor_sdk::cores::table_consumer` core — an implementation, not a wire
// contract, so it comes from the SDK crate rather than the ABI.
//
// Each consumer holds its own subscription handle, which the store rings on a
// change; it writes no channel of ours, so no port carries it. Each pump
// steps its own consumer: poll the subscription, then read what is owed.
use fluxor_sdk::cores::table_consumer;
pub(crate) use table_consumer::{TableConsumer, TableSink};

#[cfg_attr(not(feature = "dyn_tables"), allow(dead_code))]
/// Key buffer for a table row — the `/dataplane/…` path that names it, and so
/// its stable identity across upsert and remove. One bound for both consumers:
/// they subscribe to sibling prefixes of the same store. A host holds any key
/// the store does; a board refuses the rows of longer ones, and counts them.
pub(crate) const MAX_DYN_KEY: usize = if MAX_DYN_ROUTES > 8 {
    super::abi::contracts::storage::handle::STORAGE_KEY_MAX
} else {
    64
};

#[cfg_attr(not(feature = "dyn_tables"), allow(dead_code))]
/// Find the `;`-separated `tag=` field's value in a compact record.
///
/// Both tables encode their value as `tag=v;tag=v;…`, so the field split and
/// the integer parse below are shared. Anything a single table understands
/// — `be=` backend sets, `tls=` flags — is decoded by that table's own sink.
pub(crate) fn dyn_field<'a>(value: &'a [u8], tag: &[u8]) -> Option<&'a [u8]> {
    let mut start = 0;
    while start <= value.len() {
        let end = value[start..]
            .iter()
            .position(|&b| b == b';')
            .map(|i| start + i)
            .unwrap_or(value.len());
        let seg = &value[start..end];
        if seg.len() >= tag.len() && &seg[..tag.len()] == tag {
            return Some(&seg[tag.len()..]);
        }
        if end >= value.len() {
            break;
        }
        start = end + 1;
    }
    None
}

#[cfg_attr(not(feature = "dyn_tables"), allow(dead_code))]
/// Parse a leading run of ASCII digits as u32.
pub(crate) fn dyn_u32(b: &[u8]) -> u32 {
    let mut n: u32 = 0;
    for &c in b {
        if c.is_ascii_digit() {
            n = n.wrapping_mul(10).wrapping_add((c - b'0') as u32);
        } else {
            break;
        }
    }
    n
}

// ── Phase machine ─────────────────────────────────────────────────────────

#[repr(u8)]
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Phase {
    Init = 0,
    WaitBound = 2,
    WaitAccept = 4,
    RecvRequest = 5,
    DispatchRoute = 6,
    /// Reading and dropping a request body the matched route does not use,
    /// within the route's ceiling, before the route answers. Drains a staged
    /// `100 Continue` first.
    RecvBody = 23,
    /// `HANDLER_APP`: the request is an exchange with the application. The
    /// request body moves to it and its response to the peer, each as credit
    /// and buffers allow, until both have ended (`app::h1_step`).
    AppExchange = 24,
    SendHeaders = 7,
    SendBody = 8,
    DrainSend = 9,
    CloseConn = 10,
    FetchContent = 11,
    /// `HANDLER_FILE` / `HANDLER_STREAM`: the item is selected and the 200
    /// head composed, held until the source yields a byte, ends or fails, so
    /// an item that cannot be read is answered 500 and never a 200.
    AwaitSource = 28,
    CacheStream = 12,
    ProxyConnect = 13,
    ProxyWaitConnect = 14,
    ProxySendRequest = 15,
    ProxyRelayBody = 17,

    /// The upgrade has been reported on `ws_admit_out` and this slot is
    /// waiting for the matching decision on `ws_admit_in`. Leaves for
    /// `WsHandshake` on an accept, and for a refusal response otherwise.
    WsAwaitAdmit = 25,
    /// 101 Switching Protocols composed; flush it then enter `WsActive`.
    WsHandshake = 18,
    /// WebSocket frame loop. Reads masked client frames from net_in,
    /// echoes data frames, replies to ping with pong, processes close.
    WsActive = 19,
    /// A close frame is queued in `send_buf`; flush it then close the
    /// connection.
    WsClose = 20,

    /// HTTP/2 connection mode (h2c). Reached when the first 24 bytes
    /// of a connection match the h2 preface; all further state lives
    /// in `ServerState.h2`.
    #[cfg(feature = "h2")]
    H2Active = 21,

    /// HANDLER_FS_FILE: file is open but the FS provider hasn't yet
    /// resolved length / final status (wasm browser-fetch with
    /// response headers in flight). Polls `FS_STAT` each step until
    /// it returns OK (length known → `SendHeaders` with
    /// Content-Length), UNKNOWN_OP (no Content-Length → streaming
    /// `SendHeaders`), NO_DEVICE (`DrainSend` 502), or stays RETRY
    /// past the poll-timeout (`DrainSend` 504). No response bytes
    /// hit the wire until the outcome is known.
    AwaitFsStat = 22,

    /// HANDLER_FS_LIST listing: the directory is open on `fs_file` and the
    /// JSON body is being built in the tail of `send_buf`, one `FS_READDIR`
    /// batch at a time. A step reads batches while entries move and yields
    /// on `RETRY`, so the walk resumes at the provider's cursor on a later
    /// step instead of restarting or ending early. Leaves for `SendHeaders`
    /// once READDIR answers 0, and for a 500/504 on a real error or on
    /// `RETRY` past the fs wait bound.
    FsList = 27,

    /// An HTTP/3 WebSocket tunnel's seat at the fan-out seam. In h3 mode the
    /// connection table is otherwise unused, so each RFC 9220 tunnel on a
    /// fan-out route takes a slot: its `conn_id` is a number of the tunnel's own
    /// (the identity `WsFrame` envelopes name), `h3_stream` points back, and
    /// the session anchor treats it exactly as an h1 upgrade. Never stepped by
    /// the h1 phase machine; `h3::step_mux` drives it.
    #[cfg(feature = "h3")]
    H3Tunnel = 26,

    Error = 255,
}

// ── Server state ──────────────────────────────────────────────────────────

/// Per-connection state. `ServerState` holds an array of these and
/// the step machine ticks each active slot every step so multiple
/// HTTP transactions progress in parallel.
///
/// A slot is **free** when `phase == Phase::Init` AND `conn_id < 0`.
/// The accept path allocates the first free slot it finds; the close
/// path resets the slot back to that state.
#[repr(C)]
pub(crate) struct ConnSlot {
    /// Conn id from `MSG_ACCEPTED`. `-1` when the slot is free.
    pub(crate) conn_id: i32,
    /// The session this connection belongs to, as the stage below numbered
    /// it on `MSG_ACCEPTED` — `tls` numbers each session it opens and names
    /// it by the same number on `peer_identity`. 0 when nothing below this
    /// server numbers sessions. Carried on every `WsEvent` for the
    /// connection, so a consumer can tie the session to the peer that stage
    /// authenticated rather than to whichever peer last held the id.
    pub(crate) session_generation: u16,
    /// Per-slot phase machine state.
    pub(crate) phase: Phase,
    pub(crate) matched_route: i8,
    pub(crate) recv_parsed: u8,
    /// How much of `recv_buf` holds no end of a line, and so no end of the head
    /// either (`h1::find_end`). 0 again for the next request.
    pub(crate) head_looked: u16,
    pub(crate) req_path_len: u16,
    /// Method of the request currently being served, as a
    /// `wire::method` value. Set in `Phase::RecvRequest`,
    /// consumed by dispatch (HEAD suppresses the response body) and by
    /// the body reader. Reset to `method::NONE` per request, not per
    /// connection: a keep-alive connection serves many, and a stale
    /// method would suppress the body of the GET that followed a HEAD.
    pub(crate) req_method: u8,
    /// 0 while the client may still send; [`PEER_FIN`] or [`PEER_GONE`] since
    /// the transport said otherwise.
    pub(crate) peer_closed: u8,
    /// Keep-alive for the current request. Derived in
    /// `Phase::RecvRequest` from the version + `Connection:` header,
    /// consumed by `finish_response`. Cleared in `free_slot`.
    pub(crate) keepalive: u8,
    /// Set to 1 when the matched route uses
    /// `HANDLER_WEBSOCKET_FANOUT` and the upgrade succeeded.
    pub(crate) ws_fan_out: u8,
    /// 1 once the admission request has been handed to `ws_admit_out`.
    ///
    /// The request is offered until the channel takes it: a request dropped
    /// because the channel was briefly full would leave the peer waiting on a
    /// decision nobody was ever asked for.
    pub(crate) ws_admit_sent: u8,
    /// 1 once an `opened` event has been reported for this connection, so a
    /// `closed` is reported for exactly the connections that opened.
    pub(crate) ws_opened_sent: u8,
    /// The RFC 6455 accept value computed at admission time.
    ///
    /// Kept because the request buffer is reused while the decision is
    /// outstanding, and the key it was derived from would be gone.
    pub(crate) ws_accept: [u8; 28],
    /// When the wait to be asked for a decision and to get one began (`now_ms`,
    /// at least 1), against `WS_ADMIT_TIMEOUT_MS`; 0 until its first step.
    pub(crate) ws_admit_since_ms: u64,
    /// The RFC 6455 close code observed for this connection, or 0 when it
    /// ended without one.
    pub(crate) ws_close_code: u16,
    /// Set to 1 if a WsFrame envelope read from `ws_in` had fin=1
    /// and was split into multiple wire fragments. The final wire
    /// fragment will carry `fin=1`; intermediate ones carry `fin=0`.
    pub(crate) ws_frag_orig_fin: u8,
    /// 1 while this slot is rendering bytes from a body-cache
    /// entry, which it holds until `cache_release_for_slot`.
    pub(crate) cache_retained: u8,
    /// 1 once a close-delimited body has ended short of its whole: the
    /// connection is reset rather than closed, since an orderly close is what
    /// tells the peer such a body is complete.
    pub(crate) cut_short: u8,

    pub(crate) recv_len: u32,
    /// Offset in `recv_buf` of the first byte after `\r\n\r\n` (or
    /// the start of the next pipelined request). 0 before parse.
    pub(crate) header_end_off: u16,
    pub(crate) send_offset: u16,
    pub(crate) send_len: u16,
    pub(crate) file_index: i16,
    pub(crate) file_count: u16,
    pub(crate) index_pos: u16,
    /// When the current fs wait first answered "not now" (`now_ms`, at
    /// least 1) —
    /// FS_OPEN / FS_OPENDIR in `DispatchRoute`, FS_STAT / FS_SEEK in
    /// `AwaitFsStat`, FS_READDIR in `FsList`. Zeroed as each wait begins;
    /// bounded by `h1::FS_WAIT_TIMEOUT_MS`.
    pub(crate) fs_wait_since_ms: u64,
    /// The file `fs_root` serves is a directory's `index.html`, which the
    /// request path names no extension for: it is served as `text/html`.
    #[cfg(feature = "fs_root")]
    pub(crate) fs_index: u8,
    /// Render position into the route's `body_offset..body_offset+body_len`
    /// region of the body_pool arena. Widened to u32 to match the
    /// route's `body_offset` / `body_len` widths — large inline /
    /// template / cached bodies (e.g. >64 KiB single-page apps,
    /// jpeg/png assets) would wrap a u16 cursor and cause the
    /// renderer to resend or corrupt mid-body.
    pub(crate) tmpl_pos: u32,

    /// The open FS_CONTRACT handle: the file being served, or the
    /// directory being listed in `FsList`. Closed by every teardown path.
    pub(crate) fs_file: i32,
    /// File serving: the body length to send. `FsList`: listing entries
    /// emitted so far (0 → no separating comma yet).
    pub(crate) fs_total: u32,
    /// File serving: body bytes sent. `FsList`: JSON body bytes built in
    /// the `send_buf` tail.
    pub(crate) fs_sent: u32,

    /// Where the request target (path and query) sits in `recv_buf`, and its
    /// full length. `req_path` holds at most `MAX_PATH` of it; routing and
    /// `HANDLER_APP` read the target here, whole.
    pub(crate) req_target_at: u16,
    pub(crate) req_target_len: u16,

    // ── Request body ──────────────────────────────────────────────
    //
    // Planned from the head, armed once the route is matched, read from
    // `recv_buf` a record at a time and never held whole. See
    // `server::reqbody`.
    /// 1 when the head says a body follows and it has not been consumed.
    pub(crate) body_pending: u8,
    /// 1 when the client asked for `100 Continue` and has not been sent it.
    pub(crate) body_continue_wanted: u8,
    /// 1 while dispatch waits for the rest of a body that will ride whole in
    /// an application exchange's HEAD: the next move is the peer's.
    pub(crate) body_awaited: u8,
    /// The body's `Content-Length`; `u64::MAX` when it declared none.
    pub(crate) body_declared: u64,
    /// The body's framing, decoded as it arrives.
    pub(crate) body_decoder: super::wire::h1::BodyDecoder,
    /// 1 while a body is being read.
    pub(crate) body_active: u8,
    /// 1 while a `100 Continue` is staged in `send_buf` and has not yet
    /// drained. The body must not be read until it has: the client is
    /// waiting for it before sending anything.
    pub(crate) body_continue: u8,
    /// Body bytes read so far, against `body_limit`.
    pub(crate) body_total: u64,
    /// The matched route's body ceiling, in bytes.
    pub(crate) body_limit: u64,

    // ── HANDLER_APP exchange ───────────────────────────────────────
    /// The exchange this connection's current request is, while it is one.
    #[cfg(feature = "app")]
    pub(crate) app: app::Exchange,
    /// The application's records for it, held until `send_buf` takes them.
    #[cfg(feature = "app")]
    pub(crate) app_queue: app::RecordQueue,
    /// 1 once any of the application's response has been composed.
    #[cfg(feature = "app")]
    pub(crate) resp_started: u8,
    /// 1 when the response may carry a body (not HEAD, 204, 304).
    #[cfg(feature = "app")]
    pub(crate) resp_carries_body: u8,
    /// 1 when the response declared its length; `resp_remaining` is then
    /// what is left of it.
    #[cfg(feature = "app")]
    pub(crate) resp_length_known: u8,
    #[cfg(feature = "app")]
    pub(crate) resp_remaining: u64,
    /// `dev_millis` at the last observable progress on this connection: the
    /// accept, a byte the demux appended, a byte the transport took, a
    /// response completing. The idle and stall deadlines
    /// (`enforce_slot_deadline`) are measured from here, so a connection
    /// that is moving bytes — however slowly — is never closed as stalled.
    pub(crate) progress_ms: u64,
    /// `dev_millis` when the wait for the current request head began: the
    /// accept for a connection's first request, and for each one after it the
    /// first byte of the next request (or the end of the previous response,
    /// when the next request's bytes were already buffered). The header
    /// deadline is measured from here rather than from `progress_ms`, so a
    /// head is bounded in total: a peer that trickles one byte per second
    /// meets the limit at the same instant as one that sends nothing.
    pub(crate) head_ms: u64,
    /// `dev_millis` when the last idle ping was queued on a WebSocket slot;
    /// 0 when none is outstanding. A ping older than `inbound_ms` has been
    /// answered (the pong moved it) and a fresh one may be sent.
    pub(crate) ws_ping_ms: u64,
    /// `dev_millis` at the last byte the PEER sent. `progress_ms` also moves
    /// when this end sends, which is right for stall detection (a peer that
    /// stops reading) and wrong for WebSocket idleness: a ping this end sends
    /// must not count as the peer being alive, or a silent socket would be
    /// pinged forever and never closed.
    pub(crate) inbound_ms: u64,
    /// The phase `enforce_slot_deadline` last measured. A phase change
    /// restarts the clock: the server composing a 504 or moving from body
    /// read to response send is itself progress, and measuring the new phase
    /// from a stamp the old one left would close a connection the server
    /// just decided to answer.
    pub(crate) deadline_phase: u8,
    /// 1 once at least one response has completed on this connection. Decides
    /// which limit an empty `RecvRequest` is measured against: a connection
    /// that has never sent a request is on the header clock, one between
    /// requests is on the keepalive clock, and the second kind is the first to
    /// give its slot to a new caller ([`evict_idle`]).
    pub(crate) served: u8,
    pub(crate) req_path: [u8; MAX_PATH],
    /// Heap-allocated request buffer. Allocated by
    /// `alloc_free_slot` on accept, freed by `free_slot` on close.
    /// `null` while the slot is free — keeping idle slots small so
    /// the slot table can scale to thousands of connections without
    /// reserving 8 KB × N permanent memory.
    pub(crate) recv_buf: *mut u8,
    /// `RECV_BUF_SIZE`, or more while the connection reads ahead (`ahead`).
    pub(crate) recv_cap: u32,

    /// Heap-allocated response buffer; lifecycle parallels `recv_buf`.
    pub(crate) send_buf: *mut u8,
    pub(crate) send_cap: u16,

    /// HTTP/2 connection state. Heap-allocated lazily on the h2c
    /// preface (or h2-via-ALPN entry); null while the slot is in
    /// h1 mode or idle. The stream table and the WebSocket reassembly buffer
    /// make it 6 KB on aarch64 and 3 KB on a board, which h1 connections do
    /// not pay for.
    #[cfg(feature = "h2")]
    pub(crate) h2: *mut h2::H2State,

    // ── The WebSocket message being sent ──────────────────────────
    //
    // One that does not go out in a single frame, since it is larger than one
    // may be here or its client takes nothing just now, is kept until it is
    // sent. What is left of it follows as `CONTINUATION` frames.
    /// The message, on the heap. `null` when none is kept.
    pub(crate) ws_frag_buf: *mut u8,
    /// Its length.
    pub(crate) ws_frag_total: u16,
    /// How much of it has gone out.
    pub(crate) ws_frag_offset: u16,
    /// Since when it is kept, as `now_ms` counts it, never 0. 0 when none is.
    pub(crate) ws_frag_ms: u32,
    /// Its opcode, which only the first frame carries.
    pub(crate) ws_frag_opcode: u8,
    /// The client is too slow for what a worker has to send it, and is let go
    /// ([`ws::ws_must_close`]).
    pub(crate) ws_behind: u8,
    _slot_pad1: [u8; 2],

    // ── Retention replay state ─────────────────────────────────────
    //
    // When a slot enters `WsActive` (fresh client connect on a
    // fan-out route), it first drains any envelopes captured in the
    // server-wide `retained_buf` so that reloads see the producer's
    // most recent snapshot without the producer having to re-emit.
    // `retained_replay_offset` walks the retain buffer one envelope
    // at a time, bounded by `retained_replay_target` (snapshot of
    // `retained_used` taken on the slot's first WsActive tick). New
    // live envelopes captured during replay grow `retained_used` past
    // the target — replay must NOT cross that boundary or the new
    // subscriber would receive them twice (once via live queue, once
    // via replay walk). `retained_replay_done` flips to 1 when offset
    // hits the target (caught up; normal live flow resumes).
    pub(crate) retained_replay_offset: u32,
    pub(crate) retained_replay_target: u32,
    pub(crate) retained_replay_done: u8,
    /// 1 once the replay-start snapshot has been captured for this
    /// slot. Zero on slot reset → first WsActive tick stamps
    /// `retained_replay_target = retained_used` and flips this bit.
    pub(crate) retained_replay_started: u8,
    _slot_pad2: [u8; 2],

    // ── Session anchor (see `session.rs`) ──────────────────────────
    //
    // Present only on an anchored fan-out connection (`sc_phase != SP_NONE`).
    /// The identity this anchor minted: `[anchor_id:8][conn_id:4][gen:4]`.
    pub(crate) sc_session_id: [u8; 16],
    /// Envelope bytes accepted onto the owning worker's channel — the
    /// inbound delivery cursor.
    pub(crate) sc_forwarded: u64,
    /// Envelope bytes from the owning worker queued onto this connection's
    /// send path — the outbound delivery cursor.
    pub(crate) sc_relayed: u64,
    /// `now_ms` when the current hold began; 0 outside a swap window.
    pub(crate) sc_hold_start_ms: u64,
    pub(crate) sc_epoch: u32,
    /// `session::SP_*`.
    pub(crate) sc_phase: u8,
    /// Index of the worker serving this session; `session::NO_WORKER` when
    /// none.
    pub(crate) sc_worker: u8,
    _sc_pad: u8,
    /// `Phase::H3Tunnel` only: the `H3State.slots` index this slot fronts;
    /// `-1` otherwise.
    pub(crate) h3_stream: i16,

    /// Observability: monotonic-micros start of this request's
    /// `http.server.request` span, latched when the request head is parsed and
    /// the telemetry port is wired (`0` = no span). Keepalive reuses the slot,
    /// so it's re-latched per request. See `../standards/observability.md`.
    pub(crate) span_start_us: u64,
    /// W3C trace context the span actually adopts (per request): the client's
    /// `traceparent` header when present, else the connection context below.
    /// All-zero trace id → root span.
    pub(crate) span_trace_id: [u8; 16],
    pub(crate) span_parent_id: [u8; 8],
    /// W3C trace-flags the span adopts (per request): the `traceparent` flags
    /// when present, else `conn_flags`. Low bit = `sampled`.
    pub(crate) span_flags: u8,
    /// Connection-scoped trace context from IP→TLS `MSG_TRACE_CTX` (TLS's span
    /// id as parent). Set once at accept, applied to every request on the
    /// connection that doesn't carry its own `traceparent`. All-zero = none.
    pub(crate) conn_trace_id: [u8; 16],
    pub(crate) conn_parent_id: [u8; 8],
    /// W3C trace-flags from the connection's `MSG_TRACE_CTX`. Low bit = `sampled`.
    pub(crate) conn_flags: u8,

    // ── Proxy relay state ──────────────────────────────────────────
    //
    // A HANDLER_PROXY route (static `proxy_ip/port`) or a dynamic-route
    // match dials an upstream backend and relays bytes both ways
    // within this slot's existing `recv_buf` (client→backend) and
    // `send_buf` (backend→client) windows — no extra arenas.
    /// The backend's connection; `-1` while there is none.
    pub(crate) backend_conn_id: i32,
    /// The selected backend's authority, `host[:port]`, for the (re)dial.
    pub(crate) proxy_be: [u8; routes::MAX_BACKEND_AUTHORITY],
    pub(crate) proxy_be_len: u8,
    /// The client's address (`MSG_PEER`), for `X-Forwarded-For`: IPv4 in the
    /// first four bytes, network order. `client_family` says which it is, or
    /// 0 when the transport reported none.
    pub(crate) client_addr: [u8; 16],
    pub(crate) client_family: u8,
    /// The dial whose answer the slot waits for; `DIAL_NONE` while it waits for
    /// none. Its answer, should it come after that, is nobody's.
    pub(crate) proxy_dial: net_proto::DialId,
    /// Why the transport opened no connection for it, negative; 0 while it has
    /// not said so.
    pub(crate) proxy_connect_err: i8,
    /// Backends asked before this one. There is one retry.
    pub(crate) proxy_attempt: u8,
    /// When the slot turned to this backend (`now_ms`), for the connect timeout.
    pub(crate) proxy_connect_start_ms: u64,
    /// How many of its dials the transport refused as busy, and when the next may
    /// go (`now_ms`).
    pub(crate) proxy_dial_due_ms: u64,
    pub(crate) proxy_dial_retries: u8,
    /// 1 once the backend closed. `backend_conn_id` is then `-1`: the id has
    /// been given back.
    pub(crate) backend_closed: u8,
    /// How far into its answer the backend is (`proxy::note_answer`).
    pub(crate) proxy_answer: super::wire::h1::AnswerStart,
    /// What the relay does with client bytes (`proxy::RELAY_*`).
    pub(crate) proxy_relay: u8,
    /// `recv_buf[proxy_creq_off..proxy_creq_end]` belongs to the request
    /// being relayed and is owed to the backend. Past `proxy_creq_end` the
    /// framing has not been read yet.
    pub(crate) proxy_creq_off: u32,
    pub(crate) proxy_creq_end: u32,

    // ── Inbound hold ───────────────────────────────────────────────
    /// When the demux first found a frame of this connection's that
    /// `recv_buf` has no room for, or when some of what was in it was last
    /// used up since; 0 while it holds none. Until it is taken nothing behind
    /// it on the lane is read (`hold_or_shed`).
    pub(crate) rx_held_ms: u64,
    /// `recv_len` as it was at `rx_held_ms`.
    pub(crate) rx_held_len: u32,
    /// The connection ends with the response in hand, so what the peer still
    /// sends is read and dropped rather than held on the shared lane.
    pub(crate) rx_discard: u8,
    /// 1 while `net_out` has no room for what the slot has to write.
    pub(crate) out_refused: u8,
    /// Steps read ahead for the answer to its dial (`ahead`).
    pub(crate) rx_ahead_steps: u8,
    /// What was last read ahead was for the sake of the others, and all of it is
    /// to be used (`ahead::rx_room`).
    pub(crate) rx_ahead_late: u8,
    /// What the backend it relays has sent, past what `send_buf` holds.
    pub(crate) ahead: Ahead,

    /// Send credit, off until the transport grants `net_proto::flag::CREDIT`
    /// on the connection's own `MSG_ACCEPTED`. A server that relays asks for
    /// none (`listeners::bind_payload`), nor does it for a backend.
    pub(crate) credit: SendCredit,
}

/// The client has finished sending. It may still be reading.
pub(crate) const PEER_FIN: u8 = 1;
/// The client's connection has ended. Nothing reaches it any more, and its id
/// is about to be another's.
pub(crate) const PEER_GONE: u8 = 2;

/// One connection's send credit (`stream_credit`). While `on`, every
/// `CMD_SEND` for the connection stays inside `limit`, the stream offset the
/// transport takes without holding the lane, so a peer that stops reading
/// parks this connection's bytes here rather than the lane its neighbours'
/// sends and closes share. Off, sends go out as they always did. The limit
/// starts at 0: the transport queues the first credit right behind the
/// grant, before any data could be owed.
///
/// A credit report comes on the lane behind whatever the connection's peer
/// sent before it, so a connection out of credit goes on reading to reach it
/// ([`rx_ahead`]).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct SendCredit {
    /// Stream bytes sent since the connection opened, mod 2^32.
    pub(crate) sent: u32,
    /// The offset sends may reach, mod 2^32.
    pub(crate) limit: u32,
    pub(crate) on: u8,
    /// Bytes for the connection were kept back for want of credit, and none
    /// has come since: its peer is not reading what it is sent.
    pub(crate) unread: u8,
    _pad: [u8; 2],
}

impl SendCredit {
    /// Credit for a connection whose grant is `flags_granted`.
    pub(crate) fn granted(flags_granted: u8) -> Self {
        SendCredit {
            on: u8::from(flags_granted & net_proto::flag::CREDIT != 0),
            ..Self::default()
        }
    }

    /// How many of `want` bytes may go now: all of them when credit is off.
    pub(crate) fn room(&self, want: usize) -> usize {
        if self.on == 0 {
            return want;
        }
        let room = self.limit.wrapping_sub(self.sent);
        // `sent` past `limit` (a limit report reordered behind our own
        // count) reads as no room, never as four gigabytes of it.
        if room >= 0x8000_0000 {
            return 0;
        }
        want.min(room as usize)
    }

    /// A credit report: the limit only ever moves forward.
    pub(crate) fn advance(&mut self, limit: u32) {
        if self.on != 0 && limit.wrapping_sub(self.limit) < 0x8000_0000 {
            self.limit = limit;
        }
        if self.room(1) != 0 {
            self.unread = 0;
        }
    }
}

impl ConnSlot {
    /// True when the slot is available for `alloc_free_slot`. Free
    /// slots have null buffers — their heap allocations have been
    /// returned to the arena.
    pub(crate) fn is_free(&self) -> bool {
        self.conn_id < 0 && matches!(self.phase, Phase::Init | Phase::WaitAccept)
    }
}

/// Slot lifecycle helpers. Operate on the slot table indirectly so
/// they can call `heap_alloc` / `heap_free` via the syscall table.
///
/// `slot_init_zero` is called once per slot at module init (the
/// kernel zero-fills `module_state` so we just need to set the
/// `-1` sentinels — no heap activity yet).
unsafe fn slot_init_zero(slot: &mut ConnSlot) {
    slot.conn_id = -1;
    slot.matched_route = -1;
    slot.file_index = -1;
    slot.fs_file = -1;
    // Proxy relay sentinel — a zero-fill leaves it at 0, which is a
    // *valid* conn id, so it must be re-set to -1.
    slot.backend_conn_id = -1;
    slot.h3_stream = -1;
    session::slot_init(slot);
}

/// Free a slot's heap allocations (recv_buf, send_buf, h2),
/// zero its metadata, and clear its bit in the ready bitmap.
/// Called from `reset_connection`, where every path that ends a connection
/// arrives, and for the seat of an HTTP/3 tunnel.
unsafe fn slot_release_buffers(s: &mut HttpState, idx: usize) {
    // Connection ids are RECYCLED, so the peer bound to this one must go with
    // it — otherwise the next holder of the id inherits somebody's identity.
    // The record of a session still to come on the id is not this one's.
    {
        let slot = &*s.server.slots.as_ptr().add(idx);
        let (conn_id, generation) = (slot.conn_id, slot.session_generation);
        if conn_id >= 0 {
            s.server.slots_held -= 1;
            peers::forget(s, conn_id, Some(generation));
        }
    }
    // An anchored session owes its workers a detach, for the same reason
    // the closure below is reported here: every close path converges.
    session::on_slot_close(s, idx);
    // So does an application exchange the connection still had open: the
    // application is told it is over, whichever path ended it.
    #[cfg(feature = "app")]
    app::on_slot_release(s, idx);
    #[cfg(feature = "h2")]
    h2::release_conn(s, idx);
    #[cfg(all(feature = "app", feature = "h2"))]
    h2::on_conn_release(s, idx);
    // A connection that opened owes a committed closure. Reported here, where
    // every path that ends a connection converges, so it is reported once and
    // for exactly the connections that opened — not where a close was
    // REQUESTED, which is a different fact.
    {
        let slot = &mut *s.server.slots.as_mut_ptr().add(idx);

        if slot.ws_opened_sent != 0 {
            let conn = if slot.conn_id >= 0 {
                slot.conn_id as u32
            } else {
                0
            };
            let origin = if slot.peer_closed != 0 {
                ws::WS_ORIGIN_PEER
            } else {
                ws::WS_ORIGIN_LOCAL
            };
            let code = slot.ws_close_code;
            let generation = slot.session_generation;
            slot.ws_opened_sent = 0;
            ws::ws_report_event(s, conn, ws::WS_EV_CLOSED, origin, code, generation, b"");
        }
    }
    // If this slot owned `file_chan`, release the lock so a sibling
    // slot blocked in DispatchRoute can proceed. Done before the
    // slot's `cur_slot` index is touched so `release_file_chan`
    // matches the right owner check.
    if s.server.file_chan_owner == idx as i16 {
        s.server.file_chan_owner = -1;
    }
    // If this slot was the current fan-out winner, clear the
    // pointer so the next subscriber doesn't immediately self-close
    // against a stale index.
    if s.server.latest_fanout_slot == idx as i32 {
        s.server.latest_fanout_slot = -1;
    }
    // Closed in the middle of a cached body.
    cache_release_for_slot(s, idx);
    relay_ahead_end(s, idx);
    let sys = s.syscalls;
    let slot = &mut *s.server.slots.as_mut_ptr().add(idx);
    if !slot.recv_buf.is_null() {
        heap_free(&*sys, slot.recv_buf);
        s.server.rx_ahead -= slot.recv_cap - RECV_BUF_SIZE as u32;
        slot.recv_buf = core::ptr::null_mut();
        slot.recv_cap = 0;
    }
    if !slot.send_buf.is_null() {
        heap_free(&*sys, slot.send_buf);
        slot.send_buf = core::ptr::null_mut();
        slot.send_cap = 0;
    }
    #[cfg(feature = "h2")]
    if !slot.h2.is_null() {
        heap_free(&*sys, slot.h2 as *mut u8);
        slot.h2 = core::ptr::null_mut();
    }
    // WS fan-out fragmentation may have a heap-allocated source
    // payload buffer in flight when the conn closes mid-message.
    // Free it explicitly — the slot zero-fill below clears the
    // pointer, which would otherwise leak the allocation.
    if !slot.ws_frag_buf.is_null() {
        heap_free(&*sys, slot.ws_frag_buf);
        slot.ws_frag_buf = core::ptr::null_mut();
        slot.ws_frag_total = 0;
        slot.ws_frag_offset = 0;
        slot.ws_frag_ms = 0;
    }
    // And for application records held for a connection slow to take them.
    #[cfg(feature = "app")]
    slot.app_queue.release(&*sys);
    // Zero the rest of the slot then re-set sentinels.
    let p = slot as *mut ConnSlot as *mut u8;
    core::ptr::write_bytes(p, 0, core::mem::size_of::<ConnSlot>());
    slot_init_zero(slot);
    ready_clear(s, idx);
}

/// Allocate the per-slot heap buffers. Returns `false`, with nothing
/// allocated, when the arena has no room for both.
unsafe fn slot_acquire_buffers(s: &mut HttpState, idx: usize) -> bool {
    let sys = s.syscalls;
    let recv = heap_alloc(&*sys, RECV_BUF_SIZE as u32);
    if recv.is_null() {
        return false;
    }
    let send = heap_alloc(&*sys, SEND_BUF_SIZE as u32);
    if send.is_null() {
        heap_free(&*sys, recv);
        return false;
    }
    let slot = &mut *s.server.slots.as_mut_ptr().add(idx);
    slot.recv_buf = recv;
    slot.recv_cap = RECV_BUF_SIZE as u32;
    slot.send_buf = send;
    slot.send_cap = SEND_BUF_SIZE as u16;
    true
}

/// Server-wide state shared across all connections. Holds channel
/// handles, route configuration, the body cache + arena, telemetry
/// variables, the per-connection slot table, and the step
/// iterator's bookkeeping. Per-connection state lives in
/// [`ConnSlot`] inside `slots`.
#[repr(C)]
pub(crate) struct ServerState {
    /// `var_chan` carries `FmpMessage` updates that drive
    /// `{{var:name}}` substitutions in template responses.
    pub(crate) var_chan: i32,
    /// File-backed content channel used by `HANDLER_FILE`,
    /// `HANDLER_STREAM`, and `HANDLER_TEMPLATE`'s cache-fill path.
    /// One channel shared across all slots; serialised via
    /// `file_chan_owner` so concurrent fetches don't race on its
    /// `FLUSH` + `stream_select` `SELECT` pair. `HANDLER_FS_FILE` (handler 7)
    /// bypasses this entirely via per-slot `fs_file` through the
    /// FS_CONTRACT and is the recommended path for new deployments.
    pub(crate) file_chan: i32,
    /// Slot index that currently owns `file_chan` (-1 = free). A
    /// handler that needs the channel calls `try_acquire_file_chan`
    /// to claim it; if another slot is mid-fetch, the caller stalls
    /// in `DispatchRoute` and retries on the next tick. Released as soon as
    /// nothing more is read from it (`cache::release_body_source`), and in
    /// `slot_release_buffers` (any close path).
    pub(crate) file_chan_owner: i16,
    _file_chan_pad: [u8; 2],
    /// `stream_select` handle bound on the `file_data` input port, through
    /// which a fetch names the item the producer streams next. Bound on the
    /// first fetch; `-1` until then.
    pub(crate) file_select: i32,
    /// Output channel for `ws_out` (manifest port out[2]). Carries
    /// `WsFrame` records when a route uses `HANDLER_WEBSOCKET_FANOUT`.
    /// `-1` if the port is unwired.
    pub(crate) ws_out_chan: i32,
    /// Where admission requests are offered.
    pub(crate) ws_admit_out_chan: i32,
    /// Where admission decisions arrive.
    pub(crate) ws_admit_in_chan: i32,
    /// The admission requests still to be answered.
    pub(crate) ws_asked: [ws::Asked; MAX_CONCURRENT_CONNS],
    /// Where committed lifecycle facts are reported.
    pub(crate) ws_event_out_chan: i32,
    /// Input channel for `ws_in` (manifest port in[3]). Carries
    /// `WsFrame` records to be queued back as outbound WS frames.
    /// `-1` if the port is unwired.
    pub(crate) ws_in_chan: i32,
    /// Output channel for `request_out` (manifest port out[6]). Carries
    /// exchange request records when a route uses `HANDLER_APP`.
    /// `-1` if the port is unwired.
    pub(crate) app_out_chan: i32,
    /// Input channel for `response_in` (manifest port in[6]). Carries the
    /// exchange response records that answer them. `-1` if unwired.
    pub(crate) app_in_chan: i32,
    /// Request-body bytes a HEAD on `request_out` carries inline
    /// (`app_inline_body`, tag 135): the smallest `inline_body` the
    /// applications it feeds take, which the composer writes. The rest of a
    /// body goes as BODY records under the application's credit.
    pub(crate) app_inline_body: u32,
    /// The largest record written on `request_out` (`app_record_limit`, tag
    /// 136): the smallest `accepts_record` among the applications it feeds,
    /// which the composer writes, at least `app::APP_RECORD_FLOOR`.
    pub(crate) app_record_limit: u32,

    pub(crate) port: u16,
    /// Bytes currently consumed in `body_pool`. u32 so the pool
    /// can grow past 64 KiB for hosts that configure many or
    /// large templates.
    pub(crate) body_pool_used: u32,
    pub(crate) route_count: u8,
    /// 1 when a `route_N_max_body_kib` was past the ceiling; construction
    /// refuses it.
    pub(crate) route_body_refused: u8,
    /// 1 when an inline `body:` route could not be staged whole in the body
    /// pool; construction refuses it rather than serve a truncated body.
    pub(crate) inline_body_refused: u8,
    /// How a request is served when no route params were wired: 1 = the
    /// inline `body` answers `/`, 2 = the file channel answers everything,
    /// 0 = neither, and the route table decides. Settled at boot in
    /// `post_params` and server-wide, so every connection's dispatch keys
    /// off one answer rather than re-deriving it per request.
    pub(crate) unrouted_mode: u8,
    /// Telemetry-variable count. Updates arrive on `var_chan` and
    /// apply to every connection's template render — vars are
    /// shared so two concurrent renders see the same snapshot.
    pub(crate) var_count: u8,

    pub(crate) routes: [Route; MAX_ROUTES],
    /// The directory a request no route matches is served from (`fs_root`,
    /// the `fs_root` feature): `<fs_root><path>` through the FS provider.
    /// Empty: such a request is a 404.
    #[cfg(feature = "fs_root")]
    pub(crate) fs_root: [u8; MAX_FS_PATH],
    #[cfg(feature = "fs_root")]
    pub(crate) fs_root_len: u16,
    /// Variable table keyed by `name_hash`; updated by
    /// `drain_variables` from `var_chan`, read by `lookup_var`
    /// during template render. Shared across all connections.
    pub(crate) vars: [VarEntry; MAX_VARS],
    cache_entries: [CacheEntry; MAX_CACHE],
    pub(crate) body_pool: *mut u8,
    pub(crate) body_pool_cap: u32,
    pub(crate) draining: u8,
    /// Set to `1` once the transport has answered this server's own bind.
    /// Until then a `MSG_BOUND` for its port is that answer, and slot 0, which
    /// asked, serves nobody.
    pub(crate) bound: u8,

    /// Per-connection slot table. Each slot can independently be in
    /// any phase, including `Init` (free). The accept path allocates
    /// the first free slot, the close path resets the slot back to
    /// free.
    pub(crate) slots: [ConnSlot; MAX_CONCURRENT_CONNS],
    /// Verified peers, by connection and session.
    pub(crate) peers: peers::Peers,
    /// id 18 `requests_total` — every HTTP/1 request whose response fully
    /// drained, including those whose span was not sampled, so the rate it
    /// yields does not shrink when sampling tightens.
    pub(crate) requests_total: u64,
    /// id 19 `request_latency_us` — 16-bucket duration histogram against
    /// [`body::LAT_BOUNDS_US`], bucket 15 being the implicit `+Inf`.
    /// Cumulative counts, emitted on the telemetry cadence.
    ///
    /// Maintained only while a telemetry consumer is subscribed, because a
    /// duration costs a clock read. It therefore reconciles with
    /// `requests_total` across a window in which one stayed subscribed, and
    /// not across a server's whole lifetime.
    pub(crate) lat_hist: [u64; 16],
    /// Index of the currently-active slot. `-1` when no connection
    /// is being ticked.
    pub(crate) cur_slot: i32,
    /// Round-robin cursor for the step iterator. Tracks which slot
    /// got the most recent phase tick so the next tick picks a
    /// different one — fairness across concurrent transactions.
    pub(crate) step_cursor: u32,
    /// Bitmap of slots that need ticking. Bit `i` set ⇔ the
    /// iterator should call `step_active_slot` for slot `i` this
    /// tick. Allocating a slot via `alloc_free_slot` sets the bit;
    /// freeing it via `slot_release_buffers` clears it. Slot 0
    /// is set from the start, to ask for the port, and the answer
    /// clears it. This makes per-tick cost O(active)
    /// instead of O(MAX_CONCURRENT_CONNS).
    pub(crate) ready_bits: [u64; READY_BITS_WORDS],

    // ── Retention buffer ──────────────────────────────────────────
    //
    // Server-wide capture of the most recent burst of WsFrame
    // envelopes seen on `ws_in`. Each envelope is encoded as
    // `[opcode:u8][fin:u8][payload_len:u16 LE][payload:N]` and
    // appended to `retained_buf`. When a NEW connection enters
    // `WsActive` with `ws_fan_out=1`, its first `retained_used`
    // bytes' worth of replay drains this buffer envelope-by-envelope
    // into `send_buf` before live envelopes resume.
    //
    // Single subscriber by design: the producer emits once per state
    // change; the server retains the latest "complete" snapshot
    // (defined by an idle gap > `RETAIN_RESET_MS`). New connects
    // see the snapshot immediately; live envelopes mid-capture also
    // see the live stream via the normal `ws_drain_fanout_input`
    // path.
    pub(crate) retained_buf: *mut u8,
    pub(crate) retained_cap: u32,
    pub(crate) retained_used: u32,
    pub(crate) retained_envelope_count: u16,
    _retained_pad: [u8; 6],
    /// When the last `ws_in` envelope was captured (`now_ms`). A capture
    /// more than `RETAIN_RESET_MS` after it wipes `retained_used` first, so
    /// the buffer holds the fresh post-idle snapshot instead of growing
    /// without bound.
    pub(crate) retained_at_ms: u64,

    /// Last-connection-wins: index of the slot that most recently
    /// completed a fan-out WS upgrade, or `-1` when no fan-out
    /// subscriber is active. Every other slot whose `ws_fan_out=1`
    /// self-closes (CLOSE 1001) on its next `WsActive` tick. The
    /// fan-out routes are inherently single-subscriber — image
    /// viewers, raster bridges, telemetry feeds — so a second tab
    /// connecting must displace the first cleanly, and a displaced
    /// tab must NOT auto-reconnect (the WS source built-in and the
    /// canonical runtime shell both have no reconnect logic).
    pub(crate) latest_fanout_slot: i32,
    /// Explicit addressed-client mode: no displacement or cross-client retention replay.
    pub(crate) ws_multi_client: u8,

    // ── Dynamic routes ─────────────────────────────────────────────
    //
    // Default-off: `routes_prefix_len == 0` means the whole subsystem
    // is dormant and costs nothing on the request path.
    /// Store prefix the table_consumer subscribes to (e.g.
    /// `/dataplane/edge/`). Empty (`routes_prefix_len == 0`) = feature
    /// off. The tables themselves are the `dyn_tables` feature's, which
    /// the server-class variants carry; the embedded ones omit about
    /// 17 KB of state they would never fill.
    #[cfg(feature = "dyn_tables")]
    pub(crate) routes_prefix: [u8; MAX_DYN_PREFIX],
    #[cfg(feature = "dyn_tables")]
    pub(crate) routes_prefix_len: u16,
    /// `routes_prefix` or `listeners_prefix` set in a build without
    /// `dyn_tables`: refused at construction rather than left inert, since
    /// a graph that names a table expects it followed.
    pub(crate) dyn_tables_refused: u8,
    /// The store every table (routes, listeners, sessions) follows: a
    /// keyed volume, or `platform` for the platform's own beneath a
    /// graph-local default (`table_volume`). Empty: the default store.
    pub(crate) table_volume: [u8; TABLE_VOLUME_MAX],
    pub(crate) table_volume_len: u8,
    /// `table_volume` was longer than it holds: refused at construction.
    pub(crate) table_volume_refused: u8,
    /// Subscription bookkeeping.
    #[cfg(feature = "dyn_tables")]
    pub(crate) tc: TableConsumer,
    /// The dynamic-route arena + rebuild shadow.
    #[cfg(feature = "dyn_tables")]
    pub(crate) dyn_routes: DynRoutes,
    /// Scratch for the `CHANGES` relist response, shared by the route,
    /// listener and session table consumers.
    #[cfg(any(feature = "dyn_tables", feature = "session"))]
    pub(crate) routes_scratch: [u8; DYN_SCRATCH],

    // ── Proxy relay bookkeeping ────────────────────────────────────
    /// The dials to backends. One may outlive the request it was made for.
    pub(crate) dials: Dials,
    /// Bytes still on `net_in` of a data frame that did not fit its slot
    /// whole, and the connection they belong to. They lead the channel, with
    /// no header of their own.
    pub(crate) rx_rest: u16,
    pub(crate) rx_rest_conn: u16,
    /// How old what is still on `net_in` may be, and who holds it there.
    pub(crate) lane: LaneAge,
    /// Closes that `net_out` had no room for.
    pub(crate) closes: OwedCloses,
    /// Heap bytes held to read ahead with (`ahead`), at most
    /// [`RX_AHEAD_BUDGET`].
    rx_ahead: u32,
    /// Cumulative failover retries (`http.proxy.retries`). A reader
    /// surfaces this via telemetry, never a store key.
    pub(crate) proxy_retries: u32,
    /// Cumulative relay 5xx responses (`http.proxy.5xx`).
    pub(crate) proxy_5xx: u32,

    /// The number the next exchange is given, on every generation: the stream
    /// half of its id. Connection ids are recycled by the transport, so a
    /// connection released with an exchange still open can be followed by a
    /// new peer holding the same id; the number keeps a late answer to the
    /// first from reaching the second. On the server and not the slot because
    /// `slot_release_buffers` zeroes the slot exactly when the id is about to
    /// be reused.
    #[cfg(feature = "app")]
    pub(crate) app_gen_next: u64,
    /// Aborts waiting for room on `request_out`, oldest first.
    #[cfg(feature = "app")]
    pub(crate) abort_queue: [(app::AppId, u8); app::ABORT_QUEUE],
    #[cfg(feature = "app")]
    pub(crate) abort_len: u32,

    /// The session anchor: SessionCtrlV1 to the fan-out workers.
    pub(crate) sc: session::SessionAnchor,

    // ── Load-shedding counters ─────────────────────────────────────
    //
    // Every path below sheds work under pressure, and each would otherwise
    // present to an operator as the same symptom — a slow or reset
    // client. They are separate counters because they have separate
    // fixes: the first two decide whether to raise the slot table or
    // the arena, and confusing them sends a capacity investigation to
    // the wrong constant. A resource denial that cannot say who asked
    // for what is the failure mode the resource model exists to end.
    /// Connections refused because no `ConnSlot` was free
    /// (`http.conns.refused.slots`). Raise `MAX_CONCURRENT_CONNS`.
    pub(crate) conns_refused_slots: u32,
    /// Connections refused because the module arena could not supply the
    /// slot's buffers (`http.conns.refused.arena`). Raise
    /// `ARENA_WORKING_SET_CONNS` — the slot table was NOT the limit.
    pub(crate) conns_refused_arena: u32,
    /// Ticks the inbound demux stopped early because the target slot's
    /// `recv_buf` was full (`http.demux.stalls`). Rising here means one
    /// slow peer is holding up delivery for every other connection,
    /// which is head-of-line blocking rather than a throughput limit.
    pub(crate) demux_stalls: u32,
    /// Sends that found their connection's credit spent and waited
    /// (`http.send.credit_waits`). One slow reader's own wait, which before
    /// credit was every connection's: the count of times isolation held.
    pub(crate) credit_waits: u32,
    /// Application requests answered 504 by the module because the
    /// application never replied (`http.app.timeouts`).
    pub(crate) app_timeouts: u32,
    /// Application records naming an exchange that is not open — it ended,
    /// timed out, or its connection went (`http.app.records.stale`). A
    /// late answer, dropped because nothing is left to answer.
    pub(crate) app_records_stale: u32,
    /// Application records that do not parse (`http.app.records.malformed`):
    /// an application speaking a broken protocol, or a record larger than one
    /// channel read on a port declared wider than its reader.
    pub(crate) app_records_malformed: u32,
    /// Exchanges aborted because the application broke their rules — body
    /// past its credit, a second head, a head that does not fit the
    /// connection (`http.app.violations`).
    pub(crate) app_violations: u32,
    /// Exchanges this server aborted towards the application
    /// (`http.app.aborts`): a peer gone, a body refused, a drain.
    pub(crate) app_aborts: u32,
    /// Exchanges opened towards the application (`http.app.exchanges`).
    pub(crate) app_exchanges: u32,
    /// Request bodies refused at a route's ceiling (`http.bodies.refused`).
    pub(crate) bodies_refused: u32,
    /// WebSocket fan-out envelopes dropped — unknown conn, no fan-out
    /// slot active, or oversize (`http.ws.envelopes.dropped`).
    pub(crate) ws_envelopes_dropped: u32,
    /// WebSocket lifecycle events dropped because the retry ring was already
    /// full (`http.ws.events.dropped`). Non-zero means an application is far
    /// enough behind on `ws_event_out` that its view of which connections
    /// exist has diverged from this module's.
    pub(crate) ws_events_dropped: u32,
    /// Lifecycle events awaiting a `ws_event_out` that refused them.
    pub(crate) ws_event_ring: [ws::PendingWsEvent; ws::WS_EVENT_RING],
    pub(crate) ws_event_len: u8,
    /// HTTP/2 streams refused because the connection's stream table was
    /// full (`http.h2.streams.refused`). Expected under a client that
    /// outruns `MAX_STREAMS`; a floor, not a fault.
    pub(crate) h2_streams_refused: u32,
    /// The `h2_max_streams` parameter: streams one HTTP/2 connection
    /// carries at once, advertised and enforced; 0 means the whole table.
    pub(crate) h2_max_streams: u8,
    /// Requests refused because they named two authorities, or one too long
    /// to be a route key (`http.requests.host_refused`): an h2/h3 `host`
    /// field disagreeing with `:authority`, a repeated h1 `Host` line,
    /// an authority past the route-key ceiling. A client or intermediary
    /// fault, not a load one — and the shape request smuggling takes.
    pub(crate) requests_host_refused: u32,
    /// HTTP/3 requests answered 501 because the matched route's handler is not
    /// served over h3 (`http.h3.handler_unavailable`). A CONFIGURATION signal,
    /// not a load one: it means a route that works over HTTP/1.1 and HTTP/2 is
    /// reachable over HTTP/3 and cannot be served there. Without the counter
    /// this is visible only to the client that asked.
    pub(crate) h3_handler_unavailable: u32,
    /// HTTP/3 responses refused because their field section exceeds the peer's
    /// advertised `SETTINGS_MAX_FIELD_SECTION_SIZE`
    /// (`http.h3.field_limit_refused`). Non-zero means a peer's limit is
    /// tighter than our smallest response, so nothing can be served to it —
    /// which otherwise presents as a client that connects and then gets
    /// nothing, with no error on either side naming the cause.
    pub(crate) h3_field_limit_refused: u32,

    // ── Connection lifetime ────────────────────────────────────────
    //
    // Nothing else on the path closes an established connection that stops
    // talking: not tls, and not ip, whose timers cover SYN retransmit and
    // unacked data only. Without these a peer that connects and sends nothing
    // holds a slot, its buffers and a TLS session for as long as it likes,
    // and enough of them make a listener deaf with every drop counter at
    // zero. Each limit is a parameter; 0 disables it.
    /// `dev_millis` sampled once at the top of `step`, so every deadline in
    /// the same pass compares against one clock read.
    pub(crate) now_ms: u64,
    /// Waiting for a complete request head: from accept, or from the first
    /// byte of the next request on a keepalive, until the head parses.
    /// Measured from the start of the wait, not from the last byte, so a peer
    /// that trickles a header one byte at a time is closed at the same limit
    /// as one that sends nothing.
    pub(crate) header_timeout_ms: u32,
    /// Keepalive with nothing buffered: from the end of a response until the
    /// first byte of the next request.
    pub(crate) keepalive_idle_ms: u32,
    /// The keepalive limit once the slot table is at least three quarters
    /// full. Idle connections are the first thing shed under pressure, which
    /// is what lets the table empty again when load falls.
    pub(crate) pressure_idle_ms: u32,
    /// No progress in any phase that is moving bytes: body read, response
    /// send, proxy relay, cache stream. Covers both a peer that stops sending
    /// a body it announced and one that stops reading (zero window), so no
    /// slot can pin its send buffer or the demux indefinitely.
    pub(crate) stall_ms: u32,
    /// WebSocket with no frame received. A ping goes out at half; the
    /// connection closes 1001 at the full limit. Off by default: RFC 6455
    /// does not require a server to ping, and a legitimately quiet socket is
    /// the common case.
    pub(crate) ws_idle_ms: u32,
    /// Connections closed for each reason (`http.conns.timeout.*`; positional
    /// ids 20-22).
    pub(crate) conns_timeout_header: u32,
    pub(crate) conns_timeout_idle: u32,
    pub(crate) conns_timeout_stall: u32,
    /// An accept found no free slot and took that of a connection with nothing
    /// to be served instead (`http.conns.evicted.idle`, id 23; [`evict_idle`]).
    /// A new caller is never refused in favour of a silent one.
    pub(crate) conns_evicted_idle: u32,
    /// How many slots hold a connection. `alloc_free_slot` and
    /// `slot_release_buffers` keep it: every idle connection asks for it on
    /// every step (`keepalive_limit_ms`), which is no place to count them.
    pub(crate) slots_held: u16,
    /// Most slots held at once since boot. Reported in the `[http]
    /// state` heartbeat beside the live count, so a capture shows both what
    /// the table is carrying now and the peak it had to carry.
    pub(crate) slots_high_water: u16,

    // ── Dynamic listeners ──────────────────────────────────────────
    //
    // Default-off: `listeners_prefix_len == 0` leaves the whole
    // mid-life-bind subsystem dormant and the server byte-identical.
    /// Store prefix the listener table_consumer subscribes to (e.g.
    /// `/dataplane/edge-listeners/`). Empty = feature off.
    #[cfg(feature = "dyn_tables")]
    pub(crate) listeners_prefix: [u8; MAX_DYN_PREFIX],
    #[cfg(feature = "dyn_tables")]
    pub(crate) listeners_prefix_len: u16,
    /// Listener-subscription bookkeeping (second table consumer).
    #[cfg(feature = "dyn_tables")]
    pub(crate) ltc: TableConsumer,
    /// Desired-listener table + reconciler bind records.
    #[cfg(feature = "dyn_tables")]
    pub(crate) listeners: DynListeners,
}

#[cfg_attr(not(feature = "dyn_tables"), allow(dead_code))]
/// Store-prefix buffer for `routes_prefix`.
pub(crate) const MAX_DYN_PREFIX: usize = 64;
/// The longest `table_volume` held: a store volume's name.
pub(crate) const TABLE_VOLUME_MAX: usize = 64;
#[cfg_attr(not(feature = "dyn_tables"), allow(dead_code))]
/// `CHANGES` page scratch, shared by the three table consumers (they are
/// stepped in turn and each page is applied before the next is read). A
/// relist or a change read larger than this spans several pages; it must
/// hold one record (the largest row) plus the page head and trailer.
pub(crate) const DYN_SCRATCH: usize = 8192;

/// Number of `u64` words needed to cover `MAX_CONCURRENT_CONNS`
/// bits (rounded up). At the host profile's 256 that is 4 words = 32 bytes;
/// on `profile_embedded`'s single slot, one word.
pub(crate) const READY_BITS_WORDS: usize = MAX_CONCURRENT_CONNS.div_ceil(64);

#[inline(always)]
pub(crate) unsafe fn ready_set(s: &mut HttpState, idx: usize) {
    if idx < MAX_CONCURRENT_CONNS {
        s.server.ready_bits[idx / 64] |= 1u64 << (idx % 64);
    }
}

#[inline(always)]
pub(crate) unsafe fn ready_clear(s: &mut HttpState, idx: usize) {
    if idx < MAX_CONCURRENT_CONNS {
        s.server.ready_bits[idx / 64] &= !(1u64 << (idx % 64));
    }
}

// ServerState lives inside HttpState, which the kernel allocates as a
// zeroed buffer of `MODULE_STATE_BYTES` bytes. `init()` below sets
// only those fields whose default is not zero.

// ── Multi-conn slot helpers ───────────────────────────────────────────────
//
// These helpers locate / allocate / free slots in the
// `ServerState::slots` array. They underpin the iterator-based step
// machine — `cur_slot` is the slot index the per-tick handler is
// currently running against; convenience accessors below
// (`cur_recv_len`, `cur_send_buf_mut_ptr`, …) read or mutate that
// slot's per-conn state.

/// Find the slot whose `conn_id` matches `conn_id`. Returns `None`
/// when no slot owns that conn id (e.g. an MSG_DATA arrived for a
/// peer that already closed and got pruned).
#[inline(never)]
pub(crate) unsafe fn find_slot_by_conn_id(s: &HttpState, conn_id: u16) -> Option<usize> {
    let needle = conn_id as i32;
    for i in 0..MAX_CONCURRENT_CONNS {
        let slot = &*s.server.slots.as_ptr().add(i);
        if slot.conn_id == needle {
            return Some(i);
        }
    }
    None
}

/// Resolve the "unclaimed" (`u32::MAX`) sentinel `ws_stream` stamps on an
/// envelope before it has observed an inbound frame and learned a real conn id.
///
/// Returns the fan-out slot the envelope belongs to, or `None` when that cannot
/// be known.
///
/// `ws_stream` is a framing adapter with a single-connection model by design —
/// it latches one conn id and a second connection replaces it — so a sentinel
/// envelope means "the one connection". The server enforces the same policy
/// from its side with last-connection-wins: a newer fan-out upgrade displaces
/// the older slot, which is sent a graceful close.
///
/// The subtlety is the displacement WINDOW. Between the new upgrade and the old
/// slot's close draining, two fan-out slots are live, and the previous
/// behaviour — take the lowest-indexed one — resolved the sentinel to whichever
/// happened to sit earlier in the table. That is frequently the slot being
/// closed, so a producer pushing on connect had its bytes delivered to the
/// departing client instead of the arriving one.
///
/// So the newest fan-out slot wins, because that is the connection the producer
/// means. Only when no slot is identifiable does this refuse, and the caller
/// counts the drop — an unaddressable envelope becomes a visible loss rather
/// than an invisible delivery to the wrong peer.
pub(crate) unsafe fn find_sentinel_ws_fanout_slot(s: &HttpState) -> Option<usize> {
    let is_live_fanout = |i: usize| ws::has_fan_out_socket(s, i);
    // The most recent fan-out upgrade, when it is still live: the connection a
    // producer-first bundle is for.
    let latest = if s.server.ws_multi_client == 0 {
        s.server.latest_fanout_slot
    } else {
        -1
    };
    if latest >= 0 && (latest as usize) < MAX_CONCURRENT_CONNS && is_live_fanout(latest as usize) {
        return Some(latest as usize);
    }
    // No current winner (none has upgraded yet this run, or it has closed):
    // fall back to the sole live fan-out slot if there is exactly one.
    let mut found: Option<usize> = None;
    for i in 0..MAX_CONCURRENT_CONNS {
        if is_live_fanout(i) {
            if found.is_some() {
                return None;
            }
            found = Some(i);
        }
    }
    found
}

/// Allocate the first free slot and acquire its heap buffers.
/// Returns `None` when the slot table is full or the heap is
/// exhausted — caller closes the incoming connection in either
/// case (the IP module would otherwise leave the slot in
/// `Established` until the per-conn timeout, exhausting
/// `MAX_TCP_CONNS` under any non-trivial load).
///
/// Free slots are guaranteed clean (zeroed metadata, null buffer
/// pointers) by `slot_release_buffers` on the close path — this
/// function therefore only needs to acquire fresh buffers and set
/// the conn id.
/// `(conn_id, local_port, session generation, flags granted)` of the
/// `MSG_ACCEPTED` sitting in `net_buf`; `None` unless its payload is exactly
/// one. The generation is 0 when the stage below numbers no sessions.
///
/// # Safety
///
/// `net_buf` holds a frame whose payload is `payload_len` bytes long.
pub(crate) unsafe fn accepted_in_net_buf(
    s: &HttpState,
    payload_len: usize,
) -> Option<(u16, u16, u16, u8)> {
    let a = net_proto::accepted_parts(core::slice::from_raw_parts(
        s.net_buf.as_ptr().add(NET_FRAME_HDR),
        payload_len,
    ))?;
    Some((
        a.conn_id,
        a.local_port,
        a.opening.generation,
        a.opening.flags_granted,
    ))
}

pub(crate) unsafe fn alloc_free_slot(
    s: &mut HttpState,
    conn_id: u16,
    session_generation: u16,
) -> Option<usize> {
    let mut chosen: Option<usize> = None;
    for i in 0..MAX_CONCURRENT_CONNS {
        let slot = &*s.server.slots.as_ptr().add(i);
        if slot.is_free() {
            chosen = Some(i);
            break;
        }
    }
    // The two ways this returns None are different capacity limits with
    // different fixes, so they are counted apart. Reported as one number they
    // are unactionable: "connections are being refused" does not say whether
    // to raise the slot table or the arena, and raising the wrong one changes
    // nothing while looking like a fix.
    // Table full: before refusing, take the slot of a connection that has
    // nothing to be served. It is occupancy, not work, and a new caller
    // outranks it.
    let chosen = match chosen {
        Some(i) => Some(i),
        None => evict_idle(s),
    };
    let idx = match chosen {
        Some(i) => i,
        None => {
            s.server.conns_refused_slots = s.server.conns_refused_slots.wrapping_add(1);
            return None;
        }
    };
    if !slot_acquire_buffers(s, idx) {
        // Arena exhausted — leave the slot free and tell the caller. The slot
        // table still had room, so `MAX_CONCURRENT_CONNS` is NOT the limit here.
        s.server.conns_refused_arena = s.server.conns_refused_arena.wrapping_add(1);
        return None;
    }
    let slot = &mut *s.server.slots.as_mut_ptr().add(idx);
    slot.conn_id = conn_id as i32;
    slot.session_generation = session_generation;
    // Clear any trace context inherited from a prior connection on this slot;
    // the new connection's `MSG_TRACE_CTX` (if any) repopulates it.
    slot.conn_trace_id = [0u8; 16];
    slot.conn_parent_id = [0u8; 8];
    slot.conn_flags = 0;
    slot.span_trace_id = [0u8; 16];
    slot.span_parent_id = [0u8; 8];
    slot.span_flags = 0;
    slot.progress_ms = s.server.now_ms;
    slot.head_ms = s.server.now_ms;
    slot.inbound_ms = s.server.now_ms;
    slot.ws_ping_ms = 0;
    slot.deadline_phase = Phase::Init as u8;
    slot.served = 0;
    ready_set(s, idx);
    s.server.slots_held += 1;
    if s.server.slots_held > s.server.slots_high_water {
        s.server.slots_high_water = s.server.slots_held;
    }
    Some(idx)
}

/// How long a connection has for its request head before a new caller may have
/// its slot. An honest client sends one within a round trip of connecting.
const HEAD_GRACE_MS: u64 = 1_000;

/// Close the connection that has had nothing to be served for longest and
/// return its slot, now free, or `None` when no connection qualifies.
///
/// Two kinds do. One is a keepalive between requests: an h1 slot in
/// `RecvRequest` that has served at least one response and has nothing
/// buffered. The other is one whose request head has been arriving for over
/// [`HEAD_GRACE_MS`]: else as many silent sockets as there are slots would keep
/// everybody out for `header_timeout_ms`, and for good when opened again each
/// time. A slot whose peer has already closed is about to free itself. Requests
/// that are whole, WebSockets and h2 sessions are admitted work and are never
/// evicted.
///
/// Closing goes through `reset_connection` with the victim as the current
/// slot, so it takes exactly the path a `CloseConn` phase would: CMD_CLOSE to
/// the transport, buffers back to the arena, metadata zeroed. Counted as
/// `conns_evicted_idle`.
pub(crate) unsafe fn evict_idle(s: &mut HttpState) -> Option<usize> {
    let late = s.server.now_ms.saturating_sub(HEAD_GRACE_MS);
    let mut oldest = u64::MAX;
    let mut victim = None;
    for i in 0..MAX_CONCURRENT_CONNS {
        let slot = &*s.server.slots.as_ptr().add(i);
        if slot.conn_id < 0 || slot.phase != Phase::RecvRequest || slot.peer_closed != 0 {
            continue;
        }
        let idle = slot.served != 0 && slot.recv_len == 0;
        let since = if idle { slot.progress_ms } else { slot.head_ms };
        if since < oldest && (idle || since < late) {
            oldest = since;
            victim = Some(i);
        }
    }
    let idx = victim?;
    let saved = s.server.cur_slot;
    s.server.cur_slot = idx as i32;
    reset_connection(s);
    s.server.cur_slot = saved;
    s.server.conns_evicted_idle = s.server.conns_evicted_idle.wrapping_add(1);
    Some(idx)
}

/// The lifetime limit, in milliseconds, that applies to the current slot's
/// phase, or 0 when the phase carries no lifetime deadline (it has its own
/// timer, or it is a wait on this server rather than on the peer).
///
/// Returned with the counter it charges, so the caller does not repeat the
/// phase classification.
pub(crate) unsafe fn slot_deadline_limit(s: &HttpState) -> (u32, DeadlineKind) {
    let Some(cur) = cur_slot(s) else {
        return (0, DeadlineKind::None);
    };
    match cur.phase {
        Phase::RecvRequest => {
            if cur.recv_len == 0 && cur.served != 0 {
                (keepalive_limit_ms(s), DeadlineKind::Idle)
            } else {
                (s.server.header_timeout_ms, DeadlineKind::Header)
            }
        }
        // `FetchContent` and `AwaitSource` are deliberately absent: they wait
        // on the file provider, which is this server's wait, not the peer's. `CacheStream`
        // stays — bytes are moving to the client there, and a client that
        // stops taking them is what the stall limit is for.
        Phase::RecvBody
        | Phase::SendHeaders
        | Phase::SendBody
        | Phase::DrainSend
        | Phase::CacheStream
        | Phase::ProxySendRequest
        | Phase::ProxyRelayBody
        | Phase::WsHandshake => (s.server.stall_ms, DeadlineKind::Stall),
        // It is over but for a CLOSE, so when seats are few it is not waited
        // for longer than an idle client is.
        Phase::WsClose => {
            let (stall, idle) = (s.server.stall_ms, keepalive_limit_ms(s));
            let limit = if stall == 0 || idle == 0 {
                stall.max(idle)
            } else {
                stall.min(idle)
            };
            (limit, DeadlineKind::Stall)
        }
        // Dispatch waits on the peer while a body that will ride in an
        // application's HEAD is still arriving; otherwise on this server.
        #[cfg(feature = "app")]
        Phase::DispatchRoute if cur.body_awaited != 0 => (s.server.stall_ms, DeadlineKind::Stall),
        // An exchange waits on the peer while bytes it owes the peer are
        // unsent, or while the application has granted body credit the peer
        // has not filled; otherwise the application holds the turn and its own
        // progress deadline governs (`app::h1_step`).
        #[cfg(feature = "app")]
        Phase::AppExchange => {
            let owes_peer = cur.send_offset < cur.send_len;
            let body_due = cur.app.req_credit > 0 && !cur.app.is(app::ex::REQ_DONE);
            if owes_peer || body_due {
                (s.server.stall_ms, DeadlineKind::Stall)
            } else {
                (0, DeadlineKind::None)
            }
        }
        // Own timers: AwaitFsStat, FsList, WsAwaitAdmit,
        // ProxyConnect/ProxyWaitConnect. WsActive is the ping policy in
        // `ws::ws_idle_policy`; H2Active is `h2::step`'s own check, which
        // knows whether a stream is open.
        _ => (0, DeadlineKind::None),
    }
}

/// The keepalive limit in force right now: the pressure limit once the
/// slot table is at least three quarters occupied, the ordinary one below
/// that. The threshold is never below one, so on a table too small for
/// three quarters to round to anything a single held slot is pressure —
/// which is the truth of that device.
pub(crate) unsafe fn keepalive_limit_ms(s: &HttpState) -> u32 {
    let threshold = (MAX_CONCURRENT_CONNS * 3 / 4).max(1);
    if usize::from(s.server.slots_held) >= threshold && s.server.pressure_idle_ms != 0 {
        // Under pressure the SHORTER of the two applies, so a graph that set
        // an ordinary limit below the pressure one is not lengthened by it.
        if s.server.keepalive_idle_ms != 0 && s.server.keepalive_idle_ms < s.server.pressure_idle_ms
        {
            s.server.keepalive_idle_ms
        } else {
            s.server.pressure_idle_ms
        }
    } else {
        s.server.keepalive_idle_ms
    }
}

/// Which counter a fired deadline charges.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum DeadlineKind {
    None,
    Header,
    Idle,
    Stall,
}

/// Charge a fired deadline to its counter.
pub(crate) fn count_deadline(s: &mut HttpState, kind: DeadlineKind) {
    match kind {
        DeadlineKind::Header => {
            s.server.conns_timeout_header = s.server.conns_timeout_header.wrapping_add(1)
        }
        DeadlineKind::Idle => {
            s.server.conns_timeout_idle = s.server.conns_timeout_idle.wrapping_add(1)
        }
        DeadlineKind::Stall => {
            s.server.conns_timeout_stall = s.server.conns_timeout_stall.wrapping_add(1)
        }
        DeadlineKind::None => {}
    }
}

/// Close the current slot if it has outlived the limit for its phase.
/// Returns true when it did; the caller re-steps so `CloseConn` runs in the
/// same pass. A limit of 0 never fires.
///
/// The clock is `now_ms`, sampled once per step, against the slot's
/// `head_ms` for the header deadline and its `progress_ms` for the others.
/// A wrapped or reset clock reads as no elapsed time rather than as an
/// expired one: the failure mode of a clock fault is a connection kept,
/// never a connection cut.
pub(crate) unsafe fn enforce_slot_deadline(s: &mut HttpState) -> bool {
    // Entering a phase is progress: the clock for the new phase starts now,
    // and the phase is not cut in the step that entered it.
    let now = s.server.now_ms;
    let mut entered = false;
    if let Some(cur) = cur_slot_mut(s) {
        let ph = cur.phase as u8;
        if cur.deadline_phase != ph {
            cur.deadline_phase = ph;
            cur.progress_ms = now;
            entered = true;
        }
    }
    let (limit, kind) = slot_deadline_limit(s);
    if limit == 0 {
        // An application exchange owing the peer nothing is the application's
        // turn, however long it takes — a held response between records is
        // that. The peer's clock starts when there is something for it to
        // take, not from the last byte it took before the wait.
        if let Some(cur) = cur_slot_mut(s) {
            if cur.phase == Phase::AppExchange {
                cur.progress_ms = now;
            }
        }
        return false;
    }
    let since = match cur_slot(s) {
        Some(c) if kind == DeadlineKind::Header => c.head_ms,
        Some(c) => c.progress_ms,
        None => return false,
    };
    if entered {
        super::wake_after(s, since, u64::from(limit));
        return false;
    }
    if !silent_for(s, since, u64::from(limit)) {
        return false;
    }
    count_deadline(s, kind);
    if let Some(cur) = cur_slot_mut(s) {
        cur.phase = Phase::CloseConn;
        // A peer that stopped reading mid-response would otherwise hold the
        // connection's send buffer until the transport's retries give up: an
        // orderly close waits for the unread bytes. Reset instead, so the
        // buffer comes back now.
        if kind == DeadlineKind::Stall {
            cur.cut_short = 1;
        }
    }
    true
}

/// Whether the current slot's peer has let `limit` ms pass since `since` with
/// nothing heard or taken; never when `limit` is 0. When it has not, the wake
/// for that moment is armed.
pub(crate) unsafe fn silent_for(s: &mut HttpState, since: u64, limit: u64) -> bool {
    if limit == 0 {
        return false;
    }
    let now = s.server.now_ms;
    let since = if now.saturating_sub(since) < limit {
        since
    } else if lane::may_be_unheard(s) {
        now
    } else {
        return true;
    };
    super::wake_after(s, since, limit);
    false
}

/// Rounds a bounded pump may run this step, from the kernel's flow-budget
/// grant for the port.
///
/// The grant is bytes per step derived from the edge's rate class and the
/// live domain period, so an adaptive-cadence change is reflected without
/// any module-local tuning. `unit` is the bytes one round moves. A port with
/// no streaming class grants 0, and the harness has no kernel to grant at
/// all, so `floor` is the least this returns and a pump keeps a fixed
/// per-step bound there; `cap` keeps a generous grant from making one step
/// unbounded.
pub(crate) fn rounds_for_grant(grant: u32, unit: usize, floor: usize, cap: usize) -> usize {
    if grant == 0 {
        return floor;
    }
    let by_grant = (grant as usize).div_ceil(unit.max(1));
    by_grant.max(floor).min(cap)
}

/// Stamp progress on the current slot. Called wherever bytes move for it.
pub(crate) unsafe fn mark_progress(s: &mut HttpState) {
    let now = s.server.now_ms;
    if let Some(cur) = cur_slot_mut(s) {
        cur.progress_ms = now;
    }
}

/// Free the slot at `idx`: returns its heap buffers to the arena
/// and zeroes its metadata so the next `alloc_free_slot` call can
/// pick it up cleanly.
#[cfg(feature = "h3")]
pub(crate) unsafe fn free_slot(s: &mut HttpState, idx: usize) {
    if idx >= MAX_CONCURRENT_CONNS {
        return;
    }
    slot_release_buffers(s, idx);
}

/// Borrow the currently-active slot — the one whose state the
/// per-tick handler is reading/writing. Returns `None` when
/// `cur_slot < 0`, i.e. the server is idle / between connections.
pub(crate) unsafe fn cur_slot(s: &HttpState) -> Option<&ConnSlot> {
    let idx = s.server.cur_slot;
    if idx < 0 || (idx as usize) >= MAX_CONCURRENT_CONNS {
        return None;
    }
    Some(&*s.server.slots.as_ptr().add(idx as usize))
}

/// Mutable variant of [`cur_slot`].
pub(crate) unsafe fn cur_slot_mut(s: &mut HttpState) -> Option<&mut ConnSlot> {
    let idx = s.server.cur_slot;
    if idx < 0 || (idx as usize) >= MAX_CONCURRENT_CONNS {
        return None;
    }
    Some(&mut *s.server.slots.as_mut_ptr().add(idx as usize))
}

/// Convenience read of the active slot's `matched_route`. Returns
/// `-1` (the "no match" sentinel) when no slot is active.
#[inline(always)]
pub(crate) unsafe fn cur_matched_route(s: &HttpState) -> i8 {
    cur_slot(s).map(|c| c.matched_route).unwrap_or(-1)
}

/// Convenience read of the active slot's `ws_fan_out`. Returns 0
/// when no slot is active.
#[inline(always)]
pub(crate) unsafe fn cur_ws_fan_out(s: &HttpState) -> u8 {
    cur_slot(s).map(|c| c.ws_fan_out).unwrap_or(0)
}

/// Convenience read of the active slot's `recv_len`. 0 when no slot.
#[inline(always)]
pub(crate) unsafe fn cur_recv_len(s: &HttpState) -> u32 {
    cur_slot(s).map(|c| c.recv_len).unwrap_or(0)
}

/// Convenience read of the active slot's `send_offset`. 0 when no slot.
#[inline(always)]
pub(crate) unsafe fn cur_send_offset(s: &HttpState) -> u16 {
    cur_slot(s).map(|c| c.send_offset).unwrap_or(0)
}

/// Convenience read of the active slot's `send_len`. 0 when no slot.
#[inline(always)]
pub(crate) unsafe fn cur_send_len(s: &HttpState) -> u16 {
    cur_slot(s).map(|c| c.send_len).unwrap_or(0)
}

/// Convenience read of the active slot's `fs_file`. -1 when no slot.
#[inline(always)]
pub(crate) unsafe fn cur_fs_file(s: &HttpState) -> i32 {
    cur_slot(s).map(|c| c.fs_file).unwrap_or(-1)
}

/// Convenience read of the active slot's `fs_total`. 0 when no slot.
#[inline(always)]
pub(crate) unsafe fn cur_fs_total(s: &HttpState) -> u32 {
    cur_slot(s).map(|c| c.fs_total).unwrap_or(0)
}

/// Convenience read of the active slot's `fs_sent`. 0 when no slot.
#[inline(always)]
pub(crate) unsafe fn cur_fs_sent(s: &HttpState) -> u32 {
    cur_slot(s).map(|c| c.fs_sent).unwrap_or(0)
}

/// Convenience read of the active slot's `phase`. `Phase::Init` when no slot.
#[inline(always)]
pub(crate) unsafe fn cur_phase(s: &HttpState) -> Phase {
    cur_slot(s).map(|c| c.phase).unwrap_or(Phase::Init)
}

/// Active slot's `H2State` shared ref. Caller must already know
/// the slot is in h2 mode (i.e. h2 has been allocated via
/// `ensure_h2_state`).
///
/// # Safety
/// `cur_slot` must point at a non-free slot whose `h2` pointer is
/// non-null. The h2 phase machine maintains both invariants — it
/// only reads h2 state after `enter()` (which calls
/// `ensure_h2_state`) and before the slot transitions to
/// `CloseConn` (which clears the pointer).
#[cfg(feature = "h2")]
#[inline(always)]
pub(crate) unsafe fn cur_h2(s: &HttpState) -> &h2::H2State {
    &*cur_slot(s).unwrap_unchecked().h2
}

/// Active slot's `H2State` mut ref. Same precondition as
/// [`cur_h2`].
#[cfg(feature = "h2")]
#[inline(always)]
pub(crate) unsafe fn cur_h2_mut(s: &mut HttpState) -> &mut h2::H2State {
    &mut *cur_slot_mut(s).unwrap_unchecked().h2
}

/// Allocate the active slot's `H2State` if not already allocated.
/// Called from `h2::enter()` before the slot runs its first h2
/// tick. Returns `false` on heap exhaustion — the caller must
/// transition to `CloseConn` rather than enter `H2Active`.
#[cfg(feature = "h2")]
pub(crate) unsafe fn ensure_h2_state(s: &mut HttpState) -> bool {
    let idx = match current_slot_index(s) {
        Some(i) => i,
        None => return false,
    };
    let slot = &*s.server.slots.as_ptr().add(idx);
    if !slot.h2.is_null() {
        return true;
    }
    let sys = s.syscalls;
    let raw = heap_alloc(&*sys, core::mem::size_of::<h2::H2State>() as u32);
    if raw.is_null() {
        return false;
    }
    // Initialise via H2State::zeroed() — `write_bytes(0)` would
    // leave `emit_cursor`, `file_owner`, `recv_window`,
    // `send_window`, and `peer_initial_window_size` at zero, which
    // makes every new stream's send_window 0 (RFC 7540 §6.9.2:
    // streams inherit peer_initial_window_size). h2 DATA emission
    // would then stall waiting for a WINDOW_UPDATE the peer has no
    // reason to send.
    let state = raw as *mut h2::H2State;
    core::ptr::write(state, h2::H2State::zeroed());
    (*state).first_table = h2::first_table(&*sys);
    let slot_mut = &mut *s.server.slots.as_mut_ptr().add(idx);
    slot_mut.h2 = state;
    true
}

/// Active slot's `recv_buf` const pointer; null when no slot or
/// the slot's heap allocation is missing (between close and the
/// next `alloc_free_slot`).
#[inline(always)]
pub(crate) unsafe fn cur_recv_buf_ptr(s: &HttpState) -> *const u8 {
    cur_slot(s)
        .map(|c| c.recv_buf as *const u8)
        .unwrap_or(core::ptr::null())
}

/// Active slot's `recv_buf` mut pointer; null when no slot.
#[inline(always)]
pub(crate) unsafe fn cur_recv_buf_mut_ptr(s: &mut HttpState) -> *mut u8 {
    cur_slot(s)
        .map(|c| c.recv_buf)
        .unwrap_or(core::ptr::null_mut())
}

/// Active slot's `send_buf` const pointer; null when no slot.
#[inline(always)]
pub(crate) unsafe fn cur_send_buf_ptr(s: &HttpState) -> *const u8 {
    cur_slot(s)
        .map(|c| c.send_buf as *const u8)
        .unwrap_or(core::ptr::null())
}

/// Active slot's `send_buf` mut pointer; null when no slot.
#[inline(always)]
pub(crate) unsafe fn cur_send_buf_mut_ptr(s: &mut HttpState) -> *mut u8 {
    cur_slot(s)
        .map(|c| c.send_buf)
        .unwrap_or(core::ptr::null_mut())
}

/// Active slot's `conn_id` on the wire type. The slot stores conn_id as i32
/// with `-1` meaning free; callers reaching this are only in-flight
/// phases where the slot is live (conn_id ≥ 0). The cast to u8
/// matches the wire format in MSG_ACCEPTED / CMD_SEND etc.
#[inline(always)]
pub(crate) unsafe fn cur_conn_id(s: &HttpState) -> u16 {
    cur_slot(s).map(|c| c.conn_id as u16).unwrap_or(0)
}

/// The server's share of the step's progress mark (`progress_mark` in the
/// module root): every live connection's phase, buffers, session stage and
/// exchange, its HTTP/2 streams, the HTTP/3 streams, and the server-wide
/// queues. Clocks and cursors that move on every step are left out, so a
/// step that only waited leaves the mark as it was.
pub(crate) unsafe fn progress_mark(s: &HttpState) -> u64 {
    let mut h = u64::from(s.server.bound)
        | u64::from(s.server.ws_event_len) << 8
        | (s.server.file_chan_owner as u16 as u64) << 40;
    h = super::fold(h, s.server.dials.mark());
    h = super::fold(
        h,
        u64::from(s.server.retained_used) | u64::from(s.server.closes.count) << 32,
    );
    h = super::fold(h, session::progress_mark(s));
    #[cfg(feature = "app")]
    {
        h = super::fold(h, u64::from(s.server.abort_len));
    }
    for w in s.server.ready_bits.iter() {
        h = super::fold(h, *w);
    }
    // The walk ends with the last slot that holds a connection. They are given
    // out from the front, so a large table costs a quiet server nothing. Slot 0
    // counts without one: it asks for the port.
    let mut held = s.server.slots_held;
    for i in 0..MAX_CONCURRENT_CONNS {
        if i > 0 && held == 0 {
            break;
        }
        let c = &*s.server.slots.as_ptr().add(i);
        if c.is_free() {
            continue;
        }
        held -= u16::from(c.conn_id >= 0);
        h = super::fold(
            h,
            c.phase as u64
                | u64::from(c.sc_phase) << 8
                | u64::from(c.peer_closed) << 16
                | u64::from(c.backend_closed) << 24
                | u64::from(c.rx_ahead_steps) << 32
                | u64::from(c.ws_admit_sent) << 40
                | u64::from(c.body_pending) << 48
                | u64::from(c.served) << 56,
        );
        h = super::fold(
            h,
            u64::from(c.recv_len) | u64::from(c.send_offset) << 32 | u64::from(c.send_len) << 48,
        );
        h = super::fold(h, u64::from(c.fs_sent) | u64::from(c.tmpl_pos) << 32);
        h = super::fold(
            h,
            u64::from(c.retained_replay_offset)
                | u64::from(c.index_pos) << 32
                | u64::from(c.ws_frag_offset) << 48,
        );
        h = super::fold(h, c.body_total);
        h = super::fold(
            h,
            u64::from(c.proxy_creq_off) | u64::from(c.proxy_creq_end) << 32,
        );
        h = super::fold(h, c.ahead.mark());
        // The last four decide what the demux makes of a frame it had to leave
        // on the lane. It ran before the slots did: when one of them turns, the
        // lane has to be looked at again, and nothing else calls for that.
        h = super::fold(
            h,
            u64::from(c.recv_cap)
                | u64::from(c.proxy_relay) << 32
                | u64::from(c.credit.unread) << 40
                | u64::from(c.rx_discard) << 48
                | u64::from(c.out_refused) << 49
                | u64::from(c.body_active) << 56,
        );
        h = super::fold(
            h,
            u64::from(c.credit.limit) | u64::from(c.credit.sent) << 32,
        );
        h = super::fold(
            h,
            c.proxy_connect_err as u8 as u64
                | (c.backend_conn_id as u32 as u64) << 8
                | (c.fs_file as u32 as u64) << 40,
        );
        #[cfg(feature = "app")]
        {
            h = super::fold(h, c.app.mark());
            h = super::fold(h, c.app_queue.mark());
        }
        #[cfg(feature = "h2")]
        if !c.h2.is_null() {
            h = super::fold(h, h2::progress_mark(&*c.h2));
        }
    }
    #[cfg(feature = "h3")]
    {
        h = super::fold(h, h3::progress_mark(s));
    }
    h
}

// ── Init / post-params ────────────────────────────────────────────────────

/// `pool_bytes` is the body pool `params::admit_body_pool` sized from the
/// declared routes.
pub(crate) unsafe fn init(s: &mut HttpState, pool_bytes: u32) {
    let sys = s.syscalls;
    s.server.var_chan = -1;
    s.server.file_chan = -1;
    s.server.file_chan_owner = -1;
    s.server.file_select = -1;
    s.server.ws_out_chan = -1;
    s.server.ws_admit_out_chan = -1;
    s.server.peers.init();
    s.server.lane = LaneAge::NEW;
    s.server.requests_total = 0;
    s.server.lat_hist = [0; 16];
    s.server.ws_admit_in_chan = -1;
    s.server.ws_event_out_chan = -1;
    s.server.ws_in_chan = -1;
    s.server.app_out_chan = -1;
    s.server.app_in_chan = -1;
    s.server.app_inline_body = super::exchange::PAYLOAD_MAX as u32;
    s.server.app_record_limit = super::exchange::RECORD_MAX as u32;
    s.server.latest_fanout_slot = -1;
    // The route arena, listener table, their shadows and the
    // TableConsumers are zero-init (kernel zero-fills state) — every table
    // empty, equivalent to `TableConsumer::new()`.
    s.server.sc.init();
    s.server.port = 80;
    if let Some(cur) = cur_slot_mut(s) {
        cur.fs_file = -1;
    }
    if let Some(cur) = cur_slot_mut(s) {
        cur.fs_total = 0;
    }
    if let Some(cur) = cur_slot_mut(s) {
        cur.fs_sent = 0;
    }
    // `matched_route`, `file_index`, `peer_closed`, `ws_fan_out`, and
    // `ws_pending_stuck_ticks` live in `ConnSlot`; the slot reset
    // below (`ConnSlot::reset`) zero-initializes them for every slot.

    // Multi-conn slots all start free (`conn_id = -1`,
    // `phase = Phase::Init`). The kernel zero-fills `module_state`
    // so we just need to set the `-1` sentinels — no heap activity
    // happens here; buffers are allocated on `alloc_free_slot` when
    // an MSG_ACCEPTED arrives.
    for i in 0..MAX_CONCURRENT_CONNS {
        let slot = &mut *s.server.slots.as_mut_ptr().add(i);
        slot_init_zero(slot);
    }
    // Slot 0 asks for the port (Init → WaitBound). Mark it ready so the
    // iterator drives it; the demux clears the bit when it reads the answer
    // (WaitBound → WaitAccept), making the slot truly idle until it is given a
    // connection.
    s.server.cur_slot = 0;
    s.server.step_cursor = 0;
    s.server.ready_bits = [0u64; READY_BITS_WORDS];
    ready_set(s, 0);
    if let Some(cur) = cur_slot_mut(s) {
        cur.phase = Phase::Init;
    }

    let pool = heap_alloc(&*sys, pool_bytes);
    if !pool.is_null() {
        s.server.body_pool = pool;
        s.server.body_pool_cap = pool_bytes;
    }
}

pub(crate) unsafe fn post_params(s: &mut HttpState) {
    let sys = &*s.syscalls;

    // Discover additional ports:
    //   in[1]  = variable updates  (FmpMessage)
    //   in[2]  = file data         (OctetStream)
    //   in[3]  = ws_in             (WsFrame, fan-out only)
    //   out[2] = ws_out            (WsFrame, fan-out only)
    s.server.var_chan = dev_channel_port(sys, 0, 1);
    s.server.file_chan = dev_channel_port(sys, 0, FILE_DATA_PORT_INDEX);
    s.server.ws_in_chan = dev_channel_port(sys, 0, 3);
    s.server.ws_out_chan = dev_channel_port(sys, 1, 2);
    // Retention buffer: server-wide snapshot of the most recent burst on
    // `ws_in`, so a connection that joins a fan-out sees the producer's last
    // state. Allocated only when `ws_in` is wired — nothing else reads it —
    // and paid for by the wired-port rule (`heap_when_wired`), which adds it
    // to that instance's cap alone. A build without `ws` cannot speak
    // WebSocket and omits the port, so it never allocates one. If the heap
    // still cannot give it, retention is off and says so.
    if cfg!(feature = "ws") && s.server.ws_in_chan >= 0 {
        let retained = heap_alloc(sys, RETAINED_BUF_CAP as u32);
        if !retained.is_null() {
            s.server.retained_buf = retained;
            s.server.retained_cap = RETAINED_BUF_CAP as u32;
        } else {
            log(s, b"[http] retention disabled (no heap)");
        }
    }
    //   in[7]  = ws_admit_in       (OctetStream, admission decisions)
    //   out[7] = ws_admit_out      (OctetStream, admission requests)
    //   out[8] = ws_event_out      (OctetStream, committed lifecycle facts)
    //   in[9]  = peer_identity     (OctetStream, mTLS only; -1 when unwired)
    peers::resolve_port(s);
    s.server.ws_admit_in_chan = dev_channel_port(sys, 0, 7);
    s.server.ws_admit_out_chan = dev_channel_port(sys, 1, 7);
    s.server.ws_event_out_chan = dev_channel_port(sys, 1, 8);
    //   in[6]  = response_in       (ExchangeResponse, HANDLER_APP only)
    //   out[6] = request_out       (ExchangeRequest, HANDLER_APP only)
    #[cfg(feature = "app")]
    {
        s.server.app_in_chan = dev_channel_port(sys, 0, 6);
        s.server.app_out_chan = dev_channel_port(sys, 1, 6);
    }
    //   in[10]/out[3]  = ctrl_in / ctrl_out    (SessionCtrlV1, worker 0)
    //   in[11]/out[10] = ctrl2_in / ctrl2_out  (SessionCtrlV1, standby)
    //   in[12]/out[11] = ws2_in / ws2_out      (WsFrame, standby data)
    session::resolve_ports(s);

    if s.server.route_count == 0 {
        let r0 = &mut *s.server.routes.as_mut_ptr().add(0);
        if r0.body_len > 0 {
            *r0.path.as_mut_ptr() = b'/';
            r0.path_len = 1;
            r0.handler = HANDLER_STATIC;
            s.server.route_count = 1;
            s.server.unrouted_mode = 1;
        } else if s.server.file_chan >= 0 {
            s.server.unrouted_mode = 2;
        }
    }

    // Diagnostic: dump each route's final body_len + offset so we
    // can pinpoint where body packing truncates without needing
    // browser dev tools.
    let mut i = 0u8;
    while i < s.server.route_count {
        let r = &*s.server.routes.as_ptr().add(i as usize);
        let mut buf = [0u8; 96];
        let p = buf.as_mut_ptr();
        let pfx = b"[http] route ";
        let mut q = 0usize;
        let mut t = 0;
        while t < pfx.len() {
            *p.add(q) = pfx[t];
            q += 1;
            t += 1;
        }
        q += fmt_u32_raw(p.add(q), i as u32);
        let bl = b" body_len=";
        let mut t = 0;
        while t < bl.len() {
            *p.add(q) = bl[t];
            q += 1;
            t += 1;
        }
        q += fmt_u32_raw(p.add(q), r.body_len);
        let bo = b" body_off=";
        let mut t = 0;
        while t < bo.len() {
            *p.add(q) = bo[t];
            q += 1;
            t += 1;
        }
        q += fmt_u32_raw(p.add(q), r.body_offset);
        dev_log(&*s.syscalls, 2, p, q);
        i += 1;
    }
    {
        let mut buf = [0u8; 64];
        let p = buf.as_mut_ptr();
        let pfx = b"[http] body_pool used=";
        let mut q = 0usize;
        let mut t = 0;
        while t < pfx.len() {
            *p.add(q) = pfx[t];
            q += 1;
            t += 1;
        }
        q += fmt_u32_raw(p.add(q), s.server.body_pool_used);
        let cp = b" cap=";
        let mut t = 0;
        while t < cp.len() {
            *p.add(q) = cp[t];
            q += 1;
            t += 1;
        }
        q += fmt_u32_raw(p.add(q), s.server.body_pool_cap);
        dev_log(&*s.syscalls, 2, p, q);
    }
    log(s, b"[http] server ready");
}

// ── Internal helpers ──────────────────────────────────────────────────────

#[inline(always)]
pub(crate) unsafe fn log(s: &HttpState, msg: &[u8]) {
    dev_log(&*s.syscalls, 3, msg.as_ptr(), msg.len());
}

/// Input port index of `file_data` (manifest: index 2).
pub(crate) const FILE_DATA_PORT_INDEX: u8 = 2;

/// Restart the `file_data` stream at item `pos`: `FLUSH` what `file_chan`
/// holds (it belongs to the stream being abandoned), then `stream_select`
/// `SELECT(pos)` through the handle bound on the `file_data` port, bound on
/// first use. The producer then writes the item and ends it with its HUP.
/// Returns the `SELECT` result: 0, or a negative answer (`INVALID` for an item
/// the producer does not hold, the bind's answer when the producer serves no
/// `stream_select`).
pub(crate) unsafe fn file_select(s: &mut HttpState, pos: u32) -> i32 {
    use super::abi::contracts::stream_select;
    let sys = &*s.syscalls;
    if s.server.file_select < 0 {
        let h = dev_bind_port(
            sys,
            stream_select::CLASS,
            super::abi::kernel_abi::bind::PORT_IN,
            FILE_DATA_PORT_INDEX,
        );
        if h < 0 {
            return h;
        }
        s.server.file_select = h;
    }
    dev_channel_flush(sys, s.server.file_chan);
    let mut arg = stream_select::select::encode(u64::from(pos));
    (sys.provider_call)(
        s.server.file_select,
        stream_select::SELECT,
        arg.as_mut_ptr(),
        arg.len(),
        core::ptr::null_mut(),
        0,
    )
}

/// What the `file_data` stream says of the item selected on it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SourceState {
    /// Nothing to read yet.
    Waiting,
    /// Bytes are buffered.
    Data,
    /// The producer ended the item and every byte of it has been read.
    Whole,
    /// The producer failed, or ended the item short: what was read is not the
    /// whole of it, and neither is what is still buffered.
    Failed,
}

/// Read [`SourceState`] in one poll, so an end is never seen without the
/// failure stated beside it.
#[inline(never)]
pub(crate) unsafe fn source_state(s: &HttpState) -> SourceState {
    let poll = ((*s.syscalls).channel_poll)(s.server.file_chan, POLL_IN | POLL_HUP | POLL_ERR);
    let ready = if poll > 0 { poll as u32 } else { 0 };
    if ready & POLL_ERR != 0 {
        SourceState::Failed
    } else if ready & POLL_IN != 0 {
        SourceState::Data
    } else if ready & POLL_HUP != 0 {
        SourceState::Whole
    } else {
        SourceState::Waiting
    }
}

/// Try to claim exclusive use of `file_chan` for the active slot.
/// Returns `true` if the channel is now ours (either freshly claimed
/// or already held by us). Returns `false` if another slot owns it —
/// caller must stall in its current phase and retry on the next
/// tick.
///
/// Multi-conn safety: HANDLER_FILE / HANDLER_STREAM / HANDLER_TEMPLATE's
/// cache-fill path issue [`file_select`] and then read the response body
/// across multiple step()s. Without serialisation a second slot's select
/// restarts the stream mid-fetch, shredding the first's body. This guard
/// linearises the channel.
#[inline]
pub(crate) unsafe fn try_acquire_file_chan(s: &mut HttpState) -> bool {
    let me = s.server.cur_slot;
    if me < 0 {
        return false;
    }
    let me = me as i16;
    let owner = s.server.file_chan_owner;
    if owner == me {
        return true;
    }
    if owner < 0 {
        s.server.file_chan_owner = me;
        return true;
    }
    false
}

/// Release `file_chan` ownership held by the active slot. No-op if
/// the channel was held by another slot (defensive — a misordered
/// release shouldn't free another slot's lock).
#[inline]
pub(crate) unsafe fn release_file_chan(s: &mut HttpState) {
    let me = s.server.cur_slot;
    if me < 0 {
        return;
    }
    if s.server.file_chan_owner == me as i16 {
        s.server.file_chan_owner = -1;
    }
}

/// Public wrapper for `try_acquire_file_chan` so h2 paths
/// (`begin_file_response`) can claim cross-slot ownership without
/// duplicating the helper.
#[cfg(feature = "h2")]
#[inline]
pub(crate) unsafe fn try_acquire_file_chan_external(s: &mut HttpState) -> bool {
    try_acquire_file_chan(s)
}

/// Public wrapper for `release_file_chan` so h2 error paths can
/// release on aborted fetch.
#[cfg(feature = "h2")]
#[inline]
pub(crate) unsafe fn release_file_chan_external(s: &mut HttpState) {
    release_file_chan(s);
}

/// End the current slot's connection and free the slot.
///
/// A connection the PEER closed still gets our CMD_CLOSE, which fluxor's `ip`
/// needs to leave CloseWait promptly: a client-closed connection whose close is
/// withheld holds its TCP slot for the transport's whole grace interval, and a
/// burst of them fills the TCP table while this module's own table reads empty.
/// One that is gone altogether is let go by the transport in any case, so if its
/// close cannot be written now it is not owed.
pub(crate) unsafe fn reset_connection(s: &mut HttpState) {
    if let Some(cur) = cur_slot(s).filter(|c| c.conn_id >= 0) {
        let (conn, abort) = (cur.conn_id as u16, cur.cut_short != 0);
        if cur.peer_closed == PEER_GONE {
            // As for a backend that is (`backend_ended`).
            let _ = write_close(s, conn, abort);
        } else {
            close_net_conn_how(s, conn, abort);
        }
    }
    abandon_connection(s);
}

/// Free the current slot, whose connection has been closed or was never this
/// server's to close.
pub(crate) unsafe fn abandon_connection(s: &mut HttpState) {
    // Close any FS_CONTRACT file left open by a previous response. The
    // FS dispatch handles CLOSE on a mid-stream slot, so this is safe
    // even if the connection dropped before we reached EOF.
    if cur_fs_file(s) >= 0 {
        ((*s.syscalls).provider_call)(
            cur_fs_file(s),
            crate::abi::registry::fs::CLOSE, // FS_CLOSE
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
            0,
        );
    }
    // A backend it was relayed from. One that closed first has no id here.
    if let Some(backend) = cur_slot(s).map(|c| c.backend_conn_id).filter(|b| *b >= 0) {
        close_net_conn(s, backend as u16);
    }
    // Release the slot's heap buffers (recv_buf, send_buf) and zero
    // every per-conn field so the next `alloc_free_slot` call can
    // reuse the slot cleanly. The `is_free()` predicate now reads
    // `phase=Init && conn_id<0` — both set by `slot_init_zero`
    // inside `slot_release_buffers`. Idle slots cost only their
    // ~250 B inline metadata; the heap buffers are returned to the
    // arena for the next accept (or any other allocator caller).
    if let Some(idx) = current_slot_index(s) {
        slot_release_buffers(s, idx);
    }
}

/// Returns `Some(idx)` when `cur_slot >= 0`, otherwise `None`.
/// Useful when you need the slot index (not just the slot itself)
/// to call slot-lifecycle helpers.
#[inline(always)]
pub(crate) unsafe fn current_slot_index(s: &HttpState) -> Option<usize> {
    let idx = s.server.cur_slot;
    if idx < 0 || (idx as usize) >= MAX_CONCURRENT_CONNS {
        None
    } else {
        Some(idx as usize)
    }
}

// ── Outbound data send (CMD_SEND envelope) ────────────────────────────────

/// Send up to `len` bytes of HTTP payload to the IP module wrapped in a
/// CMD_SEND frame. Returns the number of payload bytes actually
/// accepted (0 if the channel is full).
pub(crate) unsafe fn net_send(s: &mut HttpState, data: *const u8, len: usize) -> i32 {
    let conn_id = cur_conn_id(s);
    net_send_conn(s, conn_id, data, len)
}

/// Like [`net_send`] but targets an explicit `conn_id` rather than the
/// active slot's client conn. The proxy relay uses it to write to the
/// backend conn (`backend_conn_id`) while the same slot's client conn
/// stays the `cur_conn_id` target. Byte-identical framing / sizing to
/// `net_send`; the only difference is which conn the bytes address.
pub(crate) unsafe fn net_send_conn(
    s: &mut HttpState,
    conn_id: u16,
    data: *const u8,
    len: usize,
) -> i32 {
    if s.net_out_chan < 0 {
        return 0;
    }
    let to_send = len.min(per_send_cap(s.host_tcp));
    if to_send == 0 {
        return 0;
    }
    // On an old lane the id may be somebody else's by now, that of the slot
    // which holds it not excepted. What waits is taken up again once the lane
    // has been read.
    if s.server.lane.old() {
        lane_wanted(s);
        return 0;
    }
    // Inside the connection's send credit, when the transport grants one. A
    // short or empty answer is backpressure on this connection alone: every
    // caller advances its own offset by what was taken, and the transport
    // always reports credit once the connection drains, so a wait here
    // cannot outlive the peer's reading.
    let credit = credit_for(s, conn_id);
    let to_send = match credit {
        Some(c) => (*c).room(to_send),
        None => to_send,
    };
    if to_send == 0 {
        if let Some(c) = credit {
            (*c).unread = 1;
        }
        s.server.credit_waits = s.server.credit_waits.wrapping_add(1);
        return 0;
    }

    let sys = &*s.syscalls;
    let chan = s.net_out_chan;
    let scratch = s.net_buf.as_mut_ptr();
    let payload_len = 2 + to_send;
    let mut cb = [0u8; 2];
    net_proto::put_conn_id(&mut cb, conn_id);
    *scratch = NET_CMD_SEND;
    *scratch.add(1) = (payload_len & 0xFF) as u8;
    *scratch.add(2) = ((payload_len >> 8) & 0xFF) as u8;
    *scratch.add(3) = cb[0];
    *scratch.add(4) = cb[1];
    core::ptr::copy_nonoverlapping(data, scratch.add(5), to_send);
    let total = NET_FRAME_HDR + payload_len;
    let written = (sys.channel_write)(chan, scratch, total);
    if let Some(cur) = cur_slot_mut(s) {
        cur.out_refused = u8::from(written != total as i32);
    }
    if written == total as i32 {
        if let Some(c) = credit {
            (*c).sent = (*c).sent.wrapping_add(to_send as u32);
        }
        s.tlm.bytes_out = s.tlm.bytes_out.wrapping_add(to_send as u32);
        // The transport took bytes for this slot's connection (client or
        // backend side alike): the slot is moving.
        mark_progress(s);
        to_send as i32
    } else {
        // Atomic FIFO write rejected — treat as backpressure.
        let now = s.server.now_ms;
        s.server.lane.refused(now, total);
        s.tlm.bp_steps = s.tlm.bp_steps.wrapping_add(1);
        0
    }
}

/// Apply the `MSG_SEND_CREDIT` sitting in `net_buf` to the connection it
/// names. Unknown connections are ignored: a fanned channel carries other
/// consumers' credit.
///
/// # Safety
///
/// `net_buf` holds a frame whose payload is `payload_len` bytes long.
unsafe fn apply_send_credit(s: &mut HttpState, payload_len: usize) {
    let Some((conn, limit)) = stream_credit::credit_parts(core::slice::from_raw_parts(
        s.net_buf.as_ptr().add(NET_FRAME_HDR),
        payload_len,
    )) else {
        return;
    };
    if let Some(idx) = find_slot_by_conn_id(s, conn) {
        (*s.server.slots.as_mut_ptr().add(idx))
            .credit
            .advance(limit);
    }
}

/// The most payload one `CMD_SEND` carries.
///
/// The transport takes a send only as far as the connection's send buffer
/// has room and leaves the rest on the lane until it does, so nothing is ever
/// dropped; the cap is about per-command cost and per-step fairness, not
/// loss. On aarch64 a whole frame goes: fluxor's `ip` takes up to 8 KiB a
/// record and segments it itself, and kernel TCP (`linux_net`) does the
/// same. Elsewhere the frame is 1600 bytes against a 1460 B MSS, and one
/// segment a command keeps every send a whole segment; `host_tcp` (a kernel
/// stack below) takes the whole frame there too.
#[inline]
pub fn per_send_cap(host_tcp: u8) -> usize {
    let frame_cap = NET_BUF_SIZE - NET_FRAME_HDR - 2;
    if cfg!(target_arch = "aarch64") || host_tcp != 0 {
        frame_cap
    } else {
        frame_cap.min(PER_SEND_MSS)
    }
}

/// One TCP segment's payload over Ethernet: the non-aarch64 send cap.
pub(crate) const PER_SEND_MSS: usize = 1460;

/// The send credit `conn_id` is held to, if any: the current slot's when the
/// connection is its client or its backend (every hot-path send), else that of
/// whichever slot it is the client of.
unsafe fn credit_for(s: &mut HttpState, conn_id: u16) -> Option<*mut SendCredit> {
    let needle = conn_id as i32;
    if let Some(cur) = cur_slot_mut(s) {
        if cur.conn_id == needle {
            return Some(&mut cur.credit);
        }
        if cur.backend_conn_id == needle {
            return None;
        }
    }
    let idx = find_slot_by_conn_id(s, conn_id)?;
    Some(&mut (*s.server.slots.as_mut_ptr().add(idx)).credit)
}

/// Move `len` request bytes at `net_buf[at..]` into slot `idx`'s `recv_buf`. They
/// have been read off the lane, and there was room for them before that
/// ([`rx_room`]).
unsafe fn rx_append(s: &mut HttpState, idx: usize, at: usize, len: usize) {
    let now = s.server.now_ms;
    let slot = &mut *s.server.slots.as_mut_ptr().add(idx);
    let n = len.min((slot.recv_cap - slot.recv_len) as usize);
    if n == 0 {
        return;
    }
    core::ptr::copy_nonoverlapping(
        s.net_buf.as_ptr().add(at),
        slot.recv_buf.add(slot.recv_len as usize),
        n,
    );
    // The first byte after a served response is the start of the next head:
    // the header clock begins here, the keepalive clock ends.
    if slot.recv_len == 0 && slot.served != 0 {
        slot.head_ms = now;
    }
    slot.recv_len += n as u32;
    slot.progress_ms = now;
    slot.inbound_ms = now;
    slot.rx_held_ms = 0;
    s.tlm.bytes_in = s.tlm.bytes_in.wrapping_add(n as u32);
}

/// Take more of the data frame `rx_rest` counts, which leads `net_in_chan`
/// without a header. False when its connection has no room and it stays there.
///
/// The connection cannot change owner under it: whatever tells of that is
/// further back on the same channel.
unsafe fn demux_rest(s: &mut HttpState) -> bool {
    let sys = &*s.syscalls;
    let chan = s.net_in_chan;
    let now = s.server.now_ms;
    let rest = s.server.rx_rest as usize;
    if let Some(idx) = find_slot_by_conn_id(s, s.server.rx_rest_conn) {
        let slot = &mut *s.server.slots.as_mut_ptr().add(idx);
        if !slot.recv_buf.is_null() && slot.rx_discard == 0 {
            let space = rx_room(slot);
            if space != 0 {
                let part = rest.min(space);
                let n = (sys.channel_read)(chan, s.net_buf.as_mut_ptr(), part);
                if n <= 0 {
                    return false;
                }
                s.server.rx_rest -= n as u16;
                s.server.lane.took(now, n as usize);
                rx_append(s, idx, 0, n as usize);
                return true;
            }
            if slot.rx_held_ms == 0 || slot.recv_len < slot.rx_held_len {
                slot.rx_held_ms = now.max(1);
                slot.rx_held_len = slot.recv_len;
            }
            if rx_ahead(s, idx) {
                return true;
            }
            if !hold_or_shed(s, idx) {
                return false;
            }
        }
    }
    // Nobody reads it any more.
    (sys.channel_discard)(chan, rest);
    s.server.rx_rest = 0;
    s.server.lane.took(now, rest);
    true
}

// ── Per-tick step machine ──────────────────────────────────────────────────

/// Read `net_in_chan`, once per step and ahead of every slot, and give each
/// frame to the connection it names. Nothing else reads the channel, from the
/// answer to the bind on, so no slot's phase can keep another's frames from it.
unsafe fn demux_inbound(s: &mut HttpState) {
    if s.net_in_chan < 0 {
        return;
    }
    let (now, sys, out) = (s.server.now_ms, &*s.syscalls, s.net_out_chan);
    s.server.lane.begin(now, || dev_channel_writable(sys, out));
    demux_frames(s);
    s.server.lane.end(now);
}

unsafe fn demux_frames(s: &mut HttpState) {
    let sys = &*s.syscalls;
    let chan = s.net_in_chan;
    let now = s.server.now_ms;
    // Bound the loop so a stuck channel can't monopolise a tick;
    // anything left over rolls into the next demux call. The bound is the
    // kernel's per-step grant for `net_in`, in bytes, counted frame by frame
    // as they are read: at least 16 frames a step (an edge without a rate
    // class grants 0) and at most 256, so an edge with a declared rate class
    // drains at that rate whatever its frames carry.
    const FLOOR: usize = 16;
    const CAP: usize = 256;
    let grant = dev_input_flow_budget(sys, 0) as usize;
    let mut moved = 0usize;
    for round in 0..CAP {
        if round >= FLOOR && moved >= grant {
            break;
        }
        let poll = (sys.channel_poll)(chan, POLL_IN);
        let empty = poll <= 0 || (poll as u32 & POLL_IN) == 0;
        s.server.lane.seen(now, empty);
        if empty {
            return;
        }

        // The rest of a data frame taken in part comes before any other.
        if s.server.rx_rest != 0 {
            if !demux_rest(s) {
                s.server.demux_stalls = s.server.demux_stalls.wrapping_add(1);
                return;
            }
            continue;
        }

        // Peek the frame header (and the conn_id for MSG_DATA) before
        // consuming. Of a frame longer than the room in its slot's
        // `recv_buf`, take what fits and leave the rest on `net_in_chan`:
        // the channel fills, the transport's next write is refused whole, it
        // closes that connection's receive window, and the peer waits.
        // Dropping what does not fit would lose bytes the transport has
        // acknowledged.
        let mut hdr = [0u8; NET_FRAME_HDR + 2];
        let peeked = (sys.channel_peek)(chan, hdr.as_mut_ptr(), hdr.len());
        if peeked < NET_FRAME_HDR as i32 {
            return;
        }
        let peeked_msg = hdr[0];
        let peeked_payload_len = u16::from_le_bytes([hdr[1], hdr[2]]) as usize;
        moved += NET_FRAME_HDR + peeked_payload_len;
        if peeked_msg == NET_MSG_DATA && peeked_payload_len > 2 {
            // Need at least the conn_id bytes to find the target.
            if peeked < NET_FRAME_HDR as i32 + 2 {
                return;
            }
            let conn = net_proto::conn_id(&hdr[NET_FRAME_HDR..]);
            let data_len = peeked_payload_len - 2;
            if let Some(idx) = find_slot_by_conn_id(s, conn) {
                let slot = &*s.server.slots.as_ptr().add(idx);
                let space = rx_room(slot);
                if !slot.recv_buf.is_null() && slot.rx_discard == 0 && data_len > space {
                    // Its beginning now, and what is left as `rx_rest`.
                    let part = NET_FRAME_HDR + 2 + space;
                    let buf = s.net_buf.as_mut_ptr();
                    if (sys.channel_peek)(chan, buf, part) != part as i32
                        || (sys.channel_discard)(chan, part) != part as i32
                    {
                        return;
                    }
                    s.server.lane.took(now, part);
                    s.server.rx_rest = (data_len - space) as u16;
                    s.server.rx_rest_conn = conn;
                    rx_append(s, idx, NET_FRAME_HDR + 2, space);
                    continue;
                }
                // With no `recv_buf` (slot freed mid-stream) or nothing more to
                // be read, the data has nowhere to go, but it still has to be
                // consumed to make room on the channel. Falls through to that.
            } else if let Some(idx) = find_slot_by_backend_conn(s, conn) {
                // Backend→client bytes for a proxy relay. They are staged
                // behind the slot's request once that has been forwarded
                // (relay phase), and as far as there is room for them.
                // Otherwise the frame stays on the channel, so TCP
                // backpressure applies to the backend.
                let slot = &*s.server.slots.as_ptr().add(idx);
                let fits = is_proxy_relay_phase(slot.phase)
                    && (relay_fits(slot, data_len) || relay_room(s, idx, data_len));
                if !fits && keep_lane(s, idx) {
                    s.server.demux_stalls = s.server.demux_stalls.wrapping_add(1);
                    return;
                }
            }
            // Unknown conn (no matching slot): same consume-and-
            // discard fallthrough — the IP module shouldn't send
            // data for an unmapped conn, and we won't let it
            // wedge the demux loop if it does.
        }

        let (msg_type, payload_len) =
            net_read_frame(sys, chan, s.net_buf.as_mut_ptr(), NET_BUF_SIZE);
        s.server.lane.took(now, NET_FRAME_HDR + payload_len);
        on_frame(s, msg_type, payload_len);
    }
    // Every round taken: frames left on the channel are read next pass.
    super::wake_next_pass(s);
}

/// Whether the slot's `send_buf` takes `n` bytes more from its backend.
fn relay_fits(slot: &ConnSlot, n: usize) -> bool {
    slot.ahead.is_empty() && n <= usize::from(slot.send_cap - slot.send_len)
}

/// Act on the frame in `net_buf`.
///
/// # Safety
///
/// `net_buf` holds a frame whose payload is `payload_len` bytes long.
unsafe fn on_frame(s: &mut HttpState, msg_type: u8, payload_len: usize) {
    // Read before anything is written, a close being composed in `net_buf` too.
    let payload = core::slice::from_raw_parts(s.net_buf.as_ptr().add(NET_FRAME_HDR), payload_len);
    match msg_type {
        NET_MSG_ACCEPTED => {
            let Some((conn, port, generation, granted)) = accepted_in_net_buf(s, payload_len)
            else {
                return;
            };
            retire_id(s, conn);
            // Multi-anchor demux: claim the accept only if its listener
            // port is one of ours — a fanned net_out delivers every
            // consumer's accepts to all of them. A non-matching accept is
            // ignored (the owning anchor closes/claims it).
            if !is_listen_port(s, port) {
                return;
            }
            // Admission stops at the drain, and it stops HERE rather than at the
            // top of `step`: inbound bytes for connections admitted BEFORE the
            // drain must keep flowing or the work the drain exists to finish
            // never completes.
            let seat = if s.server.draining == 0 {
                alloc_free_slot(s, conn, generation)
            } else {
                None
            };
            let Some(idx) = seat else {
                // Closed, never dropped silently: the IP module would otherwise
                // leave the connection in `Established` until the per-conn
                // timeout, exhausting MAX_TCP_CONNS, and a continuous arrival
                // stream would hold quiescence open indefinitely.
                peers::forget(s, i32::from(conn), None);
                close_net_conn(s, conn);
                return;
            };
            let slot = &mut *s.server.slots.as_mut_ptr().add(idx);
            slot.phase = Phase::RecvRequest;
            slot.credit = SendCredit::granted(granted);
            peers::seat(s, conn, generation);
        }
        NET_MSG_BOUND => {
            // The lane may bring the answers to other modules' binds too.
            let tag = dev_requester_tag(&*s.syscalls);
            let Some(b) = net_proto::bound_parts(payload).filter(|b| b.requester_tag == tag) else {
                return;
            };
            if s.server.bound == 0 && b.local_port == s.server.port && awaits_bind(s) {
                log(s, b"[http] bound, waiting for connections");
                // Slot 0's part in the bind is over: from here it is a slot
                // like any other, free and not stepped.
                (*s.server.slots.as_mut_ptr()).phase = Phase::WaitAccept;
                ready_clear(s, 0);
                s.server.bound = 1;
            } else {
                // Any other port is a dynamic listener's.
                #[cfg(feature = "dyn_tables")]
                s.server
                    .listeners
                    .mark_bound(b.local_port, i32::from(b.conn_id));
            }
        }
        NET_MSG_DATA if payload_len > 2 => {
            let conn = net_proto::conn_id(payload);
            let data_len = payload_len - 2;
            if let Some(idx) = find_slot_by_conn_id(s, conn) {
                let slot = &*s.server.slots.as_ptr().add(idx);
                if slot.recv_buf.is_null() || slot.rx_discard != 0 {
                    // Slot freed mid-stream, or the connection is ending
                    // and reads no more requests; drop the data. It is not
                    // progress: a peer that only sends still stalls.
                    return;
                }
                // The peek saw room for all of it.
                rx_append(s, idx, NET_FRAME_HDR + 2, data_len);
            } else if let Some(idx) = find_slot_by_backend_conn(s, conn) {
                // Proxy backend→client: stage into `send_buf`, or behind it,
                // for the relay step to flush. The peek saw that there is
                // room, or ended the slot and with it the relay phase.
                let slot = &mut *s.server.slots.as_mut_ptr().add(idx);
                if is_proxy_relay_phase(slot.phase) {
                    let data = &payload[2..];
                    if relay_fits(slot, data_len) {
                        core::ptr::copy_nonoverlapping(
                            data.as_ptr(),
                            slot.send_buf.add(slot.send_len as usize),
                            data_len,
                        );
                        slot.send_len += data_len as u16;
                    } else {
                        slot.ahead.push(data);
                    }
                    proxy::note_answer(slot, data);
                    slot.progress_ms = s.server.now_ms;
                    s.tlm.bytes_in = s.tlm.bytes_in.wrapping_add(data_len as u32);
                }
            }
            // Else: orphan — slot already closed; drop the data.
        }
        NET_MSG_CONNECTED => {
            let Some(c) = net_proto::connected_parts(payload) else {
                return;
            };
            // Whoever dialled it, the id is a new connection's now.
            retire_id(s, c.conn_id);
            proxy::dial_answer(s, msg_type, payload);
        }
        NET_MSG_ERROR => match net_proto::error_parts(payload) {
            // An error on a connection is its end.
            Some((ErrorOf::Conn(conn), _)) => {
                if let Some(idx) = find_slot_by_conn_id(s, conn) {
                    (*s.server.slots.as_mut_ptr().add(idx)).peer_closed = PEER_GONE;
                } else if let Some(idx) = find_slot_by_backend_conn(s, conn) {
                    // The relay flushes what is staged, then tears down.
                    backend_ended(s, idx, conn, true);
                }
            }
            Some((ErrorOf::Dial(_), _)) => proxy::dial_answer(s, msg_type, payload),
            Some((ErrorOf::Bind(tag), _)) if tag == dev_requester_tag(&*s.syscalls) => {
                bind_refused(s);
            }
            _ => {}
        },
        NET_MSG_CLOSED => {
            let Some((conn, kind)) = net_proto::closed_parts(payload) else {
                return;
            };
            let gone = kind != net_proto::CLOSED_PEER_FIN;
            if let Some(idx) = find_slot_by_conn_id(s, conn) {
                let slot = &mut *s.server.slots.as_mut_ptr().add(idx);
                if gone {
                    slot.peer_closed = PEER_GONE;
                } else if slot.peer_closed == 0 {
                    slot.peer_closed = PEER_FIN;
                }
            } else if let Some(idx) = find_slot_by_backend_conn(s, conn) {
                // Upstream backend closed — the relay flushes any
                // staged bytes to the client, then tears down.
                backend_ended(s, idx, conn, gone);
            } else if gone {
                // One this server had done with and still owed a close. The
                // transport lets it go by itself now, so by the time there is
                // room for the close the id may be another's.
                s.server.closes.forget(conn);
            }
        }
        stream_credit::MSG_SEND_CREDIT => apply_send_credit(s, payload_len),
        // The client's address. A backend's own (`MSG_PEER` follows its
        // `MSG_CONNECTED` too) names no slot by `conn_id` and is dropped.
        NET_MSG_PEER => {
            if let Some((conn, family, addr, _)) = net_proto::peer_parts(payload) {
                if let Some(idx) = find_slot_by_conn_id(s, conn) {
                    let slot = &mut *s.server.slots.as_mut_ptr().add(idx);
                    slot.client_family = family;
                    slot.client_addr = addr;
                }
            }
        }
        // Observability: the trace context of the stage below (IP, or TLS on top
        // of it) for this connection. Each request without its own `traceparent`
        // parents `http.server.request` under it.
        NET_MSG_TRACE_CTX => {
            if let Some((conn, trace_id, parent_id, flags)) = stream_trace::ctx_parts(payload) {
                if let Some(idx) = find_slot_by_conn_id(s, conn) {
                    let slot = &mut *s.server.slots.as_mut_ptr().add(idx);
                    slot.conn_trace_id = trace_id;
                    slot.conn_parent_id = parent_id;
                    slot.conn_flags = flags;
                }
            }
        }
        _ => {}
    }
}

/// Whether slot 0 has asked for the server's port and not been answered.
unsafe fn awaits_bind(s: &HttpState) -> bool {
    (*s.server.slots.as_ptr()).phase == Phase::WaitBound
}

/// The transport refused this server's unanswered bind. The refusal names no
/// port, so there is one bind at a time: the server's own, and then the dynamic
/// listeners' in turn.
unsafe fn bind_refused(s: &mut HttpState) {
    if awaits_bind(s) {
        (*s.server.slots.as_mut_ptr()).phase = Phase::Error;
    } else {
        #[cfg(feature = "dyn_tables")]
        s.server.listeners.mark_binding_refused();
    }
}

/// Pump the dynamic-route table consumer one step: run the subscribe /
/// read / shadow-relist state machine against `routes_prefix`. No-op when
/// the feature is off (`routes_prefix_len == 0`), keeping the server
/// byte-identical.
pub(crate) unsafe fn pump_dyn_routes(s: &mut HttpState) {
    #[cfg(not(feature = "dyn_tables"))]
    let _ = s;
    #[cfg(feature = "dyn_tables")]
    pump_dyn_routes_on(s);
}

/// Rows and backends the dynamic tables refused, or had no room for
/// (`http.routes.dropped`); 0 without `dyn_tables`.
pub(crate) fn table_rows_dropped(s: &HttpState) -> u32 {
    #[cfg(feature = "dyn_tables")]
    return s
        .server
        .dyn_routes
        .dropped
        .wrapping_add(s.server.listeners.dropped);
    #[cfg(not(feature = "dyn_tables"))]
    {
        let _ = s;
        0
    }
}

#[cfg(feature = "dyn_tables")]
unsafe fn pump_dyn_routes_on(s: &mut HttpState) {
    let prefix_len = s.server.routes_prefix_len as usize;
    if prefix_len == 0 {
        return;
    }
    let sys = &*s.syscalls;
    // Disjoint field borrows of `s.server`.
    let prefix = &s.server.routes_prefix[..prefix_len];
    let store = &s.server.table_volume[..usize::from(s.server.table_volume_len)];
    let scratch = &mut s.server.routes_scratch;
    let tc = &mut s.server.tc;
    let dyn_routes = &mut s.server.dyn_routes;
    tc.step(sys, store, prefix, scratch, dyn_routes);
}

/// Whether every abort owed to the application has been delivered: an
/// exchange the application still believes open must be closed before this
/// instance reports itself drained.
pub(crate) fn aborts_delivered(s: &HttpState) -> bool {
    #[cfg(feature = "app")]
    {
        s.server.abort_len == 0
    }
    #[cfg(not(feature = "app"))]
    {
        let _ = s;
        true
    }
}

/// Outer step loop. Drains inbound messages once via the demux,
/// then walks the ready-slot bitmap so per-tick cost is O(active)
/// rather than O(MAX_CONCURRENT_CONNS).
///
/// The bitmap holds one bit per slot. `alloc_free_slot` sets it on
/// accept; `slot_release_buffers` clears it on close. Slot 0
/// during the bind sequence is the one exception: bit 0 is set by
/// `init()` and cleared when the demux reads the answer to the bind
/// (slot 0 then behaves like any other slot).
///
/// Iteration starts at `step_cursor` and walks the bitmap forward
/// (wrapping at the end). Each tick advances the cursor by one
/// slot so no single conn can starve others on consecutive ticks.
///
/// A function of its own: merged into `module_step` with the client's, the two
/// come out kilobytes larger on a board.
#[inline(never)]
pub(crate) unsafe fn step(s: &mut HttpState) -> StepReturn {
    // `now_ms` was sampled by `module_step` before dispatch — one clock read
    // per pass, shared by this path and the HTTP/3 mux path.
    demux_inbound(s);
    if (*s.server.slots.as_ptr()).phase == Phase::Error {
        // The transport refused the port. There is nothing to serve on, and the
        // kernel's answer to a fault is to start the module again.
        return StepReturn::error(-1);
    }
    // Closes owed from before, and to the backends the demux read the end of.
    flush_closes(s);
    peers::drain(s);
    // Application records are read once per step, before any connection
    // runs: `response_in` feeds every connection, so a per-connection read
    // would let whichever stepped first take a record addressed to another.
    // `drain_responses` hands each record to the exchange it names.
    #[cfg(feature = "app")]
    app::drain_responses(s);
    pump_dyn_routes(s);
    pump_listeners(s);
    ws::drain_admissions(s);
    // Re-offer lifecycle events a full `ws_event_out` refused earlier. Before
    // the drain check below, so a closure reported on the last connection is
    // handed over rather than stranded by the instance reporting itself done.
    ws::ws_flush_events(s);
    // The session anchor's control plane: worker replies, the swap trigger
    // and its deadline. Before the slot loop so a RESUMED lifts a hold in the
    // same tick the slot is served.
    session::pump(s);

    // Graceful-drain check, run before any per-slot work, and the only place
    // that says the drain is done: a module that has said so is not stepped
    // again. Drain is
    // complete once `module_drain` has set the flag, the listener
    // has bound, and no in-flight conns remain. This is
    // slot-agnostic on purpose — slot 0 is reused for connections
    // after bind, so it's not always the listener slot when drain
    // is requested.
    //
    // Also once every close has been written, or the connection stays open at
    // the transport, and every lifecycle event delivered: an application whose
    // last `closed` never arrived would track the connection indefinitely. For
    // the same reason an accept still on the lane has to be read and closed, and
    // the answer to every dial waited for.
    if s.server.draining != 0
        && s.server.bound != 0
        && s.server.slots_held == 0
        && s.server.closes.count == 0
        && s.server.ws_event_len == 0
        && aborts_delivered(s)
        && s.server.lane.is_empty()
    {
        if s.server.dials.out(s.server.now_ms) == 0 {
            return StepReturn::Done;
        }
        let at = s.server.dials.lost_at();
        super::wake_by(s, at);
    }

    let mut aggregated = StepReturn::Continue;
    // Snapshot the bitmap. The body of step_active_slot may set
    // or clear other slots' bits (e.g. demux runs implicitly via
    // any phase that re-enters the channel poll), but we only
    // walk the slots that were ready at the start of the tick.
    let ready_snapshot = s.server.ready_bits;
    // MAX_CONCURRENT_CONNS is per board (2 on rp2040, 4 on rp2350, 256 on
    // aarch64; see "Connection slots" above). clippy::modulo_one would fire
    // only on a board where it were 1, where `% 1` is a no-op; the wrap is
    // what round-robin fairness needs everywhere else.
    #[allow(
        clippy::modulo_one,
        reason = "MAX_CONCURRENT_CONNS may be 1 on a board; the wrap is required wherever it is more"
    )]
    let cursor_start = (s.server.step_cursor as usize) % MAX_CONCURRENT_CONNS;
    // First half: cursor_start..MAX. Second half: 0..cursor_start.
    // Walking in two halves keeps round-robin fairness across ticks.
    for half in 0..2 {
        let (lo, hi) = if half == 0 {
            (cursor_start, MAX_CONCURRENT_CONNS)
        } else {
            (0, cursor_start)
        };
        let mut word_idx = lo / 64;
        let word_end = hi.div_ceil(64);
        while word_idx < word_end {
            let mut word = ready_snapshot[word_idx];
            // Mask off bits before `lo` and at-or-after `hi` to
            // respect the half boundaries.
            let bit_base = word_idx * 64;
            if bit_base < lo {
                word &= !((1u64 << (lo - bit_base)) - 1);
            }
            if bit_base + 64 > hi {
                let drop = bit_base + 64 - hi;
                word &= u64::MAX >> drop;
            }
            while word != 0 {
                let bit = word.trailing_zeros() as usize;
                let idx = bit_base + bit;
                word &= word - 1;
                s.server.cur_slot = idx as i32;
                let r = step_active_slot(s);
                if r.raw() > aggregated.raw() {
                    aggregated = r;
                }
                rx_ahead_end(s, idx);
            }
            word_idx += 1;
        }
    }
    s.server.cur_slot = 0;
    #[allow(
        clippy::modulo_one,
        reason = "same profile-dependent MAX_CONCURRENT_CONNS as the cursor_start wrap above"
    )]
    let next_cursor = (cursor_start + 1) % MAX_CONCURRENT_CONNS;
    s.server.step_cursor = next_cursor as u32;
    aggregated
}

/// Snapshot of the load-shedding counters, in `[observability].metrics` id
/// order (ids 5..13): backpressure steps, connections refused for want of a
/// slot, connections refused for want of arena, demux stalls, application
/// timeouts, stale application records, malformed application records,
/// WebSocket envelopes dropped, HTTP/2 streams refused — plus the application
/// exchange counters and the lifetime counters.
///
/// Exposed so a test can assert the counter its scenario should have moved.
/// A counter with no test that moves it is a counter that will silently stop
/// working, and these exist precisely to be trusted during an incident.
///
/// # Safety
/// See [`routes::test_inject_dyn_route`].
#[cfg(feature = "host-test")]
pub unsafe fn test_shed_metrics(state: *mut u8) -> ShedMetrics {
    let s = &*(state as *mut HttpState);
    ShedMetrics {
        bp_steps: s.tlm.bp_steps,
        idle_steps: s.tlm.idle_steps,
        bytes_in: s.tlm.bytes_in,
        conns_refused_slots: s.server.conns_refused_slots,
        conns_refused_arena: s.server.conns_refused_arena,
        demux_stalls: s.server.demux_stalls,
        credit_waits: s.server.credit_waits,
        app_timeouts: s.server.app_timeouts,
        app_records_stale: s.server.app_records_stale,
        app_records_malformed: s.server.app_records_malformed,
        app_violations: s.server.app_violations,
        app_aborts: s.server.app_aborts,
        app_exchanges: s.server.app_exchanges,
        bodies_refused: s.server.bodies_refused,
        ws_envelopes_dropped: s.server.ws_envelopes_dropped,
        h2_streams_refused: s.server.h2_streams_refused,
        requests_host_refused: s.server.requests_host_refused,
        conns_timeout_header: s.server.conns_timeout_header,
        conns_timeout_idle: s.server.conns_timeout_idle,
        conns_timeout_stall: s.server.conns_timeout_stall,
        conns_evicted_idle: s.server.conns_evicted_idle,
        slots_high_water: s.server.slots_high_water as u32,
    }
}

/// Bytes held to read ahead with ([`ahead::RX_AHEAD_BUDGET`]), all connections
/// together.
///
/// # Safety
/// See [`routes::test_inject_dyn_route`].
#[cfg(feature = "host-test")]
pub unsafe fn test_read_ahead(state: *mut u8) -> u32 {
    (*(state as *mut HttpState)).server.rx_ahead
}

/// Leave nothing to read ahead with, as on a board, or where other connections
/// have taken all there is.
///
/// # Safety
/// See [`routes::test_inject_dyn_route`].
#[cfg(feature = "host-test")]
pub unsafe fn test_spend_read_ahead(state: *mut u8) {
    (*(state as *mut HttpState)).server.rx_ahead = RX_AHEAD_BUDGET;
}

/// How many slots hold a connection: as the server keeps count, and counted.
///
/// # Safety
/// See [`routes::test_inject_dyn_route`].
#[cfg(feature = "host-test")]
pub unsafe fn test_slots_held(state: *mut u8) -> [usize; 2] {
    let s = &*(state as *mut HttpState);
    let slots = core::slice::from_raw_parts(s.server.slots.as_ptr(), MAX_CONCURRENT_CONNS);
    [
        usize::from(s.server.slots_held),
        slots.iter().filter(|c| c.conn_id >= 0).count(),
    ]
}

/// [`SendCredit::room`] for a connection `sent` bytes in against `limit`,
/// asked for `want`: the wrap arithmetic, which no harness can stage 4 GiB
/// into a connection to reach.
#[cfg(feature = "host-test")]
pub fn test_send_credit_room(sent: u32, limit: u32, want: usize) -> usize {
    let c = SendCredit {
        sent,
        limit,
        on: 1,
        ..SendCredit::default()
    };
    c.room(want)
}

/// See [`test_shed_metrics`].
#[cfg(feature = "host-test")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct ShedMetrics {
    pub bp_steps: u32,
    /// Steps in which nothing moved — no bytes either way and no backpressure.
    /// The signal the scheduler's adaptive tick reads to slow a quiet module
    /// down, so it is what "minimising hardware use under light load" means in
    /// practice.
    pub idle_steps: u32,
    /// Payload bytes the demux has appended to connection buffers. Not a
    /// shed counter; exposed so a test can see how much ONE step drained.
    pub bytes_in: u32,
    pub conns_refused_slots: u32,
    pub conns_refused_arena: u32,
    pub demux_stalls: u32,
    pub credit_waits: u32,
    pub app_timeouts: u32,
    pub app_records_stale: u32,
    pub app_records_malformed: u32,
    pub app_violations: u32,
    pub app_aborts: u32,
    pub app_exchanges: u32,
    pub bodies_refused: u32,
    pub ws_envelopes_dropped: u32,
    pub h2_streams_refused: u32,
    /// Requests refused for naming two authorities, or an oversize one.
    pub requests_host_refused: u32,
    /// Connections closed by a lifetime deadline, by reason.
    pub conns_timeout_header: u32,
    pub conns_timeout_idle: u32,
    pub conns_timeout_stall: u32,
    /// Idle keepalive connections closed to admit a new caller.
    pub conns_evicted_idle: u32,
    /// Peak slot occupancy since boot (not a shed counter; reported here so
    /// a scale-down test can assert the peak was reached AND released).
    pub slots_high_water: u32,
}
