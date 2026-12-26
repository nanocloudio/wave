//! HTTP/2 connection state machine — server side, h2c (cleartext) and
//! h2-over-TLS (ALPN).
//!
//! Drives one TCP/TLS connection through the h2 lifecycle: SETTINGS
//! exchange, HEADERS / DATA / control-frame processing, response
//! emission. The matching route is looked up against the existing
//! `ServerState.routes` table so the same YAML config that drives h1
//! routes drives h2.
//!
//! # Scope
//!
//! - up to `h2_max_streams` concurrent client streams (at most
//!   `MAX_STREAMS`, 16, the table's size; the default), advertised as
//!   `SETTINGS_MAX_CONCURRENT_STREAMS`. Streams beyond the limit are
//!   refused with REFUSED_STREAM.
//! - responses go out a `send_buf` at a time, the streams taking turns
//!   (`send_next`): the application's, `HANDLER_STATIC` and
//!   `HANDLER_TEMPLATE` (inline and cached) and `HANDLER_FILE`. A stream
//!   with nothing to send, or no window for it, is passed over. The
//!   client's frames are read first, so a window, a reset or a new request
//!   counts from the next frame sent.
//!   `file_chan` and the body cache are guarded by a single
//!   `file_owner` mutex; only one HANDLER_FILE / cache-fetch slot runs
//!   at a time, while inline streams continue to interleave alongside.
//! - `HANDLER_WEBSOCKET`: extended CONNECT (RFC 8441) is accepted —
//!   the server advertises `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`,
//!   replies `:status = 200`, and from then on tunnels RFC 6455 frames
//!   inside DATA frames in both directions. WS frames may span multiple
//!   DATA frames; they gather in the stream's `rx_buf` and `read_tunnel`
//!   takes the whole ones. A frame longer than `STREAM_RECV_WINDOW` closes
//!   with 1009 (Message Too Big). At most one WS stream per connection.
//! - GET / POST / PUT / PATCH / DELETE / HEAD; request bodies are
//!   discarded (the static / template / file handlers don't read them).
//! - flow control: connection- and stream-level recv windows refilled
//!   via WINDOW_UPDATE when they cross `RECV_WINDOW_THRESHOLD`; DATA
//!   emission caps each chunk by `min(conn_send_window, stream_send_window)`
//!   and honours peer-sent SETTINGS_INITIAL_WINDOW_SIZE adjustments.
//! - header strings are read with or without Huffman coding, and sent
//!   without. No dynamic header table, but for the one a connection starts
//!   with (`hpack::FirstTable`).
//! - no PUSH (`SETTINGS_ENABLE_PUSH = 0`).
//! - no CONTINUATION; HEADERS frames must carry END_HEADERS.
//! - frames whose declared length exceeds `RECV_BUF_SIZE` are refused
//!   with `GOAWAY(FRAME_SIZE_ERROR)`.

use super::super::abi::SyscallTable;
use super::super::connection::{net_proto, NET_BUF_SIZE, NET_CMD_SEND};
#[cfg(feature = "app")]
use super::routes::HANDLER_APP;
use super::routes::{
    page_type, HANDLER_FILE, HANDLER_GRPC, HANDLER_STATIC, HANDLER_TEMPLATE, HANDLER_WEBSOCKET,
    HANDLER_WEBSOCKET_ADMIT, HANDLER_WEBSOCKET_FANOUT, HANDLER_WEBSOCKET_SESSION,
};
use super::{
    cur_conn_id, cur_h2, cur_h2_mut, cur_recv_buf_mut_ptr, cur_recv_buf_ptr, cur_recv_len,
    cur_send_buf_mut_ptr, cur_send_buf_ptr, cur_send_len, cur_send_offset, cur_slot, cur_slot_mut,
    MAX_PATH, RECV_BUF_SIZE, SEND_BUF_SIZE,
};
use fluxor_rt::StepReturn;

/// The stream table's size: the most concurrent client-initiated streams a
/// connection carries, and the ceiling of `h2_max_streams`. Enough for a
/// client holding several watches open beside its calls on one connection.
/// Every slot is part of `H2State`, which the arena reserves per working-set
/// connection, so this is a memory figure as much as a protocol one.
pub(crate) const MAX_STREAMS: usize = 16;

/// The streams this server carries at once on a connection: `h2_max_streams`,
/// or the whole table when it is 0. Advertised and enforced as one figure.
fn stream_limit(s: &HttpState) -> usize {
    match s.server.h2_max_streams as usize {
        0 => MAX_STREAMS,
        n => n.min(MAX_STREAMS),
    }
}

/// Initial connection-level recv window — RFC 7540 §6.9.2 default.
const RECV_WINDOW_INITIAL: i32 = 65535;
/// Below this, we proactively send WINDOW_UPDATE to refill so peer
/// keeps streaming. Picked at half the initial window to leave a
/// generous in-flight buffer.
const RECV_WINDOW_THRESHOLD: i32 = 32768;
/// Initial per-stream recv window, advertised as SETTINGS_INITIAL_WINDOW_SIZE.
/// It bounds what a stream may leave here unread: a request body its
/// application has no credit for, or a WebSocket frame not whole yet, which is
/// why no frame on a tunnel may be longer.
const STREAM_RECV_WINDOW: i32 = (RECV_BUF_SIZE - h2w::FRAME_HEADER_LEN) as i32;
/// Below this a stream's window is refilled: half of it, as for the
/// connection's.
const STREAM_RECV_THRESHOLD: i32 = STREAM_RECV_WINDOW / 2;
/// The first room taken for what a stream leaves unread.
const RX_FIRST: usize = RECV_BUF_SIZE / 2;
/// Initial conn-level + per-stream send window — RFC 7540 §6.9.2
/// default. Adjusted by peer SETTINGS_INITIAL_WINDOW_SIZE (per-stream)
/// or peer WINDOW_UPDATE deltas.
const SEND_WINDOW_INITIAL: i32 = 65535;
use super::super::route_key;
use super::super::wire::h1::{append_field, content_length, is_stream_field, FieldLines};
use super::super::wire::h2 as h2w;
use super::super::wire::hpack::{self, FirstTable, FIRST_TABLE_BYTES};
use super::super::wire::method;
use super::super::wire::ws;
use super::super::HttpState;
use super::super::{dev_log, net_write_frame, NET_FRAME_HDR};

// ── Sub-state within `Phase::H2Active` ────────────────────────────────────

#[repr(u8)]
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Sub {
    /// Send our initial SETTINGS frame.
    SendSettings = 0,
    /// Read frames from `recv_buf`, dispatch, and fill `send_buf` with
    /// what is owed: an answer to a frame, else the next part of a response.
    Active = 1,
    /// Drain a queued GOAWAY then close.
    Closing = 2,
}

/// Per-stream slot state. Each `StreamSlot` tracks one concurrent
/// client-initiated stream; the connection serializes body emission
/// (only one slot at a time can fill `send_buf`).
#[repr(u8)]
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum SlotState {
    /// Slot is unused (`id == 0`).
    Idle = 0,
    /// HEADERS arrived; awaiting END_STREAM via DATA frames.
    Open = 1,
    /// Request fully received; waiting for an emitter slot to free up.
    Pending = 2,
    /// Its response is being sent: the head, then the body as the windows
    /// take it. `send_next` gives these and `App` streams their turns.
    Sending = 3,
    /// Cache fetch in progress for this slot; only one slot in this
    /// state at any time.
    Fetching = 4,
    /// Upgraded to WebSocket-over-h2; DATA frames carry WS frames.
    WsActive = 5,
    /// An exchange with the application: the request body moves to it and
    /// its response to the peer, interleaved with every other stream.
    App = 6,
    /// Over, but for its RST_STREAM, which `send_buf` had no room for
    /// ([`StreamSlot::reset_owed`]).
    Reset = 7,
}

#[repr(C)]
pub(crate) struct StreamSlot {
    pub(crate) id: u32,
    pub(crate) state: SlotState,
    /// The request's method as a `wire::method` value — the same
    /// vocabulary h1 uses, so a request means the same thing on either
    /// generation.
    pub(crate) method_kind: u8,
    pub(crate) end_stream_in: u8,
    /// 1 while this stream holds a reference on its route's cached body
    /// ([`release_cached`]). Here it fills what `req_path_len`'s alignment
    /// would leave empty: every stream slot is arena an embedded build counts.
    pub(crate) cache_retained: u8,
    pub(crate) req_path_len: u16,
    /// 1 = a per-stream WINDOW_UPDATE owes peer, queued by the active
    /// loop the next time `send_buf` is free.
    pub(crate) window_update_pending: u8,
    /// 1 while what this stream has to send next waits for window.
    pub(crate) no_window: u8,
    /// Per-slot rendering state. Set by `dispatch_request`; consumed
    /// by `send_body_frame` at each of the stream's turns.
    pub(crate) headers_sent: u8,
    pub(crate) body_handler: u8,
    pub(crate) matched_route: i8,
    pub(crate) file_index: i16,
    /// Render position into the route's body region. u32 to match
    /// the route's u32 `body_offset` / `body_len` — large bodies
    /// (>64 KiB single-page apps, jpeg/png assets) would wrap a
    /// u16 cursor and corrupt the response mid-stream.
    pub(crate) tmpl_pos: u32,
    /// Stream-level recv flow-control window (RFC 7540 §6.9.1). Starts
    /// at `STREAM_RECV_WINDOW`, the window we advertise; decremented as peer
    /// sends DATA on this stream; refilled with a per-stream WINDOW_UPDATE
    /// when low. Until the client has our SETTINGS it may send the default
    /// window's worth, which takes this below zero (`recv_allowed`).
    pub(crate) recv_window: i32,
    /// Stream-level send flow-control window. Starts at peer's
    /// SETTINGS_INITIAL_WINDOW_SIZE (default 65535); decremented as
    /// we emit DATA on this stream; bumped by peer's per-stream
    /// WINDOW_UPDATE.
    pub(crate) send_window: i32,
    /// When this stream began to wait for the client, in the low bits of
    /// `now_ms`; 0 while it does not (`clock_streams`).
    pub(crate) waits_ms: u32,

    // ── The request as the application sees it ─────────────────────
    //
    // Per-STREAM, not per-connection: h2 multiplexes many requests over
    // one connection, so anything held on the ConnSlot would be overwritten
    // by whichever stream arrived next.
    /// The request target at `[0, target_len)` and the non-pseudo header
    /// fields, re-serialised as `name: value\r\n` lines, at
    /// `[MAX_TARGET, MAX_TARGET + hdr_len)`. Written during HPACK decode —
    /// the only chance, because HPACK compresses against the connection's
    /// whole header history — and freed at dispatch unless the stream is an
    /// exchange with the application.
    pub(crate) hdr_buf: *mut u8,
    pub(crate) hdr_len: u32,
    pub(crate) target_len: u32,
    /// 1 when the target or the header block did not fit; the request is
    /// refused rather than forwarded with part of it missing.
    pub(crate) hdr_over: u8,
    /// 1 when the matched route hands the stream to the application.
    pub(crate) app_route: u8,
    /// 1 when the application's response may carry a body (not HEAD, 204,
    /// 304).
    pub(crate) resp_carries: u8,
    /// One more than the code of the RST_STREAM the client is owed for this
    /// stream; 0 when none.
    pub(crate) reset_owed: u8,
    /// Bytes received inside the stream's window and not taken yet: a request
    /// body its application has no credit for, or a tunnel's frames. Null
    /// until the first byte, at most `RECV_WINDOW_INITIAL`.
    pub(crate) rx_buf: *mut u8,
    pub(crate) rx_len: u32,
    pub(crate) rx_cap: u32,
    /// Request-body bytes received, against `body_limit`: the most the route
    /// takes, or with [`STATED`] in it the length the request gives, which the
    /// body has to come to.
    pub(crate) body_total: u64,
    pub(crate) body_limit: u64,
    /// The exchange, and the application's records for it.
    #[cfg(feature = "app")]
    pub(crate) app: super::app::Exchange,
    #[cfg(feature = "app")]
    pub(crate) app_queue: super::app::RecordQueue,

    pub(crate) req_path: [u8; MAX_PATH],
}

impl StreamSlot {
    pub(crate) const fn zeroed() -> Self {
        Self {
            id: 0,
            state: SlotState::Idle,
            method_kind: 0,
            end_stream_in: 0,
            cache_retained: 0,
            req_path_len: 0,
            window_update_pending: 0,
            no_window: 0,
            headers_sent: 0,
            body_handler: 0,
            matched_route: -1,
            file_index: -1,
            tmpl_pos: 0,
            recv_window: STREAM_RECV_WINDOW,
            send_window: SEND_WINDOW_INITIAL,
            waits_ms: 0,
            hdr_buf: core::ptr::null_mut(),
            hdr_len: 0,
            target_len: 0,
            hdr_over: 0,
            app_route: 0,
            resp_carries: 0,
            reset_owed: 0,
            rx_buf: core::ptr::null_mut(),
            rx_len: 0,
            rx_cap: 0,
            body_total: 0,
            body_limit: 0,
            #[cfg(feature = "app")]
            app: super::app::Exchange::idle(),
            #[cfg(feature = "app")]
            app_queue: super::app::RecordQueue::empty(),
            req_path: [0; MAX_PATH],
        }
    }
}

/// A connection's share of the step's progress mark: its stage, the
/// pending window update and its streams' states, buffers and exchanges.
pub(crate) fn progress_mark(h: &H2State) -> u64 {
    let mut m = h.sub as u64
        | u64::from(h.settings_acked) << 8
        | u64::from(h.window_update_pending) << 16
        | u64::from(h.tunnel_went) << 24
        | (h.file_owner as u8 as u64) << 40;
    m = super::super::fold(
        m,
        u64::from(h.data_left) | u64::from(h.last_stream_id) << 32,
    );
    for (i, st) in h.streams.iter().enumerate() {
        if st.state == SlotState::Idle {
            continue;
        }
        m = super::super::fold(
            m,
            st.state as u64
                | u64::from(st.headers_sent) << 8
                | u64::from(st.window_update_pending) << 16
                | (i as u64) << 24
                | u64::from(st.tmpl_pos) << 32,
        );
        m = super::super::fold(m, u64::from(st.rx_len) | u64::from(st.hdr_len) << 32);
        m = super::super::fold(m, st.body_total);
        #[cfg(feature = "app")]
        {
            m = super::super::fold(m, st.app.mark());
            m = super::super::fold(m, st.app_queue.mark());
        }
    }
    m
}

#[repr(C)]
pub(crate) struct H2State {
    pub(crate) sub: Sub,
    pub(crate) settings_acked: u8,
    /// The stream `send_next` served last, or -1; the next turn starts
    /// after it.
    pub(crate) emit_cursor: i8,
    /// The client sent GOAWAY: it opens no more streams. Those it has open
    /// are still served, and the connection closes after the last.
    pub(crate) peer_leaving: u8,
    /// The client has been told to go away with streams still open. What it
    /// opens after that is refused.
    pub(crate) told_leaving: u8,
    /// Index of the slot currently using `file_chan` /
    /// `body_pool` cache fetch. Only one such slot can be Sending at
    /// a time; other file/cache slots stay Pending.
    pub(crate) file_owner: i8,
    pub(crate) last_stream_id: u32,
    pub(crate) ws_active: u8, // 1 when any slot is WsActive (capped at one)
    /// The tunnel sent the last frame that this connection had the choice of.
    /// It is the others' turn: its client's frames, then its other streams.
    pub(crate) tunnel_went: u8,
    /// 1 if a WINDOW_UPDATE frame should be queued as soon as
    /// `send_buf` is free again. See `recv_window` below.
    pub(crate) window_update_pending: u8,
    pub(crate) ws_stream_id: u32,
    /// Connection-level recv flow-control window (RFC 7540 §6.9.1).
    /// Decremented as peer's DATA frames arrive; refilled with
    /// WINDOW_UPDATE when it crosses the threshold.
    pub(crate) recv_window: i32,
    /// Connection-level send flow-control window (RFC 7540 §6.9.1).
    /// Decremented as we emit DATA across all streams; bumped by
    /// peer's connection-level WINDOW_UPDATE (stream_id == 0).
    pub(crate) send_window: i32,
    /// Most-recent value of peer's SETTINGS_INITIAL_WINDOW_SIZE;
    /// changes here adjust every open stream's `send_window` by the
    /// delta (RFC 7540 §6.9.2).
    pub(crate) peer_initial_window_size: i32,
    /// The DATA frame that is being read. Its payload is taken as it comes, so
    /// a frame may be larger than `recv_buf`, and one that is half here holds
    /// up nothing behind it.
    pub(crate) data_stream: u32,
    /// What is still to come of it, padding included.
    pub(crate) data_left: u32,
    /// How much of that is padding, all of it at the end.
    pub(crate) data_pad: u8,
    pub(crate) data: DataFrame,
    /// The header table the client may use until it has our SETTINGS.
    pub(crate) first_table: FirstTable,
    pub(crate) streams: [StreamSlot; MAX_STREAMS],
}

/// Whether a DATA frame has been begun and not ended.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum DataFrame {
    None = 0,
    Open = 1,
    /// The last of its stream.
    Last = 2,
}

impl H2State {
    pub(crate) const fn zeroed() -> Self {
        const SLOT: StreamSlot = StreamSlot::zeroed();
        Self {
            sub: Sub::SendSettings,
            settings_acked: 0,
            emit_cursor: -1,
            peer_leaving: 0,
            told_leaving: 0,
            file_owner: -1,
            last_stream_id: 0,
            ws_active: 0,
            tunnel_went: 0,
            data_stream: 0,
            data_left: 0,
            data_pad: 0,
            data: DataFrame::None,
            window_update_pending: 0,
            ws_stream_id: 0,
            recv_window: RECV_WINDOW_INITIAL,
            send_window: SEND_WINDOW_INITIAL,
            peer_initial_window_size: SEND_WINDOW_INITIAL,
            first_table: FirstTable::NONE,
            streams: [SLOT; MAX_STREAMS],
        }
    }
}

// ── Stream-slot lookup helpers ────────────────────────────────────────────

/// Return the index into `streams` whose `id` matches, or `-1`. A stream that
/// is over but for its reset is not there any more.
unsafe fn slot_for_id(s: &HttpState, id: u32) -> i8 {
    if id == 0 {
        return -1;
    }
    let mut i = 0u8;
    while (i as usize) < MAX_STREAMS {
        let slot = &*cur_h2(s).streams.as_ptr().add(i as usize);
        if slot.id == id && !matches!(slot.state, SlotState::Idle | SlotState::Reset) {
            return i as i8;
        }
        i += 1;
    }
    -1
}

/// Allocate an Idle slot for a new stream id. Returns `-1` if the table
/// is full (caller should respond REFUSED_STREAM).
unsafe fn alloc_slot(s: &mut HttpState, id: u32) -> i8 {
    let open = (0..MAX_STREAMS)
        .filter(|&k| (*cur_h2(s).streams.as_ptr().add(k)).state != SlotState::Idle)
        .count();
    if open >= stream_limit(s) {
        return -1;
    }
    let mut i = 0u8;
    while (i as usize) < MAX_STREAMS {
        let slot = &mut *cur_h2_mut(s).streams.as_mut_ptr().add(i as usize);
        if slot.state == SlotState::Idle {
            slot.id = id;
            slot.state = SlotState::Open;
            // Response state starts fresh. A slot carries `headers_sent`
            // across its whole response, streamed or not, so a reused slot
            // that inherited it would frame the next stream's first envelope
            // as DATA with no HEADERS before it — a PROTOCOL_ERROR that takes
            // down the connection, not just the stream.
            slot.headers_sent = 0;
            slot.method_kind = 0;
            slot.end_stream_in = 0;
            slot.req_path_len = 0;
            slot.window_update_pending = 0;
            slot.no_window = 0;
            slot.waits_ms = 0;
            slot.recv_window = STREAM_RECV_WINDOW;
            // Each new stream inherits peer's most-recent advertised
            // initial window size (default 65535).
            slot.send_window = cur_h2(s).peer_initial_window_size;
            return i as i8;
        }
        i += 1;
    }
    -1
}

/// Give back the reference a stream took on its route's cached body, if it
/// took one. The flag says so, and not the handler: the same handlers serve
/// bodies that were never cached, and a slot keeps the last stream's handler
/// until the next one's response begins. A reference given back twice is
/// another reader's, whose body is then replaced under it.
unsafe fn release_cached(s: &mut HttpState, slot: &mut StreamSlot) {
    if slot.cache_retained != 0 {
        slot.cache_retained = 0;
        super::cache::cache_release_for_route(s, slot.matched_route as u8);
    }
}

/// The header table of a new connection. None on a board, or when the heap has
/// no room: requests that name an entry of it are then refused, as
/// `handle_headers` says.
pub(crate) unsafe fn first_table(sys: &SyscallTable) -> FirstTable {
    if FIRST_TABLE_BYTES == 0 {
        return FirstTable::NONE;
    }
    let buf = super::heap_alloc(sys, FIRST_TABLE_BYTES as u32);
    if buf.is_null() {
        return FirstTable::NONE;
    }
    FirstTable::on(buf)
}

/// Give back the memory of a header table no block will name again.
unsafe fn drop_first_table(s: &HttpState, h2: *mut H2State) {
    if FIRST_TABLE_BYTES == 0 {
        return;
    }
    let buf = core::mem::replace(&mut (*h2).first_table, FirstTable::NONE).buf();
    if !buf.is_null() {
        super::heap_free(&*s.syscalls, buf);
    }
}

/// The connection in slot `conn_idx` is going: so are its header table and its
/// streams' references on cached bodies. One of those left behind would pin the
/// cache, and no other cached route could be loaded again.
pub(crate) unsafe fn release_conn(s: &mut HttpState, conn_idx: usize) {
    let h2 = (*s.server.slots.as_ptr().add(conn_idx)).h2;
    if h2.is_null() {
        return;
    }
    drop_first_table(s, h2);
    for i in 0..MAX_STREAMS {
        let slot: *mut StreamSlot = (*h2).streams.as_mut_ptr().add(i);
        release_cached(s, &mut *slot);
    }
}

unsafe fn free_slot(s: &mut HttpState, idx: i8) {
    if idx < 0 {
        return;
    }
    // If this stream owned the conn-level file context, drop both
    // the h2 internal owner field AND the server-level
    // `file_chan_owner` lock so other connections aren't blocked.
    // Defensive: callers throughout h2 also clear `file_owner`
    // explicitly in some paths (e.g. RST_STREAM, END_STREAM); this
    // catches paths that don't.
    if cur_h2(s).file_owner == idx {
        cur_h2_mut(s).file_owner = -1;
        super::release_file_chan_external(s);
    }
    // However the stream ended, the cached body it was sending is no longer
    // read by it.
    let slot: *mut StreamSlot = cur_h2_mut(s).streams.as_mut_ptr().add(idx as usize);
    release_cached(s, &mut *slot);
    // Release the per-stream request state. The slot is reused for the next
    // stream on this connection, so anything left attached here leaks for the
    // life of the connection and, worse, would be served as the next
    // request's.
    let sys = s.syscalls;
    let slot = &mut *cur_h2_mut(s).streams.as_mut_ptr().add(idx as usize);
    if !slot.rx_buf.is_null() {
        super::heap_free(&*sys, slot.rx_buf);
        slot.rx_buf = core::ptr::null_mut();
    }
    slot.rx_len = 0;
    slot.rx_cap = 0;
    slot.body_total = 0;
    slot.body_limit = 0;
    if !slot.hdr_buf.is_null() {
        super::heap_free(&*sys, slot.hdr_buf);
        slot.hdr_buf = core::ptr::null_mut();
    }
    slot.hdr_len = 0;
    slot.target_len = 0;
    slot.hdr_over = 0;
    slot.app_route = 0;
    slot.resp_carries = 0;
    #[cfg(feature = "app")]
    {
        slot.app_queue.release(&*sys);
        slot.app = super::app::Exchange::idle();
    }
    slot.window_update_pending = 0;
    if slot.reset_owed != 0 {
        slot.state = SlotState::Reset;
        return;
    }
    slot.id = 0;
    slot.state = SlotState::Idle;
}

/// Send the resets that had no room when their streams ended, and with that
/// give up the slots. True when there were any.
unsafe fn send_owed_resets(s: &mut HttpState) -> bool {
    let mut any = false;
    for i in 0..MAX_STREAMS {
        let slot = &mut *cur_h2_mut(s).streams.as_mut_ptr().add(i);
        if slot.state == SlotState::Reset {
            let code = u32::from(core::mem::take(&mut slot.reset_owed) - 1);
            let id = slot.id;
            queue_rst(s, id, code);
            free_slot(s, i as i8);
            any = true;
        }
    }
    any
}

/// The per-stream scratch a request's target and header block are captured
/// into: the target's region, then the header block's.
#[cfg(feature = "app")]
const H2_SCRATCH: usize = super::app::MAX_TARGET + super::app::MAX_FWD_HEADERS;
#[cfg(feature = "app")]
const H2_HDR_AT_OR_ZERO: usize = super::app::MAX_TARGET;
#[cfg(not(feature = "app"))]
const H2_HDR_AT_OR_ZERO: usize = 0;

/// Hold DATA-frame payload until it can be taken: by the application, once it
/// has credit for it, or from a tunnel, once a frame is whole and there is
/// somewhere for it to go. Bounded by the windows: the peer may not send more
/// than they allow (`begin_data`), and they are only refilled as bytes leave
/// here. False when the arena cannot hold it.
unsafe fn append_rx(s: &mut HttpState, idx: usize, src: *const u8, n: usize) -> bool {
    if n == 0 {
        return true;
    }
    let sys = s.syscalls;
    let slot = &mut *cur_h2_mut(s).streams.as_mut_ptr().add(idx);
    let want = slot.rx_len as usize + n;
    if want > RECV_WINDOW_INITIAL as usize {
        return false;
    }
    if want > slot.rx_cap as usize {
        let mut cap = if slot.rx_cap == 0 {
            RX_FIRST
        } else {
            slot.rx_cap as usize
        };
        while cap < want {
            cap *= 2;
        }
        let cap = cap.min(RECV_WINDOW_INITIAL as usize);
        let fresh = super::heap_alloc(&*sys, cap as u32);
        if fresh.is_null() {
            return false;
        }
        if !slot.rx_buf.is_null() {
            core::ptr::copy_nonoverlapping(slot.rx_buf, fresh, slot.rx_len as usize);
            super::heap_free(&*sys, slot.rx_buf);
        }
        slot.rx_buf = fresh;
        slot.rx_cap = cap as u32;
    }
    core::ptr::copy_nonoverlapping(src, slot.rx_buf.add(slot.rx_len as usize), n);
    slot.rx_len = want as u32;
    true
}

/// Bytes held across every stream on this connection — what the
/// connection-level window has not been refilled for.
unsafe fn rx_held(s: &HttpState) -> i32 {
    let mut held = 0i32;
    let mut i = 0;
    while i < MAX_STREAMS {
        held += (*cur_h2(s).streams.as_ptr().add(i)).rx_len as i32;
        i += 1;
    }
    held
}

/// The first `n` bytes that stream `idx` held have been taken. One that holds
/// nothing keeps no memory for it: most of the time that is every tunnel.
unsafe fn rx_taken(s: &mut HttpState, idx: usize, n: usize) {
    let sys = s.syscalls;
    let slot = &mut *cur_h2_mut(s).streams.as_mut_ptr().add(idx);
    let left = slot.rx_len as usize - n;
    if left > 0 {
        core::ptr::copy(slot.rx_buf.add(n), slot.rx_buf, left);
    } else if !slot.rx_buf.is_null() {
        super::heap_free(&*sys, slot.rx_buf);
        slot.rx_buf = core::ptr::null_mut();
        slot.rx_cap = 0;
    }
    slot.rx_len = left as u32;
}

/// Returns the slot index currently doing a cache fetch, or `-1`. At
/// most one slot can be in this state — the `file_owner` mutex
/// enforces serialisation across HANDLER_FILE / cache-fetch handlers.
unsafe fn fetching_slot(s: &HttpState) -> i8 {
    let mut i = 0u8;
    while (i as usize) < MAX_STREAMS {
        let slot = &*cur_h2(s).streams.as_ptr().add(i as usize);
        if slot.state == SlotState::Fetching {
            return i as i8;
        }
        i += 1;
    }
    -1
}

/// Drive one tick of the cache fetch loop for the slot currently
/// holding `file_owner`. Bridges into `arm_slot_for_emission` once the
/// fetch completes so the same emission round-robin picks the slot up.
/// Returns true if `send_buf` got new bytes (caller should yield to
/// flush them).
unsafe fn drive_cache_fetch(s: &mut HttpState) -> bool {
    use super::cache::{cache_fetch_step, cache_try_or_fetch, CacheLookup, CacheStepResult};
    let slot_idx = fetching_slot(s);
    if slot_idx < 0 {
        return false;
    }
    let me = s.server.cur_slot;
    // Cross-slot serialisation: drive_cache_fetch is the retry
    // loop for `Busy` — if we don't yet hold `file_chan_owner`,
    // we never issued the FLUSH/SELECT for this stream and
    // `cache_fetch_step` would just return Pending forever
    // (POLL_IN never fires on a channel we haven't notified).
    // Re-attempt cache_try_or_fetch; on success it acquires the
    // lock + selects the source and transitions us to the normal
    // Pending → Ready flow.
    if me >= 0 && s.server.file_chan_owner != me as i16 {
        let matched = (*cur_h2(s).streams.as_ptr().add(slot_idx as usize)).matched_route;
        let handler = (*cur_h2(s).streams.as_ptr().add(slot_idx as usize)).body_handler;
        match cache_try_or_fetch(s, matched) {
            found @ (CacheLookup::Hit | CacheLookup::NoSource) => {
                arm_slot_for_emission(s, slot_idx, handler, -1, matched);
                note_cached(s, slot_idx, found == CacheLookup::Hit);
                cur_h2_mut(s).file_owner = -1;
                return false;
            }
            // The source is selected, and is read from here on.
            CacheLookup::Pending => {}
            // Next tick.
            CacheLookup::Busy => return false,
            CacheLookup::Failed => {
                source_failed(s, slot_idx);
                return true;
            }
        }
    }
    match cache_fetch_step(s) {
        CacheStepResult::Waiting | CacheStepResult::Reading | CacheStepResult::Again => false,
        CacheStepResult::Ready => {
            let handler = (*cur_h2(s).streams.as_ptr().add(slot_idx as usize)).body_handler;
            let matched = (*cur_h2(s).streams.as_ptr().add(slot_idx as usize)).matched_route;
            arm_slot_for_emission(s, slot_idx, handler, -1, matched);
            note_cached(s, slot_idx, true);
            // The body is in the pool: a sibling may fetch its own.
            cur_h2_mut(s).file_owner = -1;
            false
        }
        CacheStepResult::Failed | CacheStepResult::TooLarge => {
            source_failed(s, slot_idx);
            true
        }
    }
}

/// Stream `slot_idx`'s source could not be read whole, and nothing of the
/// response is on the wire: answer 500 and free the stream.
#[inline(never)]
unsafe fn source_failed(s: &mut HttpState, slot_idx: i8) {
    let stream_id = (*cur_h2(s).streams.as_ptr().add(slot_idx as usize)).id;
    emit_response(
        s,
        stream_id,
        b"500",
        b"text/plain",
        b"The content source failed\n",
    );
    free_slot(s, slot_idx);
}

// ── Public entry from server.rs ───────────────────────────────────────────

pub(crate) unsafe fn enter(s: &mut HttpState) -> bool {
    if !super::ensure_h2_state(s) {
        // Heap exhausted — caller should drop the connection rather
        // than enter `H2Active` against a null h2 pointer.
        log(s, b"[http] h2c upgrade dropped: heap exhausted");
        return false;
    }
    if let Some(cur) = cur_slot_mut(s) {
        cur.send_offset = 0;
        cur.send_len = 0;
    }
    log(s, b"[http] h2c connection upgraded");
    true
}

/// Drive one tick of the h2 state machine. Mirrors the server.rs step
/// contract: returns 0 normally, 1 to indicate "done — close
/// connection", -1 on hard error.
pub(crate) unsafe fn step(s: &mut HttpState) -> StepReturn {
    // Always try to flush pending outbound bytes first.
    if cur_send_len(s) > 0 && cur_send_offset(s) < cur_send_len(s) {
        let remaining = (cur_send_len(s) - cur_send_offset(s)) as usize;
        let sent = net_send(
            s,
            cur_send_buf_ptr(s).add(cur_send_offset(s) as usize),
            remaining,
        );
        if sent > 0 {
            if let Some(cur) = cur_slot_mut(s) {
                cur.send_offset += sent as u16;
            }
        }
        if cur_send_offset(s) < cur_send_len(s) {
            // A peer that stopped reading leaves the bytes here, inside its
            // send credit, rather than on the lane. Past the stall limit
            // with nothing taken, reset it: a GOAWAY could only queue behind
            // the same unread bytes.
            let limit = u64::from(s.server.stall_ms);
            let progress = cur_slot(s).map(|c| c.progress_ms).unwrap_or(0);
            if super::silent_for(s, progress, limit) && sent <= 0 {
                super::count_deadline(s, super::DeadlineKind::Stall);
                if let Some(cur) = cur_slot_mut(s) {
                    cur.cut_short = 1;
                }
                return StepReturn::Done;
            }
            return StepReturn::Continue;
        }
        if let Some(cur) = cur_slot_mut(s) {
            cur.send_offset = 0;
        }
        if let Some(cur) = cur_slot_mut(s) {
            cur.send_len = 0;
        }
        if cur_h2_mut(s).sub == Sub::Closing {
            return StepReturn::Done;
        }
    }

    match cur_h2(s).sub {
        Sub::SendSettings => {
            let n = h2w::write_settings(
                cur_send_buf_mut_ptr(s),
                &[
                    (h2w::SETTINGS_ENABLE_PUSH, 0),
                    (h2w::SETTINGS_MAX_CONCURRENT_STREAMS, stream_limit(s) as u32),
                    (h2w::SETTINGS_HEADER_TABLE_SIZE, 0),
                    (h2w::SETTINGS_ENABLE_CONNECT_PROTOCOL, 1),
                    (h2w::SETTINGS_INITIAL_WINDOW_SIZE, STREAM_RECV_WINDOW as u32),
                ],
            );
            if let Some(cur) = cur_slot_mut(s) {
                cur.send_len = n as u16;
            }
            cur_h2_mut(s).sub = Sub::Active;
            StepReturn::Continue
        }
        Sub::Active => active(s),
        Sub::Closing => {
            // Pending GOAWAY already drained by the flush above.
            StepReturn::Done
        }
    }
}

// ── Sending responses ─────────────────────────────────────────────────────

/// Fill the empty `send_buf` with the next part of one response, the streams
/// taking turns. False when none can go on: each waits for window, for its
/// source or for the application.
unsafe fn send_next(s: &mut HttpState) -> bool {
    let first = (cur_h2(s).emit_cursor + 1) as usize;
    for k in 0..MAX_STREAMS {
        let i = (first + k) % MAX_STREAMS;
        let st = &*cur_h2(s).streams.as_ptr().add(i);
        let sent = match st.state {
            SlotState::Sending => send_body_frame(s, i as i8),
            #[cfg(feature = "app")]
            SlotState::App => !st.app_queue.is_empty() && compose_app_frames(s, i),
            _ => false,
        };
        if sent {
            cur_h2_mut(s).emit_cursor = i as i8;
            return true;
        }
    }
    false
}

/// Whether stream `st` is sent from a source, and what the source has for it.
unsafe fn stream_source(s: &HttpState, st: &StreamSlot) -> Option<super::SourceState> {
    (st.body_handler == HANDLER_FILE && st.file_index >= 0).then(|| super::source_state(s))
}

/// Fill the empty `send_buf` with the head of stream `idx`'s response or, once
/// that is out, with as much of its body as the windows take. False when it has
/// nothing to send yet, or no window for it.
unsafe fn send_body_frame(s: &mut HttpState, idx: i8) -> bool {
    let st = &*cur_h2(s).streams.as_ptr().add(idx as usize);
    let (id, handler, file_index) = (st.id, st.body_handler, st.file_index);
    let (matched, tmpl_pos) = (st.matched_route, st.tmpl_pos);
    let head_sent = st.headers_sent != 0;
    let window = stream_window(cur_h2(s), idx as usize);
    let headless = st.method_kind == method::HEAD;

    // A file is streamed as its source yields it. Its head waits for the
    // first byte or the end, so a source that fails at once is a 500; one that
    // fails later resets the stream, which an END_STREAM would call whole.
    let source = stream_source(s, st);
    match source {
        Some(super::SourceState::Failed) if head_sent => {
            reset_stream(s, idx, h2w::ERR_INTERNAL_ERROR);
            return true;
        }
        Some(super::SourceState::Failed) => {
            source_failed(s, idx);
            return true;
        }
        Some(super::SourceState::Waiting) => return false,
        _ => {}
    }

    if !head_sent {
        emit_slot_headers(s, headless, handler, matched, file_index, id);
        let slot = &mut *cur_h2_mut(s).streams.as_mut_ptr().add(idx as usize);
        slot.headers_sent = 1;
        if headless {
            free_slot(s, idx);
        }
        return true;
    }

    let buf = cur_send_buf_mut_ptr(s);
    let (n, more) = if source == Some(super::SourceState::Whole) {
        // Only the end is left, and an empty frame takes no window (RFC 9113
        // §6.9.1).
        (0, false)
    } else if window == 0 {
        wait_for_window(s, idx);
        return false;
    } else {
        // The renderers read and write the connection slot's position, so the
        // stream's is lent to it.
        if let Some(cur) = cur_slot_mut(s) {
            cur.matched_route = matched;
            cur.tmpl_pos = tmpl_pos;
            cur.file_index = file_index;
        }
        let dst = buf.add(h2w::FRAME_HEADER_LEN);
        let cap = window.min(SEND_BUF_SIZE - h2w::FRAME_HEADER_LEN);
        let r = match handler {
            HANDLER_STATIC => super::body::render_static_into(s, dst, cap),
            HANDLER_TEMPLATE => super::body::render_template_into(s, dst, cap),
            HANDLER_FILE if file_index < 0 => super::body::render_index_into(s, dst, cap),
            HANDLER_FILE => super::body::render_file_into(s, dst, cap),
            _ => (0, false),
        };
        let tmpl_pos = cur_slot(s).map(|c| c.tmpl_pos).unwrap_or(0);
        let slot = &mut *cur_h2_mut(s).streams.as_mut_ptr().add(idx as usize);
        slot.tmpl_pos = tmpl_pos;
        r
    };
    if n == 0 && more {
        // A template's value goes out whole or not at all.
        if window < SEND_BUF_SIZE - h2w::FRAME_HEADER_LEN {
            wait_for_window(s, idx);
        }
        return false;
    }

    h2w::write_data_frame_header(buf, n, id, !more);
    if let Some(cur) = cur_slot_mut(s) {
        cur.send_len = (h2w::FRAME_HEADER_LEN + n) as u16;
        cur.send_offset = 0;
    }
    take_window(s, idx, n);
    if !more {
        // END_STREAM is out, so the client may open another stream in this
        // one's place. The slot, the source and the cached body are free.
        free_slot(s, idx);
    }
    true
}

/// The DATA the client lets go out on stream `idx`, by its window and by the
/// connection's.
fn stream_window(h: &H2State, idx: usize) -> usize {
    h.send_window.min(h.streams[idx].send_window).max(0) as usize
}

/// Stream `idx` has something to send, and the client no window for it.
unsafe fn wait_for_window(s: &mut HttpState, idx: i8) {
    let now = stream_clock(s);
    let slot = &mut *cur_h2_mut(s).streams.as_mut_ptr().add(idx as usize);
    slot.no_window = 1;
    if slot.waits_ms == 0 {
        slot.waits_ms = now;
        let (from, limit) = (s.server.now_ms, u64::from(s.server.stall_ms));
        super::super::wake_after(s, from, limit);
    }
}

/// `n` bytes of DATA go out on stream `idx`: they are taken from its window and
/// from the connection's.
unsafe fn take_window(s: &mut HttpState, idx: i8, n: usize) {
    let h = cur_h2_mut(s);
    h.send_window = h.send_window.saturating_sub(n as i32);
    if idx >= 0 {
        let slot = &mut *h.streams.as_mut_ptr().add(idx as usize);
        slot.send_window = slot.send_window.saturating_sub(n as i32);
        slot.no_window = 0;
        slot.waits_ms = 0;
    }
}

/// Lazy HEADERS emission for a slot. Picks the appropriate content-type
/// from the handler, its route `matched` and `file_index`. Status code is always 200 — error responses go through `emit_response` (single
/// HEADERS+DATA frame) and never reach the streaming path. `end_stream` for a
/// response without a body, to HEAD.
unsafe fn emit_slot_headers(
    s: &mut HttpState,
    end_stream: bool,
    body_handler: u8,
    matched: i8,
    file_index: i16,
    stream_id: u32,
) {
    let route = &s.server.routes[matched.max(0) as usize];
    let (named, len) = (route.content_type, route.content_type_len);
    let content_type: &[u8] = match body_handler {
        HANDLER_STATIC | HANDLER_TEMPLATE => page_type(&named, len),
        HANDLER_FILE => {
            if file_index < 0 {
                b"text/plain"
            } else {
                b"application/octet-stream"
            }
        }
        _ => b"text/plain",
    };

    let buf = cur_send_buf_mut_ptr(s);
    let cap = SEND_BUF_SIZE;
    let block_start = h2w::FRAME_HEADER_LEN;
    let mut o = block_start;
    o += super::super::wire::hpack::encode_header(buf.add(o), cap - o, b":status", b"200");
    o += super::super::wire::hpack::encode_header(
        buf.add(o),
        cap - o,
        b"content-type",
        content_type,
    );
    let block_len = o - block_start;
    h2w::write_headers_frame_header(buf, block_len, stream_id, end_stream, true);
    if let Some(cur) = cur_slot_mut(s) {
        cur.send_len = o as u16;
    }
    if let Some(cur) = cur_slot_mut(s) {
        cur.send_offset = 0;
    }
}

// ── Active loop ───────────────────────────────────────────────────────────

/// One pass over a connection past its SETTINGS, with `send_buf` empty: the
/// client's frames first, then what its streams wait for. Whatever fills
/// `send_buf` ends the pass, so each part gives way to the ones before it.
unsafe fn active(s: &mut HttpState) -> StepReturn {
    if send_owed_resets(s) {
        return StepReturn::Burst;
    }
    let open = any_stream_open(s);

    // Draining, or a client that will open no more streams, with none in
    // flight. The connection holds no admitted work, so it is told to go away
    // rather than waited on: a multiplexed connection sits open between
    // requests by design, and a drain that waits for it to close waits for the
    // client, not for the work. GOAWAY names the last stream this connection
    // served, which is what lets the peer re-issue anything it had not yet
    // sent. Streams still open keep the connection: they are admitted work and
    // are owed their answers.
    let draining = s.server.draining != 0;
    if !open && (draining || cur_h2(s).peer_leaving != 0) {
        if cur_h2(s).told_leaving != 0 {
            return StepReturn::Done;
        }
        queue_goaway(s, h2w::ERR_NO_ERROR);
        return StepReturn::Burst;
    }
    // A client whose requests overlap never has a moment with none in flight.
    // It is told while they are, and `handle_headers` refuses the next ones.
    if draining && cur_h2(s).told_leaving == 0 {
        write_goaway(s, h2w::ERR_NO_ERROR);
        cur_h2_mut(s).told_leaving = 1;
        return StepReturn::Burst;
    }

    // Lifetime deadlines, with the connection's own knowledge of whether a
    // stream is open. No stream and no bytes for the keepalive limit: the
    // connection holds no admitted work and is told to go away (GOAWAY, then
    // close) exactly as a drain would tell it. A stream open with no bytes
    // either way for the stall limit: the peer has stopped sending a body or
    // stopped reading a response, and the connection is closed rather than
    // left pinning its buffers.
    //
    // A stream that waits on this side is neither: the peer owes nothing and
    // a quiet connection is not a stalled one. The application has its own
    // deadline (`APP_TIMEOUT_MS`, or `HOLD_TIMEOUT_MS` for a stream held open
    // on purpose, a watch), a source and a quiet tunnel have none, and the
    // peer's time runs from when its turn comes.
    //
    // A connection that is busy otherwise may hold a stream that is not. Such a
    // stream is ended alone: it holds what others wait for, a cached body or
    // the source, for no longer than a connection of its own could.
    let (on_peer, overdue) = clock_streams(s);
    let limit = if on_peer {
        s.server.stall_ms
    } else if open {
        super::mark_progress(s);
        0
    } else {
        super::keepalive_limit_ms(s)
    };
    let progress = cur_slot(s).map(|c| c.progress_ms).unwrap_or(0);
    if super::silent_for(s, progress, u64::from(limit)) {
        super::count_deadline(
            s,
            if open {
                super::DeadlineKind::Stall
            } else {
                super::DeadlineKind::Idle
            },
        );
        queue_goaway(s, h2w::ERR_NO_ERROR);
        return StepReturn::Burst;
    }
    if overdue >= 0 {
        end_overdue(s, overdue);
        return StepReturn::Burst;
    }

    // Refill recv flow-control windows: if we owe peer a connection-level
    // OR per-stream WINDOW_UPDATE, emit one before anything else so the peer
    // keeps streaming. `queue_window_update` emits at most one frame per
    // call; later passes drain the rest of the queue.
    if cur_h2(s).window_update_pending != 0 || any_stream_window_pending(s) {
        queue_window_update(s);
        if cur_send_len(s) > 0 {
            return StepReturn::Burst;
        }
    }

    // Nothing open and nothing to read: an idle connection.
    if !open && cur_recv_len(s) == 0 {
        return StepReturn::Continue;
    }

    // A tunnel can have something to send at any time, and its client something
    // to say. Each frame it sends gives the turn to everything else.
    if cur_h2(s).ws_active != 0 && cur_h2(s).tunnel_went == 0 && serve_tunnel(s) {
        cur_h2_mut(s).tunnel_went = 1;
        return StepReturn::Burst;
    }
    cur_h2_mut(s).tunnel_went = 0;

    read_frames(s);
    if cur_send_len(s) > 0 {
        return StepReturn::Burst;
    }

    // Application streams: request bodies onward on credit, and the progress
    // deadline that keeps an application that never answers from holding a
    // stream forever.
    #[cfg(feature = "app")]
    if pump_app_streams(s) {
        return StepReturn::Burst;
    }

    // Retry any stream left Pending because the resource it needed was busy.
    // Dispatch is otherwise driven by events, a frame arriving or a response
    // completing, and a stream deferred by a full `request_out` ring has
    // neither coming. Cheap when nothing is Pending, which is the steady
    // state.
    try_dispatch_pending(s);
    if cur_send_len(s) > 0 {
        return StepReturn::Burst;
    }

    // A cached body still being read from its source. When it is whole its
    // stream joins the others below.
    if drive_cache_fetch(s) && cur_send_len(s) > 0 {
        return StepReturn::Burst;
    }
    if send_next(s) {
        return StepReturn::Burst;
    }
    // Again, for what the client has just sent on it.
    if cur_h2(s).ws_active != 0 && serve_tunnel(s) {
        cur_h2_mut(s).tunnel_went = 1;
        return StepReturn::Burst;
    }
    rearm_refills(s);
    if cur_h2(s).window_update_pending != 0 || any_stream_window_pending(s) {
        return StepReturn::Burst;
    }
    StepReturn::Continue
}

/// The WebSocket tunnel's part of a pass: the frames it holds and the ones it
/// is owed. True when `send_buf` was filled.
unsafe fn serve_tunnel(s: &mut HttpState) -> bool {
    let fan_out = super::cur_ws_fan_out(s) != 0;
    if let Some(code) = super::ws::ws_must_close(s) {
        queue_ws_close(s, code);
        return true;
    }
    if super::ws::ws_idle_policy(s).is_some() {
        return true;
    }
    // What the client has sent on it, as far as there is somewhere for it to go.
    let waits = read_tunnel(s);
    if cur_send_len(s) > 0 || cur_h2(s).ws_active == 0 {
        return true;
    }
    // The client has ended the stream without a CLOSE, as it would a TCP
    // connection (RFC 8441 §5), and everything before that has been taken.
    let idx = slot_for_id(s, cur_h2(s).ws_stream_id);
    if !waits && (*cur_h2(s).streams.as_ptr().add(idx as usize)).end_stream_in != 0 {
        let id = cur_h2(s).ws_stream_id;
        h2w::write_data_frame_header(cur_send_buf_mut_ptr(s), 0, id, true);
        if let Some(cur) = cur_slot_mut(s) {
            cur.send_len = h2w::FRAME_HEADER_LEN as u16;
            cur.send_offset = 0;
        }
        end_tunnel(s);
        return true;
    }
    // The rest of a message that went out in part.
    if cur_slot(s).is_some_and(|c| !c.ws_frag_buf.is_null()) {
        return tunnel_room(s) != 0 && super::ws::ws_emit_next_fragment(s);
    }
    // The worker's envelopes for this tunnel and, since the drain routes by
    // the envelope's own address, for any other fan-out connection. Each one
    // is queued the way its target takes it: DATA frames on a tunnel, wire
    // bytes in an h1 slot's `send_buf`.
    fan_out && super::ws::ws_drain_fanout_input(s)
}

// ── Reading frames ────────────────────────────────────────────────────────

/// Read what the client has sent, up to a frame that is answered or is not
/// whole yet. The answer, or the GOAWAY of a connection error, is in
/// `send_buf`.
unsafe fn read_frames(s: &mut HttpState) {
    let len = cur_recv_len(s) as usize;
    let mut at = 0;
    while at < len && cur_send_len(s) == 0 {
        let p = cur_recv_buf_ptr(s).add(at);
        match read_frame(s, p, len - at) {
            Ok(0) => break,
            Ok(n) => at += n,
            Err(code) => {
                queue_goaway(s, code);
                break;
            }
        }
    }
    if at == 0 {
        return;
    }
    let p = cur_recv_buf_mut_ptr(s);
    core::ptr::copy(p.add(at), p, len - at);
    if let Some(cur) = cur_slot_mut(s) {
        cur.recv_len = (len - at) as u32;
    }
}

/// Read one frame, or as much of a DATA frame as there is, from the `len` bytes
/// at `p`. How many of them that was: none when the frame is not whole.
///
/// Peer announced a frame larger than `recv_buf` can hold: a connection error,
/// which RFC 9113 §4.2 allows for any that carries a field block or changes
/// the state of the connection. DATA alone has no such bound.
unsafe fn read_frame(s: &mut HttpState, p: *const u8, len: usize) -> Result<usize, u32> {
    if cur_h2(s).data != DataFrame::None {
        return Ok(read_data(s, p, len));
    }
    let Some(hdr) = h2w::parse_header(p, len) else {
        return Ok(0);
    };
    let payload = p.add(h2w::FRAME_HEADER_LEN);
    if hdr.ftype == h2w::FRAME_DATA {
        return begin_data(s, &hdr, payload, len - h2w::FRAME_HEADER_LEN);
    }
    let total = h2w::FRAME_HEADER_LEN + hdr.length as usize;
    if total > RECV_BUF_SIZE {
        return Err(h2w::ERR_FRAME_SIZE_ERROR);
    }
    if total > len {
        return Ok(0);
    }
    match hdr.ftype {
        h2w::FRAME_SETTINGS => handle_settings(s, &hdr, payload)?,
        h2w::FRAME_PING => handle_ping(s, &hdr, payload)?,
        h2w::FRAME_HEADERS => handle_headers(s, &hdr, payload)?,
        h2w::FRAME_WINDOW_UPDATE => handle_window_update(s, &hdr, payload)?,
        h2w::FRAME_RST_STREAM => handle_rst(s, &hdr)?,
        h2w::FRAME_GOAWAY => cur_h2_mut(s).peer_leaving = 1,
        // We cap headers at one frame.
        h2w::FRAME_PUSH_PROMISE | h2w::FRAME_CONTINUATION => return Err(h2w::ERR_PROTOCOL_ERROR),
        // PRIORITY is not enforced, and unknown types are ignored (§5.5).
        _ => {}
    }
    Ok(total)
}

/// Bytes stream window `w` lets the client send. One that has not our SETTINGS
/// yet goes by the default window (RFC 9113 §6.9.2).
fn recv_allowed(h: &H2State, w: i32) -> i32 {
    if h.settings_acked != 0 {
        w
    } else {
        w + (RECV_WINDOW_INITIAL - STREAM_RECV_WINDOW)
    }
}

/// Read the head of a DATA frame: its header, and the length of its padding.
unsafe fn begin_data(
    s: &mut HttpState,
    hdr: &h2w::Header,
    payload: *const u8,
    len: usize,
) -> Result<usize, u32> {
    if hdr.stream_id == 0 {
        return Err(h2w::ERR_PROTOCOL_ERROR);
    }
    if (hdr.flags & h2w::FLAG_PADDED) != 0 && hdr.length > 0 && len == 0 {
        return Ok(0);
    }
    let (off, body) = h2w::data_payload_extent(payload, hdr.length, hdr.flags)
        .map_err(|_| h2w::ERR_PROTOCOL_ERROR)?;
    // The windows bound what one client can make this server hold.
    let length = hdr.length.min(i32::MAX as u32) as i32;
    if length > cur_h2(s).recv_window {
        return Err(h2w::ERR_FLOW_CONTROL_ERROR);
    }
    let idx = slot_for_id(s, hdr.stream_id);
    if idx >= 0 {
        let st = &*cur_h2(s).streams.as_ptr().add(idx as usize);
        if st.end_stream_in != 0 {
            end_stream(s, idx, h2w::ERR_STREAM_CLOSED);
        } else if length > recv_allowed(cur_h2(s), st.recv_window) {
            end_stream(s, idx, h2w::ERR_FLOW_CONTROL_ERROR);
        }
    } else if hdr.stream_id > cur_h2(s).last_stream_id {
        // DATA for a stream this server already closed or reset is still in
        // flight from the peer: ignored, its bytes counted against the
        // connection window (RFC 9113 §5.1). One it never took is refused
        // again.
        queue_rst(s, hdr.stream_id, h2w::ERR_STREAM_CLOSED);
    }
    let h = cur_h2_mut(s);
    h.data_stream = hdr.stream_id;
    h.data_left = hdr.length - off as u32;
    h.data_pad = (h.data_left - body) as u8;
    h.data = if (hdr.flags & h2w::FLAG_END_STREAM) != 0 {
        DataFrame::Last
    } else {
        DataFrame::Open
    };
    consume_recv_windows(s, off as u32);
    if cur_h2(s).data_left == 0 {
        end_data(s);
    }
    Ok(h2w::FRAME_HEADER_LEN + off)
}

/// Read what there is of the DATA frame in hand.
unsafe fn read_data(s: &mut HttpState, p: *const u8, len: usize) -> usize {
    let h = cur_h2(s);
    let (left, pad) = (h.data_left as usize, usize::from(h.data_pad));
    let n = left.min(len);
    // The padding may be in hand already, or a part of it.
    let body = n.min(left.saturating_sub(pad));
    consume_recv_windows(s, n as u32);
    if body > 0 {
        take_data(s, p, body);
    }
    let h = cur_h2_mut(s);
    h.data_left = (left - n) as u32;
    if h.data_left == 0 {
        end_data(s);
    }
    n
}

/// Take `n` bytes of the payload of the DATA frame in hand.
///
/// A request body is bounded by the route's ceiling whatever the route
/// does with it. An application stream holds its bytes until the
/// application has credit for them, a tunnel until a frame is whole, and the
/// stream's window is refilled only as they leave; every other stream's body is
/// read and dropped, and its window refilled as it arrives.
unsafe fn take_data(s: &mut HttpState, p: *const u8, n: usize) {
    let idx = slot_for_id(s, cur_h2(s).data_stream);
    if idx < 0 {
        return;
    }
    let slot = &mut *cur_h2_mut(s).streams.as_mut_ptr().add(idx as usize);
    slot.waits_ms = 0;
    let tunnel = slot.state == SlotState::WsActive;
    if !tunnel {
        slot.body_total += n as u64;
        if slot.body_total > slot.body_limit & !STATED {
            if slot.body_limit & STATED != 0 {
                end_stream(s, idx, h2w::ERR_PROTOCOL_ERROR);
                return;
            }
            s.server.bodies_refused = s.server.bodies_refused.wrapping_add(1);
            refuse_body(s, idx);
            return;
        }
    }
    if (tunnel || slot.app_route != 0) && !append_rx(s, idx as usize, p, n) {
        // An arena that cannot hold what the window promised. The stream ends
        // and its siblings carry on.
        end_stream(s, idx, h2w::ERR_FLOW_CONTROL_ERROR);
    }
}

/// The DATA frame in hand has been read to its end.
unsafe fn end_data(s: &mut HttpState) {
    let h = cur_h2_mut(s);
    let last = h.data == DataFrame::Last;
    h.data = DataFrame::None;
    let idx = slot_for_id(s, cur_h2(s).data_stream);
    if !last || idx < 0 {
        return;
    }
    end_request(s, idx);
}

/// The client has said all it has to on stream `idx`.
unsafe fn end_request(s: &mut HttpState, idx: i8) {
    let slot = &mut *cur_h2_mut(s).streams.as_mut_ptr().add(idx as usize);
    if slot.body_limit & STATED != 0 && slot.body_limit != slot.body_total | STATED {
        end_stream(s, idx, h2w::ERR_PROTOCOL_ERROR);
        return;
    }
    slot.end_stream_in = 1;
    slot.waits_ms = 0;
    if slot.state == SlotState::Open {
        slot.state = SlotState::Pending;
    }
    try_dispatch_pending(s);
}

/// End stream `idx` for the reason `code`, and whatever it was: an exchange, a
/// tunnel, a request that has not been answered.
unsafe fn end_stream(s: &mut HttpState, idx: i8, code: u32) {
    let st = &*cur_h2(s).streams.as_ptr().add(idx as usize);
    if st.state == SlotState::WsActive {
        queue_rst(s, st.id, code);
        end_tunnel(s);
    } else {
        reset_app_stream(s, idx, code);
    }
}

unsafe fn handle_rst(s: &mut HttpState, hdr: &h2w::Header) -> Result<(), u32> {
    if hdr.stream_id == 0 {
        return Err(h2w::ERR_PROTOCOL_ERROR);
    }
    if hdr.length != 4 {
        return Err(h2w::ERR_FRAME_SIZE_ERROR);
    }
    let idx = slot_for_id(s, hdr.stream_id);
    if idx < 0 {
        return Ok(());
    }
    let st = &*cur_h2(s).streams.as_ptr().add(idx as usize);
    if st.state == SlotState::WsActive {
        end_tunnel(s);
        return Ok(());
    }
    #[cfg(feature = "app")]
    if st.state == SlotState::App && st.app.open() && !st.app.finished() {
        let id = app_id(s, idx as usize);
        super::app::abort(s, id, super::super::exchange::abort::PEER_GONE);
    }
    free_slot(s, idx);
    Ok(())
}

// ── Per-frame handlers ────────────────────────────────────────────────────

unsafe fn handle_settings(
    s: &mut HttpState,
    hdr: &h2w::Header,
    payload: *const u8,
) -> Result<(), u32> {
    if hdr.stream_id != 0 {
        return Err(h2w::ERR_PROTOCOL_ERROR);
    }
    if (hdr.flags & h2w::FLAG_ACK) != 0 {
        if hdr.length != 0 {
            return Err(h2w::ERR_FRAME_SIZE_ERROR);
        }
        // From here on the client keeps no header table: ours says 0.
        cur_h2_mut(s).settings_acked = 1;
        let h2: *mut H2State = cur_h2_mut(s);
        drop_first_table(s, h2);
        return Ok(());
    }
    if !hdr.length.is_multiple_of(6) {
        return Err(h2w::ERR_FRAME_SIZE_ERROR);
    }
    // Walk SETTINGS payload (each entry: 2-byte id, 4-byte value).
    // We honor SETTINGS_INITIAL_WINDOW_SIZE so per-stream send_window
    // adjustments stay correct; other settings are tolerated as ack.
    let mut i = 0usize;
    let total = hdr.length as usize;
    while i + 6 <= total {
        let id = ((*payload.add(i) as u16) << 8) | (*payload.add(i + 1) as u16);
        let val = ((*payload.add(i + 2) as u32) << 24)
            | ((*payload.add(i + 3) as u32) << 16)
            | ((*payload.add(i + 4) as u32) << 8)
            | (*payload.add(i + 5) as u32);
        if id == h2w::SETTINGS_INITIAL_WINDOW_SIZE {
            // Per RFC 7540 §6.9.2: must fit in i32 (≤ 2^31-1).
            if val > 0x7FFF_FFFF {
                return Err(h2w::ERR_FLOW_CONTROL_ERROR);
            }
            apply_initial_window_size(s, val as i32);
        }
        i += 6;
    }
    let n = h2w::write_settings_ack(cur_send_buf_mut_ptr(s));
    if let Some(cur) = cur_slot_mut(s) {
        cur.send_len = n as u16;
    }
    if let Some(cur) = cur_slot_mut(s) {
        cur.send_offset = 0;
    }
    Ok(())
}

/// Apply a new SETTINGS_INITIAL_WINDOW_SIZE: bump every open stream's
/// `send_window` by the delta between old and new (RFC 7540 §6.9.2).
unsafe fn apply_initial_window_size(s: &mut HttpState, new_val: i32) {
    let old_val = cur_h2(s).peer_initial_window_size;
    let delta = (new_val as i64) - (old_val as i64);
    cur_h2_mut(s).peer_initial_window_size = new_val;
    if delta == 0 {
        return;
    }
    let mut i = 0u8;
    while (i as usize) < MAX_STREAMS {
        let slot = &mut *cur_h2_mut(s).streams.as_mut_ptr().add(i as usize);
        if slot.id != 0 && slot.state != SlotState::Idle {
            // Saturate to i32 range to avoid overflow if peer sends
            // back-to-back wild SETTINGS values.
            let new_w = (slot.send_window as i64).saturating_add(delta);
            slot.send_window = new_w.clamp(i32::MIN as i64, i32::MAX as i64) as i32;
        }
        i += 1;
    }
}

/// Apply a WINDOW_UPDATE: bumps connection-level `send_window` (when
/// `stream_id == 0`) or the matching stream's `send_window`.
unsafe fn handle_window_update(
    s: &mut HttpState,
    hdr: &h2w::Header,
    payload: *const u8,
) -> Result<(), u32> {
    if hdr.length != 4 {
        return Err(h2w::ERR_FRAME_SIZE_ERROR);
    }
    let delta = (((*payload as u32) << 24)
        | ((*payload.add(1) as u32) << 16)
        | ((*payload.add(2) as u32) << 8)
        | (*payload.add(3) as u32))
        & 0x7FFF_FFFF;
    if delta == 0 {
        // RFC 7540 §6.9: 0 is a PROTOCOL_ERROR (or stream-level error
        // — we conservatively treat both as connection error).
        return Err(h2w::ERR_PROTOCOL_ERROR);
    }
    if hdr.stream_id == 0 {
        // A window past 2^31-1 is the client's mistake (RFC 9113 §6.9.1).
        let Some(w) = cur_h2(s).send_window.checked_add(delta as i32) else {
            return Err(h2w::ERR_FLOW_CONTROL_ERROR);
        };
        cur_h2_mut(s).send_window = w;
    } else {
        let idx = slot_for_id(s, hdr.stream_id);
        if idx >= 0 {
            let slot = &mut *cur_h2_mut(s).streams.as_mut_ptr().add(idx as usize);
            match slot.send_window.checked_add(delta as i32) {
                Some(w) => slot.send_window = w,
                None => end_stream(s, idx, h2w::ERR_FLOW_CONTROL_ERROR),
            }
        }
        // Unknown stream — silently drop; peer might be referring to a
        // stream we already closed.
    }
    Ok(())
}

unsafe fn handle_ping(s: &mut HttpState, hdr: &h2w::Header, payload: *const u8) -> Result<(), u32> {
    if hdr.stream_id != 0 || hdr.length != 8 {
        return Err(h2w::ERR_PROTOCOL_ERROR);
    }
    if (hdr.flags & h2w::FLAG_ACK) != 0 {
        return Ok(()); // peer ack'd our (nonexistent) ping; ignore
    }
    let n = h2w::write_ping_ack(cur_send_buf_mut_ptr(s), payload);
    if let Some(cur) = cur_slot_mut(s) {
        cur.send_len = n as u16;
    }
    if let Some(cur) = cur_slot_mut(s) {
        cur.send_offset = 0;
    }
    Ok(())
}

unsafe fn handle_headers(
    s: &mut HttpState,
    hdr: &h2w::Header,
    payload: *const u8,
) -> Result<(), u32> {
    if hdr.stream_id == 0 || (hdr.stream_id & 1) == 0 {
        // §5.1.1: client-initiated streams must use odd, nonzero ids.
        return Err(h2w::ERR_PROTOCOL_ERROR);
    }
    if (hdr.flags & h2w::FLAG_END_HEADERS) == 0 {
        // CONTINUATION frames not yet supported.
        return Err(h2w::ERR_PROTOCOL_ERROR);
    }
    let end_stream = (hdr.flags & h2w::FLAG_END_STREAM) != 0;
    let (block_off, block_len) = h2w::headers_block_extent(payload, hdr.length, hdr.flags)
        .map_err(|_| h2w::ERR_PROTOCOL_ERROR)?;
    let block_ptr = payload.add(block_off);

    // §5.1.1: stream ids must monotonically increase. One that has been is a
    // request's trailers, which end it, and which may come for a stream this
    // server has answered and is done with.
    if hdr.stream_id <= cur_h2(s).last_stream_id {
        if !end_stream {
            return Err(h2w::ERR_PROTOCOL_ERROR);
        }
        return read_trailers(s, hdr.stream_id, block_ptr, block_len);
    }

    // -1: the stream table is full, or the client was told to go away before
    // this one came. The stream is refused, but not before its headers are
    // read: what they put in the table counts for the requests after it.
    let slot_idx = if cur_h2(s).told_leaving != 0 {
        -1
    } else {
        alloc_slot(s, hdr.stream_id)
    };
    if slot_idx >= 0 {
        cur_h2_mut(s).last_stream_id = hdr.stream_id;
    }

    // Decode into stack-local scratch; raw-pointer scratch avoids the
    // closure-borrow miscompile under -O on PIC aarch64.
    let mut method_kind: u8 = 0;
    let mut protocol_ws: u8 = 0;
    let mut path_buf = [0u8; MAX_PATH];
    let mut path_len: u32 = 0;
    let mk_ptr = &mut method_kind as *mut u8;
    let pr_ptr = &mut protocol_ws as *mut u8;
    let pl_ptr = &mut path_len as *mut u32;
    let pb_ptr = path_buf.as_mut_ptr();

    // The target and the non-pseudo fields are captured as they decode, into
    // a heap scratch owned by the stream. This is the ONLY chance to capture
    // them: HPACK compresses against the connection's whole header history,
    // so the original bytes cannot be recovered from the frame afterwards,
    // and a second decode pass would desynchronise the dynamic table.
    //
    // Allocated up front and written through raw pointers rather than by
    // borrowing `s` in the closure — the same reason the scratch above is raw
    // pointers, per the closure-borrow miscompile noted there.
    #[cfg(feature = "app")]
    let scratch = if slot_idx < 0 {
        core::ptr::null_mut()
    } else {
        super::heap_alloc(&*s.syscalls, H2_SCRATCH as u32)
    };
    #[cfg(not(feature = "app"))]
    let scratch: *mut u8 = core::ptr::null_mut();
    let mut lines = FieldLines::default();
    let mut over: u8 = 0;
    let hb_ptr = scratch;
    let ln_ptr = &mut lines as *mut FieldLines;
    let ov_ptr = &mut over as *mut u8;

    // The authority, kept as the first of `:authority` / `host` to arrive so
    // every later one can be held against it. An `:authority` and a `host`
    // are the same fact twice, and twice is fine only while they agree: a
    // pair that disagrees names two origins, and forwarding one of them
    // routes the request somewhere the client did not ask for. Refused
    // (`host_refused`), never silently resolved.
    //
    // Whether an explicit port is the default one depends on the scheme, and
    // the scheme is known in time to judge it: `:scheme` is a pseudo-header
    // and `host` a regular field, which every field block orders that way
    // (RFC 9113 §8.3), so a `host` is never weighed against an authority
    // under the wrong default.
    let mut auth_buf = [0u8; route_key::MAX_ROUTE_HOST];
    let mut auth_len: u16 = 0;
    // 0 none, 1 `:authority`, 2 `host`.
    let mut auth_kind: u8 = 0;
    let mut host_refused: u8 = 0;
    let mut malformed: u8 = 0;
    // The pseudo-headers there have been, a bit each, and `REGULAR`.
    let mut seen: u8 = 0;
    let mut scheme_port: u16 = 80;
    // What `content-length` says; [`UNSTATED`] when there is none.
    let mut stated = UNSTATED;
    let ab_ptr = auth_buf.as_mut_ptr();
    let al_ptr = &mut auth_len as *mut u16;
    let ak_ptr = &mut auth_kind as *mut u8;
    let hr_ptr = &mut host_refused as *mut u8;
    let mf_ptr = &mut malformed as *mut u8;
    let sn_ptr = &mut seen as *mut u8;
    let sp_ptr = &mut scheme_port as *mut u16;
    let cl_ptr = &mut stated as *mut u64;

    let table = &mut cur_h2_mut(s).first_table;
    let dec = hpack::decode_block_with(block_ptr, block_len, table, |name, value| {
        let kind = pseudo_header(name);
        // Each once, none but those there are, and all before the fields: a
        // second one would be another request to whoever reads the first
        // (RFC 9113 §8.3).
        let misplaced = kind != REGULAR && (kind == 0 || *sn_ptr & (kind | REGULAR) != 0);
        *sn_ptr |= kind;
        if misplaced || !is_stream_field(name, value) {
            *mf_ptr = 1;
        } else if bytes_eq(name, b":method") {
            // The shared vocabulary, not a local bucketing by body-bearing-ness:
            // an application module has to tell a create from a delete, and h1
            // resolves the same token against the same table.
            *mk_ptr = method::method_from_token(value);
        } else if bytes_eq(name, b":path") {
            let n = value.len().min(MAX_PATH);
            let mut i = 0;
            while i < n {
                *pb_ptr.add(i) = value[i];
                i += 1;
            }
            *pl_ptr = value.len() as u32;
            #[cfg(feature = "app")]
            if !hb_ptr.is_null() {
                if value.len() <= super::app::MAX_TARGET {
                    core::ptr::copy_nonoverlapping(value.as_ptr(), hb_ptr, value.len());
                } else {
                    *ov_ptr = 1;
                }
            }
        } else if bytes_eq(name, b":protocol") && bytes_eq(value, b"websocket") {
            *pr_ptr = 1;
        } else if bytes_eq(name, b":scheme") {
            if bytes_eq(value, b"https") {
                *sp_ptr = 443;
            }
        } else if bytes_eq(name, b":authority") || name.first() != Some(&b':') {
            // An ordinary field, or the authority as the `host` line h1 would
            // have carried. Other pseudo-headers are the request line in h2's
            // encoding, not fields.
            if bytes_eq(name, b"content-length") {
                let n = content_length(value).unwrap_or(UNSTATED);
                if n == UNSTATED || (*cl_ptr != UNSTATED && *cl_ptr != n) {
                    *mf_ptr = 1;
                }
                *cl_ptr = n;
            }
            let is_authority = name[0] == b':';
            if is_authority || bytes_eq(name, b"host") {
                let kind: u8 = if is_authority { 1 } else { 2 };
                if *ak_ptr == 0 {
                    if value.len() > route_key::MAX_ROUTE_HOST {
                        // Past the longest name a key can hold: refused,
                        // not forwarded clipped.
                        *hr_ptr = 1;
                        return;
                    }
                    core::ptr::copy_nonoverlapping(value.as_ptr(), ab_ptr, value.len());
                    *al_ptr = value.len() as u16;
                    *ak_ptr = kind;
                } else {
                    // A second spelling of the authority. `host` after
                    // `:authority` is the ordinary case and is held to it
                    // canonically; `:authority` after a `host` field is a
                    // pseudo-header after a regular one (RFC 9113 §8.3),
                    // malformed whatever it says.
                    let first = core::slice::from_raw_parts(ab_ptr, *al_ptr as usize);
                    if (*ak_ptr == 2 && is_authority)
                        || !route_key::authority_agrees(first, value, *sp_ptr)
                    {
                        *hr_ptr = 1;
                    }
                    return;
                }
            }
            if hb_ptr.is_null() {
                return;
            }
            let name: &[u8] = if is_authority { b"host" } else { name };
            #[cfg(feature = "app")]
            let cap = super::app::MAX_FWD_HEADERS;
            #[cfg(not(feature = "app"))]
            let cap = 0usize;
            let held = core::slice::from_raw_parts_mut(hb_ptr.add(H2_HDR_AT_OR_ZERO), cap);
            if !append_field(held, &mut *ln_ptr, name, value) {
                *ov_ptr = 1;
            }
        }
    });
    if slot_idx < 0 || dec.is_err() {
        if !scratch.is_null() {
            super::heap_free(&*s.syscalls, scratch);
        }
        free_slot(s, slot_idx);
        // An entry of a table that is not kept here: nothing else is wrong with
        // the block until the client has our SETTINGS, which say so.
        let unknown = dec == Err(hpack::Unreadable::Dynamic) && cur_h2(s).settings_acked == 0;
        if dec.is_err() && !unknown {
            return Err(h2w::ERR_COMPRESSION_ERROR);
        }
        // REFUSED_STREAM says that nothing was done with the request, so it may
        // be sent again. Counted: a client outrunning `MAX_STREAMS` is a normal
        // floor rather than a fault, but it is indistinguishable from a stuck
        // stream table unless the refusals are visible.
        s.server.h2_streams_refused = s.server.h2_streams_refused.wrapping_add(1);
        queue_rst(s, hdr.stream_id, h2w::ERR_REFUSED_STREAM);
        return Ok(());
    }

    // A field too long to decode is not there: no less than one that does not
    // fit, this makes the request another one than was sent.
    let left_out = dec != Ok(0);
    if left_out {
        over = 1;
    }

    let slot = &mut *cur_h2_mut(s).streams.as_mut_ptr().add(slot_idx as usize);
    slot.hdr_buf = scratch;
    slot.hdr_len = lines.len as u32;
    slot.target_len = path_len;
    slot.hdr_over = over;
    slot.method_kind = method_kind;
    slot.req_path_len = path_len.min(MAX_PATH as u32) as u16;
    slot.end_stream_in = if end_stream { 1 } else { 0 };
    let mut ci = 0usize;
    while ci < slot.req_path_len as usize {
        slot.req_path[ci] = path_buf[ci];
        ci += 1;
    }

    if left_out && path_len == 0 {
        refuse_stream(s, slot_idx, b"431", b"Request Header Fields Too Large\n");
        return Ok(());
    }
    if host_refused != 0 {
        s.server.requests_host_refused = s.server.requests_host_refused.wrapping_add(1);
    }
    // A body that is said to come, and does not.
    if end_stream && stated != UNSTATED && stated != 0 {
        malformed = 1;
    }
    // A CONNECT to somewhere else names no path (RFC 9113 §8.5).
    let elsewhere = method_kind == method::CONNECT && protocol_ws == 0;
    let unsaid = seen & pseudo_header(b":method") == 0 || (path_len == 0 && !elsewhere);
    if unsaid || host_refused != 0 || malformed != 0 {
        reset_stream(s, slot_idx, h2w::ERR_PROTOCOL_ERROR);
        return Ok(());
    }

    // Extended CONNECT (RFC 8441) — WS-over-h2 upgrade. Must not have
    // END_STREAM and we cap WS at one stream per connection.
    if method_kind == method::CONNECT && protocol_ws == 1 {
        if end_stream || cur_h2(s).ws_active != 0 {
            let code = if end_stream {
                h2w::ERR_PROTOCOL_ERROR
            } else {
                h2w::ERR_REFUSED_STREAM
            };
            reset_stream(s, slot_idx, code);
            return Ok(());
        }
        accept_ws_upgrade(s, slot_idx);
        return Ok(());
    }

    if !method::method_is_dispatchable(method_kind) {
        // CONNECT for anything but a WebSocket, or a method nobody here knows:
        // the request is well formed, and nothing serves it.
        refuse_stream(s, slot_idx, b"501", b"Not Implemented\n");
        return Ok(());
    }

    // An application route takes the request as an exchange from its
    // HEADERS: the body streams to it as it arrives, so the exchange cannot
    // wait for END_STREAM. Every other route answers once the request is
    // whole, and its body is read and dropped within the route's ceiling.
    let matched = stream_route(s, slot_idx);
    let limit = super::reqbody::route_limit(s, matched);
    #[cfg(feature = "app")]
    let app_route =
        matched >= 0 && (*s.server.routes.as_ptr().add(matched as usize)).handler == HANDLER_APP;
    #[cfg(not(feature = "app"))]
    let app_route = false;
    let slot = &mut *cur_h2_mut(s).streams.as_mut_ptr().add(slot_idx as usize);
    slot.body_limit = if stated == UNSTATED {
        limit
    } else {
        stated | STATED
    };
    slot.app_route = app_route as u8;
    if stated != UNSTATED && stated > limit {
        // As over HTTP/1.1, before a byte of it is read.
        s.server.bodies_refused = s.server.bodies_refused.wrapping_add(1);
        refuse_body(s, slot_idx);
        return Ok(());
    }
    if end_stream || app_route {
        // Mark Pending. The active loop will pick this slot up once any
        // in-flight emitter finishes.
        slot.state = SlotState::Pending;
        try_dispatch_pending(s);
    }
    // Else slot stays Open until DATA frame with END_STREAM arrives.
    Ok(())
}

/// Set in a stream's `body_limit` that is the length its request gives. A body
/// of another length is not the one it speaks of, and whoever goes by what it
/// says would take the rest for something else (RFC 9113 §8.1.1).
const STATED: u64 = 1 << 63;

/// The length of a request that gives none.
const UNSTATED: u64 = u64::MAX;

/// [`pseudo_header`]'s answer for a field that is none.
const REGULAR: u8 = 0x80;

/// The bit that stands for the request pseudo-header `name`; 0 for one there is
/// not.
fn pseudo_header(name: &[u8]) -> u8 {
    match name {
        b":method" => 1,
        b":scheme" => 2,
        b":path" => 4,
        b":authority" => 8,
        b":protocol" => 16,
        [b':', ..] => 0,
        _ => REGULAR,
    }
}

/// Read the trailers of the request on `stream`, which end it. Nothing is made
/// of what they say, but they count for the header table.
#[inline(never)]
unsafe fn read_trailers(
    s: &mut HttpState,
    stream: u32,
    block: *const u8,
    len: usize,
) -> Result<(), u32> {
    let mut malformed = false;
    let table = &mut cur_h2_mut(s).first_table;
    let dec = hpack::decode_block_with(block, len, table, |name, value| {
        malformed |= pseudo_header(name) != REGULAR || !is_stream_field(name, value);
    });
    let unknown = dec == Err(hpack::Unreadable::Dynamic) && cur_h2(s).settings_acked == 0;
    if dec.is_err() && !unknown {
        return Err(h2w::ERR_COMPRESSION_ERROR);
    }
    let idx = slot_for_id(s, stream);
    if idx < 0 {
        return Ok(());
    }
    if malformed || (*cur_h2(s).streams.as_ptr().add(idx as usize)).end_stream_in != 0 {
        end_stream(s, idx, h2w::ERR_PROTOCOL_ERROR);
        return Ok(());
    }
    end_request(s, idx);
    Ok(())
}

/// The route a stream's request matches: against its full target when the
/// target was captured, so a path longer than `req_path` routes as itself.
unsafe fn stream_route(s: &HttpState, idx: i8) -> i8 {
    let slot = &*cur_h2(s).streams.as_ptr().add(idx as usize);
    if !slot.hdr_buf.is_null() && slot.hdr_over == 0 {
        super::match_route_path(s, slot.hdr_buf, slot.target_len as usize)
    } else {
        super::match_route_path(s, slot.req_path.as_ptr(), slot.req_path_len as usize)
    }
}

/// `n` bytes of the DATA frame in hand have been read: they are taken from the
/// connection's window and from its stream's, whether they are kept or not. One
/// that is low is refilled by the active loop the next time `send_buf` is free.
unsafe fn consume_recv_windows(s: &mut HttpState, n: u32) {
    let idx = slot_for_id(s, cur_h2(s).data_stream);
    let h = cur_h2_mut(s);
    h.recv_window = h.recv_window.saturating_sub(n as i32);
    if h.recv_window <= RECV_WINDOW_THRESHOLD {
        h.window_update_pending = 1;
    }
    if idx >= 0 {
        let slot = &mut *h.streams.as_mut_ptr().add(idx as usize);
        slot.recv_window = slot.recv_window.saturating_sub(n as i32);
        if slot.recv_window <= STREAM_RECV_THRESHOLD {
            slot.window_update_pending = 1;
        }
    }
}

/// Returns true if any stream slot needs a per-stream WINDOW_UPDATE.
/// Used so the active loop knows whether to call `queue_window_update`
/// even when the connection-level window is full.
unsafe fn any_stream_window_pending(s: &HttpState) -> bool {
    let mut i = 0u8;
    while (i as usize) < MAX_STREAMS {
        let slot = &*cur_h2(s).streams.as_ptr().add(i as usize);
        if slot.id != 0 && slot.window_update_pending != 0 && slot.state != SlotState::Idle {
            return true;
        }
        i += 1;
    }
    false
}

/// Queue a WINDOW_UPDATE frame in `send_buf` (caller must have
/// verified it's free). Connection-level pending takes priority; if
/// none, scan slots and emit a per-stream WINDOW_UPDATE for the first
/// pending one. Each call emits at most one frame; subsequent ticks
/// drain the rest until the queue is empty.
unsafe fn queue_window_update(s: &mut HttpState) {
    // Bytes held are inside the window the peer was given and have not been
    // consumed, so they are not refilled yet: `rearm_refills` does it as they
    // leave.
    if cur_h2(s).window_update_pending != 0 {
        let held = rx_held(s);
        let delta = RECV_WINDOW_INITIAL - cur_h2(s).recv_window - held;
        if delta > 0 {
            let n = h2w::write_window_update(cur_send_buf_mut_ptr(s), 0, delta as u32);
            if let Some(cur) = cur_slot_mut(s) {
                cur.send_len = n as u16;
                cur.send_offset = 0;
            }
            cur_h2_mut(s).recv_window += delta;
        }
        cur_h2_mut(s).window_update_pending = 0;
        return;
    }
    // Per-stream pending — find one and emit it.
    let mut i = 0u8;
    while (i as usize) < MAX_STREAMS {
        let slot = &mut *cur_h2_mut(s).streams.as_mut_ptr().add(i as usize);
        if slot.id != 0 && slot.window_update_pending != 0 && slot.state != SlotState::Idle {
            let delta = STREAM_RECV_WINDOW - slot.recv_window - slot.rx_len as i32;
            if delta > 0 {
                let n = h2w::write_window_update(cur_send_buf_mut_ptr(s), slot.id, delta as u32);
                slot.recv_window += delta;
                if let Some(cur) = cur_slot_mut(s) {
                    cur.send_len = n as u16;
                    cur.send_offset = 0;
                }
            }
            let slot = &mut *cur_h2_mut(s).streams.as_mut_ptr().add(i as usize);
            slot.window_update_pending = 0;
            return;
        }
        i += 1;
    }
}

/// Re-arm window refills once enough held bytes have left: a stream whose
/// unreturned window has crossed the threshold, and the connection likewise.
unsafe fn rearm_refills(s: &mut HttpState) {
    let held = rx_held(s);
    if RECV_WINDOW_INITIAL - cur_h2(s).recv_window - held
        >= RECV_WINDOW_INITIAL - RECV_WINDOW_THRESHOLD
    {
        cur_h2_mut(s).window_update_pending = 1;
    }
    let mut i = 0;
    while i < MAX_STREAMS {
        let slot = &mut *cur_h2_mut(s).streams.as_mut_ptr().add(i);
        if slot.state != SlotState::Idle
            && STREAM_RECV_WINDOW - slot.recv_window - slot.rx_len as i32
                >= STREAM_RECV_WINDOW - STREAM_RECV_THRESHOLD
        {
            slot.window_update_pending = 1;
        }
        i += 1;
    }
}

// ── WebSocket-over-h2 (RFC 8441) ──────────────────────────────────────────

/// Validate that a CONNECT + `:protocol = websocket` request maps to a
/// HANDLER_WEBSOCKET route, then queue the 200 HEADERS frame and arm
/// `ws_active`. RFC 8441 §5: the response carries no
/// `Sec-WebSocket-Accept` (that header only applies to the h1
/// handshake); the 200 alone signals the upgrade.
unsafe fn accept_ws_upgrade(s: &mut HttpState, slot_idx: i8) {
    let stream_id = (*cur_h2(s).streams.as_ptr().add(slot_idx as usize)).id;
    let stream_ptr = cur_h2(s).streams.as_ptr().add(slot_idx as usize);
    let plen = (*stream_ptr).req_path_len as usize;
    if let Some(cur) = super::cur_slot_mut(s) {
        cur.req_path_len = plen as u16;
        let mut i = 0usize;
        while i < plen {
            cur.req_path[i] = (*stream_ptr).req_path[i];
            i += 1;
        }
    }

    let matched = super::match_route(s);
    if matched < 0 {
        refuse_stream(s, slot_idx, b"404", b"Not Found\n");
        return;
    }
    let route = &*s.server.routes.as_ptr().add(matched as usize);
    let handler = route.handler;
    let fan_out = handler == HANDLER_WEBSOCKET_FANOUT || handler == HANDLER_WEBSOCKET_SESSION;
    if handler != HANDLER_WEBSOCKET && !fan_out {
        // Admission-gated routes are not served over h2: the admission
        // exchange is an h1 upgrade's, and answering the CONNECT before the
        // application decided would open a socket nobody admitted.
        let (status, body): (&[u8], &[u8]) = if handler == HANDLER_WEBSOCKET_ADMIT {
            (
                b"501",
                b"Admission-gated WebSocket routes are served over HTTP/1.1\n",
            )
        } else {
            (b"404", b"Not a WebSocket route\n")
        };
        refuse_stream(s, slot_idx, status, body);
        return;
    }
    if let Some(cur) = super::cur_slot_mut(s) {
        cur.matched_route = matched;
        // The tunnel rides the same `WsFrame` seam as an h1 upgrade, and
        // is a session on an anchored instance in exactly the same way.
        // Retention replay is an h1 loop's; an h2 tunnel never replays.
        cur.ws_fan_out = u8::from(fan_out);
        cur.retained_replay_started = 1;
        cur.retained_replay_done = 1;
    }

    // 200 HEADERS, no END_STREAM (DATA frames will follow with WS
    // frames in both directions).
    let buf = cur_send_buf_mut_ptr(s);
    let cap = SEND_BUF_SIZE;
    let block_start = h2w::FRAME_HEADER_LEN;
    let mut o = block_start;
    o += super::super::wire::hpack::encode_header(buf.add(o), cap - o, b":status", b"200");
    let block_len = o - block_start;
    h2w::write_headers_frame_header(buf, block_len, stream_id, false, true);
    if let Some(cur) = cur_slot_mut(s) {
        cur.send_len = o as u16;
    }
    if let Some(cur) = cur_slot_mut(s) {
        cur.send_offset = 0;
    }

    cur_h2_mut(s).ws_active = 1;
    cur_h2_mut(s).ws_stream_id = stream_id;
    (*cur_h2_mut(s).streams.as_mut_ptr().add(slot_idx as usize)).state = SlotState::WsActive;
    log(s, b"[http] websocket upgraded (h2)");
    if fan_out {
        super::session::on_ws_open(s);
    }
}

/// Take as many whole RFC 6455 frames as possible from what the tunnel holds:
/// echoed here on a plain tunnel, handed across the seam on a fan-out one.
///
/// True when a whole frame has to wait: the seam refused it (the session is
/// held, and the frame is put back masked), or it has an answer, and `send_buf`
/// or the client's window has no room for it.
unsafe fn read_tunnel(s: &mut HttpState) -> bool {
    let idx = slot_for_id(s, cur_h2(s).ws_stream_id);
    if idx < 0 {
        return false;
    }
    let fan_out = super::cur_ws_fan_out(s) != 0;
    let mut at = 0;
    let waits = loop {
        let st = &*cur_h2(s).streams.as_ptr().add(idx as usize);
        let held = st.rx_len as usize - at;
        if held == 0 {
            break false;
        }
        let p = st.rx_buf.add(at);
        let frame = match ws::parse_frame(p, held) {
            Ok(Some(f)) => f,
            Ok(None) => break false,
            Err(()) => {
                queue_ws_close(s, ws::CLOSE_PROTOCOL_ERROR);
                return false;
            }
        };
        // RFC 6455 §5.3 / RFC 8441 §5.1: client-to-server frames are masked.
        if !frame.masked {
            queue_ws_close(s, ws::CLOSE_PROTOCOL_ERROR);
            return false;
        }
        // Longer than the client has window for, it could never be whole here.
        if frame.total() > STREAM_RECV_WINDOW as usize {
            queue_ws_close(s, ws::CLOSE_MESSAGE_TOO_BIG);
            return false;
        }
        if frame.total() > held {
            break false;
        }
        let payload = p.add(usize::from(frame.header_len));
        let len = frame.payload_len as usize;
        let data = matches!(
            frame.opcode,
            ws::OP_TEXT | ws::OP_BINARY | ws::OP_CONTINUATION
        );
        let answered = frame.opcode != ws::OP_PONG && !(data && fan_out);
        if answered && !tunnel_can_send(s) {
            break true;
        }
        ws::unmask(payload, frame.payload_len, &frame.mask_key);
        match frame.opcode {
            ws::OP_CLOSE => {
                queue_ws_frame(s, ws::OP_CLOSE, true, payload, len, true);
                end_tunnel(s);
                return false;
            }
            ws::OP_PING => queue_ws_frame(s, ws::OP_PONG, true, payload, len, false),
            ws::OP_PONG => {}
            // Across the seam, exactly as an h1 upgrade's frames go. A refused
            // one stays here to be offered again; the mask goes back on because
            // the retry unmasks it again.
            _ if fan_out => {
                if !super::ws::ws_emit_fanout_frame(
                    s,
                    frame.opcode,
                    u8::from(frame.fin),
                    payload,
                    len,
                ) {
                    ws::unmask(payload, frame.payload_len, &frame.mask_key);
                    break true;
                }
            }
            _ => {
                if !super::ws::ws_queue_envelope_on_active(s, frame.opcode, frame.fin, payload, len)
                {
                    ws::unmask(payload, frame.payload_len, &frame.mask_key);
                    break true;
                }
            }
        }
        at += frame.total();
    };
    if at > 0 {
        rx_taken(s, idx as usize, at);
        super::mark_progress(s);
    }
    waits
}

/// The payload one RFC 6455 frame on the tunnel may have by the client's
/// windows. When that is none, the tunnel waits for the client from here on.
pub(crate) unsafe fn tunnel_room(s: &mut HttpState) -> usize {
    let idx = slot_for_id(s, cur_h2(s).ws_stream_id);
    if idx < 0 {
        return 0;
    }
    let room =
        stream_window(cur_h2(s), idx as usize).saturating_sub(super::ws::WS_FRAG_HDR_RESERVE);
    if room == 0 {
        wait_for_window(s, idx);
    }
    room
}

/// Whether the tunnel can send a control frame, or begin a message.
unsafe fn tunnel_can_send(s: &mut HttpState) -> bool {
    const CONTROL_MAX: usize = 125;
    cur_send_len(s) == 0 && cur_slot(s).is_some_and(|c| c.ws_frag_buf.is_null()) && {
        let room = tunnel_room(s);
        if room != 0 && room < CONTROL_MAX {
            let idx = slot_for_id(s, cur_h2(s).ws_stream_id);
            wait_for_window(s, idx);
        }
        room >= CONTROL_MAX
    }
}

/// Fill the empty `send_buf` with one RFC 6455 frame, in a DATA frame on the
/// tunnel's stream. `end_stream`, set on a CLOSE, ends that stream.
///
/// The caller has seen to it that the client's windows have room for it
/// ([`tunnel_room`]).
pub(crate) unsafe fn queue_ws_frame(
    s: &mut HttpState,
    opcode: u8,
    fin: bool,
    payload: *const u8,
    payload_len: usize,
    end_stream: bool,
) {
    let stream_id = cur_h2(s).ws_stream_id;
    let buf = cur_send_buf_mut_ptr(s);
    let dst = buf.add(h2w::FRAME_HEADER_LEN);
    let dst_cap = SEND_BUF_SIZE - h2w::FRAME_HEADER_LEN;
    let written = ws::write_frame(dst, dst_cap, fin, opcode, payload, payload_len);
    h2w::write_data_frame_header(buf, written, stream_id, end_stream);
    if let Some(cur) = cur_slot_mut(s) {
        cur.send_len = (h2w::FRAME_HEADER_LEN + written) as u16;
        cur.send_offset = 0;
    }
    let idx = slot_for_id(s, stream_id);
    take_window(s, idx, written);
}

/// End the tunnel with a CLOSE. A client with no window for one has its stream
/// reset, which is a TCP connection's reset to it (RFC 8441 §5).
pub(crate) unsafe fn queue_ws_close(s: &mut HttpState, code: u16) {
    let payload = [(code >> 8) as u8, (code & 0xFF) as u8];
    if tunnel_room(s) >= payload.len() {
        queue_ws_frame(s, ws::OP_CLOSE, true, payload.as_ptr(), payload.len(), true);
    } else {
        queue_rst(s, cur_h2(s).ws_stream_id, h2w::ERR_CANCEL);
    }
    end_tunnel(s);
}

/// The tunnel is over (a CLOSE either way, or a reset): release its stream,
/// the message it was part-way through sending and, on an anchored instance,
/// the session it was. The connection itself stays, and may carry another.
unsafe fn end_tunnel(s: &mut HttpState) {
    super::ws::ws_drop_fragments(s);
    let ws_idx = slot_for_id(s, cur_h2(s).ws_stream_id);
    if ws_idx >= 0 {
        free_slot(s, ws_idx);
    }
    cur_h2_mut(s).ws_active = 0;
    cur_h2_mut(s).ws_stream_id = 0;
    if super::cur_ws_fan_out(s) != 0 {
        super::session::on_ws_end(s);
        if let Some(cur) = cur_slot_mut(s) {
            cur.ws_fan_out = 0;
        }
    }
}

// ── Request dispatch ──────────────────────────────────────────────────────

/// Pick the next Pending slot that can be dispatched and arm it for
/// emission. Multiple Sending slots interleave — the only constraint
/// is the `file_owner` mutex for handlers that touch `file_chan` /
/// the body cache. Called after HEADERS / DATA arrival and after each
/// body completes.
unsafe fn try_dispatch_pending(s: &mut HttpState) {
    // Bounded by the stream table: each pass either advances a slot out of
    // Pending or returns. The explicit cap is defence in depth — this loop runs
    // inside `module_step`, and a module_step that does not return is not a hung
    // task on a device with no allocator and no unwinding, it is the device.
    // Slots already tried this pass that stayed Pending: an application
    // stream waiting for the rest of its body must not hold back the streams
    // behind it.
    let mut tried = 0u32;
    for _ in 0..MAX_STREAMS {
        let mut chosen: i8 = -1;
        let mut i = 0u8;
        while (i as usize) < MAX_STREAMS {
            let slot = &*cur_h2(s).streams.as_ptr().add(i as usize);
            if slot.state == SlotState::Pending && tried & (1 << i) == 0 {
                if needs_exclusive_for_request(s, i as i8) && cur_h2(s).file_owner != -1 {
                    // file_chan is busy with another stream; defer
                    // until the current owner finishes.
                    i += 1;
                    continue;
                }
                chosen = i as i8;
                break;
            }
            i += 1;
        }
        if chosen < 0 {
            return;
        }
        dispatch_request(s, chosen);
        // dispatch_request may have queued send_buf (404/501 single
        // frames), in which case we should bail and let the flush
        // happen.
        if cur_send_len(s) > 0 {
            return;
        }
        // A dispatch that left the slot Pending made NO progress: the resource
        // it needs is unavailable this tick. Re-picking it is not a retry, it
        // is the same call with the same inputs and the same outcome — and
        // picking the lowest-indexed Pending slot again would choose it forever
        // without ever returning from `module_step`.
        //
        // The reachable cases are HANDLER_APP: `request_out` may be full, or
        // the stream may be waiting for the rest of a body that will ride in
        // its HEAD. Two concurrent streams to an application route is not an
        // edge case; it is what HTTP/2 is for.
        //
        // Leaving it Pending is right, and so is retrying it NEXT TICK. It is
        // marked tried so this pass moves on to the streams behind it.
        let still_pending =
            (*cur_h2(s).streams.as_ptr().add(chosen as usize)).state == SlotState::Pending;
        if still_pending {
            tried |= 1 << chosen;
        }
        // Else loop and try to dispatch more inline streams.
    }
}

/// Returns true if the slot's request will need exclusive access to
/// `file_chan` / the body cache. Only one such slot can be in
/// Sending or Fetching state at a time.
///
/// Calls the same `match_route_path` matcher as `dispatch_request`
/// (exact match wins, prefix matches require trailing `/` and a
/// strictly longer request, longest prefix wins). A weaker
/// heuristic — say a first-byte-prefix scan — would mis-classify
/// `/files/x` as non-exclusive when a `/` static route is
/// registered first, letting both streams bypass the `file_owner`
/// mutex and race on FLUSH/SELECT.
unsafe fn needs_exclusive_for_request(s: &HttpState, slot_idx: i8) -> bool {
    let slot = &*cur_h2(s).streams.as_ptr().add(slot_idx as usize);
    let plen = slot.req_path_len as usize;
    if plen == 0 {
        return false;
    }
    let matched = super::match_route_path(s, slot.req_path.as_ptr(), plen);
    if matched < 0 {
        return false; // 404; no file/cache work
    }
    let r = &*s.server.routes.as_ptr().add(matched as usize);
    r.handler == HANDLER_FILE
        || ((r.handler == HANDLER_STATIC || r.handler == HANDLER_TEMPLATE) && r.source_index >= 0)
}

unsafe fn dispatch_request(s: &mut HttpState, slot_idx: i8) {
    let stream_id = (*cur_h2(s).streams.as_ptr().add(slot_idx as usize)).id;
    let plen = (*cur_h2(s).streams.as_ptr().add(slot_idx as usize)).req_path_len as usize;

    // Copy the slot's request path into the active conn slot's req_path
    // scratch — the route matcher and file-index parser both read from
    // there.
    let stream_ptr = cur_h2(s).streams.as_ptr().add(slot_idx as usize);
    if let Some(cur) = super::cur_slot_mut(s) {
        cur.req_path_len = plen as u16;
        let mut i = 0;
        while i < plen {
            cur.req_path[i] = (*stream_ptr).req_path[i];
            i += 1;
        }
    }

    let matched = stream_route(s, slot_idx);
    if matched < 0 {
        emit_response(s, stream_id, b"404", b"text/plain", b"Not Found\n");
        free_slot(s, slot_idx);
        return;
    }
    let route = &*s.server.routes.as_ptr().add(matched as usize);
    let handler_kind = route.handler;
    let src_idx = route.source_index;
    // Only an application route sees the target past `req_path`; every
    // other handler reads `req_path`, and serving a clipped path would
    // answer for a different resource.
    let target_len = (*cur_h2(s).streams.as_ptr().add(slot_idx as usize)).target_len as usize;
    #[cfg(feature = "app")]
    let is_app = handler_kind == HANDLER_APP;
    #[cfg(not(feature = "app"))]
    let is_app = false;
    if !is_app && target_len > MAX_PATH {
        emit_response(s, stream_id, b"414", b"text/plain", b"URI Too Long\n");
        free_slot(s, slot_idx);
        return;
    }
    // The captured fields are the application's alone.
    if !is_app {
        let sys = s.syscalls;
        let slot = &mut *cur_h2_mut(s).streams.as_mut_ptr().add(slot_idx as usize);
        if !slot.hdr_buf.is_null() {
            super::heap_free(&*sys, slot.hdr_buf);
            slot.hdr_buf = core::ptr::null_mut();
        }
    }
    if let Some(cur) = super::cur_slot_mut(s) {
        cur.matched_route = matched;
        cur.tmpl_pos = 0;
    }

    match handler_kind {
        HANDLER_STATIC => {
            if src_idx >= 0 {
                begin_cached_response(s, slot_idx, HANDLER_STATIC);
            } else {
                arm_slot_for_emission(s, slot_idx, HANDLER_STATIC, -1, matched);
            }
        }
        HANDLER_TEMPLATE => {
            if src_idx >= 0 {
                begin_cached_response(s, slot_idx, HANDLER_TEMPLATE);
            } else {
                arm_slot_for_emission(s, slot_idx, HANDLER_TEMPLATE, -1, matched);
            }
        }
        HANDLER_FILE => begin_file_response(s, slot_idx, matched),
        #[cfg(feature = "app")]
        HANDLER_APP => match emit_app_request(s, slot_idx) {
            super::app::Emit::Sent => {}
            // Ring momentarily full, or aborts waiting ahead of it: leave the
            // stream Pending so the next dispatch pass retries it.
            super::app::Emit::Full | super::app::Emit::Waiting => {
                let slot = &mut *cur_h2_mut(s).streams.as_mut_ptr().add(slot_idx as usize);
                slot.state = SlotState::Pending;
            }
            // h2 holds a request body itself and bounds it as DATA arrives;
            // these come from the h1 body reader alone.
            super::app::Emit::BodyTooLarge | super::app::Emit::BodyBad => {
                refuse_stream(s, slot_idx, b"400", b"Bad Request\n");
            }
            super::app::Emit::TooLarge => {
                refuse_stream(s, slot_idx, b"431", b"Request Header Fields Too Large\n");
            }
            super::app::Emit::Unwired => {
                refuse_stream(
                    s,
                    slot_idx,
                    b"503",
                    b"No application wired to request_out\n",
                );
            }
        },
        HANDLER_GRPC => {
            // Canned unary response, NOT an echo. `handle_data` discards
            // request bodies for non-WS streams, so mirroring the caller's
            // message would need per-stream body buffering — a change to the
            // shared `streams[MAX_STREAMS]` state. A load route does not need
            // it: what a gRPC load probe measures is completed RPCs per second,
            // and grpcbin's simplest endpoint is a fixed reply too. An echoing
            // variant is a separate feature, not a bigger constant.
            //
            // The reply is one Length-Prefixed Message: [compressed:0]
            // [len:4 BE][payload]. Five bytes of prefix plus a 4-byte body, so
            // a client that mis-reads the prefix gets a length mismatch rather
            // than a plausible-but-wrong decode.
            const GRPC_REPLY: &[u8] = &[0x00, 0x00, 0x00, 0x00, 0x04, 0x0A, 0x02, b'h', b'i'];
            if stream_window(cur_h2(s), slot_idx as usize) < GRPC_REPLY.len() {
                wait_for_window(s, slot_idx);
                return;
            }
            emit_grpc_response(s, stream_id, GRPC_REPLY, 0);
            take_window(s, slot_idx, GRPC_REPLY.len());
            free_slot(s, slot_idx);
        }
        _ => {
            emit_response(
                s,
                stream_id,
                b"501",
                b"text/plain",
                b"handler unsupported on h2\n",
            );
            free_slot(s, slot_idx);
        }
    }
}

// ── Application exchanges ─────────────────────────────────────────────────
//
// An application stream is an exchange from its HEADERS onward (`SlotState::
// App`): its body moves to the application on credit as DATA arrives, and the
// application's records are framed onto the stream within the peer's flow
// control as `send_buf` frees. The shared pieces are `super::app`'s.

/// The exchange id of stream `idx` on the current connection, while its
/// exchange is open.
#[cfg(feature = "app")]
unsafe fn app_id(s: &HttpState, idx: usize) -> super::app::AppId {
    let conn = super::cur_slot(s)
        .map(|c| c.conn_id.max(0) as u32)
        .unwrap_or(0);
    super::app::AppId {
        origin: super::app::app_origin::TCP,
        conn,
        stream: (*cur_h2(s).streams.as_ptr().add(idx)).app.stream,
    }
}

/// Send stream `idx`'s HEAD, opening its exchange.
///
/// A body that has arrived whole and fits the record rides inline; one still
/// arriving that may fit is waited for. A client waiting for `100 Continue`, a
/// tunnel, or a body past the record streams after the HEAD on credit.
#[cfg(feature = "app")]
unsafe fn emit_app_request(s: &mut HttpState, idx: i8) -> super::app::Emit {
    let slot = &*cur_h2(s).streams.as_ptr().add(idx as usize);
    if slot.hdr_buf.is_null() || slot.hdr_over != 0 {
        return super::app::Emit::TooLarge;
    }
    let conn_id = super::cur_slot(s)
        .map(|c| c.conn_id.max(0) as u16)
        .unwrap_or(0);
    let target = core::slice::from_raw_parts(slot.hdr_buf, slot.target_len as usize);
    let headers =
        core::slice::from_raw_parts(slot.hdr_buf.add(H2_HDR_AT_OR_ZERO), slot.hdr_len as usize);
    let peer: &[u8] = match super::peers::current(s) {
        Some(p) => core::slice::from_raw_parts(p.as_ptr(), p.len()),
        None => &[],
    };
    let held = slot.rx_len as usize;
    // The rest of a body is waited for only while the client may send it. Its
    // windows are not refilled before the body leaves, and every other stream
    // takes from the connection's.
    let window = cur_h2(s).recv_window.min(slot.recv_window).max(0) as u64;
    let declared = super::app::declared_request_length(headers)
        .filter(|n| n.saturating_sub(held as u64) <= window);
    let plan = super::app::plan_buffered(
        held,
        slot.end_stream_in != 0,
        declared,
        super::app::inline_room(s, target, headers, peer),
        slot.method_kind == super::super::wire::method::CONNECT
            || super::app::wants_continue(headers),
    );
    if plan == super::app::BodyPlan::Wait {
        return super::app::Emit::Waiting;
    }
    let body: &[u8] = if plan == super::app::BodyPlan::Inline {
        core::slice::from_raw_parts(slot.rx_buf, held)
    } else {
        &[]
    };
    let stream = s.server.app_gen_next;
    let id = super::app::AppId {
        origin: super::app::app_origin::TCP,
        conn: u32::from(conn_id),
        stream,
    };
    let head = super::app::AppRequest {
        id: id.exchange_id(),
        flags: if plan == super::app::BodyPlan::Stream {
            super::super::exchange::flag::MORE
        } else {
            0
        },
        method: slot.method_kind,
        opens: 0,
        route: super::app::route::APP,
        target,
        headers,
        peer,
        resp_credit: super::app::RESP_WINDOW,
        body,
    };
    let r = super::app::emit_head(s, &head);
    if r == super::app::Emit::Sent {
        s.server.app_gen_next = stream.wrapping_add(1);
        let now = s.server.now_ms;
        if plan == super::app::BodyPlan::Inline {
            // The body left in the HEAD: what the stream window held for it
            // is refilled as for any body bytes that leave.
            rx_taken(s, idx as usize, held);
            super::mark_progress(s);
        }
        let slot = &mut *cur_h2_mut(s).streams.as_mut_ptr().add(idx as usize);
        slot.app = super::app::opened(stream, now, plan == super::app::BodyPlan::Stream, false);
        slot.state = SlotState::App;
    }
    r
}

/// Answer for every application stream on the connection in slot
/// `conn_idx` whose response has not completed: the application lost what
/// backs it, and nothing it was sending will arrive.
#[cfg(feature = "app")]
pub(crate) unsafe fn fail_app_streams(s: &mut HttpState, conn_idx: usize) {
    let saved = s.server.cur_slot;
    s.server.cur_slot = conn_idx as i32;
    let mut i = 0;
    while i < MAX_STREAMS {
        let st = &*cur_h2(s).streams.as_ptr().add(i);
        if st.state == SlotState::App && st.app.open() && !st.app.is(super::app::ex::RESP_DONE) {
            fail_app_stream(s, i as i8, None);
        }
        i += 1;
    }
    s.server.cur_slot = saved;
}

/// Hand a record from the application to the stream it names on the
/// connection in slot `conn_idx`.
#[cfg(feature = "app")]
pub(crate) unsafe fn app_record(
    s: &mut HttpState,
    conn_idx: usize,
    id: &super::app::AppId,
    raw: &[u8],
) {
    let saved = s.server.cur_slot;
    s.server.cur_slot = conn_idx as i32;
    let named = cur_h2(s).streams.iter().position(|slot| {
        slot.state == SlotState::App && slot.app.open() && slot.app.stream == id.stream
    });
    let Some(idx) = named.map(|i| i as i8) else {
        s.server.app_records_stale = s.server.app_records_stale.wrapping_add(1);
        s.server.cur_slot = saved;
        return;
    };
    let slot = &mut *cur_h2_mut(s).streams.as_mut_ptr().add(idx as usize);
    let mut x = slot.app;
    let mut q = core::ptr::read(&slot.app_queue);
    let outcome = super::app::admit(s, &mut x, &mut q, raw);
    let slot = &mut *cur_h2_mut(s).streams.as_mut_ptr().add(idx as usize);
    slot.app = x;
    core::ptr::write(&mut slot.app_queue, q);
    match outcome {
        super::app::Admit::Abort => fail_app_stream(s, idx, None),
        super::app::Admit::Violation => {
            s.server.app_violations = s.server.app_violations.wrapping_add(1);
            fail_app_stream(s, idx, Some(super::super::exchange::abort::CREDIT_OVERRUN));
        }
        _ => {}
    }
    s.server.cur_slot = saved;
}

/// The application cannot finish stream `idx`. Before any of the response
/// went out the server answers 502 for it when `send_buf` allows, and resets
/// the stream otherwise; after, the stream is reset, which the peer sees as
/// the incomplete response it is.
#[cfg(feature = "app")]
unsafe fn fail_app_stream(s: &mut HttpState, idx: i8, reason: Option<u8>) {
    let id = app_id(s, idx as usize);
    if let Some(r) = reason {
        super::app::abort(s, id, r);
    }
    let started = (*cur_h2(s).streams.as_ptr().add(idx as usize)).headers_sent != 0;
    if !started && cur_send_len(s) == 0 {
        refuse_stream(s, idx, b"502", b"Bad Gateway\n");
    } else {
        reset_stream(s, idx, h2w::ERR_INTERNAL_ERROR);
    }
}

/// Answer stream `idx` with `status` and end it. A request body still
/// arriving is cut off with RST_STREAM(NO_ERROR), which tells the peer the
/// response is complete and the rest of its upload is not wanted (RFC 9113
/// §8.1).
unsafe fn refuse_stream(s: &mut HttpState, idx: i8, status: &[u8], body: &[u8]) {
    let stream_id = (*cur_h2(s).streams.as_ptr().add(idx as usize)).id;
    let body_open = (*cur_h2(s).streams.as_ptr().add(idx as usize)).end_stream_in == 0;
    emit_response(s, stream_id, status, b"text/plain", body);
    if body_open {
        queue_rst(s, stream_id, h2w::ERR_NO_ERROR);
    }
    free_slot(s, idx);
}

/// Queue RST_STREAM behind whatever `send_buf` holds. With no room there, the
/// stream owes it, and keeps its slot until it has gone ([`free_slot`]): a
/// client that is not told waits for the rest of an answer that nobody is
/// sending.
unsafe fn queue_rst(s: &mut HttpState, stream_id: u32, code: u32) {
    let at = cur_send_len(s) as usize;
    if at + h2w::RST_STREAM_LEN <= SEND_BUF_SIZE {
        let n = h2w::write_rst_stream(cur_send_buf_mut_ptr(s).add(at), stream_id, code);
        if let Some(cur) = cur_slot_mut(s) {
            cur.send_len = (at + n) as u16;
        }
        return;
    }
    let idx = slot_for_id(s, stream_id);
    if idx >= 0 {
        (*cur_h2_mut(s).streams.as_mut_ptr().add(idx as usize)).reset_owed = code as u8 + 1;
    }
}

/// Reset stream `idx` with `code` and free it.
unsafe fn reset_stream(s: &mut HttpState, idx: i8, code: u32) {
    let stream_id = (*cur_h2(s).streams.as_ptr().add(idx as usize)).id;
    queue_rst(s, stream_id, code);
    free_slot(s, idx);
}

/// A request body passed its route's ceiling on stream `idx`.
unsafe fn refuse_body(s: &mut HttpState, idx: i8) {
    #[cfg(feature = "app")]
    {
        let slot = &*cur_h2(s).streams.as_ptr().add(idx as usize);
        if slot.state == SlotState::App && slot.app.open() {
            let id = app_id(s, idx as usize);
            super::app::abort(s, id, super::super::exchange::abort::TOO_LARGE);
            if slot.headers_sent != 0 {
                reset_stream(s, idx, h2w::ERR_CANCEL);
                return;
            }
        }
    }
    refuse_stream(s, idx, b"413", b"Content Too Large\n");
}

/// Reset an application stream with `code`, telling the application.
unsafe fn reset_app_stream(s: &mut HttpState, idx: i8, code: u32) {
    #[cfg(feature = "app")]
    {
        let slot = &*cur_h2(s).streams.as_ptr().add(idx as usize);
        if slot.state == SlotState::App && slot.app.open() {
            let id = app_id(s, idx as usize);
            super::app::abort(s, id, super::super::exchange::abort::MALFORMED);
        }
    }
    reset_stream(s, idx, code);
}

/// The connection in slot `conn_idx` is being released: every exchange still
/// open on it is aborted.
#[cfg(feature = "app")]
pub(crate) unsafe fn on_conn_release(s: &mut HttpState, conn_idx: usize) {
    let conn = &*s.server.slots.as_ptr().add(conn_idx);
    if conn.h2.is_null() {
        return;
    }
    let reason = if conn.peer_closed != 0 {
        super::super::exchange::abort::PEER_GONE
    } else if s.server.draining != 0 {
        super::super::exchange::abort::DRAINING
    } else {
        super::super::exchange::abort::UNDELIVERABLE
    };
    let conn_id = conn.conn_id.max(0) as u32;
    let h2 = &*conn.h2;
    let mut i = 0;
    while i < MAX_STREAMS {
        let st = &h2.streams[i];
        if st.state == SlotState::App && st.app.open() && !st.app.finished() {
            let id = super::app::AppId {
                origin: super::app::app_origin::TCP,
                conn: conn_id,
                stream: st.app.stream,
            };
            super::app::abort(s, id, reason);
        }
        i += 1;
    }
    // The queues and receive buffers go with the connection's heap state.
    let sys = s.syscalls;
    let h2 = &mut *(*s.server.slots.as_mut_ptr().add(conn_idx)).h2;
    let mut i = 0;
    while i < MAX_STREAMS {
        let st = &mut h2.streams[i];
        st.app_queue.release(&*sys);
        if !st.rx_buf.is_null() {
            super::heap_free(&*sys, st.rx_buf);
            st.rx_buf = core::ptr::null_mut();
        }
        if !st.hdr_buf.is_null() {
            super::heap_free(&*sys, st.hdr_buf);
            st.hdr_buf = core::ptr::null_mut();
        }
        i += 1;
    }
}

/// Drive every application stream on the connection: request bodies to the
/// application on credit, and progress deadlines. True when a stream was ended
/// for its deadline, whose answer fills `send_buf`. The application's
/// responses go out in `send_next`.
#[cfg(feature = "app")]
unsafe fn pump_app_streams(s: &mut HttpState) -> bool {
    let mut i = 0;
    while i < MAX_STREAMS {
        while forward_rx(s, i) {}
        // Credit that `request_out` had no room for when it was due.
        let st = &*cur_h2(s).streams.as_ptr().add(i);
        if st.state == SlotState::App && st.app.resp_owed != 0 {
            let (id, mut x) = (app_id(s, i), st.app);
            super::app::grant(s, &id, &mut x, st.app_queue.is_empty());
            (*cur_h2_mut(s).streams.as_mut_ptr().add(i)).app = x;
        }
        i += 1;
    }
    rearm_refills(s);
    // Deadlines: the application holds the turn and has let it lapse.
    let now = s.server.now_ms;
    let mut i = 0;
    while i < MAX_STREAMS {
        let st = &*cur_h2(s).streams.as_ptr().add(i);
        if st.state == SlotState::App && st.app.deadline_ms != 0 {
            super::super::wake_by(s, st.app.deadline_ms);
        }
        if st.state == SlotState::App && st.app.deadline_ms != 0 && now >= st.app.deadline_ms {
            s.server.app_timeouts = s.server.app_timeouts.wrapping_add(1);
            let id = app_id(s, i);
            super::app::abort(s, id, super::super::exchange::abort::STALLED);
            if st.headers_sent == 0 {
                refuse_stream(s, i as i8, b"504", b"Gateway Timeout\n");
            } else {
                reset_stream(s, i as i8, h2w::ERR_CANCEL);
            }
            // One per pass: the answer fills `send_buf`.
            return true;
        }
        i += 1;
    }
    false
}

/// Forward held request-body bytes of stream `i` the application has credit
/// for, one record. True when a record went out. None does once the application
/// has ended its answer: the exchange is over for it.
#[cfg(feature = "app")]
unsafe fn forward_rx(s: &mut HttpState, i: usize) -> bool {
    let st = &*cur_h2(s).streams.as_ptr().add(i);
    if st.state != SlotState::App
        || !st.app.open()
        || st.app.is(super::app::ex::REQ_DONE)
        || st.app.is(super::app::ex::RESP_DONE)
    {
        return false;
    }
    let n = (st.rx_len as usize)
        .min(st.app.req_credit as usize)
        .min(super::app::body_max(s));
    let last = st.end_stream_in != 0 && n == st.rx_len as usize;
    if n == 0 && !last {
        return false;
    }
    let id = app_id(s, i);
    let mut rec = [0u8; super::super::exchange::RECORD_MAX];
    let at = super::super::exchange::HDR;
    if n > 0 {
        core::ptr::copy_nonoverlapping(st.rx_buf, rec.as_mut_ptr().add(at), n);
    }
    if !super::app::emit_body(s, &id, &mut rec, n, last) {
        return false;
    }
    rx_taken(s, i, n);
    let st = &mut *cur_h2_mut(s).streams.as_mut_ptr().add(i);
    st.app.req_credit -= n as u32;
    if last {
        st.app.state |= super::app::ex::REQ_DONE;
    }
    super::mark_progress(s);
    true
}

/// Frame what stream `i`'s queue holds into the empty `send_buf`: its HEADERS
/// when next, then DATA within the connection's and the stream's send
/// windows. True when anything was framed or the stream ended.
#[cfg(feature = "app")]
unsafe fn compose_app_frames(s: &mut HttpState, i: usize) -> bool {
    let id = app_id(s, i);
    let st: *mut StreamSlot = cur_h2_mut(s).streams.as_mut_ptr().add(i);
    let buf = cur_send_buf_mut_ptr(s);
    let mut used = 0usize;
    let mut framed = false;
    while let Some(rec) = (*st).app_queue.front() {
        let (body, is_head) = super::app::record_body(rec);
        let ends = super::app::record_ends(rec);
        let verb = (*st).method_kind;
        if is_head && !(*st).app_queue.front_head_done() {
            let Some(super::super::exchange::Record::Head(h)) = super::app::parse_response(rec)
            else {
                break;
            };
            let carries =
                super::app::status_allows_body(super::super::exchange_http::status_of(&h), verb);
            (*st).resp_carries = carries as u8;
            let end_here = ends && (!carries || body.is_empty());
            let Some(n) =
                app_headers_frame(buf.add(used), SEND_BUF_SIZE - used, (*st).id, &h, end_here)
            else {
                // A head that cannot be framed in one buffer, or not as it
                // stands: nothing went out, so the server answers for the
                // application.
                s.server.app_violations = s.server.app_violations.wrapping_add(1);
                if let Some(cur) = cur_slot_mut(s) {
                    cur.send_len = used as u16;
                    cur.send_offset = 0;
                }
                fail_app_stream(
                    s,
                    i as i8,
                    Some(super::super::exchange::abort::UNDELIVERABLE),
                );
                return true;
            };
            used += n;
            framed = true;
            (*st).headers_sent = 1;
            (*st).app_queue.take_front_head();
            if end_here {
                (*st).app_queue.pop(&*s.syscalls);
                finish_app_stream(s, i, used);
                return true;
            }
        }
        let taken = (*st).app_queue.front_taken();
        let rest = &body[taken.min(body.len())..];
        let n = if (*st).resp_carries != 0 {
            let window = stream_window(cur_h2(s), i);
            let room = SEND_BUF_SIZE.saturating_sub(used + h2w::FRAME_HEADER_LEN);
            if window == 0 && !rest.is_empty() {
                wait_for_window(s, i as i8);
            }
            rest.len().min(window).min(room)
        } else {
            rest.len()
        };
        let whole = n == rest.len();
        let end_here = whole && ends;
        if (*st).resp_carries != 0 && (n > 0 || end_here) {
            if used + h2w::FRAME_HEADER_LEN + n > SEND_BUF_SIZE {
                break;
            }
            h2w::write_data_frame_header(buf.add(used), n, (*st).id, end_here);
            if n > 0 {
                core::ptr::copy_nonoverlapping(
                    rest.as_ptr(),
                    buf.add(used + h2w::FRAME_HEADER_LEN),
                    n,
                );
            }
            used += h2w::FRAME_HEADER_LEN + n;
            if n > 0 {
                take_window(s, i as i8, n);
            }
            framed = true;
        } else if (*st).resp_carries == 0 && end_here && (*st).headers_sent != 0 {
            // A bodiless response that streamed its head with MORE ends with
            // an empty DATA frame carrying END_STREAM.
            if used + h2w::FRAME_HEADER_LEN > SEND_BUF_SIZE {
                break;
            }
            h2w::write_data_frame_header(buf.add(used), 0, (*st).id, true);
            used += h2w::FRAME_HEADER_LEN;
            framed = true;
        }
        (*st).app_queue.take_front_body(n);
        if whole {
            (*st).app_queue.pop(&*s.syscalls);
        }
        let empty = (*st).app_queue.is_empty();
        let mut x = (*st).app;
        super::app::note_delivered(s, &id, &mut x, n, empty);
        (*st).app = x;
        if end_here {
            finish_app_stream(s, i, used);
            return true;
        }
        if !whole {
            break;
        }
    }
    if let Some(cur) = cur_slot_mut(s) {
        cur.send_len = used as u16;
        cur.send_offset = 0;
    }
    framed
}

/// Stream `i`'s response has gone out whole (its END_STREAM is in `send_buf`
/// up to `used`). A request body still arriving is cut off with
/// RST_STREAM(NO_ERROR); the stream is freed either way.
#[cfg(feature = "app")]
unsafe fn finish_app_stream(s: &mut HttpState, i: usize, mut used: usize) {
    let st = &*cur_h2(s).streams.as_ptr().add(i);
    if !st.app.is(super::app::ex::REQ_DONE) && used + 13 <= SEND_BUF_SIZE {
        used += h2w::write_rst_stream(cur_send_buf_mut_ptr(s).add(used), st.id, h2w::ERR_NO_ERROR);
    }
    if let Some(cur) = cur_slot_mut(s) {
        cur.send_len = used as u16;
        cur.send_offset = 0;
    }
    free_slot(s, i as i8);
}

/// Frame a response HEAD as one HEADERS frame at `dst`: `:status`,
/// `content-type`, then the application's own meta fields, without the
/// connection-specific ones h2 forbids (RFC 9113 §8.2.2) and the binding's own
/// `:` fields. `None` when it does not fit, or a field cannot go out.
#[cfg(feature = "app")]
unsafe fn app_headers_frame(
    dst: *mut u8,
    cap: usize,
    stream_id: u32,
    h: &super::super::exchange::ResponseHead<'_>,
    end_stream: bool,
) -> Option<usize> {
    use super::super::wire::hpack::encode_header;
    let start = h2w::FRAME_HEADER_LEN;
    if cap <= start || !super::app::fields_sendable(h.meta) {
        return None;
    }
    let mut o = start;
    let code = super::super::exchange_http::status_of(h).min(999);
    let status = [
        b'0' + (code / 100) as u8,
        b'0' + ((code / 10) % 10) as u8,
        b'0' + (code % 10) as u8,
    ];
    let n = encode_header(dst.add(o), cap - o, b":status", &status);
    if n == 0 {
        return None;
    }
    o += n;
    let ct: &[u8] = if h.content_type().is_empty() {
        b"application/octet-stream"
    } else {
        h.content_type()
    };
    let n = encode_header(dst.add(o), cap - o, b"content-type", ct);
    if n == 0 {
        return None;
    }
    o += n;
    for (name, value) in super::super::exchange::meta_fields(h.meta) {
        if name.first() == Some(&b':') {
            continue;
        }
        if matches!(
            name,
            b"connection"
                | b"keep-alive"
                | b"proxy-connection"
                | b"transfer-encoding"
                | b"upgrade"
                | b"te"
                | b"content-type"
        ) {
            continue;
        }
        let n = encode_header(dst.add(o), cap - o, name, value);
        if n == 0 {
            return None;
        }
        o += n;
    }
    h2w::write_headers_frame_header(dst, o - start, stream_id, end_stream, true);
    Some(o)
}

/// Populate slot's render state and mark Sending. The actual HEADERS
/// frame is emitted by `send_next` so multiple slots' HEADERS can
/// interleave on the wire.
unsafe fn arm_slot_for_emission(
    s: &mut HttpState,
    slot_idx: i8,
    handler: u8,
    file_index: i16,
    matched_route: i8,
) {
    let slot = &mut *cur_h2_mut(s).streams.as_mut_ptr().add(slot_idx as usize);
    slot.body_handler = handler;
    slot.matched_route = matched_route;
    slot.file_index = file_index;
    slot.tmpl_pos = 0;
    slot.headers_sent = 0;
    slot.state = SlotState::Sending;
}

/// Record whether stream `slot_idx` was given a reference on its route's
/// cached body. The matching [`release_cached`] is `free_slot`'s.
unsafe fn note_cached(s: &mut HttpState, slot_idx: i8, retained: bool) {
    let slot = &mut *cur_h2_mut(s).streams.as_mut_ptr().add(slot_idx as usize);
    slot.cache_retained = u8::from(retained);
}

/// Try the body cache; on hit, arm for emission. On miss, mark the
/// slot `Fetching` and claim `file_owner`: `drive_cache_fetch` goes on with
/// it each pass until the cache is filled, without blocking the other
/// streams.
unsafe fn begin_cached_response(s: &mut HttpState, slot_idx: i8, handler: u8) {
    use super::cache::{cache_try_or_fetch, CacheLookup};
    use super::cur_matched_route;
    let matched = cur_matched_route(s);
    match cache_try_or_fetch(s, matched) {
        found @ (CacheLookup::Hit | CacheLookup::NoSource) => {
            arm_slot_for_emission(s, slot_idx, handler, -1, matched);
            note_cached(s, slot_idx, found == CacheLookup::Hit);
        }
        CacheLookup::Failed => source_failed(s, slot_idx),
        CacheLookup::Pending | CacheLookup::Busy => {
            // Pending — fetch issued, drive_cache_fetch will pump
            //   bytes until cache is full.
            // Busy   — another slot owns file_chan. Mark Fetching
            //   anyway; drive_cache_fetch retries cache_try_or_fetch
            //   each tick until the lock frees, then transitions to
            //   Pending and resumes normally.
            let slot = &mut *cur_h2_mut(s).streams.as_mut_ptr().add(slot_idx as usize);
            slot.state = SlotState::Fetching;
            slot.body_handler = handler;
            slot.matched_route = matched;
            slot.file_index = -1;
            slot.tmpl_pos = 0;
            slot.headers_sent = 0;
            cur_h2_mut(s).file_owner = slot_idx;
        }
    }
}

/// Open `file_chan` for the requested index (or list mode) and arm
/// the slot for streaming. Claims `file_owner` for the duration —
/// other HANDLER_FILE / cache slots wait Pending.
unsafe fn begin_file_response(s: &mut HttpState, slot_idx: i8, matched_route: i8) {
    let stream_id = (*cur_h2(s).streams.as_ptr().add(slot_idx as usize)).id;
    let fi = super::body::parse_file_index(s);
    if let Some(cur) = super::cur_slot_mut(s) {
        cur.file_index = fi;
    }

    if fi == -1 {
        if let Some(cur) = super::cur_slot_mut(s) {
            cur.index_pos = 0;
        }
        cur_h2_mut(s).file_owner = slot_idx;
        arm_slot_for_emission(s, slot_idx, HANDLER_FILE, -1, matched_route);
    } else if fi >= 0 {
        if s.server.file_chan < 0 {
            emit_response(s, stream_id, b"404", b"text/plain", b"Not Found\n");
            free_slot(s, slot_idx);
            return;
        }
        // Cross-slot serialisation: take the server-level
        // `file_chan_owner` lock before issuing FLUSH/SELECT.
        // h2 HANDLER_FILE doesn't have a Fetching-style retry
        // state, so on contention we emit 503 — the client can
        // retry. (h2 cache fetch uses `Busy → Fetching` for
        // graceful retry; HANDLER_FILE is a direct fetch and
        // doesn't fit that shape without a deeper rework.)
        if !super::try_acquire_file_chan_external(s) {
            emit_response(
                s,
                stream_id,
                b"503",
                b"text/plain",
                b"Service Unavailable: file channel busy\n",
            );
            free_slot(s, slot_idx);
            return;
        }
        let r = super::file_select(s, fi as u32);
        if r < 0 {
            super::release_file_chan_external(s);
            emit_response(s, stream_id, b"404", b"text/plain", b"Not Found\n");
            free_slot(s, slot_idx);
            return;
        }
        cur_h2_mut(s).file_owner = slot_idx;
        arm_slot_for_emission(s, slot_idx, HANDLER_FILE, fi, matched_route);
    } else {
        emit_response(s, stream_id, b"400", b"text/plain", b"Bad Request\n");
        free_slot(s, slot_idx);
    }
}

/// Answer stream `stream_id` whole: a HEADERS and a DATA frame that ends the
/// stream, both in the empty `send_buf`. `body` is a line that says what the
/// status means. It is left out for a HEAD, and when the client has no window
/// for it: the status is the answer, and does not wait.
unsafe fn emit_response(
    s: &mut HttpState,
    stream_id: u32,
    status: &[u8],
    content_type: &[u8],
    body: &[u8],
) {
    let buf = cur_send_buf_mut_ptr(s);
    let cap = SEND_BUF_SIZE;
    let idx = slot_for_id(s, stream_id);
    let (window, head) = if idx >= 0 {
        let st = &*cur_h2(s).streams.as_ptr().add(idx as usize);
        (
            stream_window(cur_h2(s), idx as usize),
            st.method_kind == method::HEAD,
        )
    } else {
        (0, false)
    };
    let sent: &[u8] = if head || body.len() > window {
        &[]
    } else {
        body
    };
    // What a GET would have got, or what follows.
    let length = if head { body.len() } else { sent.len() };

    // The header block goes at offset 9, leaving room for the frame's header.
    let block_start = h2w::FRAME_HEADER_LEN;
    let mut o = block_start;
    o += super::super::wire::hpack::encode_header(buf.add(o), cap - o, b":status", status);
    o += super::super::wire::hpack::encode_header(
        buf.add(o),
        cap - o,
        b"content-type",
        content_type,
    );
    let mut clen = [0u8; 11];
    let n = super::super::fmt_u32_raw(clen.as_mut_ptr(), length as u32);
    o += super::super::wire::hpack::encode_header(
        buf.add(o),
        cap - o,
        b"content-length",
        core::slice::from_raw_parts(clen.as_ptr(), n),
    );
    h2w::write_headers_frame_header(buf, o - block_start, stream_id, sent.is_empty(), true);
    if !sent.is_empty() {
        h2w::write_data_frame_header(buf.add(o), sent.len(), stream_id, true);
        o += h2w::FRAME_HEADER_LEN;
        core::ptr::copy_nonoverlapping(sent.as_ptr(), buf.add(o), sent.len());
        o += sent.len();
        take_window(s, idx, sent.len());
    }
    if let Some(cur) = cur_slot_mut(s) {
        cur.send_len = o as u16;
        cur.send_offset = 0;
    }
}

/// Emit a complete gRPC unary response: HEADERS, DATA, then TRAILING HEADERS.
///
/// gRPC signals its status in trailers, not in `:status` — an RPC that failed
/// still carries `:status: 200`, and a client that reads only the HTTP status
/// sees success. So the trailing HEADERS frame is not optional decoration, it
/// IS the result, and it is the one thing the rest of this server never emits:
/// every other response puts END_STREAM on its DATA frame and is done.
///
/// Frame sequence (gRPC over HTTP/2, RFC 9113 §8.1 for the trailer rules):
///
/// ```text
///   HEADERS  END_HEADERS              :status 200, content-type application/grpc
///   DATA     (no END_STREAM)          the length-prefixed message
///   HEADERS  END_HEADERS|END_STREAM   grpc-status: <code>
/// ```
///
/// `body` is passed through verbatim — it is the caller's Length-Prefixed
/// Message (`[compressed:1][len:4 BE][message]`), matching the division of
/// labour the client path already documents in `client_h2.rs`: this module
/// owns TRANSPORT of the LPM, never its construction.
unsafe fn emit_grpc_response(s: &mut HttpState, stream_id: u32, body: &[u8], grpc_status: u8) {
    let buf = cur_send_buf_mut_ptr(s);
    let cap = SEND_BUF_SIZE;

    // ── HEADERS (response) ──
    let block_start = h2w::FRAME_HEADER_LEN;
    let mut o = block_start;
    o += super::super::wire::hpack::encode_header(buf.add(o), cap - o, b":status", b"200");
    o += super::super::wire::hpack::encode_header(
        buf.add(o),
        cap - o,
        b"content-type",
        b"application/grpc",
    );
    // No content-length: the message is DATA-framed and the stream is closed by
    // the trailers, exactly as the client path does on the request side.
    let block_len = o - block_start;
    // END_STREAM deliberately FALSE — DATA and trailers still follow.
    h2w::write_headers_frame_header(buf, block_len, stream_id, false, true);

    // ── DATA (the echoed LPM) ──
    let data_hdr_off = o;
    let data_off = data_hdr_off + h2w::FRAME_HEADER_LEN;

    // Trailer block is small and fixed-shape; reserve it before committing to
    // the body so a body that only just fits cannot leave the stream open with
    // no way to close it.
    const TRAILER_RESERVE: usize = 64;
    if data_off + body.len() + h2w::FRAME_HEADER_LEN + TRAILER_RESERVE > cap {
        let n = h2w::write_rst_stream(buf, stream_id, h2w::ERR_INTERNAL_ERROR);
        if let Some(cur) = cur_slot_mut(s) {
            cur.send_len = n as u16;
            cur.send_offset = 0;
        }
        return;
    }

    h2w::write_data_frame_header(buf.add(data_hdr_off), body.len(), stream_id, false);
    if !body.is_empty() {
        core::ptr::copy_nonoverlapping(body.as_ptr(), buf.add(data_off), body.len());
    }
    o = data_off + body.len();

    // ── Trailing HEADERS (grpc-status) ──
    let tr_hdr_off = o;
    let tr_start = tr_hdr_off + h2w::FRAME_HEADER_LEN;
    let mut t = tr_start;
    let mut code = [0u8; 11];
    let cn = super::super::fmt_u32_raw(code.as_mut_ptr(), grpc_status as u32);
    t += super::super::wire::hpack::encode_header(
        buf.add(t),
        cap - t,
        b"grpc-status",
        core::slice::from_raw_parts(code.as_ptr(), cn),
    );
    let tr_len = t - tr_start;
    // END_STREAM lives HERE, on the trailers — this is what closes the RPC.
    h2w::write_headers_frame_header(buf.add(tr_hdr_off), tr_len, stream_id, true, true);

    if let Some(cur) = cur_slot_mut(s) {
        cur.send_len = t as u16;
        cur.send_offset = 0;
    }
}

// ── Connection-level error path ───────────────────────────────────────────

/// True while any stream slot on this connection is still occupied.
unsafe fn any_stream_open(s: &HttpState) -> bool {
    let h2 = cur_h2(s);
    let mut i = 0;
    while i < MAX_STREAMS {
        if h2.streams[i].state != SlotState::Idle {
            return true;
        }
        i += 1;
    }
    false
}

/// Is stream `st`'s next move the PEER's? Only then can it stall. The others
/// wait on this server, its source or the application, and a tunnel with
/// nothing to say waits on nobody.
fn waits_on_peer(st: &StreamSlot) -> bool {
    match st.state {
        SlotState::Idle | SlotState::Fetching | SlotState::Reset => false,
        // The rest of its request.
        SlotState::Open => true,
        // Behind another stream's use of the source; or not taken yet by
        // the application, which has no deadline of its own for that.
        SlotState::Pending => st.app_route != 0 || st.no_window != 0,
        // Window for the bytes there are.
        SlotState::Sending | SlotState::WsActive => st.no_window != 0,
        // The body the application has granted credit for, or window for
        // the response bytes there are.
        #[cfg(feature = "app")]
        SlotState::App => {
            let body_due = st.app.req_credit > 0
                && !st.app.is(super::app::ex::REQ_DONE)
                && !st.app.is(super::app::ex::RESP_DONE)
                && st.rx_len == 0;
            body_due || (!st.app_queue.is_empty() && st.no_window != 0)
        }
        #[cfg(not(feature = "app"))]
        SlotState::App => false,
    }
}

/// The time as [`StreamSlot::waits_ms`] keeps it, never 0: a millisecond off,
/// which [`clock_streams`] allows for.
fn stream_clock(s: &HttpState) -> u32 {
    s.server.now_ms as u32 | 1
}

/// Keep each stream's clock: whether any waits for the client, and one that has
/// for longer than `stall_ms` with nothing from it, or -1.
unsafe fn clock_streams(s: &mut HttpState) -> (bool, i8) {
    let limit = s.server.stall_ms;
    let now = stream_clock(s);
    let mut any = false;
    let mut overdue = -1;
    let mut next = u32::MAX;
    for i in 0..MAX_STREAMS {
        let st = &mut *cur_h2_mut(s).streams.as_mut_ptr().add(i);
        if !waits_on_peer(st) {
            st.waits_ms = 0;
            continue;
        }
        any = true;
        if st.waits_ms == 0 {
            st.waits_ms = now;
        }
        match limit.checked_sub(now.wrapping_sub(st.waits_ms)) {
            None => overdue = i as i8,
            Some(left) => next = next.min(left + 1),
        }
    }
    if limit == 0 {
        return (any, -1);
    }
    if overdue >= 0 && super::lane::may_be_unheard(s) {
        // What it said may be waiting on the lane.
        for st in cur_h2_mut(s)
            .streams
            .iter_mut()
            .filter(|st| st.waits_ms != 0)
        {
            st.waits_ms = now;
        }
        overdue = -1;
        next = limit;
    }
    if next != u32::MAX {
        let at = s.server.now_ms + u64::from(next);
        super::super::wake_by(s, at);
    }
    (any, overdue)
}

/// Stream `idx` has waited too long for the client: end it, and with it what it
/// held.
unsafe fn end_overdue(s: &mut HttpState, idx: i8) {
    super::count_deadline(s, super::DeadlineKind::Stall);
    #[cfg(feature = "app")]
    {
        let st = &*cur_h2(s).streams.as_ptr().add(idx as usize);
        if st.state == SlotState::App && st.app.open() && !st.app.finished() {
            let id = app_id(s, idx as usize);
            super::app::abort(s, id, super::super::exchange::abort::STALLED);
        }
    }
    let st = &*cur_h2(s).streams.as_ptr().add(idx as usize);
    match st.state {
        SlotState::WsActive => {
            queue_rst(s, st.id, h2w::ERR_CANCEL);
            end_tunnel(s);
        }
        _ if st.headers_sent == 0 && st.end_stream_in == 0 => {
            refuse_stream(s, idx, b"408", b"Request Timeout\n");
        }
        _ => reset_stream(s, idx, h2w::ERR_CANCEL),
    }
}

/// Fill the empty `send_buf` with a GOAWAY that names the last stream taken.
unsafe fn write_goaway(s: &mut HttpState, code: u32) {
    let n = h2w::write_goaway(cur_send_buf_mut_ptr(s), cur_h2(s).last_stream_id, code);
    if let Some(cur) = cur_slot_mut(s) {
        cur.send_len = n as u16;
        cur.send_offset = 0;
    }
}

/// Tell the client to go away, and close once that is out.
unsafe fn queue_goaway(s: &mut HttpState, code: u32) {
    write_goaway(s, code);
    cur_h2_mut(s).sub = Sub::Closing;
}

// ── Outbound CMD_SEND ────────────────────────────────────────────────────
//
// The server's own: the per-send cap, the connection's send credit and the
// byte and progress accounting are one path for h1, h2 and the proxy.
use super::net_send;

#[inline(always)]
unsafe fn log(s: &HttpState, msg: &[u8]) {
    dev_log(&*s.syscalls, 3, msg.as_ptr(), msg.len());
}

/// Byte-by-byte slice equality using raw-pointer iteration. Slice
/// indexing in -O builds can be lifted to a memcmp call which the PIC
/// loader can't satisfy; raw-pointer arithmetic stays inline.
#[inline]
unsafe fn bytes_eq(a: &[u8], b: &[u8]) -> bool {
    let n = a.len();
    if n != b.len() {
        return false;
    }
    let ap = a.as_ptr();
    let bp = b.as_ptr();
    let mut i = 0usize;
    while i < n {
        if *ap.add(i) != *bp.add(i) {
            return false;
        }
        i += 1;
    }
    true
}
