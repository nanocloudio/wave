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
//! - `HANDLER_STATIC`, `HANDLER_TEMPLATE` (inline + file-cached), and
//!   `HANDLER_FILE` are streamed via `Sub::SendingBody`. Each tick
//!   advances one slot's emission round-robin via `emit_cursor` so
//!   multiple streams' HEADERS and DATA frames interleave on the wire.
//!   `file_chan` and the body cache are guarded by a single
//!   `file_owner` mutex; only one HANDLER_FILE / cache-fetch slot runs
//!   at a time, while inline streams continue to interleave alongside.
//! - `HANDLER_WEBSOCKET`: extended CONNECT (RFC 8441) is accepted —
//!   the server advertises `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`,
//!   replies `:status = 200`, and from then on tunnels RFC 6455 frames
//!   inside DATA frames in both directions. WS frames may span multiple
//!   DATA frames; payloads accumulate in `H2State.ws_buf` and a drain
//!   loop pops complete frames as they appear. Frames larger than
//!   `WS_BUF_SIZE` close with 1009 (Message Too Big). At most one WS
//!   stream per connection (the buffer is shared).
//! - GET / POST / PUT / PATCH / DELETE / HEAD; request bodies are
//!   discarded (the static / template / file handlers don't read them).
//! - flow control: connection- and stream-level recv windows refilled
//!   via WINDOW_UPDATE when they cross `RECV_WINDOW_THRESHOLD`; DATA
//!   emission caps each chunk by `min(conn_send_window, stream_send_window)`
//!   and honours peer-sent SETTINGS_INITIAL_WINDOW_SIZE adjustments.
//! - no Huffman string compression on either side.
//! - no PUSH (`SETTINGS_ENABLE_PUSH = 0`).
//! - no CONTINUATION; HEADERS frames must carry END_HEADERS.
//! - frames whose declared length exceeds `RECV_BUF_SIZE` are refused
//!   with `GOAWAY(FRAME_SIZE_ERROR)`.

use super::super::connection::{net_proto, NET_BUF_SIZE, NET_CMD_SEND};
#[cfg(feature = "app")]
use super::routes::HANDLER_APP;
use super::routes::{
    HANDLER_FILE, HANDLER_GRPC, HANDLER_STATIC, HANDLER_TEMPLATE, HANDLER_WEBSOCKET,
    HANDLER_WEBSOCKET_ADMIT, HANDLER_WEBSOCKET_FANOUT, HANDLER_WEBSOCKET_SESSION,
};
use super::{
    cur_conn_id, cur_h2, cur_h2_mut, cur_recv_buf_mut_ptr, cur_recv_buf_ptr, cur_recv_len,
    cur_send_buf_mut_ptr, cur_send_buf_ptr, cur_send_len, cur_send_offset, cur_slot, cur_slot_mut,
    MAX_PATH, RECV_BUF_SIZE, SEND_BUF_SIZE,
};
use fluxor_rt::StepReturn;

/// Per-stream WebSocket reassembly buffer. Cross-DATA-frame WS frames
/// land here until a complete RFC 6455 frame can be parsed and echoed.
/// Bound matches the largest WS frame the server is willing to handle;
/// frames that don't fit close with 1009 (Message Too Big).
const WS_BUF_SIZE: usize = 512;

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
/// Initial per-stream recv window, advertised as SETTINGS_INITIAL_WINDOW_SIZE:
/// what one connection's `recv_buf` holds of a frame's payload. A frame is
/// read whole before it is processed, and a peer may send DATA frames up to
/// 16384 bytes, the least SETTINGS_MAX_FRAME_SIZE can say (RFC 9113 §6.5.2),
/// which is more than `recv_buf` holds — such a frame closed the connection
/// with FRAME_SIZE_ERROR, so a request body past ~8 KiB never arrived. A
/// sender may not send DATA past the stream's window (§6.9.1), so a window
/// no larger than the buffer bounds every DATA frame to it.
const STREAM_RECV_WINDOW: i32 = (RECV_BUF_SIZE - h2w::FRAME_HEADER_LEN) as i32;
/// Below this a stream's window is refilled: half of it, as for the
/// connection's.
const STREAM_RECV_THRESHOLD: i32 = STREAM_RECV_WINDOW / 2;
/// Initial conn-level + per-stream send window — RFC 7540 §6.9.2
/// default. Adjusted by peer SETTINGS_INITIAL_WINDOW_SIZE (per-stream)
/// or peer WINDOW_UPDATE deltas.
const SEND_WINDOW_INITIAL: i32 = 65535;
use super::super::route_key;
use super::super::wire::h2 as h2w;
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
    /// Frame loop: read frames from `recv_buf`, dispatch, queue
    /// responses into `send_buf`.
    Active = 1,
    /// At least one slot is mid-response. Each tick drives one cache
    /// fetch step (if any slot is `Fetching`) and emits one DATA / HEADERS
    /// frame for the next round-robin Sending slot.
    SendingBody = 2,
    /// Drain a queued GOAWAY then close.
    Closing = 3,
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
    /// Currently the active sender. `Sub::SendingBody` operates on
    /// this slot; only one slot in this state at any time.
    Sending = 3,
    /// Cache fetch in progress for this slot; only one slot in this
    /// state at any time.
    Fetching = 4,
    /// Upgraded to WebSocket-over-h2; DATA frames carry WS frames.
    WsActive = 5,
    /// An exchange with the application: the request body moves to it and
    /// its response to the peer, interleaved with every other stream.
    App = 6,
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
    pub(crate) req_path_len: u16,
    /// 1 = a per-stream WINDOW_UPDATE owes peer, queued by the active
    /// loop the next time `send_buf` is free.
    pub(crate) window_update_pending: u8,
    /// Per-slot rendering state. Set by `dispatch_request`; consumed
    /// lazily by the round-robin emitter in `step_sending_body`.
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
    /// at `STREAM_RECV_WINDOW`, the window we advertise; decremented as peer sends DATA on this stream;
    /// refilled with a per-stream WINDOW_UPDATE when low.
    pub(crate) recv_window: i32,
    /// Stream-level send flow-control window. Starts at peer's
    /// SETTINGS_INITIAL_WINDOW_SIZE (default 65535); decremented as
    /// we emit DATA on this stream; bumped by peer's per-stream
    /// WINDOW_UPDATE.
    pub(crate) send_window: i32,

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
    /// Request-body bytes received inside the stream's window and not yet
    /// forwarded. Null until the first byte, at most `RECV_WINDOW_INITIAL`.
    pub(crate) rx_buf: *mut u8,
    pub(crate) rx_len: u32,
    pub(crate) rx_cap: u32,
    /// Request-body bytes received, against `body_limit`.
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
            req_path_len: 0,
            window_update_pending: 0,
            headers_sent: 0,
            body_handler: 0,
            matched_route: -1,
            file_index: -1,
            tmpl_pos: 0,
            recv_window: STREAM_RECV_WINDOW,
            send_window: SEND_WINDOW_INITIAL,
            hdr_buf: core::ptr::null_mut(),
            hdr_len: 0,
            target_len: 0,
            hdr_over: 0,
            app_route: 0,
            resp_carries: 0,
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
        | u64::from(h.ws_buf_len) << 24
        | (h.file_owner as u8 as u64) << 40;
    m = super::super::fold(
        m,
        u64::from(h.split_left) | u64::from(h.last_stream_id) << 32,
    );
    for st in h.streams.iter() {
        m = super::super::fold(
            m,
            st.state as u64
                | u64::from(st.headers_sent) << 8
                | u64::from(st.window_update_pending) << 16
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
    /// Round-robin cursor: index of the slot that emitted the most
    /// recent frame. `step_sending_body` advances this each tick to
    /// pick the next Sending slot.
    pub(crate) emit_cursor: i8,
    /// The application stream whose response was framed last; the next
    /// starts after it.
    pub(crate) app_cursor: u8,
    /// Index of the slot currently using `file_chan` /
    /// `body_pool` cache fetch. Only one such slot can be Sending at
    /// a time; other file/cache slots stay Pending.
    pub(crate) file_owner: i8,
    pub(crate) last_stream_id: u32,
    pub(crate) ws_active: u8, // 1 when any slot is WsActive (capped at one)
    /// 1 when the last DATA frame for a fan-out tunnel was left unconsumed in
    /// `recv_buf` because `ws_buf` already holds bytes it cannot take on top
    /// of — which is what a held session looks like from here. The frame is
    /// re-offered next tick rather than closed 1009. See `handle_data`.
    pub(crate) ws_defer: u8,
    /// 1 if a WINDOW_UPDATE frame should be queued as soon as
    /// `send_buf` is free again. See `recv_window` below.
    pub(crate) window_update_pending: u8,
    pub(crate) ws_buf_len: u16,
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
    /// A DATA frame larger than `recv_buf`, read in pieces (see
    /// `split_data`): the payload still to come, its stream and flags.
    /// `split_armed` is set while a piece sits at the head of `recv_buf`,
    /// so the remainder's header is written once that piece is shifted off.
    pub(crate) split_left: u32,
    pub(crate) split_stream: u32,
    pub(crate) split_flags: u8,
    pub(crate) split_armed: u8,
    pub(crate) streams: [StreamSlot; MAX_STREAMS],
    /// WebSocket reassembly buffer. Shared across the (at most one)
    /// WS-active stream. RFC 6455 frames may span multiple h2 DATA
    /// frames; raw payloads accumulate here until parsed and echoed.
    pub(crate) ws_buf: [u8; WS_BUF_SIZE],
}

impl H2State {
    pub(crate) const fn zeroed() -> Self {
        const SLOT: StreamSlot = StreamSlot::zeroed();
        Self {
            sub: Sub::SendSettings,
            settings_acked: 0,
            emit_cursor: -1,
            app_cursor: 0,
            file_owner: -1,
            last_stream_id: 0,
            ws_active: 0,
            split_left: 0,
            split_stream: 0,
            split_flags: 0,
            split_armed: 0,
            ws_defer: 0,
            window_update_pending: 0,
            ws_buf_len: 0,
            ws_stream_id: 0,
            recv_window: RECV_WINDOW_INITIAL,
            send_window: SEND_WINDOW_INITIAL,
            peer_initial_window_size: SEND_WINDOW_INITIAL,
            streams: [SLOT; MAX_STREAMS],
            ws_buf: [0; WS_BUF_SIZE],
        }
    }
}

// ── Stream-slot lookup helpers ────────────────────────────────────────────

/// Return the index into `streams` whose `id` matches, or `-1`.
unsafe fn slot_for_id(s: &HttpState, id: u32) -> i8 {
    if id == 0 {
        return -1;
    }
    let mut i = 0u8;
    while (i as usize) < MAX_STREAMS {
        let slot = &*cur_h2(s).streams.as_ptr().add(i as usize);
        if slot.id == id && slot.state != SlotState::Idle {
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
    // Release any cache-entry retain count this stream held while
    // emitting from a cached body. cache_try_or_fetch's Hit path
    // and cache_fetch_step's Ready path each bump the entry's
    // refcount; the matching decrement happens here so a stream
    // that closed mid-emission (END_STREAM, RST_STREAM, error)
    // doesn't pin the entry forever.
    let slot = &*cur_h2_mut(s).streams.as_ptr().add(idx as usize);
    let mr = slot.matched_route;
    if mr >= 0 && (slot.body_handler == HANDLER_STATIC || slot.body_handler == HANDLER_TEMPLATE) {
        super::cache::cache_release_for_route(s, mr as u8);
    }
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
    slot.id = 0;
    slot.state = SlotState::Idle;
}

/// The per-stream scratch a request's target and header block are captured
/// into: the target's region, then the header block's.
#[cfg(feature = "app")]
const H2_SCRATCH: usize = super::app::MAX_TARGET + super::app::MAX_FWD_HEADERS;
#[cfg(feature = "app")]
const H2_HDR_AT_OR_ZERO: usize = super::app::MAX_TARGET;
#[cfg(not(feature = "app"))]
const H2_HDR_AT_OR_ZERO: usize = 0;

/// Hold DATA-frame payload for an application stream until the application
/// has credit for it. Bounded by the stream's receive window: the peer may
/// not send more than the window allows, and the window is only refilled as
/// bytes leave here. False when the arena cannot hold it, or when the peer
/// sent past its window (a flow-control error).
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
            4096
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

/// Request-body bytes held across every application stream on this
/// connection — what the connection-level window has not been refilled for.
unsafe fn rx_held(s: &HttpState) -> i32 {
    let mut held = 0i32;
    let mut i = 0;
    while i < MAX_STREAMS {
        held += (*cur_h2(s).streams.as_ptr().add(i)).rx_len as i32;
        i += 1;
    }
    held
}

/// True when at least one slot is currently in the Sending state.
unsafe fn any_sending_slot(s: &HttpState) -> bool {
    let mut i = 0u8;
    while (i as usize) < MAX_STREAMS {
        let slot = &*cur_h2(s).streams.as_ptr().add(i as usize);
        if slot.state == SlotState::Sending {
            return true;
        }
        i += 1;
    }
    false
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
            CacheLookup::Hit | CacheLookup::NoSource => {
                arm_slot_for_emission(s, slot_idx, handler, -1, matched);
                cur_h2_mut(s).file_owner = -1;
                // Cache hit/no-source: we never acquired the
                // server-level lock here (cache_try_or_fetch only
                // acquires on the cache-miss → Pending path), but
                // a previous Pending might have left ownership
                // dangling if we're recovering. Defensive release.
                super::release_file_chan_external(s);
                return false;
            }
            CacheLookup::Pending => {
                // Acquired + source selected; fall through to
                // cache_fetch_step.
            }
            CacheLookup::Busy => {
                // Lock still held by another slot; try next tick.
                return false;
            }
            CacheLookup::Failed => {
                source_failed(s, slot_idx);
                return true;
            }
        }
    }
    match cache_fetch_step(s) {
        CacheStepResult::Pending => false,
        CacheStepResult::Ready => {
            let handler = (*cur_h2(s).streams.as_ptr().add(slot_idx as usize)).body_handler;
            let matched = (*cur_h2(s).streams.as_ptr().add(slot_idx as usize)).matched_route;
            arm_slot_for_emission(s, slot_idx, handler, -1, matched);
            // Cache is filled; subsequent emission reads from the
            // in-memory body_pool (not file_chan). Release the
            // server-level lock so a sibling slot can fetch its
            // own route.
            cur_h2_mut(s).file_owner = -1;
            super::release_file_chan_external(s);
            false
        }
        CacheStepResult::Error => {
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
            let limit = s.server.stall_ms;
            let progress = cur_slot(s).map(|c| c.progress_ms).unwrap_or(0);
            if sent <= 0 && limit != 0 && s.server.now_ms.saturating_sub(progress) >= limit as u64 {
                super::count_deadline(s, super::DeadlineKind::Stall);
                if let Some(cur) = cur_slot_mut(s) {
                    cur.cut_short = 1;
                }
                return StepReturn::Done;
            }
            super::super::wake_after(s, progress, u64::from(limit));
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

    // Lifetime deadlines, with the connection's own knowledge of whether a
    // stream is open. No stream and no bytes for the keepalive limit: the
    // connection holds no admitted work and is told to go away (GOAWAY, then
    // close) exactly as a drain would tell it. A stream open with no bytes
    // either way for the stall limit: the peer has stopped sending a body or
    // stopped reading a response, and the connection is closed rather than
    // left pinning its buffers. Checked with `send_buf` drained, because
    // GOAWAY needs it.
    //
    // A stream AWAITING THE APPLICATION is neither: the next bytes are the
    // application's to send, so the peer owes nothing and a quiet connection
    // is not a stalled one. Such a stream is governed by its own deadline
    // (`APP_TIMEOUT_MS`, or `HOLD_TIMEOUT_MS` for a stream held open on
    // purpose — a watch), swept below, and takes a limit of 0 here: no
    // connection-level deadline applies while the application holds the turn.
    if cur_send_len(s) == 0 && cur_h2(s).sub == Sub::Active {
        let open = any_stream_open(s);
        let peer_open = any_stream_open_on_peer(s);
        let limit = if peer_open {
            s.server.stall_ms
        } else if open {
            0
        } else {
            super::keepalive_limit_ms(s)
        };
        if limit != 0 {
            let progress = cur_slot(s).map(|c| c.progress_ms).unwrap_or(0);
            super::super::wake_after(s, progress, u64::from(limit));
            if s.server.now_ms.saturating_sub(progress) >= limit as u64 {
                super::count_deadline(
                    s,
                    if open {
                        super::DeadlineKind::Stall
                    } else {
                        super::DeadlineKind::Idle
                    },
                );
                queue_goaway(s, h2w::ERR_NO_ERROR);
                cur_h2_mut(s).sub = Sub::Closing;
                return StepReturn::Burst;
            }
        }
    }

    // Application streams: request bodies onward on credit, responses onto
    // the wire as `send_buf` and the peer's windows allow, and the progress
    // deadline that keeps an application that never answers from holding a
    // stream forever. With `send_buf` known drained by the flush above.
    #[cfg(feature = "app")]
    if cur_send_len(s) == 0 && cur_h2(s).sub != Sub::Closing && pump_app_streams(s) {
        return StepReturn::Burst;
    }

    // Retry any stream left Pending because the resource it needed was busy.
    //
    // Dispatch is otherwise driven by events — a frame arriving, an emission
    // completing — and a stream deferred by a full `request_out` ring has neither
    // coming. On an idle connection it was stranded: never dispatched, never
    // answered, and never even timed out, because the deadline is latched when
    // the request is SENT and this one never was. The client waited out its own
    // timeout against a server that had accepted the request and simply stopped.
    //
    // Cheap: `try_dispatch_pending` returns immediately when nothing is Pending,
    // which is the steady state.
    if cur_send_len(s) == 0 && cur_h2(s).sub == Sub::Active {
        try_dispatch_pending(s);
        if cur_send_len(s) > 0 {
            return StepReturn::Burst;
        }
    }

    // Draining with no stream in flight. The connection holds no admitted work,
    // so it is told to go away rather than waited on: a multiplexed connection
    // sits open between requests by design, and a drain that waits for it to
    // close waits for the client, not for the work. GOAWAY names the last
    // stream this connection served, which is what lets the peer re-issue
    // anything it had not yet sent. Streams still open keep the connection —
    // they are admitted work and are owed their answers.
    if s.server.draining != 0
        && cur_send_len(s) == 0
        && cur_h2(s).sub == Sub::Active
        && !any_stream_open(s)
    {
        queue_goaway(s, h2w::ERR_NO_ERROR);
        return StepReturn::Burst;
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
        Sub::SendingBody => step_sending_body(s),
        Sub::Closing => {
            // Pending GOAWAY already drained by the flush above.
            StepReturn::Done
        }
    }
}

// ── Body streaming substate ───────────────────────────────────────────────

unsafe fn step_sending_body(s: &mut HttpState) -> StepReturn {
    // Drive any in-progress cache fetch first. Reads from `file_chan`
    // never touch `send_buf`, so a fetch tick happens regardless of
    // whether we have outbound bytes still draining. If the fetch
    // completes mid-call the slot transitions to Sending and is
    // picked up by the round-robin below in the same tick.
    if drive_cache_fetch(s) && cur_send_len(s) > 0 {
        return StepReturn::Burst;
    }

    if cur_send_len(s) > 0 {
        return StepReturn::Continue;
    }

    // Pick the next Sending slot via round-robin starting just after
    // `emit_cursor`. Each call emits at most one frame, so multiple
    // Sending slots interleave their HEADERS / DATA on the wire.
    let n = MAX_STREAMS;
    let cursor_start = ((cur_h2(s).emit_cursor as i32 + 1).max(0) as usize) % n;
    let mut emit_idx: i8 = -1;
    for offset in 0..n {
        let i = (cursor_start + offset) % n;
        let slot = &*cur_h2(s).streams.as_ptr().add(i);
        if slot.state == SlotState::Sending {
            emit_idx = i as i8;
            break;
        }
    }

    if emit_idx < 0 {
        // No more Sending slots. If a Fetching slot is still in flight
        // we stay in `Sub::SendingBody` so its `cache_fetch_step`
        // keeps ticking; otherwise fall back to Active to pick up
        // Pending slots / inbound frames.
        if fetching_slot(s) >= 0 {
            return StepReturn::Continue;
        }
        cur_h2_mut(s).sub = Sub::Active;
        cur_h2_mut(s).emit_cursor = -1;
        try_dispatch_pending(s);
        if cur_send_len(s) > 0 {
            return StepReturn::Burst;
        }
        return StepReturn::Continue;
    }

    cur_h2_mut(s).emit_cursor = emit_idx;
    let slot_ptr = cur_h2(s).streams.as_ptr().add(emit_idx as usize);
    let slot_id = (*slot_ptr).id;
    let body_handler = (*slot_ptr).body_handler;
    let headers_sent = (*slot_ptr).headers_sent;
    let stream_send_window = (*slot_ptr).send_window;
    let slot_matched = (*slot_ptr).matched_route;
    let slot_tmpl_pos = (*slot_ptr).tmpl_pos;
    let slot_file_index = (*slot_ptr).file_index;

    // A file is streamed as its source yields it. Its head waits for the
    // first byte or the end, so a source that fails at once is a 500; one that
    // fails later resets the stream, which an END_STREAM would call whole.
    if body_handler == HANDLER_FILE && slot_file_index >= 0 {
        match super::source_state(s) {
            super::SourceState::Failed if headers_sent == 0 => {
                source_failed(s, emit_idx);
                return StepReturn::Burst;
            }
            super::SourceState::Failed => {
                reset_stream(s, emit_idx, h2w::ERR_INTERNAL_ERROR);
                return StepReturn::Burst;
            }
            super::SourceState::Waiting if headers_sent == 0 => return StepReturn::Continue,
            _ => {}
        }
    }

    if headers_sent == 0 {
        emit_slot_headers(s, emit_idx, body_handler, slot_file_index, slot_id);
        let slot_mut = &mut *cur_h2_mut(s).streams.as_mut_ptr().add(emit_idx as usize);
        slot_mut.headers_sent = 1;
        return StepReturn::Burst;
    }

    // Render a DATA chunk for this slot. Cap by send_window.
    let mut avail = cur_h2(s).send_window.min(stream_send_window);
    if avail <= 0 {
        // Window-stall: drain whatever inbound frames demux has
        // already routed into our recv_buf. A queued WINDOW_UPDATE
        // bumps `send_window` / `streams[i].send_window` and we
        // resume on the next tick. If recv_buf is short, the loop
        // breaks on NeedMore and the next tick's demux brings
        // more bytes — h2 relies on demux_inbound's per-conn
        // routing rather than reading the shared net_in_chan
        // itself.
        loop {
            match peek_frame_complete(s) {
                FrameStatus::Complete => {}
                FrameStatus::Split => split_data(s),
                FrameStatus::NeedMore => break,
                FrameStatus::TooBig => {
                    queue_goaway(s, h2w::ERR_FRAME_SIZE_ERROR);
                    return StepReturn::Burst;
                }
            }
            if process_one_frame(s) < 0 {
                return StepReturn::Continue;
            }
            if cur_send_len(s) > 0 {
                return StepReturn::Burst;
            }
        }
        let refreshed_stream = (*cur_h2(s).streams.as_ptr().add(emit_idx as usize)).send_window;
        avail = cur_h2(s).send_window.min(refreshed_stream);
        if avail <= 0 {
            return StepReturn::Continue;
        }
    }

    // Swap in slot's render state for the renderer to consume.
    // The renderers read/write `cur_slot`'s tmpl_pos/file_index now,
    // so the swap targets the active slot's fields.
    if let Some(cur) = super::cur_slot_mut(s) {
        cur.matched_route = slot_matched;
        cur.tmpl_pos = slot_tmpl_pos;
        cur.file_index = slot_file_index;
    }

    let buf = cur_send_buf_mut_ptr(s);
    let dst = buf.add(h2w::FRAME_HEADER_LEN);
    let raw_cap = SEND_BUF_SIZE - h2w::FRAME_HEADER_LEN;
    let dst_cap = raw_cap.min(avail as usize);

    let (n, more) = match body_handler {
        HANDLER_STATIC => super::body::render_static_into(s, dst, dst_cap),
        HANDLER_TEMPLATE => super::body::render_template_into(s, dst, dst_cap),
        HANDLER_FILE => {
            if slot_file_index < 0 {
                super::body::render_index_into(s, dst, dst_cap)
            } else {
                super::body::render_file_into(s, dst, dst_cap)
            }
        }
        _ => (0, false),
    };

    // Save updated render state back into the slot.
    {
        let updated_tmpl_pos = super::cur_slot(s).map(|c| c.tmpl_pos).unwrap_or(0);
        let slot_mut = &mut *cur_h2_mut(s).streams.as_mut_ptr().add(emit_idx as usize);
        slot_mut.tmpl_pos = updated_tmpl_pos;
    }

    if n == 0 && more {
        return StepReturn::Continue;
    }

    h2w::write_data_frame_header(buf, n, slot_id, !more);
    if let Some(cur) = cur_slot_mut(s) {
        cur.send_len = (h2w::FRAME_HEADER_LEN + n) as u16;
    }
    if let Some(cur) = cur_slot_mut(s) {
        cur.send_offset = 0;
    }
    cur_h2_mut(s).send_window = cur_h2(s).send_window.saturating_sub(n as i32);
    if more {
        let slot_mut = &mut *cur_h2_mut(s).streams.as_mut_ptr().add(emit_idx as usize);
        slot_mut.send_window = slot_mut.send_window.saturating_sub(n as i32);
    } else {
        // END_STREAM emitted — release the slot now so a peer can
        // open a fresh stream in this position before we tick
        // again. If this stream owned the file context, `free_slot`
        // also releases the server-level lock so other connections
        // can claim file_chan for their own fetches.
        free_slot(s, emit_idx);
    }
    StepReturn::Burst
}

/// Lazy HEADERS emission for a slot. Picks the appropriate
/// content-type from the handler kind / file_index. Status code is
/// always 200 — error responses go through `emit_response` (single
/// HEADERS+DATA frame) and never reach the streaming path.
unsafe fn emit_slot_headers(
    s: &mut HttpState,
    _slot_idx: i8,
    body_handler: u8,
    file_index: i16,
    stream_id: u32,
) {
    let content_type: &[u8] = match body_handler {
        HANDLER_STATIC | HANDLER_TEMPLATE => b"text/html",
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
    h2w::write_headers_frame_header(buf, block_len, stream_id, false, true);
    if let Some(cur) = cur_slot_mut(s) {
        cur.send_len = o as u16;
    }
    if let Some(cur) = cur_slot_mut(s) {
        cur.send_offset = 0;
    }
}

// ── Active loop ───────────────────────────────────────────────────────────

unsafe fn active(s: &mut HttpState) -> StepReturn {
    // Refill recv flow-control windows first: if we owe peer a
    // connection-level OR per-stream WINDOW_UPDATE and `send_buf` is
    // free, emit one before anything else so the peer keeps streaming.
    // `queue_window_update` emits at most one frame per call; the
    // active loop comes back here on subsequent ticks to drain the
    // rest of the queue.
    if cur_send_len(s) == 0
        && (cur_h2(s).window_update_pending != 0 || any_stream_window_pending(s))
    {
        queue_window_update(s);
        if cur_send_len(s) > 0 {
            return StepReturn::Burst;
        }
    }

    // No worker will serve this tunnel's session — the attach was refused,
    // or a refused swap could not give it back. Close the tunnel `1011`
    // rather than leave the peer holding a stream that answers nothing.
    if cur_h2(s).ws_active != 0
        && super::cur_ws_fan_out(s) != 0
        && cur_send_len(s) == 0
        && super::session::cur_failed(s)
    {
        queue_ws_close(s, super::session::WS_CLOSE_SESSION_FAILED);
        return StepReturn::Burst;
    }

    // If we left a partial WS frame queue from a previous tick, try to
    // drain another frame now that send_buf is free again. A fan-out tunnel
    // drains to the seam and needs no send_buf.
    if cur_h2(s).ws_active != 0
        && cur_h2(s).ws_buf_len > 0
        && (cur_send_len(s) == 0 || super::cur_ws_fan_out(s) != 0)
    {
        ws_drain_buf(s);
        if cur_send_len(s) > 0 {
            return StepReturn::Burst;
        }
    }
    // The worker's envelopes for this tunnel — and, since the drain routes by
    // the envelope's own address, for any other fan-out connection. Each one
    // is queued the way its target takes it: DATA frames on a tunnel, wire
    // bytes in an h1 slot's `send_buf`.
    if cur_h2(s).ws_active != 0
        && super::cur_ws_fan_out(s) != 0
        && cur_send_len(s) == 0
        && super::ws::ws_drain_fanout_input(s)
    {
        return StepReturn::Burst;
    }

    // If recv_buf doesn't yet hold a full frame, yield this tick.
    // demux_inbound (run at the top of every step()) will route
    // more bytes into recv_buf for the next pass.
    match peek_frame_complete(s) {
        FrameStatus::NeedMore => return StepReturn::Continue,
        FrameStatus::Split => {}
        FrameStatus::TooBig => {
            queue_goaway(s, h2w::ERR_FRAME_SIZE_ERROR);
            return StepReturn::Burst;
        }
        FrameStatus::Complete => {}
    }

    loop {
        match peek_frame_complete(s) {
            FrameStatus::Complete => {}
            FrameStatus::Split => split_data(s),
            FrameStatus::NeedMore => break,
            FrameStatus::TooBig => {
                queue_goaway(s, h2w::ERR_FRAME_SIZE_ERROR);
                return StepReturn::Burst;
            }
        }
        if process_one_frame(s) < 0 {
            return StepReturn::Continue;
        }
        if cur_send_len(s) > 0 {
            return StepReturn::Burst;
        }
    }
    StepReturn::Continue
}

enum FrameStatus {
    Complete,
    NeedMore,
    /// A DATA frame larger than `recv_buf`, part of whose payload has
    /// arrived: `split_data` turns that part into a frame of its own.
    Split,
    /// Peer announced a frame larger than `recv_buf` can hold. Caller
    /// should respond with GOAWAY(FRAME_SIZE_ERROR) and close — RFC
    /// 7540 §4.2 lets a receiver bound the maximum frame size below
    /// the spec default by emitting a connection error.
    TooBig,
}

unsafe fn peek_frame_complete(s: &HttpState) -> FrameStatus {
    let len = cur_recv_len(s) as usize;
    let hdr = match h2w::parse_header(cur_recv_buf_ptr(s), len) {
        Some(h) => h,
        None => return FrameStatus::NeedMore,
    };
    let total = h2w::FRAME_HEADER_LEN + hdr.length as usize;
    if total > RECV_BUF_SIZE {
        // DATA is body bytes and can be taken in pieces; any other frame
        // must be read whole. A padded one is refused too: its padding is
        // at the far end, past what a piece can see.
        if hdr.ftype != h2w::FRAME_DATA || (hdr.flags & h2w::FLAG_PADDED) != 0 {
            return FrameStatus::TooBig;
        }
        // Whatever of it has arrived is a piece: inbound bytes are routed
        // here a whole network message at a time, so the buffer need not
        // ever be exactly full, and waiting for that would wait forever.
        return if len > h2w::FRAME_HEADER_LEN {
            FrameStatus::Split
        } else {
            FrameStatus::NeedMore
        };
    }
    if total > len {
        FrameStatus::NeedMore
    } else {
        FrameStatus::Complete
    }
}

/// Turn the head of an oversized DATA frame into a frame of its own: the
/// payload buffered so far, without END_STREAM. The rest of the frame —
/// its length less this piece, and its flags — is remembered, and once this
/// piece is shifted off `process_one_frame` writes the rest's header at the
/// front of the emptied `recv_buf`, ahead of the bytes still to come. Each
/// piece goes through `handle_data` like any frame, so windows are charged
/// for exactly the frame's length and END_STREAM lands on the last piece.
/// A sender may send DATA frames of up to 16384 bytes before it has read our
/// SETTINGS (whose window would bound them), and `recv_buf` holds less.
unsafe fn split_data(s: &mut HttpState) {
    let len = cur_recv_len(s) as usize;
    let Some(hdr) = h2w::parse_header(cur_recv_buf_ptr(s), len) else {
        return;
    };
    let piece = (len - h2w::FRAME_HEADER_LEN) as u32;
    let p = cur_recv_buf_mut_ptr(s);
    // Length (24-bit) and flags of the head; type and stream stay.
    *p = (piece >> 16) as u8;
    *p.add(1) = (piece >> 8) as u8;
    *p.add(2) = piece as u8;
    *p.add(4) = hdr.flags & !h2w::FLAG_END_STREAM;
    let h = cur_h2_mut(s);
    h.split_left = hdr.length - piece;
    h.split_stream = hdr.stream_id;
    h.split_flags = hdr.flags;
    h.split_armed = 1;
}

/// Write the remainder's header of a split DATA frame at the front of
/// `recv_buf`, once the piece before it has been shifted off.
unsafe fn split_resume(s: &mut HttpState) {
    let left = cur_h2(s).split_left;
    let stream = cur_h2(s).split_stream;
    let flags = cur_h2(s).split_flags;
    cur_h2_mut(s).split_armed = 0;
    let len = cur_recv_len(s) as usize;
    if len + h2w::FRAME_HEADER_LEN > RECV_BUF_SIZE {
        // The piece was all that was buffered, so nothing follows it yet;
        // this cannot happen, and a header that does not fit would be a lie.
        queue_goaway(s, h2w::ERR_INTERNAL_ERROR);
        return;
    }
    let p = cur_recv_buf_mut_ptr(s);
    let mut i = len;
    while i > 0 {
        i -= 1;
        *p.add(i + h2w::FRAME_HEADER_LEN) = *p.add(i);
    }
    *p = (left >> 16) as u8;
    *p.add(1) = (left >> 8) as u8;
    *p.add(2) = left as u8;
    *p.add(3) = h2w::FRAME_DATA;
    *p.add(4) = flags;
    let sid = stream & 0x7FFF_FFFF;
    *p.add(5) = (sid >> 24) as u8;
    *p.add(6) = (sid >> 16) as u8;
    *p.add(7) = (sid >> 8) as u8;
    *p.add(8) = sid as u8;
    if let Some(cur) = cur_slot_mut(s) {
        cur.recv_len = (len + h2w::FRAME_HEADER_LEN) as u16;
    }
}

/// Process exactly one complete frame from the head of `recv_buf` and shift
/// the remainder.
///
/// Returns 0 normally; -1 if a connection-level error has been queued, so the
/// caller should drain and close; -2 if the frame was left where it is for a
/// tunnel that cannot take it yet, in which case nothing is shifted and the
/// same frame is offered again next tick. Callers that only test for a
/// negative result stop the loop either way, which is what both cases want.
unsafe fn process_one_frame(s: &mut HttpState) -> i32 {
    let len = cur_recv_len(s) as usize;
    let hdr = match h2w::parse_header(cur_recv_buf_ptr(s), len) {
        Some(h) => h,
        None => return 0, // peek_frame_complete already verified completeness
    };
    let total = h2w::FRAME_HEADER_LEN + hdr.length as usize;
    let payload_ptr = cur_recv_buf_ptr(s).add(h2w::FRAME_HEADER_LEN);
    let stream_id = hdr.stream_id;

    let result = match hdr.ftype {
        h2w::FRAME_SETTINGS => handle_settings(s, &hdr, payload_ptr),
        h2w::FRAME_PING => handle_ping(s, &hdr, payload_ptr),
        h2w::FRAME_HEADERS => handle_headers(s, &hdr, payload_ptr),
        h2w::FRAME_DATA => handle_data(s, &hdr, payload_ptr),
        h2w::FRAME_WINDOW_UPDATE => handle_window_update(s, &hdr, payload_ptr),
        h2w::FRAME_PRIORITY => Ok(()), // ignored — no priority enforcement
        h2w::FRAME_RST_STREAM => {
            let idx = slot_for_id(s, stream_id);
            if idx >= 0 {
                let slot_state = (*cur_h2(s).streams.as_ptr().add(idx as usize)).state;
                if cur_h2_mut(s).file_owner == idx {
                    cur_h2_mut(s).file_owner = -1;
                    // Stream got reset mid-fetch — release the
                    // server-level file_chan lock so siblings
                    // aren't permanently blocked.
                    super::release_file_chan_external(s);
                }
                if slot_state == SlotState::WsActive {
                    end_tunnel(s);
                } else {
                    #[cfg(feature = "app")]
                    if slot_state == SlotState::App {
                        let st = &*cur_h2(s).streams.as_ptr().add(idx as usize);
                        if st.app.open() && !st.app.finished() {
                            let id = app_id(s, idx as usize);
                            super::app::abort(s, id, super::super::exchange::abort::PEER_GONE);
                        }
                    }
                    free_slot(s, idx);
                }
                // If no Sending or Fetching slots remain, fall back
                // to Active so the loop picks up Pending or new
                // inbound work. A surviving Fetching slot keeps us in
                // `SendingBody` so `drive_cache_fetch` keeps ticking.
                if !any_sending_slot(s) && fetching_slot(s) < 0 {
                    cur_h2_mut(s).sub = Sub::Active;
                    cur_h2_mut(s).emit_cursor = -1;
                }
            }
            Ok(())
        }
        h2w::FRAME_GOAWAY => {
            // Peer is closing; drain remaining frames then close.
            cur_h2_mut(s).sub = Sub::Closing;
            Ok(())
        }
        h2w::FRAME_PUSH_PROMISE => Err(h2w::ERR_PROTOCOL_ERROR),
        h2w::FRAME_CONTINUATION => Err(h2w::ERR_PROTOCOL_ERROR), // we cap headers at one frame
        _ => Ok(()), // unknown frame types are ignored per §5.5
    };

    // A deferred tunnel frame stays at the head of `recv_buf`, unshifted,
    // and the active loop yields until the seam takes frames again.
    if cur_h2(s).ws_defer != 0 {
        cur_h2_mut(s).ws_defer = 0;
        return -2;
    }

    // Shift consumed bytes off the front of recv_buf.
    let leftover = len - total;
    if leftover > 0 {
        let p = cur_recv_buf_mut_ptr(s);
        let mut i = 0;
        while i < leftover {
            *p.add(i) = *p.add(total + i);
            i += 1;
        }
    }
    if let Some(cur) = cur_slot_mut(s) {
        cur.recv_len = leftover as u16;
    }
    if cur_h2(s).split_armed != 0 && result.is_ok() {
        split_resume(s);
    }

    if let Err(code) = result {
        queue_goaway(s, code);
        return -1;
    }
    0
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
        cur_h2_mut(s).settings_acked = 1;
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
        cur_h2_mut(s).send_window = cur_h2(s).send_window.saturating_add(delta as i32);
    } else {
        let idx = slot_for_id(s, hdr.stream_id);
        if idx >= 0 {
            let slot = &mut *cur_h2_mut(s).streams.as_mut_ptr().add(idx as usize);
            slot.send_window = slot.send_window.saturating_add(delta as i32);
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
    // §5.1.1: stream ids must monotonically increase.
    if hdr.stream_id <= cur_h2(s).last_stream_id {
        return Err(h2w::ERR_PROTOCOL_ERROR);
    }

    let slot_idx = alloc_slot(s, hdr.stream_id);
    if slot_idx < 0 {
        // Stream table full — refuse this stream, leave existing ones alone.
        // Counted: a client outrunning `MAX_STREAMS` is a normal floor rather
        // than a fault, but it is indistinguishable from a stuck stream table
        // unless the refusals are visible.
        s.server.h2_streams_refused = s.server.h2_streams_refused.wrapping_add(1);
        let n = h2w::write_rst_stream(
            cur_send_buf_mut_ptr(s),
            hdr.stream_id,
            h2w::ERR_REFUSED_STREAM,
        );
        if let Some(cur) = cur_slot_mut(s) {
            cur.send_len = n as u16;
        }
        if let Some(cur) = cur_slot_mut(s) {
            cur.send_offset = 0;
        }
        return Ok(());
    }

    let (block_off, block_len) =
        super::super::wire::h2::headers_block_extent(payload, hdr.length, hdr.flags)
            .map_err(|_| h2w::ERR_PROTOCOL_ERROR)?;
    let block_ptr = payload.add(block_off);

    cur_h2_mut(s).last_stream_id = hdr.stream_id;
    let end_stream = (hdr.flags & h2w::FLAG_END_STREAM) != 0;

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
    let scratch = super::heap_alloc(&*s.syscalls, H2_SCRATCH as u32);
    #[cfg(not(feature = "app"))]
    let scratch: *mut u8 = core::ptr::null_mut();
    let mut hdr_used: u32 = 0;
    let mut over: u8 = 0;
    let hb_ptr = scratch;
    let hu_ptr = &mut hdr_used as *mut u32;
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
    let mut scheme_port: u16 = 80;
    let ab_ptr = auth_buf.as_mut_ptr();
    let al_ptr = &mut auth_len as *mut u16;
    let ak_ptr = &mut auth_kind as *mut u8;
    let hr_ptr = &mut host_refused as *mut u8;
    let sp_ptr = &mut scheme_port as *mut u16;

    let dec = super::super::wire::hpack::decode_block(block_ptr, block_len, |name, value| {
        if bytes_eq(name, b":method") {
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
        } else if bytes_eq(name, b":authority") || (!name.is_empty() && name[0] != b':') {
            // An ordinary field, or the authority as the `host` line h1 would
            // have carried. Other pseudo-headers are the request line in h2's
            // encoding, not fields.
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
            let need = name.len() + 2 + value.len() + 2;
            let used = *hu_ptr as usize;
            #[cfg(feature = "app")]
            let cap = super::app::MAX_FWD_HEADERS;
            #[cfg(not(feature = "app"))]
            let cap = 0usize;
            if used + need > cap {
                *ov_ptr = 1;
                return;
            }
            let base = hb_ptr.add(H2_HDR_AT_OR_ZERO);
            let mut o = used;
            core::ptr::copy_nonoverlapping(name.as_ptr(), base.add(o), name.len());
            o += name.len();
            *base.add(o) = b':';
            *base.add(o + 1) = b' ';
            o += 2;
            core::ptr::copy_nonoverlapping(value.as_ptr(), base.add(o), value.len());
            o += value.len();
            *base.add(o) = b'\r';
            *base.add(o + 1) = b'\n';
            o += 2;
            *hu_ptr = o as u32;
        }
    });
    if dec.is_err() {
        if !scratch.is_null() {
            super::heap_free(&*s.syscalls, scratch);
        }
        free_slot(s, slot_idx);
        return Err(h2w::ERR_COMPRESSION_ERROR);
    }

    let slot = &mut *cur_h2_mut(s).streams.as_mut_ptr().add(slot_idx as usize);
    slot.hdr_buf = scratch;
    slot.hdr_len = hdr_used;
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

    if host_refused != 0 {
        s.server.requests_host_refused = s.server.requests_host_refused.wrapping_add(1);
    }
    if method_kind == 0 || path_len == 0 || host_refused != 0 {
        let n = h2w::write_rst_stream(
            cur_send_buf_mut_ptr(s),
            hdr.stream_id,
            h2w::ERR_PROTOCOL_ERROR,
        );
        if let Some(cur) = cur_slot_mut(s) {
            cur.send_len = n as u16;
        }
        if let Some(cur) = cur_slot_mut(s) {
            cur.send_offset = 0;
        }
        free_slot(s, slot_idx);
        return Ok(());
    }

    // Extended CONNECT (RFC 8441) — WS-over-h2 upgrade. Must not have
    // END_STREAM and we cap WS at one stream per connection.
    if method_kind == method::CONNECT && protocol_ws == 1 {
        if end_stream || cur_h2(s).ws_active != 0 {
            let n = h2w::write_rst_stream(
                cur_send_buf_mut_ptr(s),
                hdr.stream_id,
                if end_stream {
                    h2w::ERR_PROTOCOL_ERROR
                } else {
                    h2w::ERR_REFUSED_STREAM
                },
            );
            if let Some(cur) = cur_slot_mut(s) {
                cur.send_len = n as u16;
            }
            if let Some(cur) = cur_slot_mut(s) {
                cur.send_offset = 0;
            }
            free_slot(s, slot_idx);
            return Ok(());
        }
        accept_ws_upgrade(s, slot_idx);
        return Ok(());
    }

    if !method::method_is_dispatchable(method_kind) {
        // CONNECT without `:protocol = websocket` not supported; anything
        // outside the recognised vocabulary is well-formed but unimplemented,
        // which is 501 on both generations now.
        emit_response(
            s,
            hdr.stream_id,
            b"501",
            b"text/plain",
            b"method unsupported on h2\n",
        );
        free_slot(s, slot_idx);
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
    slot.body_limit = limit;
    slot.app_route = app_route as u8;
    if end_stream || app_route {
        // Mark Pending. The active loop will pick this slot up once any
        // in-flight emitter finishes.
        slot.state = SlotState::Pending;
        try_dispatch_pending(s);
    }
    // Else slot stays Open until DATA frame with END_STREAM arrives.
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

unsafe fn handle_data(s: &mut HttpState, hdr: &h2w::Header, payload: *const u8) -> Result<(), u32> {
    if hdr.stream_id == 0 {
        return Err(h2w::ERR_PROTOCOL_ERROR);
    }

    let idx = slot_for_id(s, hdr.stream_id);
    // A tunnel frame the fan-out cannot take yet is deferred BEFORE the
    // windows are charged, because it will be offered again.
    if idx >= 0 && (*cur_h2(s).streams.as_ptr().add(idx as usize)).state == SlotState::WsActive {
        let cur = cur_h2(s).ws_buf_len as usize;
        if cur + hdr.length as usize > WS_BUF_SIZE && super::cur_ws_fan_out(s) != 0 && cur > 0 {
            cur_h2_mut(s).ws_defer = 1;
            return Ok(());
        }
    }
    // Account for the bytes against connection-level + stream-level
    // recv windows. The window doesn't care whether we kept the
    // payload or discarded it.
    consume_recv_window(s, hdr.length);
    if idx >= 0 {
        consume_slot_recv_window(s, idx, hdr.length);
    }
    // DATA for a stream this server already closed or reset is still in
    // flight from the peer: ignored, its bytes already counted against the
    // connection window (RFC 9113 §5.1). Only a stream never opened is the
    // peer's error.
    if idx < 0 && hdr.stream_id <= cur_h2(s).last_stream_id {
        return Ok(());
    }
    if idx < 0 {
        let n = h2w::write_rst_stream(
            cur_send_buf_mut_ptr(s),
            hdr.stream_id,
            h2w::ERR_STREAM_CLOSED,
        );
        if let Some(cur) = cur_slot_mut(s) {
            cur.send_len = n as u16;
        }
        if let Some(cur) = cur_slot_mut(s) {
            cur.send_offset = 0;
        }
        return Ok(());
    }

    let slot_state = (*cur_h2(s).streams.as_ptr().add(idx as usize)).state;
    if slot_state == SlotState::WsActive {
        ws_handle_data(s, hdr, payload);
        return Ok(());
    }

    // A request body is bounded by the route's ceiling whatever the route
    // does with it. An application stream holds its bytes until the
    // application has credit for them, and the stream's window is refilled
    // only as they leave; every other stream's body is read and dropped, and
    // its window refilled as it arrives.
    //
    // Padding is excluded: `data_payload_extent` resolves the pad length, and
    // padding is transport filler that is not part of the body.
    let end_stream = (hdr.flags & h2w::FLAG_END_STREAM) != 0;
    if hdr.length > 0 {
        match h2w::data_payload_extent(payload, hdr.length, hdr.flags) {
            Ok((off, len)) if len > 0 => {
                let slot = &mut *cur_h2_mut(s).streams.as_mut_ptr().add(idx as usize);
                slot.body_total += len as u64;
                if slot.body_total > slot.body_limit {
                    s.server.bodies_refused = s.server.bodies_refused.wrapping_add(1);
                    refuse_body(s, idx);
                    return Ok(());
                }
                if slot.app_route != 0
                    && !append_rx(s, idx as usize, payload.add(off), len as usize)
                {
                    // Past the window the peer was given: a flow-control
                    // error on this stream, or an arena that cannot hold
                    // what the window promised. Either way the stream ends
                    // and its siblings carry on.
                    reset_app_stream(s, idx, h2w::ERR_FLOW_CONTROL_ERROR);
                    return Ok(());
                }
            }
            Ok(_) => {}
            Err(_) => return Err(h2w::ERR_PROTOCOL_ERROR),
        }
    }
    if end_stream {
        let slot = &mut *cur_h2_mut(s).streams.as_mut_ptr().add(idx as usize);
        slot.end_stream_in = 1;
        if slot.state == SlotState::Open {
            slot.state = SlotState::Pending;
        }
        try_dispatch_pending(s);
    }
    Ok(())
}

/// Decrement connection-level `recv_window` by `n` bytes. If it
/// crosses the refill threshold, mark `H2State.window_update_pending`
/// so the active loop emits a connection-level WINDOW_UPDATE the next
/// time `send_buf` is free.
unsafe fn consume_recv_window(s: &mut HttpState, n: u32) {
    cur_h2_mut(s).recv_window = cur_h2(s).recv_window.saturating_sub(n as i32);
    if cur_h2(s).recv_window <= RECV_WINDOW_THRESHOLD {
        cur_h2_mut(s).window_update_pending = 1;
    }
}

/// Decrement a stream's `recv_window` by `n` bytes. Sets the slot's
/// own `window_update_pending` flag when it crosses the threshold.
unsafe fn consume_slot_recv_window(s: &mut HttpState, slot_idx: i8, n: u32) {
    if slot_idx < 0 {
        return;
    }
    let slot = &mut *cur_h2_mut(s).streams.as_mut_ptr().add(slot_idx as usize);
    slot.recv_window = slot.recv_window.saturating_sub(n as i32);
    if slot.recv_window <= STREAM_RECV_THRESHOLD {
        slot.window_update_pending = 1;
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
    // Bytes held for an application are inside the window the peer was
    // given and have not been consumed, so they are not refilled yet:
    // `pump_app_streams` re-arms the refill as they leave.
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
        emit_response(s, stream_id, b"404", b"text/plain", b"Not Found\n");
        free_slot(s, slot_idx);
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
        emit_response(s, stream_id, status, b"text/plain", body);
        free_slot(s, slot_idx);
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
    cur_h2_mut(s).ws_defer = 0;
    cur_h2_mut(s).ws_stream_id = stream_id;
    (*cur_h2_mut(s).streams.as_mut_ptr().add(slot_idx as usize)).state = SlotState::WsActive;
    log(s, b"[http] websocket upgraded (h2)");
    if fan_out {
        super::session::on_ws_open(s);
    }
}

unsafe fn ws_handle_data(s: &mut HttpState, hdr: &h2w::Header, payload: *const u8) {
    let plen = hdr.length as usize;
    let cur = cur_h2(s).ws_buf_len as usize;
    // A frame that would overflow an accumulator holding something is
    // deferred by `handle_data` before it reaches here, so what is left is
    // the frame that cannot fit an empty accumulator: too big to ever
    // deliver, whoever is on the far side.
    if cur + plen > WS_BUF_SIZE {
        queue_ws_close(s, ws::CLOSE_MESSAGE_TOO_BIG);
        return;
    }
    if plen > 0 {
        core::ptr::copy_nonoverlapping(payload, cur_h2_mut(s).ws_buf.as_mut_ptr().add(cur), plen);
        cur_h2_mut(s).ws_buf_len = (cur + plen) as u16;
    }
    ws_drain_buf(s);
}

/// Pop as many complete RFC 6455 frames as possible from `ws_buf`: echoed
/// here on a plain tunnel, handed across the seam on a fan-out one.
///
/// Stops when the buffer holds only an incomplete frame, when the seam
/// refuses one (the session is held, and the frame is put back masked), or —
/// on a plain tunnel only — when `send_buf` is busy with a queued echo. A
/// fan-out tunnel does not touch `send_buf`, so it keeps going.
pub(crate) unsafe fn ws_drain_buf(s: &mut HttpState) {
    let fan_out = super::cur_ws_fan_out(s) != 0;
    while cur_h2(s).ws_active != 0 && (cur_send_len(s) == 0 || fan_out) && cur_h2(s).ws_buf_len > 0
    {
        let buflen = cur_h2(s).ws_buf_len as usize;
        let frame = match ws::parse_frame(cur_h2(s).ws_buf.as_ptr(), buflen) {
            Ok(Some(f)) => f,
            Ok(None) => return,
            Err(()) => {
                queue_ws_close(s, ws::CLOSE_PROTOCOL_ERROR);
                return;
            }
        };
        let total = frame.header_len as usize + frame.payload_len as usize;
        if total > buflen {
            return; // need more bytes
        }
        if !frame.masked {
            // RFC 6455 §5.3 / RFC 8441 §5.1 — client→server frames
            // must be masked.
            queue_ws_close(s, ws::CLOSE_PROTOCOL_ERROR);
            return;
        }

        let pl_ptr = cur_h2_mut(s)
            .ws_buf
            .as_mut_ptr()
            .add(frame.header_len as usize);
        ws::unmask(pl_ptr, frame.payload_len, &frame.mask_key);

        let mut consume_only = false;
        match frame.opcode {
            ws::OP_CLOSE => {
                if cur_send_len(s) != 0 {
                    // The echo needs send_buf; try again once it drains.
                    ws::unmask(pl_ptr, frame.payload_len, &frame.mask_key);
                    return;
                }
                queue_ws_frame(s, ws::OP_CLOSE, pl_ptr, frame.payload_len as usize, true);
                end_tunnel(s);
                return;
            }
            ws::OP_PING => {
                if cur_send_len(s) != 0 {
                    ws::unmask(pl_ptr, frame.payload_len, &frame.mask_key);
                    return;
                }
                queue_ws_frame(s, ws::OP_PONG, pl_ptr, frame.payload_len as usize, false);
            }
            ws::OP_PONG => consume_only = true, // drop silently
            ws::OP_TEXT | ws::OP_BINARY | ws::OP_CONTINUATION => {
                if fan_out {
                    // Across the seam, exactly as an h1 upgrade's frames go.
                    // A refusal — the session is held, or `ws_out` is full —
                    // leaves the frame here to be offered again; the mask
                    // goes back on because the retry unmasks it again.
                    if !super::ws::ws_emit_fanout_frame(
                        s,
                        frame.opcode,
                        u8::from(frame.fin),
                        pl_ptr,
                        frame.payload_len as usize,
                    ) {
                        ws::unmask(pl_ptr, frame.payload_len, &frame.mask_key);
                        return;
                    }
                    consume_only = true;
                } else {
                    queue_ws_frame(s, frame.opcode, pl_ptr, frame.payload_len as usize, false);
                }
            }
            _ => {
                queue_ws_close(s, ws::CLOSE_PROTOCOL_ERROR);
                return;
            }
        }

        // Shift the consumed frame off the front of ws_buf.
        let leftover = buflen - total;
        if leftover > 0 {
            let p = cur_h2_mut(s).ws_buf.as_mut_ptr();
            let mut i = 0;
            while i < leftover {
                *p.add(i) = *p.add(total + i);
                i += 1;
            }
        }
        cur_h2_mut(s).ws_buf_len = leftover as u16;
        if !consume_only {
            // We queued an echo; send_buf is busy. Bail and let the
            // next tick drain the wire and resume.
            return;
        }
    }
}

/// Wrap a single RFC 6455 frame in an h2 DATA frame on the WS stream.
/// `end_stream` set on a CLOSE echo terminates the WS stream.
unsafe fn queue_ws_frame(
    s: &mut HttpState,
    opcode: u8,
    payload: *const u8,
    payload_len: usize,
    end_stream: bool,
) {
    let stream_id = cur_h2(s).ws_stream_id;
    let buf = cur_send_buf_mut_ptr(s);
    let dst = buf.add(h2w::FRAME_HEADER_LEN);
    let dst_cap = SEND_BUF_SIZE - h2w::FRAME_HEADER_LEN;
    let written = ws::write_frame(dst, dst_cap, true, opcode, payload, payload_len);
    h2w::write_data_frame_header(buf, written, stream_id, end_stream);
    if let Some(cur) = cur_slot_mut(s) {
        cur.send_len = (h2w::FRAME_HEADER_LEN + written) as u16;
    }
    if let Some(cur) = cur_slot_mut(s) {
        cur.send_offset = 0;
    }
}

unsafe fn queue_ws_close(s: &mut HttpState, code: u16) {
    let payload = [(code >> 8) as u8, (code & 0xFF) as u8];
    queue_ws_frame(s, ws::OP_CLOSE, payload.as_ptr(), 2, true);
    end_tunnel(s);
}

/// The tunnel is over (a CLOSE either way, or a reset): release its stream
/// and, on an anchored instance, detach the session it was — the
/// connection itself stays.
unsafe fn end_tunnel(s: &mut HttpState) {
    let ws_idx = slot_for_id(s, cur_h2(s).ws_stream_id);
    if ws_idx >= 0 {
        free_slot(s, ws_idx);
    }
    cur_h2_mut(s).ws_active = 0;
    cur_h2_mut(s).ws_defer = 0;
    cur_h2_mut(s).ws_stream_id = 0;
    cur_h2_mut(s).ws_buf_len = 0;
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
            emit_grpc_response(s, stream_id, GRPC_REPLY, 0);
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

/// The exchange id of stream `idx` on the current connection.
#[cfg(feature = "app")]
unsafe fn app_id(s: &HttpState, idx: usize) -> super::app::AppId {
    let conn = super::cur_slot(s)
        .map(|c| c.conn_id.max(0) as u32)
        .unwrap_or(0);
    super::app::AppId {
        origin: super::app::app_origin::TCP,
        conn,
        stream: (*cur_h2(s).streams.as_ptr().add(idx)).id as u64,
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
    let peer: &[u8] = match super::peer_svid(s, conn_id) {
        Some(p) => core::slice::from_raw_parts(p.as_ptr(), p.len()),
        None => &[],
    };
    let held = slot.rx_len as usize;
    let plan = super::app::plan_buffered(
        held,
        slot.end_stream_in != 0,
        super::app::declared_request_length(headers),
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
    let head = super::app::AppRequest {
        id: app_id(s, idx as usize).exchange_id(),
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
        let now = s.server.now_ms;
        let slot = &mut *cur_h2_mut(s).streams.as_mut_ptr().add(idx as usize);
        if plan == super::app::BodyPlan::Inline {
            // The body left in the HEAD: what the stream window held for it
            // is refilled as for any body bytes that leave.
            slot.rx_len = 0;
            super::mark_progress(s);
        }
        let slot = &mut *cur_h2_mut(s).streams.as_mut_ptr().add(idx as usize);
        slot.app = super::app::opened(
            slot.id as u64,
            now,
            plan == super::app::BodyPlan::Stream,
            false,
        );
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
    let idx = slot_for_id(s, id.stream as u32);
    let open = idx >= 0 && {
        let slot = &*cur_h2(s).streams.as_ptr().add(idx as usize);
        slot.state == SlotState::App && slot.app.open() && slot.id as u64 == id.stream
    };
    if !open {
        s.server.app_records_stale = s.server.app_records_stale.wrapping_add(1);
        s.server.cur_slot = saved;
        return;
    }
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
        let at = cur_send_len(s) as usize;
        if at + 13 <= SEND_BUF_SIZE {
            let n = h2w::write_rst_stream(
                cur_send_buf_mut_ptr(s).add(at),
                stream_id,
                h2w::ERR_NO_ERROR,
            );
            if let Some(cur) = cur_slot_mut(s) {
                cur.send_len = (at + n) as u16;
            }
        }
    }
    free_slot(s, idx);
}

/// Reset stream `idx` with `code` and free it, queuing the frame behind
/// whatever `send_buf` holds when it has room.
unsafe fn reset_stream(s: &mut HttpState, idx: i8, code: u32) {
    let stream_id = (*cur_h2(s).streams.as_ptr().add(idx as usize)).id;
    let at = cur_send_len(s) as usize;
    if at + 13 <= SEND_BUF_SIZE {
        let n = h2w::write_rst_stream(cur_send_buf_mut_ptr(s).add(at), stream_id, code);
        if let Some(cur) = cur_slot_mut(s) {
            cur.send_len = (at + n) as u16;
        }
    }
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
                stream: st.id as u64,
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
/// application on credit, progress deadlines, and — when `send_buf` is free
/// — one stream's response onto the wire. True when `send_buf` was filled.
#[cfg(feature = "app")]
unsafe fn pump_app_streams(s: &mut HttpState) -> bool {
    let mut i = 0;
    while i < MAX_STREAMS {
        while forward_rx(s, i) {}
        i += 1;
    }
    rearm_refills(s);
    if cur_send_len(s) != 0 {
        return false;
    }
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
    // Responses, round robin from the stream after the last one served.
    let start = (cur_h2(s).app_cursor as usize + 1) % MAX_STREAMS;
    for k in 0..MAX_STREAMS {
        let i = (start + k) % MAX_STREAMS;
        let st = &*cur_h2(s).streams.as_ptr().add(i);
        if st.state != SlotState::App || st.app_queue.is_empty() {
            continue;
        }
        if compose_app_frames(s, i) {
            cur_h2_mut(s).app_cursor = i as u8;
            return cur_send_len(s) != 0;
        }
    }
    false
}

/// Forward held request-body bytes of stream `i` the application has credit
/// for, one record. True when a record went out.
#[cfg(feature = "app")]
unsafe fn forward_rx(s: &mut HttpState, i: usize) -> bool {
    let st = &*cur_h2(s).streams.as_ptr().add(i);
    if st.state != SlotState::App || !st.app.open() || st.app.is(super::app::ex::REQ_DONE) {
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
    let st = &mut *cur_h2_mut(s).streams.as_mut_ptr().add(i);
    let left = st.rx_len as usize - n;
    if left > 0 {
        core::ptr::copy(st.rx_buf.add(n), st.rx_buf, left);
    }
    st.rx_len = left as u32;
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
                // A head that cannot be framed in one buffer: nothing went
                // out, so the server answers for the application.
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
            let window = cur_h2(s).send_window.min((*st).send_window).max(0) as usize;
            let room = SEND_BUF_SIZE.saturating_sub(used + h2w::FRAME_HEADER_LEN);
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
            cur_h2_mut(s).send_window -= n as i32;
            (*st).send_window -= n as i32;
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
/// `:` fields. `None` when it does not fit.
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
    if cap <= start {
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
/// frame is emitted lazily by `step_sending_body` so multiple slots'
/// HEADERS can interleave on the wire.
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
    cur_h2_mut(s).sub = Sub::SendingBody;
}

/// Try the body cache; on hit, arm for emission. On miss, mark the
/// slot `Fetching`, claim `file_owner`, and stay in `Sub::SendingBody`
/// so `drive_cache_fetch` ticks each step until the cache is filled —
/// without blocking other in-flight inline streams.
unsafe fn begin_cached_response(s: &mut HttpState, slot_idx: i8, handler: u8) {
    use super::cache::{cache_try_or_fetch, CacheLookup};
    use super::cur_matched_route;
    let matched = cur_matched_route(s);
    match cache_try_or_fetch(s, matched) {
        CacheLookup::Hit | CacheLookup::NoSource => {
            arm_slot_for_emission(s, slot_idx, handler, -1, matched);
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
            cur_h2_mut(s).sub = Sub::SendingBody;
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

/// Build a HEADERS + DATA pair into `send_buf`. The DATA frame carries
/// END_STREAM. Caller must guarantee the combined payload fits within
/// `SEND_BUF_SIZE` (current bodies do; static routes are capped by the
/// body pool).
unsafe fn emit_response(
    s: &mut HttpState,
    stream_id: u32,
    status: &[u8],
    content_type: &[u8],
    body: &[u8],
) {
    emit_response_framed(s, stream_id, status, content_type, body, true)
}

/// As `emit_response`, but `end` chooses whether the DATA frame closes the
/// stream. A streamed application response leaves it open and delimits the
/// body with END_STREAM on its final chunk — h2 needs no `Content-Length` for
/// that, which is why a streamed response costs the connection nothing here
/// and costs h1 its keep-alive.
unsafe fn emit_response_framed(
    s: &mut HttpState,
    stream_id: u32,
    status: &[u8],
    content_type: &[u8],
    body: &[u8],
    end: bool,
) {
    let buf = cur_send_buf_mut_ptr(s);
    let cap = SEND_BUF_SIZE;

    // Encode the header block starting at offset 9 — leaving room for
    // the HEADERS frame header that comes back-filled below.
    let block_start = h2w::FRAME_HEADER_LEN;
    let mut o = block_start;

    o += super::super::wire::hpack::encode_header(buf.add(o), cap - o, b":status", status);
    o += super::super::wire::hpack::encode_header(
        buf.add(o),
        cap - o,
        b"content-type",
        content_type,
    );

    // `content-length` only when this frame IS the whole body. Declaring the
    // first chunk's length on a streamed response would tell the peer the
    // transfer is complete after that chunk, and every DATA frame after it
    // would exceed the length the peer was told to expect. h2 delimits with
    // END_STREAM instead, so omitting it is correct rather than merely safe.
    if end {
        let mut clen = [0u8; 11];
        let n = super::super::fmt_u32_raw(clen.as_mut_ptr(), body.len() as u32);
        o += super::super::wire::hpack::encode_header(
            buf.add(o),
            cap - o,
            b"content-length",
            core::slice::from_raw_parts(clen.as_ptr(), n),
        );
    }

    let block_len = o - block_start;
    h2w::write_headers_frame_header(buf, block_len, stream_id, false, true);

    // DATA frame follows immediately after the HEADERS frame.
    let data_hdr_off = o;
    let data_off = data_hdr_off + h2w::FRAME_HEADER_LEN;
    if data_off + body.len() > cap {
        // Body too large for our send buffer in this slice — close the
        // stream rather than emit a malformed frame.
        let n = h2w::write_rst_stream(buf, stream_id, h2w::ERR_INTERNAL_ERROR);
        if let Some(cur) = cur_slot_mut(s) {
            cur.send_len = n as u16;
        }
        if let Some(cur) = cur_slot_mut(s) {
            cur.send_offset = 0;
        }
        return;
    }

    h2w::write_data_frame_header(buf.add(data_hdr_off), body.len(), stream_id, end);
    if !body.is_empty() {
        core::ptr::copy_nonoverlapping(body.as_ptr(), buf.add(data_off), body.len());
    }
    if let Some(cur) = cur_slot_mut(s) {
        cur.send_len = (data_off + body.len()) as u16;
    }
    if let Some(cur) = cur_slot_mut(s) {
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

/// Is a stream open whose next move is the PEER's — one not waiting on the
/// application? Only those can stall.
unsafe fn any_stream_open_on_peer(s: &HttpState) -> bool {
    let h2 = cur_h2(s);
    let mut i = 0;
    while i < MAX_STREAMS {
        let st = &h2.streams[i];
        #[cfg(feature = "app")]
        if st.state == SlotState::App {
            // An exchange waits on the peer while the application has granted
            // body credit the peer has not filled, or while response bytes
            // wait on the peer's flow-control window.
            let body_due =
                st.app.req_credit > 0 && !st.app.is(super::app::ex::REQ_DONE) && st.rx_len == 0;
            let blocked = !st.app_queue.is_empty() && (st.send_window <= 0 || h2.send_window <= 0);
            if body_due || blocked {
                return true;
            }
            i += 1;
            continue;
        }
        if st.state != SlotState::Idle {
            return true;
        }
        i += 1;
    }
    false
}

unsafe fn queue_goaway(s: &mut HttpState, code: u32) {
    let n = h2w::write_goaway(cur_send_buf_mut_ptr(s), cur_h2(s).last_stream_id, code);
    if let Some(cur) = cur_slot_mut(s) {
        cur.send_len = n as u16;
    }
    if let Some(cur) = cur_slot_mut(s) {
        cur.send_offset = 0;
    }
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
